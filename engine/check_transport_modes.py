"""Compare transport selection, flow ownership and protocol-detection alerts."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


SV = Path("../../verify/master/tests")
CASES = """\
llmnr udp llmnr/llmnr-udp/input.pcap
llmnr tcp llmnr/llmnr-tcp/input.pcap
nfs udp nfs3-read-attr-follows-0/input.pcap
nfs tcp nfs4-gss-none-write/input.pcap
dns udp dns/dns-udp-double-request-response/dns-udp-double-request-response.pcap
dns tcp dns/dns-tcp-www-google-com/dns.pcap
ldap udp ldap-udp/cldap.pcap
ldap tcp ldap-bind/ldap.pcap
enip udp list-identity.pcap
enip udp list-identity-replies.pcap
krb5 udp kdc-request.pcap
enip tcp enip-keywords/enip_cip_example.pcap
sip udp sip-options-method/input.pcap
sip tcp sip-tcp-method/sip-tcp.pcap
dcerpc tcp dcerpc/dcerpc-dce-iface-02/input.pcap
dcerpc udp dcerpc/dcerpc-udp-scapy/input.pcap
mdns udp ipv6-evasion/ipv6-malformed-fragments-9/frag-9.pcap
krb5 tcp krb5-krb5_msg_type/input.pcap
dhcp udp dhcp-pad-leasetime/input.pcap
ftp tcp imap-ftp/imapftp.pcap
http tcp http/http-bytevar-cross-packet/test.pcap
http2 tcp http2-authority-mismatch/authority_and_host_2.pcap
ike udp ikev1-duplicate-proposals/generated.pcap
imap tcp imap-max-responses/input.pcap
modbus tcp modbus-read-registers-length/input.pcap
mqtt tcp mqtt-v5-user-property-eve-key-injection/input.pcap
pop3 tcp pop3-auth-01/input.pcap
quic udp quic-v2-ja3/input.pcap
rfb tcp rfb-failure/rfb_failure_16.pcap
smb tcp smb2-file-overlap/input.pcap
smtp tcp smtp-quit/input.pcap
ssh tcp ssh-lua-state-basic/input.pcap
template tcp app-layer-template/input.pcap
tls tcp smtp-tls-protodetect/input.pcap
websocket tcp websocket-control-frag/input.pcap
tftp udp output-eve-tftp-01/input.pcap
telnet tcp telnet/telnet-01/telnet.pcap
ntp udp ntp-keywords/input.pcap
snmp udp snmp-v2c-get/SNMPv2c_get_requests.pcap
bittorrent-dht udp bittorrent-dht/input.pcap
pgsql tcp pgsql/pgsql-query-keyword-01/input.pcap
rdp tcp rdp-inner-incomplete/rdp-inner-incomplete.pcap
dnp3 tcp dnp3/dnp3-eve/input.pcap
dns udp dns-reversed-udp-1/input.pcap
"""
MODES = [
    ("yes", None), ("detection-only", None), ("yes", "no"),
    ("no", "detection-only"), ("no", "yes"),
]


def datagram(path, port, body, replies=0):
    """DLT_RAW IPv4/UDP request and optional replies, replayed with checksum checks off."""
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i in range(replies + 1):
            src, dst = (0xc0000201, 54321), (0xc0000202, port)
            if i:
                src, dst = dst, src
            ip = struct.pack(">BBHHHBBHII", 0x45, 0, 28 + len(body), i + 1, 0, 64, 17, 0, src[0], dst[0])
            packet = ip + struct.pack(">HHHH", src[1], dst[1], 8 + len(body), 0) + body
            out.write(struct.pack(">IIII", 100, i, len(packet), len(packet)) + packet)


def prepare(root):
    identity = struct.pack("<HHIIQI", 0x63, 0, 0, 0, 0, 0)
    datagram(root / "list-identity.pcap", 44818, identity)
    datagram(root / "list-identity-replies.pcap", 44818, identity, 2)
    # The minimal EXAMPLE realm KDC request used in engine/krb.rs.
    datagram(root / "kdc-request.pcap", 88, bytes.fromhex(
        "6a433041a103020105a20302010aa4353033a00703050000000000a2091b07"
        "4558414d504c45a511180f32303330303130313030303030305aa703020101a8053003020112"))
    config = Path("engine/suricata.yaml").read_text()
    # Use only the overrides under test for LDAP. Register the example
    # transaction logger only for the capture using the example parser.
    config = config.replace("    ldap:\n      tcp:\n        enabled: yes\n      udp:\n        enabled: yes\n", "")
    for name in ["enip", "modbus", "dnp3"]:
        config = config.replace("        - flow\n", f"        - {name}\n        - flow\n")
    (root / "config.yaml").write_text(config)
    (root / "template.yaml").write_text(config.replace("        - flow\n", "        - template\n        - flow\n"))
    (root / "no-port.yaml").write_text(config.replace(
        "    dnp3:\n      enabled: no\n      detection-ports:\n        dp: 20000\n", ""))


def endpoint(e):
    return e["proto"], e["src_ip"], e.get("src_port"), e["dest_ip"], e.get("dest_port")


def normalize(rows):
    # Flow IDs and log ordering vary. Associate each alert and application
    # record with its own flow before removing the ID, even for reused tuples.
    flows = {}
    records = defaultdict(Counter)
    for e in rows:
        kind = e["event_type"]
        if kind == "flow":
            assert e["flow_id"] not in flows, e
            flows[e["flow_id"]] = (endpoint(e), e.get("app_proto"), e.get("app_proto_orig"), e["flow"].get("tx_cnt"))
        elif kind == "alert":
            key = (kind, endpoint(e), e.get("pcap_cnt"), e.get("direction"), e.get("tx_id"),
                   e.get("app_proto"), e["alert"]["signature_id"], e["alert"]["action"])
            records[e["flow_id"]][key] += 1
        elif kind not in ("stats", "anomaly", "fileinfo"):
            records[e["flow_id"]][(kind,)] += 1
    assert flows and records.keys() <= flows.keys(), (flows, records.keys())
    return Counter((value, frozenset(records[ident].items())) for ident, value in flows.items())


def replay(binary, root, key, mode, config):
    app, transport, fixture = key
    parent, local = mode
    path = root / fixture
    if not path.exists():
        path = SV / fixture
    with tempfile.TemporaryDirectory(dir=root) as out:
        rules = Path(out) / "test.rules"
        rules.write_text("" if local == "no" else
                         f"alert {transport} any any -> any any (app-layer-protocol:{app}; sid:1;)\n")
        args = [binary, "-r", path, "-c", root / config, "-S", rules, "-l", out, "-k", "none",
                "--runmode", "single", "--set", f"app-layer.protocols.{app}.enabled={parent}"]
        if local:
            args += ["--set", f"app-layer.protocols.{app}.{transport}.enabled={local}"]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, (binary, key, mode, proc.stderr)
        with (Path(out) / "eve.json").open() as log:
            return normalize(map(json.loads, log))


def check_modbus_ports(reference, native, root):
    from check_protocol import write_stream

    config = (root / "config.yaml").read_text()
    request = bytes.fromhex("00 00 00 00 00 06 00 01 78 90 00 13")
    response = bytes.fromhex("00 00 00 00 00 06 00 01 03 cd 6b 05")
    total = 0
    for key, ports, dest, matched in [
        ("dp", "502,1500:1502", 1501, True),
        ("dp", "[502,1502]", 1501, False),
        # A YAML sequence creates a detection-ports node without
        # a scalar dp expression. This suppresses even the default.
        ("dp", "[502,1502]", 1502, False),
        ("dp", "[502,1502]", 502, False),
        ("dp", '"[502,1502]"', 1502, True),
        ("dp", "0", 1501, True),
        ("sp", "10000", 1501, True),
        ("toserver", "1501", 1501, True),
        ("toclient", "10000", 1501, True),
        ("sp", "9000", 502, False),
    ]:
        config_path = root / "modbus.yaml"
        config_path.write_text(config.replace("  protocols:\n",
            f"  protocols:\n    modbus:\n      detection-ports:\n        {key}: {ports}\n"))
        for split in (False, True):
            frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
            for side, data, boundary in [(0, request, 9), (1, response, 2)]:
                for part in ([data[:boundary], data[boundary:]] if split else [data]):
                    frames.extend([(side, 24, part), (1 - side, 16, b"")])
            with (root / "request.pcap").open("wb") as out:
                out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
                write_stream(out, 0, dest, frames)
            case = ("modbus", "tcp", "request.pcap")
            before, after = [replay(binary, root, case, ("yes", None), config_path.name)
                             for binary in (reference, native)]
            assert len(before) == 1 and (next(iter(before))[0][1] == "modbus") == matched, (ports, before)
            assert before == after, (key, ports, dest, split, before, after)
            total += 1
    return total


def check_tls_ports(reference, native, root):
    # The v2-compatible hello uses a port probe. The v3 server response
    # can identify TLS independently. Compare the exact alert packets.
    case = ("tls", "tcp", "sslv2-tls-upgrade-01/ssl-v2-s1.pcap")
    config = (root / "config.yaml").read_text()
    path = root / "tls.yaml"
    total = 0
    for field, ports, first in [
        ("dp", "443", 7), ("dp", '"[443,8443]"', 7), ("dp", "0", 7),
        ("dp", "443:445", 7), ("dp", "8443:8444", 8),
        ("sp", "1660", 7), ("sp", "9999", 8), ("toclient", "1660", 7),
        ("sp", "[443,8443]", 9), ("dp", "[443]", 9),
    ]:
        path.write_text(config.replace("  protocols:\n",
            f"  protocols:\n    tls:\n      detection-ports:\n        {field}: {ports}\n"))
        for mode in ("yes", "detection-only"):
            before, after = [replay(binary, root, case, (mode, None), path.name)
                             for binary in (reference, native)]
            assert len(before) == 1 and before == after, (mode, field, ports, before, after)
            flow, events = next(iter(before))
            assert flow[1] == "tls" and min(k[2] for k, n in events if k[0] == "alert") == first
            total += 1
    return total


def check_http2_modes(reference, native, root):
    # The registration of DoH2 counters depends on both HTTP/2
    # switches. A successful h2c probe has no parser transactions.
    from audit_events import app_layer, application_differences
    from check_frames import records

    (root / "check.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [flow,stats]
""")
    (root / "test.rules").write_text("")

    def run(binary, out, options):
        flows = Counter()
        counters = None
        for event in records(binary, root, "http2-range", out, options):
            if event["event_type"] == "flow":
                flows[endpoint(event), event.get("app_proto"), event.get("app_proto_orig"),
                      event["flow"].get("tx_cnt")] += 1
            elif event["event_type"] == "stats":
                counters = app_layer(event)
        assert flows and counters
        return flows, counters

    total = 0
    for modes in product(("yes", "detection-only", "no"), repeat=3):
        options = ["--no-random"]
        for name, value in zip(("http2", "doh2", "dns"), modes):
            options.extend(("--set", f"app-layer.protocols.{name}.enabled={value}"))
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            a, before = run(reference, Path(tmp) / "c", options)
            b, after = run(native, Path(tmp) / "rust", options)
            assert a == b, (modes, a - b, b - a)
            assert before == after, (modes, application_differences(before, after))
        total += 1
    return total


def main(reference, native):
    total = 0
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp)
        prepare(root)
        total += check_modbus_ports(reference, native, root)
        total += check_tls_ports(reference, native, root)
        total += check_http2_modes(reference, native, root)
        for line in CASES.splitlines():
            key = line.split()
            config = "template.yaml" if key[0] == "template" else "config.yaml"
            for mode in MODES:
                before = replay(reference, root, key, mode, config)
                after = replay(native, root, key, mode, config)
                assert before == after, (key, mode, (before - after).most_common(2), (after - before).most_common(2))
                total += 1
            if key[0] == "dnp3":
                for binary in (reference, native):
                    rows = replay(binary, root, key, ("yes", None), "no-port.yaml")
                    assert all(flow[1] != "dnp3" and not events for flow, events in rows)
                total += 1
    print(f"Matched {total} transport, detection, alert and transaction replays")


if __name__ == "__main__":
    main(*sys.argv[1:])
