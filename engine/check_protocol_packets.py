"""Check protocol packet signatures, upgrade flushes and TCP stream ends."""
from collections import defaultdict
from datetime import datetime, timedelta
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_app_protocol import web
from check_frames import capture_times
from check_host import flow_labels
from check_protocol import write_stream


# Multiple protocol headers share a rule file so a premature switch or
# overlapping old and new protocol matches cannot hide behind equal totals.
CAPTURES = {
    "http http1 http2": (
        "web", "http2-range/http2-range.pcap", "http2-keywords2", "http-request-line",
        "http2-keywords", "http2-continuation", "http-event-chunk", "http-pipeline-files-with-gap",
        "serial", "noacks", "pipeline", "packed", "replies",
    ),
    "tls": (
        "tls/tls-random-6989", "tls/tls13-draft28/tls13_draft28.pcap",
        "tls/tls13-draft14/tls13_draft14.pcap", "tls/tls-version-malformed-hello",
        "tls-fragmented-9167", "tls-extra-alert", "tls/tls-fin-close-data-01/debug-s13.pcap",
        "sslv2-tls-upgrade-01/ssl-v2-s1.pcap", "smtp-tls-protodetect",
    ),
    "ssh": ("ssh-banner-only", "ssh-hassh", "ssh-hassh-reassembled", "issues/bug-8333-geoip"),
    "ftp": ("ftp-quit", "ftp/ftp-reply-code-no-message", "ftp-epsv"),
    "smtp tls": (
        "smtp-no-helo-quit", "smtp-attachment-md5", "smtp-url-base64/smtp-url-b64.pcap",
        "smtp-rset-starttls", "smtp-startssl", "smtp-quit", "smtp-no-helo-rset",
        "smtp-bdat-last-next-mail",
    ),
    "pgsql tls": (
        "pgsql/pgsql-pwd-output-disabled", "pgsql/pgsql-query-keyword-01",
        "pgsql/pgsql-upgrade-tls", "pgsql/pgsql-simple-query-rollback",
    ),
    "smb dcerpc": ("smb-named-pipe-ascii", "dcerpc/dcerpc-dce-stub-data-05"),
    "mqtt": ("mqtt-connect-rules/mqtt5_pub_jpeg.pcap",),
    "dns": ("dns/dns-frames", "dns/dns-single-request", "dns/dns-tcp-www-google-com/dns.pcap",
            "dns/dns-tcp-multirequest-buffer/dns-tcp-multirequest-buffer.pcap"),
    "llmnr": ("llmnr/llmnr-udp", "llmnr/llmnr-tcp-reassembly", "llmnr/llmnr-tcp"),
    "sip": (
        "sip-options-method", "sip-body-frames/public-cloudshark-sip-s0.pcap",
        "sip-tcp-method/sip-tcp.pcap", "sip-tcp-request-target", "sip-tcp-pattern-matching/sip.pcap",
        "sip-tcp-options-update", "sip-tcp-utf8-quoted-pair",
    ),
    "nfs": (
        "nfs3-read-attr-follows-0", "nfs4-gss-none-write", "nfs3-01", "nfs3-create-segmented",
        "nfs3-lookup-segmented", "nfs3-readdirplus-segmented", "nfs3-readdirplus",
        "nfs3-ooo-file-sync-terminal", "nfs3-ooo-read-queue-recovery",
        "nfs3-read-attr-follows-1-control",
    ),
    "krb5": ("krb5-krb5_msg_type", "krb5-probing/krb.pcap", "krb5-request-frag-log/krb5-frag.pcap",),
    "enip": ("enip-alert/enip_test1.pcap", "enip-keywords/enip_cip_example.pcap"),
    "dhcp": ("dhcp-pad-leasetime", "dhcp-eve-extended"),
    "ike": ("ikev1-duplicate-proposals/generated.pcap",),
    "imap": (
        "imap/imap.pcap", "imap-max-responses", "imap-pipelined-responses", "imap-literals",
        "imap-command-grammar", "imap-starttls", "imap-compress",
        "imap-client-protocol-detection",
    ),
    "modbus": ("modbus-read-registers-length", "modbus-keywords-write"),
    "pop3": ("pop3-auth-01", "pop3-02-bug-7709", "pop3-03-bug-7709", "pop3"),
    "quic": ("quic-v2-ja3",),
    "rfb": ("rfb-parser", "rfb-failure/rfb_failure_16.pcap", "rfb-rules/00-vnc-openwall-3.7.pcap",),
    "template": ("app-layer-template",),
    "http http1 websocket": (
        "websocket-ping", "websocket-compressed/example_websocket.pcap", "websocket-control-frag",
        "websocket/basic_websockets.pcap",
    ),
    "tftp": ("output-eve-tftp-01",),
    "telnet": ("telnet/telnet-01/telnet.pcap",),
    "ntp": ("ntp-keywords",),
    "snmp": ("snmp-v2c-get/SNMPv2c_get_requests.pcap",),
    "bittorrent-dht": ("bittorrent-dht",),
    "rdp": ("rdp-inner-incomplete/rdp-inner-incomplete.pcap", "rdp-protocol/RDP-003.pcap",),
    "dnp3": (
        "dnp3/dnp3-eve", "dnp3/dnp3-select-operate", "dnp3/dnp3-file-read", "dnp3/dnp3-en-spon",
        "dnp3/dnp3-toclient-start/dnp3_toclient_start.pcap",
    ),
    "ldap tls": ("ldap-starttls", "ldap-extended/ldap.pcap", "ldap-udp/cldap.pcap",
                 "ldap-unbind/ldap.pcap", "ldap-abandon/ldap.pcap", "ldap-search/ldap.pcap"),
}
PREDICATES = (
    "", "flow:established;", "flow:to_client;", "flow:to_server;", "ttl:>0;", "ttl:1;",
    "dsize:0;", "dsize:>0;", "dsize:>5000;", "flags:+A;", "flags:+S;",
    "flow:to_server,established; dsize:>0;", "flow:to_client; ttl:>1;",
    "flow:established; tcp.flags:+A;", "flow:established; dsize:0;",
    "flow:to_client; flags:+A; dsize:>0;", "flow:no_stream;",
    "flow:stateless;", "flow:only_stream;", "flow:not_established;",
)
DATAGRAMS = {
    "dns-frames", "llmnr-udp", "sip-options-method", "ldap-udp", "nfs3-read-attr-follows-0",
    "nfs3-01", "dhcp-pad-leasetime", "dhcp-eve-extended", "ikev1-duplicate-proposals",
    "quic-v2-ja3", "output-eve-tftp-01", "ntp-keywords", "snmp-v2c-get", "bittorrent-dht",
}

# Exercise both directions of transactions which can remain live for
# several packets after the first four alerts have used the default limit.
EXTENDED = {
    "nfs4-gss-none-write", "nfs3-01", "nfs3-create-segmented", "nfs3-lookup-segmented",
    "nfs3-readdirplus-segmented", "nfs3-readdirplus", "nfs3-ooo-file-sync-terminal",
    "nfs3-ooo-read-queue-recovery", "nfs3-read-attr-follows-1-control",
    "krb5-krb5_msg_type", "krb5-probing", "krb5-request-frag-log", "enip-alert", "enip-keywords",
    "imap", "imap-max-responses", "imap-pipelined-responses", "imap-literals",
    "imap-command-grammar", "imap-starttls", "imap-compress", "imap-client-protocol-detection",
    "modbus-read-registers-length", "modbus-keywords-write",
    "pop3-auth-01", "pop3-02-bug-7709", "pop3-03-bug-7709", "pop3", "rfb-parser",
    "rfb-failure", "rfb-rules", "app-layer-template", "websocket-ping", "websocket-compressed",
    "websocket-control-frag", "websocket", "telnet-01", "rdp-inner-incomplete", "rdp-protocol",
    "dnp3-eve", "dnp3-select-operate", "dnp3-file-read", "dnp3-en-spon", "dnp3-toclient-start",
    "sip-tcp-method", "sip-tcp-request-target", "sip-tcp-pattern-matching",
    "sip-tcp-options-update", "sip-tcp-utf8-quoted-pair",
}

GUESS = {
    "http2-range", "http2-keywords2", "http-request-line", "http2-keywords", "http2-continuation",
    "serial", "noacks", "pipeline", "packed", "replies",
    "http-event-chunk", "http-pipeline-files-with-gap",
    "tls13-draft28", "tls13-draft14", "tls-version-malformed-hello",
    "tls-fragmented-9167", "tls-extra-alert", "tls-fin-close-data-01",
    "smtp-tls-protodetect", "sslv2-tls-upgrade-01",
    "ssh-hassh", "ssh-hassh-reassembled", "bug-8333-geoip",
    "web", "tls-random-6989", "ssh-banner-only", "ftp-quit", "ftp-reply-code-no-message",
    "ftp-epsv", "smtp-no-helo-quit", "smtp-attachment-md5", "smtp-url-base64", "smtp-quit",
    "smtp-rset-starttls", "smtp-startssl", "smtp-no-helo-rset", "smtp-bdat-last-next-mail",
    "pgsql-upgrade-tls", "smb-named-pipe-ascii", "dcerpc-dce-stub-data-05", "mqtt-connect-rules",
    "dns-tcp-multirequest-buffer", "dns-tcp-www-google-com", "llmnr-tcp", "llmnr-tcp-reassembly",
    "ldap-starttls", "ldap-extended", "ldap-unbind", "ldap-abandon", "ldap-search",
}
LIMITS = {"web", "llmnr-tcp", "ssh-banner-only", "smtp-attachment-md5", "ftp-quit",
          "smb-named-pipe-ascii", "ldap-extended", "mqtt-connect-rules", "http2-continuation"}


def exchanges(path, mode):
    """Three requests, with separate or coalesced requests, replies and ACKs."""
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        requests = [f"GET /hello{i} HTTP/1.1\r\nHost: example.com\r\n\r\n".encode() for i in range(3)]
        replies = [f"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello{i}".encode() for i in range(3)]
        frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
        if mode in ("serial", "noacks"):
            for request, reply in zip(requests, replies):
                frames.append((0, 24, request))
                if mode == "serial":
                    frames.append((1, 16, b""))
                frames.append((1, 24, reply))
                if mode == "serial":
                    frames.append((0, 16, b""))
        else:
            if mode != "replies":
                requests = [b"".join(requests)]
            if mode != "pipeline":
                replies = [b"".join(replies)]
            for request in requests:
                frames.append((0, 24, request))
                if mode != "packed":
                    frames.append((1, 16, b""))
            for reply in replies:
                frames.extend([(1, 24, reply), (0, 16, b"")])
        frames.extend([(1, 17, b""), (0, 17, b""), (1, 16, b"")])
        write_stream(out, 0, 80, frames)


def modes(label):
    yield None, False
    if label in DATAGRAMS:
        yield 0, False
        yield 1, False
    if label in GUESS or label in EXTENDED:
        yield 4, True
    if label in EXTENDED:
        yield 250, True
    if label in LIMITS:
        yield 0, True
        yield 1, True


def capture_paths(root):
    web(root / "web.pcap")
    captures = {"web": root / "web.pcap"}
    for inputs in CAPTURES.values():
        for capture in inputs:
            path = Path("../../verify/master/tests") / capture
            pcap = path if path.suffix == ".pcap" else path / "input.pcap"
            if pcap.is_file():
                captures[pcap.parent.name] = pcap
    return captures


def run_capture(binary, out, pcap, rules, inline, limit=None, guess=False):
    out.mkdir()
    args = [binary, "-c", out.parent / "test.yaml", "--runmode", "single", "-k", "none",
            "-l", out, "-r", pcap, "-S", rules, "--no-random", "--init-errors-fatal"]
    if rules.stem in {"imap", "pop3", "modbus", "template", "enip", "telnet", "dnp3"}:
        args.extend(("--set", f"app-layer.protocols.{rules.stem}.enabled=true"))
    if rules.stem == "dnp3":
        args.extend(("--set", "app-layer.protocols.dnp3.detection-ports.dp=20000"))
    if pcap.parent.name in ("http-request-line", "http2-keywords2", "sip-tcp-request-target"):
        args.extend(("--set", "stream.midstream=true"))
    if inline:
        args.append("--simulate-ips")
    if guess:
        args.extend(("--set", "detect.guess-applayer-tx=true"))
    if limit is not None:
        args.extend(("--set", f"detect.stream-tx-log-limit={limit}"))
    with (out / "log").open("wb") as log:
        subprocess.run(args, stdout=log, stderr=log, check=True, timeout=45)

    return [json.loads(line) for line in (out / "eve.json").read_bytes().splitlines()]


def ordered(rows):
    # Shutdown walks independent flows in hash order. Keep the global
    # order of wire and detect/log alerts and every flow's own full order.
    flows = [row for row in rows if row["event_type"] == "flow"]
    labels = {}
    for row in sorted(flows, key=lambda r: (r["flow"]["start"], r["src_ip"], r.get("src_port", 0),
                                            r["dest_ip"], r.get("dest_port", 0), r["proto"])):
        tuple(flow_labels(row, labels))
    wire = []
    grouped = defaultdict(list)
    for row in rows:
        # Both loggers obtain the IKEv1 payload names from a HashSet.
        # Keep alert order and all other arrays, including proposals.
        ike = row.get("ike", {})
        if ike.get("version_major") == 1 and "payload" in ike:
            ike["payload"].sort()
        row.update(flow_labels(row, labels))
        grouped[row.get("flow_id")].append(row)
        if row["event_type"] in ("alert", "drop", "frame") and row["pkt_src"] != "stream (flow timeout)":
            wire.append(row)
    return wire, grouped, len(flows)


def replay(binary, out, pcap, rules, inline, limit, guess):
    rows = run_capture(binary, out, pcap, rules, inline, limit, guess)
    assert all(row["event_type"] in ("flow", "alert") and "flow_id" in row for row in rows), out
    wire, grouped, flow_count = ordered(rows)
    guessed = 0
    for events in grouped.values():
        assert events[-1]["event_type"] == "flow", (out, events[-1])
        for row in events:
            if row.get("tx_guessed"):
                assert guess and limit and "tx_id" in row, (out, row)
                guessed += 1
    return wire, grouped, len(rows) - flow_count, flow_count, guessed


def compare(name, left, right):
    assert len(left) == len(right), (name, len(left), len(right))
    for position, (a, b) in enumerate(zip(left, right)):
        if a != b:
            fields = sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))
            raise AssertionError((name, position, a.get("pcap_cnt"), fields))


def configuration(root, *, hold=False):
    settings = """%YAML 1.1
---
packet-alert-max: 250
stats: {enabled: no}
unix-command: {enabled: no}
app-layer:
  protocols:
    pgsql: {enabled: yes}
flow-timeouts:
  tcp: {new: 500, closed: 500}
outputs:
  - eve-log:
      enabled: yes
      types: [alert, flow]
"""
    if hold:
        settings = settings.replace("new: 500, closed: 500",
            "new: 410000000, established: 410000000, closed: 410000000")
    (root / "test.yaml").write_text(settings)


def pair(reference, native, root, name, pcap, rules, inline, limit=None, guess=False):
    a, b = (replay(binary, root / f"{name}-{side}", pcap, rules, inline, limit, guess)
            for side, binary in (("reference", reference), ("rust", native)))
    compare_order(name, a, b)
    return a


def compare_order(name, a, b):
    compare(name, a[0], b[0])
    assert a[1].keys() == b[1].keys(), (name, a[1].keys(), b[1].keys())
    for flow_id, events in a[1].items():
        compare(name, events, b[1][flow_id])


def check_retirement(name, samples, candidate, held, clocks=()):
    """Require an entire observed run, including all retirement reasons."""
    for seq in held[1].values():
        assert seq[-1]["flow"]["reason"] == "shutdown", name
    for sample in samples:
        # The controlled run and each reference run must agree on
        # everything except whether the manager finished before EOF.
        assert sample[0] == held[0] and sample[2:] == held[2:], name
        assert sample[1].keys() == held[1].keys(), name
        for label, events in sample[1].items():
            stable = held[1][label]
            compare(name, events[:-1], stable[:-1])
            flow = events[-1]
            assert flow["event_type"] == "flow"
            reason = flow["flow"]["reason"]
            assert reason in ("timeout", "shutdown"), (name, label, reason)
            control = dict(flow, flow=dict(flow["flow"], reason="shutdown"))
            if reason == "timeout":
                # Only the older connections cross a multi-year gap.
                at = datetime.fromisoformat(flow["timestamp"])
                end = datetime.fromisoformat(flow["flow"]["end"])
                assert at - end > timedelta(days=365), (name, label, at, end)
                if flow["timestamp"] != stable[-1]["timestamp"]:
                    # A manager can run just before the capture ends. Only
                    # the comparison against the held C control uses its
                    # later log time. Preserve the original samples below.
                    shutdown = datetime.fromisoformat(stable[-1]["timestamp"])
                    assert at in clocks and at < shutdown and at.utcoffset() == shutdown.utcoffset(), (name, label, at)
                    assert at.strftime("%Y-%m-%dT%H:%M:%S.%f%z") == flow["timestamp"]
                    control["timestamp"] = stable[-1]["timestamp"]
            compare(name, [control], stable[-1:])

    # No projection on the candidate, and no combining records from
    # different samples. Keep failures against the first reference visible.
    if any(sample != samples[0] for sample in samples[1:]) or candidate != samples[0]:
        matches = [i for i, sample in enumerate(samples) if sample == candidate]
        print(f"{name} retirement clocks, exact reference matches {matches} of {len(samples)}", flush=True)
    if candidate not in samples:
        compare_order(name, samples[0], candidate)
        raise AssertionError((name, "unseen replay result"))


def protocol_pair(reference, native, root, name, pcap, rules, inline, limit=None, guess=False):
    if pcap.parent.name != "enip-keywords":
        return pair(reference, native, root, name, pcap, rules, inline, limit, guess)
    # This capture combines traffic from 2008, 2015 and 2020. Collect
    # the same three independent reference samples before testing Rust.
    samples = [replay(reference, root / f"{name}-reference{suffix}", pcap, rules, inline, limit, guess)
               for suffix in ("", "-1", "-2")]
    actual = replay(native, root / f"{name}-rust", pcap, rules, inline, limit, guess)
    directory = root / "held"
    directory.mkdir(exist_ok=True)
    configuration(directory, hold=True)
    held = pair(reference, native, directory, name, pcap, rules, inline, limit, guess)
    check_retirement(name, samples, actual, held, set(capture_times(pcap).values()))
    return actual


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="protocol-packets.", dir="target")).resolve()
    print(root, flush=True)
    web(root / "web.pcap")
    generated = ("serial", "noacks", "pipeline", "packed", "replies")
    for mode in generated:
        exchanges(root / f"{mode}.pcap", mode)
    configuration(root)
    total = flows = pairs = guessed = 0
    tested = set()
    for protocols, inputs in CAPTURES.items():
        rules = root / (protocols.replace(" ", "-") + ".rules")
        rules.write_text("".join(
            f"alert {proto} any any -> any any ({test} sid:{100 * group + n};)\n"
            for group, proto in enumerate(protocols.split())
            for n, test in enumerate(PREDICATES, 1)))
        for capture in inputs:
            local = capture == "web" or capture in generated
            path = root / f"{capture}.pcap" if local else Path("../../verify/master/tests") / capture
            pcap = path if path.suffix == ".pcap" else path / "input.pcap"
            label = capture if local else pcap.parent.name
            tested.add(label)
            for limit, guess in modes(label):
                for inline in (False, True):
                    name = f"{label}-{'ips' if inline else 'ids'}-{limit}-{'guess' if guess else 'normal'}"
                    a = protocol_pair(reference, native, root, name, pcap, rules, inline, limit, guess)
                    total += a[2]
                    flows += a[3]
                    guessed += a[4]
                    pairs += 1
    assert LIMITS <= GUESS <= tested and DATAGRAMS <= tested and EXTENDED <= tested
    # Native policy also applies to a guessed transaction. Do not print
    # packet contents or run the reference with credential logging enabled.
    for inline in (False, True):
        out = root / f"redacted-{int(inline)}"
        pcap = Path("../../verify/master/tests/pgsql/pgsql-pwd-output-disabled/input.pcap")
        wire, _, _, _, _ = replay(native, out, pcap, root / "pgsql-tls.rules", inline, 4, True)
        requests = [r.get("pgsql", {}).get("request", {}) for r in wire if r.get("tx_guessed")]
        assert all("password" not in r for r in requests), out
        assert sum(r.get("password_redacted") is True for r in requests) == 4, out
    assert (total, flows, pairs, guessed) == (256040, 1186, 622, 20603), (total, flows, pairs, guessed)
    print(f"Matched {total} ordered packet alerts ({guessed} guessed) and {flows} flows in {pairs} replays")


if __name__ == "__main__":
    check(*sys.argv[1:])
