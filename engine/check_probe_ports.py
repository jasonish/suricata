"""Compare application detection ports, both directions and TCP shutdown."""
from collections import Counter
from itertools import product
from pathlib import Path
import struct
import sys
import tempfile

from check_protocol import write_stream
from transaction_replay import compare_replay


CONFIG = """%YAML 1.1
---
vars:
  port-groups:
    CUSTOM: "[19001,19004]"
unix-command: {enabled: no}
stats: {enabled: yes}
outputs:
  - eve-log:
      enabled: yes
      types: [alert,frame,anomaly,ldap,rdp,nfs,enip,rfb,imap,mqtt,smtp,pop3,modbus,ssh,sip,dns,llmnr,flow,stats]
"""
DEFAULTS = {"ldap": (389, 3268), "nfs": (2049,), "enip": (44818,),
            "rfb": (5900,), "rdp": (3389,), "ntp": (123,), "tftp": (69,),
            "imap": (143,), "mqtt": (1883,), "smtp": (25,), "pop3": (110,),
            "telnet": (23,), "modbus": (502,), "ssh": (22,), "sip": (5060,),
            "dns": (53,), "llmnr": (5355,)}
TCP_ONLY = ("rfb", "rdp", "imap", "mqtt", "smtp", "pop3", "telnet", "modbus", "ssh")
TRANSPORTS = {app: ("tcp",) for app in TCP_ONLY}
TRANSPORTS.update({"ntp": ("udp",), "tftp": ("udp",)})
OPTIONS = {
    "default": {},
    "destination": {"dp": "19002"},
    "source": {"sp": "10002"},
    "server": {"toserver": "19003"},
    "client": {"toclient": "10003"},
    "local-dp": {"local.dp": "19000"},
    "local-sp": {"local.sp": "10000"},
    "both": {"dp": "19003", "sp": "10000"},
    "precedence": {"dp": "19003", "local.dp": "19002"},
    "range": {"dp": "[19001:19003,!19002]"},
    "list": {"dp": "[19001,19003]"},
    "group": {"dp": "$CUSTOM"},
    "detect": {"enabled": "detection-only"},
    "disabled": {"enabled": "no"},
}
YAML_OPTIONS = {
    "sequence": "detection-ports: {dp: [19004, 19003]}",
    "scalar": 'detection-ports: {dp: "[19002,19001]"}',
    "transport-disabled": "TRANSPORT: {enabled: no}",
    "other-disabled": "OTHER: {enabled: no}",
    "transport-detect": "TRANSPORT: {enabled: detection-only}",
    "alias-dp": 'detection-ports: {dp: "19004", toserver: "19002"}',
    "alias-sp": 'detection-ports: {sp: "10004", toclient: "10002"}',
}
CLOSE = {
    "fin": [(0, 17, b""), (1, 17, b""), (0, 16, b"")],
    "open": [],
    "reset": [(0, 20, b"")],
}


def fixture(path, app, transport, end, server_first, payload=None):
    # LDAP Unbind, NFSv3 GETATTR, ENIP ListServices, RFB protocol version
    # and TPKT with an X.224 connection request.
    rpc = struct.pack(">12I", 1, 0, 2, 100003, 3, 1, 0, 0, 0, 0, 4, 1)
    if transport == "tcp":
        rpc = struct.pack(">I", 0x80000000 | len(rpc)) + rpc
    query = struct.pack(">6H", 0x1234, 0 if app == "llmnr" else 0x100, 1, 0, 0, 0)
    query += b"\x07example\x03org\x00\x00\x01\x00\x01"
    if transport == "tcp":
        query = struct.pack(">H", len(query)) + query
    request = {
        "ldap": bytes.fromhex("30 05 02 01 03 42 00"),
        "nfs": rpc,
        "ntp": b"\x23" + bytes(47),
        "tftp": b"\x00\x01example\x00octet\x00",
        "enip": struct.pack("<H", 4) + bytes(22),
        "rfb": b"RFB 003.008\n",
        "rdp": bytes.fromhex("03 00 00 0b 06 e0 00 00 00 00 00"),
        "imap": b"1 CAPABILITY\r\n",
        "mqtt": b"\x10\x0e\x00\x04MQTT\x04\x02\x00\x3c\x00\x02sv",
        "pop3": b"CAPA\r\n",
        "smtp": b"EHLO example.org\r\n",
        "modbus": bytes.fromhex("00 01 00 00 00 06 01 03 00 00 00 01"),
        "telnet": b"\xff\xfd\x03",
        "ssh": b"SSH-2.0-Example\r\n",
        "sip": b"OPTIONS sip:example.org SIP/2.0\r\nContent-Length: 0\r\n\r\n",
        "dns": query,
        "llmnr": query,
    }[app]
    if payload is not None:
        request = payload
    ports = tuple(range(19000, 19005)) + DEFAULTS[app]
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, port in enumerate(ports):
            if transport == "tcp":
                frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
                if server_first:
                    frames += [(1, 24, request), (0, 16, b"")]
                frames += [(0, 24, request), (1, 16, b"")]
                write_stream(stream, i, port, frames + CLOSE[end])
            else:
                udp = struct.pack(">HHHH", 10000 + i, port, 8 + len(request), 0) + request
                ip = struct.pack(">BBHHHBBHII", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                                 0xc0000201, 0xc6336401)
                size = len(ip) + len(udp)
                stream.write(struct.pack(">IIII", 100, i, size, size) + ip + udp)
    return ports


def arguments(app, transport, settings, midstream, inline):
    args = ["--no-random", "--init-errors-fatal", "--set", f"stream.midstream={midstream}"]
    if inline:
        args.append("--simulate-ips")
    for key, value in {"enabled": "yes", **settings}.items():
        if key.startswith("local."):
            key = f"{transport}.detection-ports.{key.split('.')[1]}"
        elif key != "enabled":
            key = "detection-ports." + key
        args += ["--set", f"app-layer.protocols.{app}.{key}={value}"]
    return args


def cases(app, transport):
    for option, settings in OPTIONS.items():
        yield option, settings, "fin", app == "rfb"
    for option in YAML_OPTIONS:
        if option == "other-disabled" and app in TRANSPORTS:
            continue
        yield option, {}, "fin", app == "rfb"
    if transport == "tcp":
        for end in ("open", "reset"):
            yield end, {}, end, app == "rfb"
        if app == "rfb":
            for end in CLOSE:
                yield f"client-{end}", {}, end, False


def check_snmp(reference, rust, root, totals):
    # Exercise the two default SNMP registrations on an existing fixture.
    (root / "check.yaml").write_text(CONFIG.replace("types: [", "types: [snmp,"))
    options = {
        "default": {},
        "replace": {"dp": "19002"},
        "local": {"local.dp": "[160:162]"},
        "precedence": {"local.dp": "161", "dp": "19001"},
        "list": {"dp": "[161,162]"},
        "detect": {"enabled": "detection-only"},
    }
    for option, inline in product(options, (False, True)):
        name = f"snmp-{option}-{inline}"
        args = arguments("snmp", "udp", options[option], "no", inline)
        counts, _ = compare_replay(reference, rust, root, name, args, "snmp-v2c-get")
        assert bool(counts["snmp"]) == (option in ("default", "local", "list")), name
        totals.update(counts)
    return len(options) * 2


def dhcp_exchange(path):
    # DHCPDISCOVER and DHCPOFFER over raw IPv4 for offline replay.
    packets = []
    client, server = (0xc0000201, 19000), (0xc0000202, 19001)
    for i, (src, dst) in enumerate(((client, server), (server, client)), 1):
        body = bytearray(240)
        struct.pack_into(">4BI", body, 0, i, 1, 6, 0, 12345)
        body[28:34] = b"\x02\x00\x00\x00\x00\x01"
        if i == 2:
            struct.pack_into(">II", body, 16, 0xc0000203, server[0])
        body[236:] = b"\x63\x82\x53\x63\x35\x01" + bytes([i, 255])
        ip = struct.pack(">BBHHHBBHII", 0x45, 0, 28 + len(body), i, 0, 64, 17, 0, src[0], dst[0])
        packet = ip + struct.pack(">HHHH", src[1], dst[1], 8 + len(body), 0) + body
        packets.append(struct.pack(">IIII", 100, i, len(packet), len(packet)) + packet)
    header = struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101)
    path.write_bytes(header + b"".join(packets))


def check_dhcp(reference, rust, root, totals):
    # The stock fixtures start in opposite directions. Replace both
    # default ports on the synthetic exchange and log both messages.
    dhcp_exchange(root / "input.pcap")
    pairs = records = 0
    for case in ("dhcp-pad-leasetime", "dhcp-eve-extended", "dhcp-eve-extended-option-60", None):
        if case:
            first, second = 67, 68
            config = CONFIG.replace("types: [", "types: [dhcp,")
        else:
            first, second = 19001, 19000
            config = CONFIG.split("      types: ")[0] + (
                "      types:\n        - dhcp: {extended: yes}\n        - flow\n        - stats\n")
        (root / "check.yaml").write_text(config)
        ports = f"[{min(first, second)},{max(first, second)}]"
        span = "[66:68]" if case else "[19000:19001]"
        options = ({}, {"dp": ports}, {"dp": str(first)}, {"dp": str(second)}, {"dp": "19002"},
                   {"sp": str(first)}, {"sp": str(second)}, {"sp": ports},
                   {"local.dp": str(first)}, {"local.dp": str(second)},
                   {"local.dp": str(first), "dp": "19002"}, {"toserver": span}, {"toclient": span})
        for i, mode, pickup in product(range(len(options)), ("yes", "detection-only"), ("yes", "no")):
            args = arguments("dhcp", "udp", {"enabled": mode, **options[i]}, pickup, False)
            name = f"ports-{case or 'dhcp-custom'}-{i}-{mode}-{pickup}"
            counts, _ = compare_replay(reference, rust, root, name, args, case)
            totals.update(counts)
            records += sum(counts.values())
            pairs += 1
    assert (pairs, records) == (208, 280), (pairs, records)
    return pairs


def check_shared_udp(reference, rust, root, totals):
    # A configured port can have multiple parsers. Exercise source
    # and destination registrations, including detection-only probes.
    (root / "check.yaml").write_text(CONFIG.replace("types: [", "types: [snmp,ntp,"))
    cases = ("ntp-keywords", "snmp-v2c-get", "snmp-trap-oid", "snmp-pdu-type")
    probes = ("ntp", "snmp", "dns", "tftp", "ldap", "krb5", "enip", "ike")
    modes = ("yes", "detection-only")
    pairs = records = 0
    for case, app, port, mode in product(cases, probes, ("dp", "sp"), modes):
        args = arguments(app, "udp", {"enabled": mode, port: "[123,161,162]"}, "no", False)
        name = f"shared-{case}-{app}-{port}-{mode}"
        counts, _ = compare_replay(reference, rust, root, name, args, case)
        totals.update(counts)
        records += sum(counts.values())
        pairs += 1

    # Both probes now use the same nonstandard destination port. The
    # other packets in each fixture remain controls. Some payloads match
    # multiple probes, so compare the selected protocol on every flow.
    senders = ("ntp", "enip", "nfs", "tftp", "ldap", "dns", "llmnr", "sip")
    for sender in senders:
        fixture(root / "input.pcap", sender, "udp", "fin", False)
        for app, mode, inline in product((*senders, "snmp", "mdns", "ike", "krb5", "quic"), modes, (False, True)):
            if app == sender:
                continue
            args = arguments(sender, "udp", {"dp": "19001"}, "no", inline)
            args += ["--set", f"app-layer.protocols.{app}.enabled={mode}",
                     "--set", f"app-layer.protocols.{app}.detection-ports.dp=19001"]
            name = f"shared-{sender}-{app}-{mode}-{inline}"
            counts, _ = compare_replay(reference, rust, root, name, args)
            totals.update(counts)
            records += sum(counts.values())
            pairs += 1
        # Port 19001 receives the packet from 10001. Midstream pickup
        # permits the inverse registration while leaving the packet
        # direction and ownership in the hands of the parser.
        options = (("sp", "19001"), ("dp", "10001"), ("dp", "19001"),
                   ("sp", "10001"), ("toclient", "19001"), ("toserver", "10001"))
        for pickup, mode, (key, value) in product(("yes", "no"), modes, options):
            args = arguments(sender, "udp", {"enabled": mode, key: value}, pickup, False)
            name = f"inverse-{sender}-{pickup}-{mode}-{key}-{value}"
            counts, _ = compare_replay(reference, rust, root, name, args)
            totals.update(counts)
            records += sum(counts.values())
            pairs += 1

    for case, key, mode in product(cases, ("dp", "sp", "toserver", "toclient"), modes):
        app = "ntp" if case == "ntp-keywords" else "snmp"
        args = arguments(app, "udp", {"enabled": mode, key: "[123,161,162]"}, "yes", False)
        counts, _ = compare_replay(reference, rust, root, f"inverse-{case}-{key}-{mode}", args, case)
        totals.update(counts)
        records += sum(counts.values())
        pairs += 1

    assert (pairs, records) == (736, 7001), (pairs, records)
    return pairs


def check_prefixes(reference, rust, root, totals):
    # A successful port-independent IMAP probe must fit in the first
    # 17 bytes. A complete MQTT PINGREQ has no pending reply at EOF.
    (root / "check.yaml").write_text(CONFIG)
    pairs = 0
    for app, payload, off_port in (
        ("imap", b"AB1234 CAPABILITY\r\n", True),
        ("imap", b"AB12345 CAPABILITY\r\n", False),
        ("imap", b"1 CAPABILITY\r\n2 NOOP\r\n", True),
        ("mqtt", b"\xc0\x00", False),
    ):
        for end in CLOSE:
            ports = fixture(root / "input.pcap", app, "tcp", end, False, payload)
            for inline in (False, True):
                name = f"{app}-probe-{pairs}-{end}-{inline}"
                args = arguments(app, "tcp", {}, "no", inline)
                counts, events = compare_replay(reference, rust, root, name, args)
                matched = {e["dest_port"] for e in events if e["event_type"] == "flow"
                           and e.get("app_proto") == app}
                assert matched == set(ports if off_port else DEFAULTS[app]), (name, matched)
                totals.update(counts)
                pairs += 1
    return pairs


def check(reference, rust):
    totals = Counter()
    pairs = 0
    with tempfile.TemporaryDirectory(prefix="probe-ports.") as directory:
        root = Path(directory).resolve()
        (root / "test.yaml").write_text("{}\n")
        (root / "test.rules").touch()
        pairs += check_snmp(reference, rust, root, totals)
        pairs += check_shared_udp(reference, rust, root, totals)
        pairs += check_dhcp(reference, rust, root, totals)
        pairs += check_prefixes(reference, rust, root, totals)
        for app in DEFAULTS:
            for transport in TRANSPORTS.get(app, ("tcp", "udp")):
                other = "udp" if transport == "tcp" else "tcp"
                for option, settings, end, first in cases(app, transport):
                    config = CONFIG
                    if app == "tftp" or app == "ntp" and option not in ("disabled", "transport-disabled"):
                        config = CONFIG.replace("types: [", f"types: [{app},")
                    if option in YAML_OPTIONS:
                        value = YAML_OPTIONS[option].replace("TRANSPORT", transport).replace("OTHER", other)
                        config += f"app-layer:\n  protocols:\n    {app}:\n      {value}\n"
                    (root / "check.yaml").write_text(config)
                    ports = fixture(root / "input.pcap", app, transport, end, first)
                    for midstream, inline in product(("no", "yes"), (False, True)):
                        name = f"{app}-{transport}-{option}-{midstream}-{inline}"
                        args = arguments(app, transport, settings, midstream, inline)
                        counts, events = compare_replay(reference, rust, root, name, args)
                        assert counts["flow"] == len(ports), name
                        matched = {e["dest_port"] for e in events if e["event_type"] == "flow"
                                   and e.get("app_proto") == app}
                        if option in ("default", "other-disabled"):
                            assert set(DEFAULTS[app]) <= matched, (name, matched)
                        elif option == "disabled":
                            assert not matched, (name, matched)
                        totals.update(counts)
                        pairs += 1
    print(f"Matched {pairs} port comparisons, {totals['flow']} flows, {totals['frame']} frames, "
          f"{sum(totals.values())} ordered records and counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
