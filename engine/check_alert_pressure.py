"""Compare bounded alert delivery when EVE repeats a large wire packet."""
from ipaddress import IPv6Address
from itertools import product
from pathlib import Path
import struct
import sys
import tempfile

from check_application_actions import CONFIG
from check_eve_addresses import ip, udp
from check_protocol_packets import compare_order, ordered, run_capture


def sip_capture(path, size):
    src, dst = (IPv6Address(f'2001:db8::{i}').packed for i in (1, 2))
    body = b"test message\r\n" * size
    request = (b'OPTIONS sip:echo@example.org SIP/2.0\r\n'
               b'Via: SIP/2.0/UDP host.example.net\r\nFrom: <sip:test@example.net>\r\n'
               b'To: <sip:echo@example.org>\r\nCall-ID: example\r\nCSeq: 1 OPTIONS\r\n'
               b'Content-Type: text/plain\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)
    pkt = ip(src, dst, 17, udp(5061, 5060, request))
    with path.open("wb") as f:
        f.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        f.write(struct.pack(">IIII", 100, 1, len(pkt), len(pkt)) + pkt)


def replay(exe, out, capture, rules, inline, count):
    rows = run_capture(exe, out, capture, rules, inline)
    stats = rows.pop()["stats"]
    engine, = stats["detect"]["engines"]
    assert (engine["rules_loaded"], engine["rules_failed"], engine["rules_skipped"]) == (count, 0, 0)
    del engine["last_reload"]
    return (ordered(rows), stats["detect"], stats.get("ips"), (out / "fast.log").read_bytes(),
            sum(len(row.get("packet", "")) for row in rows if row["event_type"] == "alert"))


def check(reference, rust):
    total = data = count = 0
    with tempfile.TemporaryDirectory(prefix="alert-pressure.") as temp:
        root = Path(temp)
        capture = root / "input.pcap"
        rules = root / "sip.rules"
        for limit, inline, action in product((1, 25, 255), (False, True), ("alert", "pass:packet", "drop:packet")):
            # At 25 matches the repeated packet alone exceeds the 1 MiB
            # ordinary record budget. Include the maximum queue size too.
            sip_capture(capture, 3100 if limit < 255 else 410)
            config = CONFIG.replace("VERDICT", "yes\n            packet: yes")
            config = config.replace("packet-alert-max: 250", f"packet-alert-max: {limit}")
            config += "  - fast:\n      enabled: yes\n      filename: fast.log\n"
            (root / "test.yaml").write_text(config)
            rule_count = limit + 6
            rules.write_text(
                f"{action} udp any any -> any any (dsize:>0; sid:1;)\n" +
                "".join(f'alert sip any any -> any any (sip.method; content:"OPTIONS"; sid:{sid};)\n'
                        for sid in range(2, rule_count + 1)))
            name = f"{limit}-{inline}-{action}"
            a, b = (replay(exe, root / (name + side), capture, rules, inline, rule_count)
                    for side, exe in (("-reference", reference), ("-rust", rust)))
            compare_order(name, a[0], b[0])
            assert a[1:3] == b[1:3], (name, a[1:3], b[1:3])
            assert a[3] == b[3], f"{name} fast output differs"
            assert a[4] == b[4], name
            if action == "pass:packet":
                assert not a[3] and not a[4], name
            elif limit > 1:
                assert a[4] > 1 << 20, name
            total += 1
            data += a[4]
            count += a[3].count(b"\n")
    print(f"Matched {total} alert pressure comparisons, {count} fast alerts, "
          f"{data} encoded packet bytes and detection and IPS counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
