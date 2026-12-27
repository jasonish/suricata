"""Compare header selection, shared fingerprints and application parser constraints."""
from pathlib import Path
import sys

from check_inferred_protocol import rule, run


def declarations():
    for proto in ("ip", "ip4", "ip6", "ipv4", "ipv6", "icmp", "icmpv6", "tcp",
                  "udp", "sctp", "igmp", "ether", "tcp-pkt", "tcp-stream", "http"):
        for name in ("ether", "icmpv4", "icmpv6", "tcp", "udp", "sctp", "igmp"):
            yield rule(proto, f'{name}.hdr; content:"A"', 1)
    for name in ("ja3.hash", "ja3.string", "ja3s.hash", "ja3s.string",
                 "ja3_hash", "ja3_string", "ja3s_hash", "ja3s_string"):
        for content in ("a", "A" * 32, "X" * 32):
            field = f'{name}; content:"{content}"'
            for proto in ("ip", "tcp", "udp", "tcp-stream", "tcp-pkt", "quic", "tls", "ftp", "http"):
                yield rule(proto, field, 1)
            for extra in ("flow:to_server", "flow:to_client", "app-layer-protocol:tls",
                          'quic.version; content:"a"', 'tls.sni; content:"a"'):
                yield rule("ip", f"{field}; {extra}", 1)


def check(reference, native):
    count = 0
    mismatches = []
    for body in declarations():
        a, b = [run(binary, body) for binary in (reference, native)]
        if a != b:
            mismatches.append((body, a, b))
        count += 1
    assert not mismatches, (len(mismatches), mismatches[:5])
    tests = Path("../../verify/master/tests")
    total = 0
    for key, value in [("ja3.string", ","), ("ja3s.string", ","),
                       ("ja3.hash", "3CBC33C648FE331404456F48A5A27170"),
                       ("ja3s.hash", "eb1d94daa7e0344597e756a1fb6e7054")]:
        body = "".join(rule(proto, f'{key}; content:"{value}"', i)
                       for i, proto in enumerate(["ip", "tcp", "udp", "tls", "quic"], 1))
        a, b = [run(binary, body, tests / "ja4-rules/input.pcap") for binary in (reference, native)]
        assert a and a == b, (key, a, b)
        total += len(a)
    body = "".join(rule("ip", f'{header}.hdr; content:"|00|"', i)
                   for i, header in enumerate(["tcp", "udp", "icmpv4", "icmpv6", "ether"], 1))
    for case in ["icmp-hdr-02", "tcp-hdr-keyword", "udp-hdr-keyword", "ipv6-hdr-keyword-01"]:
        a, b = [run(binary, body, tests / case / "input.pcap") for binary in (reference, native)]
        assert a and a == b, (case, a[:7], b[:7])
        total += len(a)
    print(f"Matched {count} header and fingerprint declarations and {total} alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
