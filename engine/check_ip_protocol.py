"""Compare ip_proto registration, transportless IP headers and TCP delivery."""
from itertools import product
import struct
import sys

from check_packet_rules import check, signature
from check_protocol import write_stream


def declarations():
    for name in (
        "tcp", "TCP", "TcP", "ip", "IP", "icmp", "IPv6-ICMP", "ipv6-icmp", "Ethernet", "HOPOPT",
        "ipencap", "IP-in-IP", "Any", "PIM", "pim", "3PC", "xyz", '"tcp"', '"!tcp"', '!"tcp"',
        '"  tcp"', '"tcp  "', '">14"', "0", "255", "256", "<0", ">255", "0x10", "0001", "1a",
        "-2", "+3", "! 6", ">=22", "33:44", "1 2", "<=66", "16-99", "tcp,udp", "",
    ):
        yield signature("ip", f"ip_proto:{name};")
    for length in (2, 3):
        for tests in product(["14", "!9", ">11", "<15", ">14", "<11"], repeat=length):
            yield signature("ip", "".join(f"ip_proto:{v};" for v in tests))
    for name in ("ip ip4 ip6 ipv4 ipv6 tcp tcp-pkt tcp-stream tcp:all udp icmp icmpv6 icmpv4 sctp "
                 "pkthdr arp ether dns smb nfs krb5 enip ldap dcerpc sip http tls").split():
        yield signature(name, "ip_proto:tcp;")
    for name, option, mode in product(["ip", "ipv4", "ipv6"], ["", "ip_proto:tcp;", "ip_proto:!udp;"],
                                      ["no_stream", "only_stream"]):
        yield signature(name, f'{option}flow:{mode}; content:"GET";')


def fixture(path):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        body = b"Hello World 1234"
        for i, n in enumerate((103, 89, 143, 253, 255, 112, 73, 114)):
            ipv4 = struct.pack(">BBHHHBBHII", 0x45, 0, 20 + len(body), 1, 0, 64, n, 0, 0xc0000201, 0xc0000202)
            ipv6 = struct.pack(">IHBB16s16s", 6 << 28, len(body), n, 64,
                               b"\x20\x01" + bytes(13) + b"\x01", b"\x20\x01" + bytes(13) + b"\x02")
            for j, header in enumerate([ipv4, ipv6]):
                frame = header + body
                out.write(struct.pack(">IIII", 99, i * 2 + j, len(frame), len(frame)) + frame)
        for i, pieces in enumerate([[b"GET"], [b"GE", b"T"]]):
            frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
            for piece in pieces:
                frames.extend([(0, 24, piece), (1, 16, b"")])
            frames.extend([(1, 24, b"reply"), (0, 16, b"")])
            write_stream(out, i, 8000, frames)


def rules():
    options = [
        "", "ip_proto:103;", "ip_proto:!103;", "ip_proto:<200;", "ip_proto:>110;",
        'content:"Hello";', "dsize:0;", "dsize:16;", "ttl:64;", "ip_proto:255;",
        "ip_proto:!103;ip_proto:<200;", "ip_proto:!103;ip_proto:>70;ip_proto:<200;",
        "ip_proto:Any;", "ip_proto:PIM;", "ip_proto:Ethernet;", "ip_proto:tcp;",
        'ip_proto:!udp;content:"GET";', 'ip_proto:tcp;content:"GET";',
        'ip_proto:udp;content:"GET";', "ip_proto:tcp;flow:to_server;",
    ]
    return "".join(signature("ip", item, i) for i, item in enumerate(options, 1))


if __name__ == "__main__":
    check(*sys.argv[1:], "ip_proto", declarations, fixture, [("single", rules())])
