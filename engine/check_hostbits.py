"""Compare host and IP pair state using subsecond packet timestamps."""
from ipaddress import ip_address
import struct
import sys

from check_packet_rules import check, signature


def declarations():
    for action in ["set", "unset", "toggle", "isset", "isnotset", "!isset", "noalert"]:
        for tail in ["", ",m", ",m,src", ",m,dst", ",m,both", ",m,ip_src", ", m , src"]:
            yield signature("udp", f"hostbits:{action}{tail};")
        for tail in ["", ",a", ",a,track ip_src", ",a,track ip_dst", ",a,track ip_pair",
                     ",a,track tx", ",a,track   ip_pair,expire 10", ",a,expire 10,track ip_src"]:
            yield signature("udp", f"xbits:{action}{tail};")
    for value in ["set,,a,track ip_src", "set,a,track ip_src ,expire 10",
                  "set,a,track ip_src,track ip_src", "set,a,expire 10,expire 12",
                  "set,a,track ip_dst,extra field", "set,a,track ip_dst,expire 1,extra field",
                  "set,a,track ip_dst,expire", "set,a b,track ip_src", "set,a,noalert,track ip_src",
                  "set,a,track ip_pair,expire 0", "set,a,track ip_pair,expire +10",
                  "set,a,track ip_pair,expire 4294967296", "set,a,track ip_pair,expire 10s",
                  "set,a,expire -1,track ip_src", "set,a,track ip_pair,expire 4294967295"]:
        yield signature("udp", f"xbits:{value};")
    for proto in ["http", "http1:request_headers", "http1:response_complete"]:
        for action in ["set", "isset", "unset"]:
            yield signature(proto, f"xbits:{action},b,track tx;")


def fixture(path):
    # Keep each bidirectional exchange in a single flow even with autofp.
    sequence = [
        (0, 400000, False, b"add"),
        (0, 500000, True, b"check"),
        (1, 200000, False, b"add"),
        (2, 399999, False, b"check"),
        (2, 400000, True, b"check"),
        (2, 400001, True, b"check"),
        (3, 500000, False, b"check"),
        (4, 0, True, b"toggle"),
        (4, 1, False, b"check"),
        (5, 0, False, b"toggle"),
        (5, 1, True, b"check"),
        (6, 0, True, b"clear"),
        (6, 1, False, b"check"),
    ]
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, hosts in enumerate([("192.0.2.2", "192.0.2.1"), ("2001:db8::1", "2001:db8::2")]):
            for secs, micros, reverse, data in sequence:
                a, b = (1, 0) if reverse else (0, 1)
                addresses = ip_address(hosts[a]).packed + ip_address(hosts[b]).packed
                udp = struct.pack(">HHHH", 20000 + a, 20000 + b, 8 + len(data), 0) + data
                if i == 0:
                    header = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0)
                else:
                    header = struct.pack(">IHBB", 6 << 28, len(udp), 17, 64)
                packet = header + addresses + udp
                out.write(struct.pack(">IIII", 1700000000 + i * 10 + secs, micros, len(packet), len(packet)))
                out.write(packet)


def batches():
    rules = [
        'content:"add"; xbits:set,short,track ip_src,expire 2;',
        'content:"add"; xbits:set,short,expire 2,track ip_pair;',
        'content:"add"; hostbits:set,long; hostbits:noalert;',
        'content:"add"; xbits:set,other,track ip_dst; xbits:noalert;',
        'content:"toggle"; xbits:toggle,t,track ip_pair;',
        'content:"toggle"; hostbits:toggle,t,dst;',
        'content:"clear"; xbits:unset,long,track ip_dst;',
        'content:"clear"; hostbits:unset,other,src;',
        'content:"check"; xbits:isset,unused;',
        'content:"check"; xbits:isnotset,unused;',
    ]
    for bit in ["short", "long", "other", "t"]:
        for test in ["isset", "isnotset"]:
            for track in ["ip_src", "ip_dst", "ip_pair"]:
                rules.append(f'content:"check"; xbits:{test},{bit},track {track};')
            for side in ["src", "dst"]:
                rules.append(f'content:"check"; hostbits:{test},{bit},{side};')
    for mode in ["single", "autofp"]:
        yield mode, "".join(signature("udp", text, i) for i, text in enumerate(rules, 1))


if __name__ == "__main__":
    check(*sys.argv[1:], "hostbits and xbits", declarations, fixture, batches())
