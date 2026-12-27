"""Compare flow declarations and the packets selected by flow conditions."""
from itertools import product
import struct
import sys

from check_packet_rules import check, signature
from check_protocol import write_stream


OPTIONS = ("to_server to_client from_server from_client established not_established stateless "
           "no_frag only_frag only_stream no_stream").split()


def session_declarations():
    for field in ["setup", " setup", "setup ", "setup, established", "closing, setup",
                  "closing,setup", " setup ,closing", " setup,closing ", '"setup"', "SetUp",
                  "established,closing,setup", ",setup", "setup,,closing", "setup,setup", "a" * 127]:
        yield signature("tcp", f"tcp.session:{field};")
    for proto in "ip ipv4 ipv6 tcp tcp-pkt tcp-stream udp icmp http http1 http2 ssh smtp dns tls".split():
        for opts in ["tcp.session:setup;", "tcp.session:setup; tcp.session:closing;",
                     "tcp.session:setup; flow:established;", "tcp.session:setup; flow:only_stream;",
                     "tcp.session:closing; prefilter;", "tcp.session:established; flags:A;",
                     'tcp.session:established; content:"nova";']:
            yield signature(proto, opts)
    for opts in ["tcp.session:setup; ip_proto:udp;", "ip_proto:udp; tcp.session:setup;",
                 "ip_proto:tcp; tcp.session:established;"]:
        yield signature("ip", opts)


def declarations():
    for field in ["ESTABLISHED", " From_Server , Stateless ", "", "from_server,established,only_stream,a",
                  "established,to_server,only_stream,no_frag", "to_server,", "to_server,only_stream,",
                  '"to_server,established"']:
        yield signature("tcp", f"flow:{field};")
    for first, second in product(OPTIONS, repeat=2):
        yield signature("tcp", f"flow:{first},{second};")
        yield signature("tcp", f"flow:{first};flow:{second};")
    for proto in "tcp tcp-pkt tcp-stream udp icmp ip ipv4 ipv6 http dns ssh smtp ftp smb tls".split():
        for field in OPTIONS:
            yield signature(proto, f"flow:{field};")
            yield signature(proto, f'flow:{field};content:"xyz";')
    for proto in ("ip", "tcp", "tcp-stream", "tcp-pkt", "udp", "http"):
        for extra in ("dsize:1;", "ttl:1;", "flowbits:isset,abc;", 'content:"yo";dsize:2;',
                      "ip_proto:tcp;", 'ip_proto:tcp;content:"hi";'):
            yield signature(proto, extra + "flow:only_stream;")
            yield signature(proto, "flow:only_stream;" + extra)
    for field in OPTIONS:
        yield signature("tcp", f"flow:{field};prefilter;")
        yield signature("tcp", f'flow:{field},only_stream;content:"hi";')


def fixture(path):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        write_stream(out, 0, 9000, [(0, 2, b""), (1, 18, b""), (0, 16, b""),
                                    (0, 24, b"supernovaduper"), (1, 16, b""), (1, 24, b"ok"), (0, 16, b"")])
        body = struct.pack(">HHHH", 12345, 12346, 24, 0) + b"supernovaduper.."
        for i, (data, offset) in enumerate([(body, 0), (body, 0), (body[:16], 8192), (body[16:], 2)]):
            ip = struct.pack(">BBHHHBBHII", 0x45, 0, 20 + len(data), min(i, 2), offset,
                             64, 17, 0, 0xc0000201, 0xc0000202)
            size = len(ip) + len(data)
            out.write(struct.pack(">IIII", 101, i, size, size) + ip + data)


def batches():
    fields = OPTIONS + ["not_established,stateless", "established,only_frag",
                        "to_server,no_frag", "stateless,no_stream", "stateless,only_stream"]
    for proto, content in product(("ip", "tcp", "udp"), ("", 'content:"nova";')):
        rules = "".join(signature(proto, f"flow:{field};{content}", i) for i, field in enumerate(fields, 1))
        yield "single", rules
        if proto == "tcp":
            yield "autofp", rules


def session_fixture(path):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, (port, request, response) in enumerate([
            (9000, b"supernovaduper", b"ok"),
            (80, b"GET /nova HTTP/1.1\r\nHost: example.org\r\n\r\n",
             b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
            (22, b"SSH-2.0-nova\r\n", b"SSH-2.0-example\r\n"),
            (25, b"HELO nova\r\n", b"250 ok\r\n"),
        ]):
            write_stream(out, i, port, [
                (0, 2, b""), (1, 18, b""), (0, 16, b""), (0, 24, request), (1, 16, b""),
                (1, 24, response), (0, 16, b""), (0, 17, b""), (1, 16, b""), (1, 17, b""), (0, 16, b""),
            ])


        # Identification starts with the acknowledged prefix, even
        # when the rest of the line has not arrived. Port 22 alone
        # cannot identify a protocol. Either side may speak first.
        for i, (port, direction, chunks) in enumerate([
            (22, 0, [b"S", b"SH", b"-", b"2.0-", b"example", b"\r\n"]),
            (22, 1, [b"SSH-2.", b"0-example\r\n"]),
            (22, 0, [b"HELLO\r\n", b"hi\r\n"]),
            (222, 0, [b"SSH-2.0", b"-x\r\n"]),
        ], 4):
            frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
            for chunk in chunks:
                frames.extend([(direction, 24, chunk), (1-direction, 16, b"")])
            frames.extend([(1-direction, 24, b"SSH-2.0-answer\r\n"), (direction, 16, b"")])
            write_stream(out, i * 16, port, frames)


def sessions():
    fields = ["setup", "established", "closing", "setup,closing", "setup,established,closing"]
    for proto in ("ip", "tcp", "tcp-pkt", "http", "http1", "ssh", "smtp"):
        # Include a plain TCP control in every batch, including protocols
        # which have not been detected yet at the start of the flow.
        rules = signature("tcp", "tcp.session:setup;", 100)
        rules += "".join(signature(proto, f"tcp.session:{v};", i) for i, v in enumerate(fields, 1))
        yield "single", rules
    yield "single", (signature("tcp", "tcp.session:established;", 1) +
                     signature("ssh", "tcp.session:established;", 2) +
                     signature("tcp", "app-layer-protocol:ssh,final; tcp.session:established;", 3))


if __name__ == "__main__":
    check(*sys.argv[1:], "flow", declarations, fixture, batches())
    check(*sys.argv[1:], "tcp.session", session_declarations, session_fixture, sessions())
