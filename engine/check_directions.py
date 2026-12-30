"""Check directional rule arguments, validation and HTTP transaction delivery."""
from itertools import product
import struct
import sys

from check_packet_rules import check, signature
from check_protocol import write_stream


def declarations():
    for proto, option in product(("http", "tcp", "smtp"), (
            'bypass; filestore;', 'filestore; bypass;', 'bypass; filestore; content:"message"; http_host;',
            'filestore; content:"message"; http_host; bypass;',
            'flow:to_client,established; file_data; content:"abc";',
            'flow:from_server; file.data; content:"abc";', 'flow:to_server; file.data; content:"abc";',
            'file.data; content:"abc"; flow:to_client;', 'file.name; content:"abc"; flow:to_client;',
            'file.data:to_client; content:"abc";')):
        yield signature(proto, option)
    for proto, option in product(
            "ip tcp icmp icmpv4 icmpv6 igmp udp sctp tls http dns".split(),
            ('content:"HE"; http_client_body;', 'http.request_body; content:"HE";',
             'pcre:/HE/P;', 'file_data; content:"HE";', 'content:"POST"; http_method;',
             'http.method; content:"POST";', 'content:"/"; http_uri;',
             'flow:to_server; http.header; content:"Host";')):
        yield signature(proto, option)
    for buffer, argument in product(
            "http_uri http_method http_header http_user_agent http_server_body http_client_body "
            "http_host http_raw_host http_stat_code http_cookie http_raw_uri http_stat_msg "
            "http_raw_header http.uri http.header http.host http.method http.request_body".split(),
            (":", ": ", ":unknown")):
        keyword = buffer + argument
        opts = f'{keyword}; content:"test";' if "." in buffer else f'content:"test"; {keyword};'
        yield signature("http", opts)
    for proto, keys in [
        ("http", "http.start http.uri http.method http.header http.header.raw http.cookie "
         "http.connection http.content_type http.content_len http.content_length http.referer "
         "http.host http.host.raw http.location http.user_agent http.server http.accept "
         "http.request_body http.response_body file.data file_data file.name file.magic"),
        ("tls", "tls.certs tls.cert_serial tls.cert_subject tls.cert_issuer tls.cert_fingerprint "
         "tls.subjectaltname tls.sni tls.alpn tls.random tls.random_time tls.random_bytes"),
        *((proto, "file.name file.data file.magic") for proto in ("smb", "smtp", "nfs", "ftp-data")),
    ]:
        for key, direction in product(keys.split(), ("", ":to_server", ":to_client", ":other")):
            yield signature(proto, f'{key}{direction}; content:"abc";')

    for key in ("filesize:10", "filesize:to_client,10", "filesize:to_client , 10",
                "filesize:to_server,10", "filesize:to_server2,10", 'file.data:to_server; content:"abc"',
                'file.name:to_client; content:"abc"', 'http.content_type:to_client; content:"abc"',
                'http.header:to_server; content:"abc"'):
        for flow in ("", "flow:to_server; ", "flow:to_client; "):
            yield signature("http", f"{flow}{key};")

    # An explicit client selector can leave SMTP with only packet
    # inspection. A bare selector still requires the upload direction.
    for field, direction, flow, test in product(
            ("file.magic", "file.data", "file.name"), ("", ":to_client", ":to_server"),
            ("", "flow:to_client; ", "flow:from_server; ", "flow:to_server; "),
            ('content:"text";', 'content:"zzzz";', 'bsize:>0;', 'pcre:"/zzzz/";')):
        yield signature("smtp", f"{flow}{field}{direction}; {test}")

    digest = ":".join(["AB"] * 20)
    for option in ('tls.cert_serial; content:"ff";', 'tls.cert_serial:to_client; content:"AB:cd";',
                   'tls_cert_serial:to_client; content:"ff";', 'tls.cert_subject:to_client; content:"ff";',
                   'tls.cert_serial:to_client; content:"ff"; tls.cert_serial:to_server; content:"ff";',
                   'tls.cert_serial:to_server; content:"ff"; flow:to_client;',
                   'tls.cert_serial:to_client; content:"00"; content:"abc";',
                   f'tls.cert_fingerprint; content:"{digest}";'):
        yield signature("tls", option)
    for option in ('file.name:to_client; content:"abc";', 'http.content_type:to_server; content:"abc";',
                   'file.data:to_server; content:"a";', "filesize:to_server,10;",
                   'http.header.raw; content:"abc";'):
        for extra in ("flow:established;", "flow:to_server;", "flow:to_client;",
                      'http.uri; content:"a";', 'http.response_body; content:"a";',
                      'file.name:to_client; content:"d";'):
            yield signature("http", f"{option} {extra}")
    for option in ('http.header.raw; content:"abc";', 'http.uri; content:"a";',
                   'file.data:to_server; content:"a";'):
        yield signature("http", f'{option} http.stat_code; content:"200";').replace("->", "=>")
    for option in ("filesize:to_client,4;", "filesize:4;", 'file.name; content:"abc";',
                   'file.data:to_server; content:"abc";', 'file.data:to_client; content:"abc";'):
        for proto in ("smtp", "nfs", "ftp-data", "smb", "http", "tcp"):
            yield signature(proto, option)
    yield signature("tls", f'tls.cert_fingerprint; content:"{"a" * 59}";')
    for field in ("http.uri", "http.method", "http.response_body", "http.request_body", "http.content_type",
                  "http.host", "http.stat_code", "http.header.raw", "http.connection", "file.data"):
        for extra in ("flow:to_client;", "flow:to_server;", 'http.header.raw; content:"abc";',
                      'file.name:to_server; content:"d";', 'file.name:to_client; content:"d";'):
            yield signature("http", f'{extra} {field}; content:"a";')


def fixture(path, sequence="normal"):
    request = (b"POST /upload.txt HTTP/1.1\r\nHost: test.example\r\nContent-Type: text/plain\r\n"
               b"Content-Length: 5\r\nConnection: keep-alive\r\n\r\nHELLO")
    response = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                b"Content-Length: 6\r\nConnection: close\r\n\r\nANSWER")
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1500, 101))
        packets = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
        if sequence == "split":
            packets.extend([(0, 24, request[:-5]), (1, 16, b"")])
            request = request[-5:]
        packets.append((0, 24, request))
        if sequence != "early":
            packets.append((1, 16, b""))
        if sequence == "delay":
            packets.extend([(0, 16, b""), (1, 16, b"")])
        packets.extend([(1, 24, response), (0, 16, b""), (1, 17, b""), (0, 17, b""), (1, 16, b"")])
        write_stream(stream, 0, 80, packets)


def batches():
    options = []
    for field, values in (("http.content_type", ("text/plain", "application/octet-stream")),
                          ("http.connection", ("keep-alive", "close")),
                          ("http.content_len", ("5", "6")), ("file.data", ("HELLO", "ANSWER"))):
        for direction, value in product(("to_client", "to_server"), values):
            options.append(f'{field}:{direction}; content:"{value}";')
    for direction, size in product(("to_client", "to_server"), (5, 6)):
        options.append(f"filesize:{direction},{size};")
    text = "".join(signature("http", opts, i) for i, opts in enumerate(options, 1))
    for mode in ("single", "autofp"):
        yield mode, text

    # Check the protocol filter with and without a shared HTTP pattern
    # search on the capture's server port. Include a method rule so the
    # replay is never empty even when there is no body candidate.
    body = 'http.request_body; content:"HE";'
    base = "".join(signature(proto, body, i)
                   for i, proto in enumerate(("icmp", "icmpv6", "udp", "sctp", "igmp"), 1))
    base += signature("http", 'http.method; content:"POST";', 6)
    yield "single", base
    for port, opts in (("80", body), ("8080", body), ("80", 'http.request_body; content:"XYZ";'),
                       ("80", 'http.request_body; pcre:/HE/;')):
        extra = signature("tcp", opts, 7).replace("-> any any", "-> any " + port)
        yield "single", base + extra


if __name__ == "__main__":
    check(*sys.argv[1:], "direction", declarations, fixture, batches(), stateful=True)
