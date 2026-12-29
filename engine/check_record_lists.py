"""Compare repeated application buffers on one transaction and across file windows."""
from pathlib import Path
import struct
import sys
import tempfile

from check_file_selection import multipart
from check_packet_rules import check_declarations, signature
from check_protocol import mqtt_fixture
from check_protocol_packets import compare_order
from check_sticky_buffers import CASES, SV, replay, settings

# These transfers cover complete bidirectional hellos, separate ACKs,
# fragmented records, partial sessions and final timeout delivery.
TLS_CASES = [
    "tls-alpn-log-detect-02/input.pcap",
    "tls/tls-random-6989/input.pcap",
    "tls/tls-random/input.pcap",
    "tls/tls-ja3s-no-server-data/input.pcap",
    "tls/tls-version-fragmented-hello/input.pcap",
    "tls/tls13-draft28/tls13_draft28.pcap",
    "tls/tls13-draft14/tls13_draft14.pcap",
    "tls/tls-fin-close-data-01/debug-s13.pcap",
    "tls/tls-store-02/tls-client-auth.pcap",
    "tls/tls-cert-issuer/tls.pcap",
    "tls/tls-cert-noissuer/tls.pcap",
    "tls/tls-certs-alert/input.pcap",
    "tls/tls-client-hello-frag-01/dump_mtu300.pcap",
    "tls/tls-subjectaltname/input.pcap",
    "tls/tls13-draft18/tls13_draft18.pcap",
    "tls/tls13-draft19/tls13_draft19.pcap",
    "tls/tls13-draft22/tls13_draft22.pcap",
    "tls/tls13-draft23/tls13_draft23.pcap",
    "tls-fragmented-9167/input.pcap",
    "tls-dual-match-sni-cert/input.pcap",
]
TLS_FIELDS = [
    "tls.random; bsize:32;", "tls.random_time; bsize:4;", "tls.random_bytes; bsize:28;",
    "tls.sni; bsize:>0;", "tls.alpn; bsize:>0;", "tls.cert_subject; bsize:>0;",
    "tls.cert_serial; bsize:>0;",
]


def declarations():
    fields = [(proto, field) for proto, field, _ in CASES]
    fields += [("http", "http.host"), ("http", "http.uri"), ("dns", "dns.query"),
               ("dns", "dns.answers.rrname"), ("tls", "tls.sni"), ("tls", "tls.alpn"),
               ("tls", "tls.certs"), ("tcp", "tcp.hdr"), ("tcp", "ipv4.hdr")]
    fields += [(proto, field) for proto in ("http", "smtp", "smb", "nfs")
               for field in ("file.name", "file.data")]
    for proto, field in fields:
        for body in (
            'bsize:>0; content:"ab"; bsize:<8;',
            'bsize:>0; bsize:<8; content:"ab";',
            'content:"ab"; bsize:>0; bsize:<8;',
            f'content:"ab"; {field}; content:"c"; distance:0; bsize:2;',
            f'bsize:2; {field}; bsize:1; content:"x";',
            f'to_lowercase; content:"ab"; {field}; to_uppercase; content:"XY"; distance:0;',
            f'content:"A"; {field}; to_lowercase; content:"x"; within:2;',
            f'to_uppercase; content:"A"; {field}; content:"x"; within:2;',
        ):
            yield signature(proto, f"{field}; {body}"), settings(proto)
    for proto, fields in (("ssh", ("ssh.hassh", "ssh.hassh.server", "ssh.hassh.string")),
                          ("quic", ("quic.cyu.hash", "quic.cyu.string")),
                          ("tls", ("ja3.hash", "ja3s.hash")), ("smtp", ("email.body_md5",))):
        for field in fields:
            for body in ('content:"a";', 'content:"0123456789ABCDEF0123456789ABCDEF";',
                         'content:"0123456789ABCDEFG123456789ABCDEF";',
                         'to_lowercase; content:"a";', 'bsize:>0;', 'pcre:"/./";',
                         "isdataat:0;", "byte_test:1,>,0,0;"):
                yield signature(proto, f"{field}; {body}")


def repeated(field):
    return [
        'bsize:>0; bsize:<256;', 'bsize:>0; bsize:<1;',
        'bsize:>0; bsize:<256; pcre:"/./s";', 'bsize:>0; pcre:"/./s"; bsize:<256;',
        'pcre:"/./s"; bsize:>0; bsize:<256;',
        'to_lowercase; bsize:>0; bsize:<256; pcre:"/./s";',
        f'to_lowercase; pcre:"/^.+$/s"; {field}; to_uppercase; pcre:"/./Rs";',
        f'pcre:"/^.+$/s"; {field}; to_lowercase; pcre:"/./Rs";',
        f'to_uppercase; pcre:"/^.+$/s"; {field}; pcre:"/./Rs";',
        f'pcre:"/^.+$/s"; {field}; pcre:"/./Rs";',
    ]


def dns_requests(path, second_type=1):
    # Two names in a single transaction distinguish one inspection list
    # from two independently selected lists.
    question = struct.pack(">HH", 1, 1)
    data = (struct.pack(">6H", 17, 256, 2, 0, 0, 0) +
            b"\x05first\x07example\0" + question +
            b"\x06second\x07example\0" + struct.pack(">HH", second_type, 1))
    datagram = struct.pack(">HHHH", 20000, 53, len(data) + 8, 0) + data
    packet = struct.pack(">BBHHHBBHII", 0x45, 0, len(datagram) + 20, 1, 0, 64, 17, 0,
                         0xc0000201, 0xc6336401) + datagram
    path.write_bytes(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101) +
                     struct.pack(">IIII", 100, 0, len(packet), len(packet)) + packet)


def records(root):
    mqtt_fixture(root / "mqtt.pcap")
    for proto, field, case in CASES:
        yield proto, field, SV / case if case else root / "mqtt.pcap", repeated(field)
    for field in ("tls.alpn", "tls.random", "tls.random_bytes", "tls.random_time", "tls.sni"):
        yield "tls", field, SV / "tls-alpn-log-detect-02/input.pcap", repeated(field)
    for case in TLS_CASES:
        yield "tls", None, SV / case, TLS_FIELDS
    dns_requests(root / "dns.pcap")
    for field in ("dns.query", "dns.query.name", "dns.queries.rrname"):
        yield "dns", field, root / "dns.pcap", [
            'content:"first"; content:"second";',
            f'content:"first"; {field}; content:"second";',
            'content:"first"; bsize:14;', f'content:"first"; {field}; bsize:14;',
            'bsize:13; bsize:14;', f'bsize:13; {field}; bsize:14;',
            f'pcre:"/first/"; {field}; pcre:"/second/";',
            'bsize:>12; content:"second"; bsize:<15;',
            f'content:"first"; {field}; content:"second"; distance:0; within:6;',
            f'to_uppercase; content:"FIRST"; {field}; content:"second";',
            f'pcre:"/^.+$/"; {field}; pcre:"/^./R";',
        ]
    for split in ("whole", "parts", "piece"):
        for same in (False, True):
            path = root / f"form-{split}-{int(same)}.pcap"
            multipart(path, split, same)
            for field, first, second, a, b in (("file.name", "first", "second", 9, 10),
                                               ("file.data", "sample", "example", 17, 13)):
                yield "http", field, path, [
                    f'content:"{first}"; content:"{second}";',
                    f'content:"{first}"; {field}; content:"{second}";',
                    f'content:"{second}"; {field}; content:"{first}"; fast_pattern;',
                    f'pcre:"/{first}/"; {field}; pcre:"/{second}/";',
                    f'pcre:"/{second}/"; {field}; pcre:"/{first}/";',
                    f'pcre:"/{first}/"; {field}; content:"{second}";',
                    f'pcre:"/{second}/"; {field}; content:"{first}";',
                    f'content:"{first}"; {field}; bsize:{b};', f'content:"{first}"; bsize:{b};',
                    f'bsize:{a}; bsize:{b};', f'bsize:{a}; {field}; bsize:{b};',
                    f'bsize:{b}; {field}; bsize:{a};', f'bsize:{a};', f'bsize:{b};',
                    'bsize:9; file.data; bsize:10;', 'bsize:>0; bsize:<14;',
                ]


def check(reference, native):
    total = pairs = 0
    with tempfile.TemporaryDirectory(dir="target") as directory:
        root = Path(directory)
        validated = check_declarations(reference, native, root, declarations)
        for proto, field, pcap, options in records(root):
            prefix = "flow:to_server; " if proto == "http" else ""
            if field:
                prefix += f"{field}; "
            (root / "test.rules").write_text("".join(
                signature(proto, prefix + body, sid)
                for sid, body in enumerate(options, 1)))
            for inline in (False, True):
                label = field or proto, pcap.parent.name, pcap.name, inline
                a, b = (replay(binary, root, proto, pcap, inline) for binary in (reference, native))
                assert a[2] == b[2], label
                compare_order(label, a, b)
                rows = [e for group in a[1].values() for e in group]
                assert rows, label
                if proto == "dns":
                    assert [e["alert"]["signature_id"] for e in rows] == [2, 4, 6, 7, 8, 9, 10, 11], label
                if field in ("tls.alpn", "tls.random", "tls.random_bytes", "tls.random_time"):
                    directions = {"to_client"} if inline and field != "tls.alpn" else {"to_server", "to_client"}
                    assert {e["direction"] for e in rows} == directions, label
                pairs += 1
                total += len(rows)
    print(f"Matched {validated} repeated buffer declarations")
    assert (validated, pairs, total) == (360, 120, 4331), (validated, pairs, total)
    print(f"Matched {total} ordered alerts across {pairs} repeated buffer and TLS replays")


if __name__ == "__main__":
    check(*sys.argv[1:])
