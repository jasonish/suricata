"""Compare content parsing, compiled search windows and packet/stream alerts."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_packet_rules import check, signature
from check_protocol import write_stream


def literals():
    yield from ("a", "a b", "|00|", "aa|ff|", r"foo\:bar", r'a\"b', r"a\;b", r"a\q", r"a\x41", r"a\|",
                r"\\", r"\,", r"\!", r"\n", '""', 'a"b', "", "bbb|", "|fff", "a|1|3", "a|||b", "hello:hi")
    for block in ("", "   ", "4 1", "41 4 2", "a A", "41,42", "41,,42", "41, 42,", "41\t42", "41  42",
                  ",", "0x41", "41|42", "ff", "f", r"\41", r"\|", "ff,a", "41 4,2", " a b c d ", "zz"):
        for extra in ("", "A", "|41|", " ||"):
            yield extra + "|" + block + "|"


def declarations():
    for tail in ("sid:1;", "sid:1;)", "sid:1;))", "sid:1; ) )", "sid:1)", "sid:1; rev:2)",
                 'msg:"test")', 'sid:1; msg:"test")', "sid:1; ;)"):
        yield f"alert tcp any any -> any any ({tail}\n"
    for value in dict.fromkeys(literals()):
        for prefix in ("", "!", "! "):
            yield signature("udp", f'content:{prefix}"{value}";')
    for value in ("abc", '!"boo"', '! "boo"', 'bad"', '"one', '""', '!', '"abc" content:"xyz"'):
        yield signature("tcp", f"content:{value};")
    for keyword in ("offset", "depth", "within", "distance"):
        for value in ("0", "-1", "65535", "65536", "1048576", "1048577", "-1048576", "-1048577",
                      "0x10", "0X11", "0x10000", "010", "08", "+2", "1a", "12.5"):
            for prefix in ("", "file.data; "):
                yield signature("tcp", f'{prefix}content:"a"; {keyword}:{value};')
    for option in ("within:2;", "within:3;", "distance:0;", "offset:10;", "depth:100;", "nocase;",
                   "startswith;", "endswith;", "fast_pattern;"):
        for prefix in ("", 'content:"one";'):
            yield signature("tcp", prefix + 'content:"two";' + option)
    for prefix in ("", "http.host; ", "http.uri; ", "pkt_data; ",
                   'content:"xyz"; http_method; ', "http.method; ", 'content:"x"; http_host; '):
        for pattern in ("/abc/RW", "/abc/RM", "/abc/R", "/Abc/W", "/Abc/", "/Abc/Wi",
                        r"/\x2EaB/W", r"/\x2EA/W", "/Abc/Z"):
            yield signature("http", prefix + f'pcre:"{pattern}";')
    for prefix in ("byte_jump:4,0;", "byte_extract:4,0,len;", "byte_test:4,=,0,0;", "isdataat:10;"):
        yield signature("tcp", prefix + 'pcre:"/abc/R";')
    for host in (r"domain\.com", r"dOmain\.com", r"domain\D+\.com", r"\\Ddomain\.com"):
        yield signature("tcp", f'pcre:"/{host}/W";')


def fixture(path):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        body = b'test detect ${IFS} in traffic'
        write_stream(out, 0, 515, [(0, 2, b""), (1, 18, b""), (0, 16, b""), (0, 24, body),
                                   (1, 16, b""), (0, 17, b""), (1, 17, b""), (0, 16, b"")])
        for i, payload in enumerate((b"AB", b"A", b"aB", b"ABAB", b"A|B", b"\xffAB\x00", b"BA", b"XY:;",
                                     b"abcabcd", b"abcdefghx", b"abcdefghy", b"abcabc", b"ababc", b"ababcabc",
                                     b"abc" * 10 + b"d", b"abc" * 10 + b"x")):
            udp = struct.pack(">HHHH", 12345, 12346, 8 + len(payload), 0) + payload
            ip = struct.pack(">BBHHHBBHII", 0x45, 0, 20 + len(udp), i, 0, 64, 17, 0, 0xc0000201, 0xc0000202)
            size = len(ip) + len(udp)
            out.write(struct.pack(">IIII", 101, i, size, size) + ip + udp)


def batches():
    tcp = 'flow:to_server,established; content:"${IFS}"; '
    opts = ["depth:50;offset:0;", "depth:50;", "offset:1;", "", "depth:29;", "startswith;", "offset:0;"]
    rules = "".join(signature("tcp", tcp + opt, i) for i, opt in enumerate(opts, 1))
    literals = ["AB", "|41 42|", "|41,42|", "|41,,42|", "|41, 42,|", "|4 1 4 2|", "|4142|", "|41|B",
                "A|7c|B", r"XY\:\;", "|ff|AB|00|"]
    udp = [f'content:"{value}";' for value in literals]
    udp.extend(['content:"AB"; nocase;', 'content:!"AB";', 'content:"A"; content:"B"; distance:0; within:1;',
                'content:"B"; content:"A"; distance:-2; within:1;', 'content:"AB"; offset:1;',
                'content:"AB"; depth:2;', 'content:"AB"; endswith;', 'content:"AB"; startswith;',
                'content:"AB"; content:"AB"; distance:0;', 'content:"AB"; dsize:<3;'])
    yield "single", rules + "".join(signature("udp", option, i) for i, option in enumerate(udp, 100))
    cursor = [
        'content:"aBc"; nocase; content:"abca"; distance:-10; within:4;',
        'content:"a"; content:!"x"; content:"c"; distance:0; within:2;',
        'content:"a"; content:!"x"; content:!"c"; distance:2; within:1;',
        'content:"a"; content:"b"; distance:0; within:1; content:"c"; distance:0; within:1; isdataat:1,relative;',
        'content:"a"; content:"b"; distance:0; within:1; content:"c"; distance:0; within:1; isdataat:!1,relative;',
        'content:"a"; content:"b"; distance:0; content:"c"; distance:0; pcre:"/^d/R";',
        'content:"a"; content:"b"; within:1; content:"c"; within:1; pcre:"/^d/R";',
        'content:"a"; content:"b"; distance:0; content:"c"; distance:0; content:"d"; distance:0;',
        'pcre:"/^(ab)+c$/";', 'pcre:"/^a/"; pcre:"/^b/R"; pcre:"/c/R"; pcre:"/d/";',
    ]
    yield "autofp", "".join(signature("udp", option, i) for i, option in enumerate(cursor, 200))


def transport():
    protocols = {
        "ip": ["ip_proto:tcp;", "ip_proto:udp;", "ip_proto:!tcp;", "ip_proto:>5;", "", "fragbits:D;",
               "fragoffset:0;", "id:21;", "tos:0;", "sameip;", "ttl:1;", "ipopts:rr;"],
        "udp": ["", "dsize:8;", "ttl:18;", "flow:to_client;", "udpv4-csum:valid;"],
        "tcp": ["ttl:1;", "flow:only_stream;", "flow:no_stream;", "flow:stateless;", "flow:established;",
                "flow:not_established;", "flags:S;", "flags:A;", "flow:to_server,established; flags:A;",
                "tcp.mss:128;", "window:42;", "seq:8;", "ack:8;", "stream_size:client,>,1;", "flow.age:>10;",
                "tcpv4-csum:valid;", "flowbits:isset,seen;"],
        "icmp": ["", "itype:8;", "icode:0;", "icmp_id:12;", "icmp_seq:1;"],
        **{key: [""] for key in ("tcp-pkt", "tcp-stream", "sctp", "icmpv6", "ipv4", "ipv6")},
    }
    for proto, options in protocols.items():
        for option in options:
            yield proto, option
            for bound in ("", "offset:0;", "depth:9;"):
                yield proto, option + 'content:"abc";' + bound
    for flags in ("F", "R", "P", "SA", "A+", "S!", "0", "!FA"):
        yield "tcp", f"flags:{flags};"
    for flags in ("S", "A", "SA", "F", "R", "U", "E", "C", "2", "1", "SAC", "U*", "!E", "0", "C+", "CUF*"):
        yield "tcp", f'flow:established; flags:{flags}; content:"abc";'


def analyze(binary, root):
    with tempfile.TemporaryDirectory(dir=root) as output:
        proc = subprocess.run([binary, "--engine-analysis", "-S", root / "test.rules", "-c", "engine/suricata.yaml",
                               "-l", output, "--set", "engine-analysis.rules=yes", "--init-errors-fatal"],
                              capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, (binary, proc.stderr)
        with (Path(output) / "rules.json").open() as log:
            return {item["id"]: item for item in map(json.loads, log)}


def main(reference, native):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp)
        inputs = Path("engine/rules/content/depth.txt").read_text().splitlines()
        options = [case.split(" ", 2)[2] for case in inputs]
        options.extend([
            'content:"test"; offset:3;',
            'content:"a"; offset:010; depth:0x10;',
            'content:"a"; distance:-010; within:0X11;',
            'content:"a"; distance:08; within:12.5;',
            'content:"abc"; endswith;',
            'content:"abc"; distance:2;',
            'content:"abc"; within:7;',
            'content:"abc"; distance:2; within:7;',
            'content:"abc"; offset:0;',
            'dsize:<=11; content:"abc";',
            'dsize:>9; content:"abc";',
            'dsize:10; content:"a"; offset:2; depth:3;',
            'dsize:10; content:"abc"; content:"a"; distance:2; within:1;',
            'content:"abc"; depth:5; content:"a"; within:1; endswith;',
            'content:"abc"; depth:5; content:"a"; distance:0; within:1; endswith;',
            'content:"abc"; depth:5; content:"a"; distance:-2; within:2; endswith;',
            'content:"abc"; depth:5; content:"a"; distance:1; within:3;',
            'content:"abc"; distance:-3;',
            'content:"a"; depth:3; content:"ab"; startswith;',
            'content:"abc"; content:"abc"; offset:12;',
            'content:!"aaa"; depth:3; content:"b";',
            'content:"abc"; startswith; content:"xyz"; offset:9; depth:4;',
            'content:"abc"; depth:9; content:"xyz"; offset:3; depth:7; endswith;',
        ])
        rules = [("tcp", text) for text in options] + list(transport())
        (root / "test.rules").write_text("".join(signature(proto, text, i) for i, (proto, text) in enumerate(rules, 1)))
        expected, actual = [analyze(binary, root) for binary in (reference, native)]
        assert set(expected) == set(actual) == set(range(1, len(rules) + 1))
        for key, row in expected.items():
            assert row == actual[key], (key, row, actual[key])
        print(f"Matched {len(expected)} compiled content rules")
    check(reference, native, "content", declarations, fixture, batches())


if __name__ == "__main__":
    main(*sys.argv[1:])
