"""Compare fast pattern parsing, selection, and ordered packet and stream hits."""
import itertools
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_packet_rules import check, signature
from check_protocol import write_stream


def fast_options():
    for opt in ("", "only", " only", "only ", "Only", "ONLY", "0,0", "3,0", "0,3", "2,2", "1,1", "0, 3",
                "+1,2", "1,+2", "0 ,2", "65535,0", "65536,1", "1", "0,", ",2", '"only"', "0,1,", "-1,1",
                "0,0003", "0,1xx", "chop 0,1", " 1 , 1 ", "only,1", "0,0x01", "0,3,3"):
        yield 'content:"abc"; fast_pattern:' + opt + ';'
    for pre, option in itertools.product(("", 'content:"abc";', 'content:!"abc";'), (
            "", "offset:0;", "offset:1;", "depth:3;", "distance:1;", "within:3;", "startswith;", "endswith;",
            "nocase;", 'fast_pattern;', "fast_pattern:only;", "fast_pattern:0,1;", "prefilter;")):
        for fast in ("fast_pattern;", "fast_pattern:only;", "fast_pattern:1,1;", "prefilter;"):
            yield pre + option + fast
            yield pre + fast + option
            if pre:
                yield pre + fast + 'content:"xxx";' + option
                yield pre + option + 'content:"xxx";' + fast


def declarations():
    for option in dict.fromkeys(fast_options()):
        yield signature("tcp", option)


def report_options():
    for option in ('content:"yy"; within:3;', 'content:"abcabcx"; distance:0; within:8; fast_pattern;',
                   "fast_pattern;", "fast_pattern:only;", "fast_pattern:3,3;", "fast_pattern:0,9;",
                   "offset:1; fast_pattern:1,5;", "endswith; fast_pattern;", "endswith; fast_pattern:1,4;",
                   "prefilter;", "depth:9;", "offset:1;", "startswith;", "nocase;",
                   "nocase; offset:1; depth:9;", "fast_pattern:3,1;", "nocase; fast_pattern:3,3;",
                   'content:"abcdefg"; fast_pattern:3,3;'):
        yield 'content:"onetwothr";' + option
    yield from ('content:!"abc";', 'content:!"abc"; nocase;', 'content:!"abc"; nocase; depth:5;',
                'content:"|00 ff|abc";', 'content:"abc"; offset:0;', 'content:"abc"; distance:0; within:5;',
                'pcre:"/abc/";', 'ttl:1;', 'content:"abc"; dsize:10;')


def reports(binary, root):
    with tempfile.TemporaryDirectory(dir=root) as output:
        proc = subprocess.run([binary, "-c", "engine/suricata.yaml", "-S", root / "test.rules",
                               "--engine-analysis", "--init-errors-fatal", "-l", output,
                               "--set", "engine-analysis.rules=yes", "--set", "engine-analysis.rules-fast-pattern=yes"],
                              text=True, capture_output=True, timeout=30)
        assert proc.returncode == 0, (binary, proc.stderr)
        text = (Path(output) / "rules_fast_pattern.txt").read_text().splitlines()
        # These runs need not start in the same second.
        assert text[1].startswith("Date: ")
        del text[1]
        with (Path(output) / "rules.json").open() as f:
            return text, {item["id"]: item for item in map(json.loads, f)}


def fixture(path):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        write_stream(out, 0, 9900, [(0, 2, b""), (1, 18, b""), (0, 16, b""),
                                    (0, 24, b"discard" * 700 + b"oneTW"), (1, 16, b""),
                                    (0, 24, b"Othree" + b"-" * 4410), (1, 16, b""),
                                    (0, 24, b"onetwothree"), (1, 16, b""),
                                    (0, 17, b""), (1, 17, b""), (0, 16, b"")])
        for i, payload in enumerate((b"nothing", b"two", b"onetwothree", b"TWOTH", b"onetwothree" * 6, b"ONEtwothree")):
            udp = struct.pack(">HHHH", 8000, 9000, len(payload) + 8, 0) + payload
            ip = struct.pack(">BBHHHBBHII", 0x45, 0, 20 + len(udp), i, 0, 64, 17, 0, 0xc0000201, 0xc0000202)
            size = len(ip) + len(udp)
            out.write(struct.pack(">IIII", 101, i, size, size) + ip + udp)


def batches():
    patterns = [
        'content:"onetwothree";', 'content:"onetwothree"; fast_pattern:3,3;',
        'content:"two";', 'content:"onetwothree"; nocase; fast_pattern:3,4;',
        'content:"onetwothree"; nocase;', 'content:"twoth"; nocase;', 'content:"two"; nocase;',
        'content:"three";', 'content:"twothree";', 'content:"onetwo";', 'content:"wo";',
        'content:"one"; content:"two"; distance:0; within:3; fast_pattern;',
    ]
    for proto in ("tcp", "udp"):
        opts = ['content:"absent' + str(i) + '";' for i in range(69)] + patterns
        if proto == "tcp":
            bounds = ("distance:0;", "distance:1;", "distance:5;", "within:29;", "within:6;",
                      "distance:3; within:29;", "distance:-1;", "distance:1048576;", "offset:0;",
                      "offset:4; depth:23;", "endswith;", "distance:1; within:16; endswith;",
                      "distance:0; within:2;")
            opts.extend('content:"wo"; ' + option for option in bounds)
        if proto == "udp":
            opts.extend(['content:!"onetwothree";', 'content:"two"; offset:1;', 'content:"two"; depth:3;',
                         'content:"three"; endswith;', 'content:"one"; startswith;', 'dsize:3;',
                         'pcre:"/two/i";', 'content:"two"; fast_pattern:only;'])
        yield "single", "".join(signature(proto, option, i) for i, option in enumerate(opts, 1))


def main(reference, native):
    with tempfile.TemporaryDirectory(dir="target") as out:
        root = Path(out)
        rules = [signature("tcp", option, i) for i, option in enumerate(report_options(), 1)]
        (root / "test.rules").write_text("".join(rules))
        (old, expected), (new, actual) = [reports(binary, root) for binary in (reference, native)]
        assert old == new, [(a, b) for a, b in itertools.zip_longest(old, new) if a != b][:5]
        assert len(expected) == len(rules) and expected.keys() == actual.keys()
        for sid, item in expected.items():
            assert item == actual[sid], (item, actual[sid])
        print(f"Matched {len(rules)} fast pattern text and JSON reports")
    check(reference, native, "fast pattern", declarations, fixture, batches(), stateful=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
