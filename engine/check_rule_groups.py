"""Compare complete offline signature group reports, including optional details."""
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def signatures():
    yield "basic", [
        ('tcp', 'any', 'any', 'content:"report";'),
        ('tcp', 'any', 'any', 'content:"body"; depth:14;'),
        ('tcp', 'any', 'any', 'content:"end"; endswith;'),
        ('tcp', 'any', 'any', 'content:!"absent";'),
        ('tcp', 'any', 'any', 'pcre:"/hello/";'),
        ('tcp', 'any', 'any', 'tcp.flags:S;'),
        ('tcp', 'any', 'any', 'tcp.flags:SA;'),
        ('tcp', 'any', 'any', 'tcp.flags:S+;'),
        ('tcp', 'any', 'any', 'dsize:12; prefilter;'),
        ('tcp', 'any', 'any', 'content:"word"; fast_pattern:1,2;'),
        ('tcp', 'any', 'any', 'content:"a"; startswith;'),
        ('tcp', 'any', 'any', 'content:"word"; prefilter;'),
        ('tcp', 'any', 'any', 'content:"' + 'a' * 256 + '";'),
        ('udp', 'any', 'any', 'content:"hello"; depth:9;'),
        ('udp', 'any', 'any', 'dsize:42;'),
    ]
    yield "application", [
        ('http', 'any', 'any', 'http.uri; content:"/hello";'),
        ('http', 'any', 'any', 'http.host; content:"example.org"; endswith;'),
        ('http', 'any', 'any', 'http.method; content:"GET";'),
        ('http', 'any', 'any', 'http.stat_code; content:"200";'),
        ('http', 'any', 'any', 'http.user_agent; content:"browser";'),
        ('http', 'any', 'any', 'http.uri; content:"/"; startswith;'),
        ('http', 'any', 'any', 'http.uri; pcre:"/report/";'),
        ('http', 'any', 'any', 'http.header; content:"key";'),
        ('dns', 'any', 'any', 'dns.query; content:"example.org";'),
        ('dns', 'any', 'any', 'dns.query; content:"org"; endswith;'),
        ('tls', 'any', 'any', 'tls.sni; content:"example.org";'),
        ('tls', 'any', 'any', 'tls.cert_subject; content:"example";'),
    ]
    yield "ports", [
        ('tcp', 'any', 'any', 'flow:to_server; content:"data";'),
        ('tcp', 'any', 'any', 'flow:to_client; content:"reply";'),
        ('tcp', 'any', '9200', 'flow:to_server; content:"x";'),
        ('tcp', 'any', '9300', 'flow:to_server; content:!"ab";'),
        ('tcp', 'any', '9400', 'flow:to_server; pcre:"/hello/";'),
        ('tcp', 'any', '9500', 'flow:to_server; tcp.flags:S;'),
        ('tcp', 'any', '9600', 'flow:to_server; tcp.flags:S+;'),
        ('tcp', 'any', '9700', 'flow:to_server; content:"complete";'),
        ('tcp', 'any', '80', 'flow:to_server; content:"report";'),
        ('tcp', '9100', 'any', 'flow:to_client; content:!"ab";'),
        ('udp', 'any', '9200', 'flow:to_server; content:"k";'),
        ('udp', 'any', '51:54', 'flow:to_server; content:"manual";'),
        ('udp', 'any', '53', 'flow:to_server; content:"sample";'),
    ]
    yield "network", [
        ('icmp', 'any', 'any', 'itype:8;'),
        ('icmpv4', 'any', 'any', 'icode:0;'),
        ('icmpv6', 'any', 'any', 'itype:128;'),
        ('icmp', 'any', 'any', 'content:"ping";'),
        ('ip', 'any', 'any', 'ttl:64;'),
        ('ip', 'any', 'any', 'content:"data";'),
        ('udp', 'any', 'any', ''),
        ('tcp', 'any', '80', ''),
    ]
    yield "overlap", [
        ('tcp', 'any', '8010:8040', 'flow:to_server; content:"a";'),
        ('tcp', 'any', '8012:8022', 'flow:to_server; content:"long";'),
        ('tcp', 'any', '8018:8025', 'flow:to_server; content:!"report";'),
        ('tcp', 'any', '8020:8032', 'flow:to_server; pcre:"/word/";'),
        ('tcp', 'any', '8025', 'tcp.flags:S+;'),
        ('tcp', 'any', '8090', 'tcp.flags:S;'),
        ('tcp', 'any', 'any', 'content:"body";'),
    ]
    yield "keywords", [
        ('tcp', 'any', 'any', f'{opt} prefilter;')
        for opt in ('dsize:13;', 'ttl:64;', 'tcp.flags:S;', 'tcp.ack:1;', 'tcp.seq:1;',
                    'tcp.mss:1024;', 'flow:established;', 'stream_size:both,>,10;')
    ]
    yield "priority", [
        ('tcp', 'any', 'any', opt)
        for opt in ('ttl:64; tcp.flags:S;', 'dsize:12; tcp.ack:1;', 'dsize:0; flow:established;',
                    'tcp.seq:42; tcp.ack:7;', 'tcp.window:1024;', 'tcp.mss:1400;',
                    'stream_size:both,>,12;', 'dsize:15; content:"hi";',
                    'dsize:15; prefilter; content:"hello";')
    ]
    yield "automatic", [
        ('tcp', 'any', 'any', opt)
        for opt in ('dsize:12;', 'ttl:64; prefilter;', 'tcp.flags:SA; ttl:64;', 'dsize:13;',
                    'ttl:64; content:"abc";', 'dsize:42; prefilter;', 'dsize:13;',
                    'dsize:12; tcp.ack:1;', 'tcp.ack:1; dsize:12;')
    ]
    yield "duplicate", [
        ('dns', 'any', 'any', 'dns.query; content:"one";'),
        ('dns', 'any', 'any', 'dns.query; content:"two";'),
        ('dns', 'any', 'any', 'dns.query; to_lowercase; content:"three";'),
        ('dns', 'any', 'any', 'dns.query; to_uppercase; content:"FOUR";'),
        ('tls', 'any', 'any', 'tls.sni; content:"example";'),
        ('tls', 'any', 'any', 'tls.sni; to_lowercase; content:"test";'),
    ]


def entries(path):
    # Distinct transformed lists can have identical names. Keep every
    # occurrence in order while ignoring order between unrelated keys.
    def ordered(pairs):
        return tuple(sorted(pairs, key=lambda entry: entry[0]))

    return json.loads(path.read_bytes(), object_pairs_hook=ordered)


def generate(binary, root, label, args, mode, strict=True):
    out = root / label
    out.mkdir()
    cmd = [binary, "-c", root / "config.yaml", "-S", root / "test.rules", "-l", out,
           *mode, *args]
    if strict:
        cmd.append("--init-errors-fatal")
    with (out / "log").open("wb") as log:
        subprocess.run(cmd, timeout=30, stdout=log, stderr=log, check=True)
    return out


def compare(reference, native, root, label, args, mode, strict=True):
    left, right = [generate(binary, root, f"{label}-{side}", args, mode, strict)
                   for binary, side in ((reference, "c"), (native, "rust"))]
    assert entries(left / "rule_group.json") == entries(right / "rule_group.json"), (root, label)
    rules = []
    if "--engine-analysis" in mode:
        rules, other = [list(map(json.loads, (out / "rules.json").read_bytes().splitlines()))
                        for out in (left, right)]
        assert rules == other, (root, label, "rules.json")
    report = json.loads((left / "rule_group.json").read_bytes())
    rows = sum(len(d) if isinstance(d, list) else 1 for p in report.values() for d in p.values())
    assert rows > 0, (root, label)
    return rows, rules


def profiles(case):
    analysis = ["--engine-analysis"]
    for members, sizes in product(("yes", "no"), repeat=2):
        yield f"{members}-{sizes}", analysis, members, sizes, []
    yield "auto", analysis, "yes", "yes", ["--set", "detect.prefilter.default=auto"]
    yield "test", ["-T"], "yes", "yes", []
    capture = Path(__file__).resolve().parents[3] / "verify/master/tests/flowbit-oring/input.pcap"
    yield "read", ["-r", capture, "--runmode", "single", "-k", "none"], "yes", "yes", []
    if case in ("ports", "overlap"):
        for limit in (1, 2, 4):
            yield f"custom-{limit}", analysis, "yes", "yes", [
                "--set", "detect.profile=custom", "--set", f"detect.custom-values.toserver-groups={limit}",
                "--set", f"detect.custom-values.toclient-groups={limit}"]


def optional_output(reference, native, root):
    (root / "empty.rules").write_text("")
    (root / "test.rules").write_text('alert tcp any any -> any any (content:"hello"; sid:1;)\n')
    (root / "unsupported.rules").write_text('alert tcp any any -> any any (tcp.window:512; prefilter; sid:1;)\n')
    modes = [("no-file", [], "yes"), ("null", ["-S", "/dev/null"], "yes"),
             ("empty", ["-S", root / "empty.rules"], "yes"),
             ("directory", ["-S", root / "test.rules"], "yes"),
             ("disabled", ["-S", root / "test.rules"], "no"),
             ("invalid", ["-S", root / "unsupported.rules"], "yes")]
    for name, args, enabled in modes:
        for side, binary in (("c", reference), ("rust", native)):
            out = root / f"{name}-{side}"
            out.mkdir()
            path = out / "rule_group.json"
            if name == "directory":
                path.mkdir()
            cmd = [binary, "-c", root / "config.yaml", "-l", out, "-T", *args,
                   "--set", f"detect.profiling.grouping.dump-to-disk={enabled}"]
            result = subprocess.run(cmd, timeout=30, capture_output=True)
            assert result.returncode == int(name == "invalid"), (out, result.stderr[-300:])
            if name == "directory":
                assert path.is_dir(), out
            elif name == "empty":
                empty = {"toserver": [], "toclient": []}
                assert json.loads(path.read_bytes()) == {
                    "tcp": empty, "udp": empty, "icmpv4": {}, "icmpv6": {}}, out
            else:
                assert not path.exists(), out
    return len(modes)


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="rule-groups.", dir="target")).resolve()
    print(root, flush=True)
    (root / "config.yaml").write_text("%YAML 1.1\n---\nunix-command: {enabled: no}\nengine-analysis: {rules: yes}\n")
    count = groups = records = 0
    for case, rules in signatures():
        (root / "test.rules").write_text("".join(
            f"alert {proto} any {src} -> any {dst} ({opt} sid:{sid};)\n"
            for sid, (proto, src, dst, opt) in enumerate(rules, 1)))
        for suffix, mode, members, sizes, opts in profiles(case):
            label = f"{case}-{suffix}"
            args = ["--set", "detect.profiling.grouping.dump-to-disk=yes",
                    "--set", f"detect.profiling.grouping.include-rules={members}",
                    "--set", f"detect.profiling.grouping.include-mpm-stats={sizes}", *opts]
            rows, loaded = compare(reference, native, root, label, args, mode)
            if "--engine-analysis" in mode:
                assert len(loaded) == len(rules)
            records += len(loaded)
            groups += rows
            count += 1

    # Feed the same rule matrix to both engines, including declarations
    # which are expected to fail. Repeat -T with just the accepted ones.
    from check_analysis_files import inspection_matrix
    from check_inspection_reports import fingerprint_counts
    inspection_matrix(root / "test.rules")
    args = ["--set", "detect.profiling.grouping.dump-to-disk=yes",
            "--set", "detect.profiling.grouping.include-rules=yes",
            "--set", "detect.profiling.grouping.include-mpm-stats=yes"]
    rows, loaded = compare(reference, native, root, "matrix", args, ["--engine-analysis"], strict=False)
    fingerprints, _ = fingerprint_counts(reference, native)
    assert len(loaded) == 1481 + fingerprints
    (root / "test.rules").write_text("".join(r["raw"] + "\n" for r in loaded))
    repeated, _ = compare(reference, native, root, "matrix-test", args, ["-T"])
    assert repeated == rows
    extra = optional_output(reference, native, root)
    print(f"Matched {count+2} rule_group.json reports with {groups+rows+repeated} groups "
          f"and {records+len(loaded)} rules.json records, plus {extra} startup checks")


if __name__ == "__main__":
    check(*sys.argv[1:])
