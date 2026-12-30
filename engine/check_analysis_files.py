"""Compare analysis files in their original order, including rejected rules."""
from datetime import datetime
from itertools import chain, zip_longest
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from check_fast_pattern import report_options
from check_inspection_reports import directions, fingerprint_counts, http_fields, selection


MIXED = r"""alert tcp any any -> any any (content:"raw"; sid:999; rev:1;)
alert http any any -> any any (http.host; content:"string"; sid:9;)
alert tcp any any -> any any (content:"raw"; sid:999; rev:1;)
alert tcp any any -> any any (requires: version >= 999; sid:6;)
alert tls any any -> any any (tls.sni; to_lowercase; content:"abc"; sid:2;)
alert http any any -> any any (http.method; \
    content:"GET"; sid:3;)
alert http any any -> any any (flow:to_client; \
    http.method; content:"GET"; sid:4;)
alert tcp any any -> any any (content:"replacement"; sid:999; rev:2;)
alert dns any any -> any any (dns.query; content:"test"; sid:5;)
alert http any any -> any any (flow:to_client; http.method; content:"GET"; sid:7;)
"""


def generate(binary, root, rules, label, mode, fast):
    out = root / label
    out.mkdir()
    args = [binary, "-c", root / "config.yaml", "-l", out, "-S", rules, "--engine-analysis",
            "--set", f"engine-analysis.rules={mode}", "--set", f"engine-analysis.rules-fast-pattern={fast}"]
    with (out / "log").open("wb") as log:
        subprocess.run(args, timeout=60, stdout=log, stderr=log, check=True)
    return {path.name: path for path in out.iterdir() if path.name != "log"}


def report(path):
    if path.suffix == ".json":
        return list(map(json.loads, path.read_bytes().splitlines()))
    lines = path.read_text().splitlines(keepends=True)
    # The report creation time is the only per-run field in these fixtures.
    datetime.strptime(lines[1], "Date: %d/%m/%Y -- %H:%M:%S\n")
    return lines[:1] + lines[2:]


def compare(reference, native, root, rules, mode, fast):
    name = f"{rules.stem}-{mode}-{fast}"
    left, right = (generate(binary, root, rules, f"{name}-{side}", mode, fast)
                   for binary, side in ((reference, "reference"), (native, "rust")))
    assert left.keys() == right.keys(), (name, left.keys(), right.keys())
    counts = {}
    for filename in left:
        a, b = report(left[filename]), report(right[filename])
        for number, (expected, actual) in enumerate(zip_longest(a, b), 1):
            assert expected == actual, (left[filename], right[filename], number, expected, actual)
        counts[filename] = len(a[0]["buffers"]) if filename == "patterns.json" else len(a)
    return counts


def inspection_matrix(matrix):
    tests = chain(directions(), selection(), http_fields(), (("tcp", option) for option in report_options()))
    matrix.write_text("".join(f"alert {proto} any any -> any any ({opt} sid:{sid};)\n"
                              for sid, (proto, opt) in enumerate(tests, 1)))


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="analysis-files.", dir="target")).resolve()
    print(root, flush=True)
    (root / "config.yaml").write_text("%YAML 1.1\n---\nunix-command: {enabled: no}\n")
    matrix = root / "inspection.rules"
    inspection_matrix(matrix)
    fingerprints, lists = fingerprint_counts(reference, native)
    rules, patterns = 1481 + fingerprints, 101 + lists
    for mode in ("yes", "warnings-only"):
        counts = compare(reference, native, root, matrix, mode, "yes")
        assert counts["rules.json"] == rules and counts["patterns.json"] == patterns, counts
    mixed = root / "mixed.rules"
    mixed.write_text(MIXED)
    for mode, fast in (("yes", "yes"), ("warnings-only", "no"), ("yes", "no"),
                       ("no", "yes"), ("no", "no")):
        compare(reference, native, root, mixed, mode, fast)
    print(f"Matched {rules:,} ordered JSON reports, {patterns} pattern lists and seven analysis file sets")


if __name__ == "__main__":
    check(*sys.argv[1:])
