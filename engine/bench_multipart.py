"""Compare multipart inspection and storage cost on a Linux CPU using GNU time."""
import argparse
import hashlib
import json
from pathlib import Path
from statistics import median
import tempfile
import time

from check_http_depth import CONFIG, FIRST_RULE, collect, compare, multipart_message, options, run, sample, write_messages


def measure(program, root, folder, expected, digest, baseline):
    stats = folder / "usage"
    command = ("/usr/bin/time", "-f", "%U %S %M", "-o", stats)
    start = time.monotonic()
    run(program, root, folder, options(False, False, 0), command)
    elapsed = time.monotonic() - start
    user, system, rss = stats.read_text().split()
    # EVE comparison, reading the stored object and hashing are outside
    # the measured interval. The baseline is the first program's warmup.
    objects, _, alerts, depth = collect(folder)
    assert objects == {digest} and alerts == 1 and depth == 0, (program, objects, alerts, depth)
    path = folder / "eve.json"
    rows = list(map(json.loads, path.read_bytes().splitlines()))
    hits = [(r["pcap_cnt"], r["alert"]["signature_id"]) for r in rows if r["event_type"] == "alert"]
    assert hits == [(6, 2)], (program, hits)
    final = next(r["stats"] for r in reversed(rows) if r["event_type"] == "stats")
    assert final["decoder"]["pkts"] == expected, (program, expected, final["decoder"]["pkts"])
    if path != baseline:
        diff, events, _ = compare(baseline, path)
        assert events and not diff, (program, diff)
    return dict(seconds=elapsed, user=float(user), system=float(system), peak_kib=int(rss))


def series(programs, runs, size):
    with tempfile.TemporaryDirectory(prefix="multipart-") as tmp:
        root = Path(tmp).resolve()
        (root / "test.yaml").write_text(CONFIG)
        (root / "test.rules").write_text(FIRST_RULE)
        message = multipart_message((("first", size),))
        packets = write_messages(root / "test.pcap", [message], 1024)
        digest = hashlib.sha256(sample(size)).hexdigest()
        results = [[] for _ in programs]
        baseline = root / "warmup" / "eve.json"
        for i in range(runs + 1):
            order = range(len(programs))
            for j in reversed(order) if i % 2 else order:
                if i == j == 0:
                    measure(programs[j], root, baseline.parent, packets, digest, baseline)
                    continue
                with tempfile.TemporaryDirectory(dir=root) as folder:
                    result = measure(programs[j], root, Path(folder) / "out", packets, digest, baseline)
                    if i:
                        results[j].append(result)
        for program, rows in zip(programs, results):
            medians = {key: median(r[key] for r in rows) for key in rows[0]}
            print(json.dumps(dict(binary=str(program), size=size, packets=packets,
                                  median=medians, samples=rows)), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("programs", type=Path, nargs="+")
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    for length in (262144, 1048576, 2097152, 4194304, 8388608):
        series([p.resolve() for p in args.programs], args.runs, length)
