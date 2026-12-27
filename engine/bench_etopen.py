"""Time a local offline ET Open replay and check counters, packet records and alerts.

Run from the source root. Only aggregate measurements are written to stdout.
The private scratch directory holds the capture prefix and EVE records only
for the duration of the comparison. Requires GNU time and, for a packet
limit, editcap.
"""
import argparse
from itertools import zip_longest
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import tempfile
import time

from check_etopen import command, normalized, results
from check_host import flow_labels


def measure(binary, config, source, out, inline):
    out.mkdir()
    args = command(binary, config, source, out, inline)
    env = {**os.environ, "TZ": "UTC", "LC_ALL": "C"}
    with (out / "log").open("wb") as log:
        start = time.perf_counter()
        subprocess.run(["/usr/bin/time", "-o", out / "usage", "-f", "%M %U %S", *args],
                       stdout=log, stderr=subprocess.STDOUT, check=True, env=env)
        elapsed = time.perf_counter() - start
    peak, user, system = (out / "usage").read_text().split()
    counters, rows = results(out)
    wire, timers, coordinates = normalized(rows, source, counters[1])
    return (counters, wire, timers), coordinates, {
        "seconds": round(elapsed, 4),
        "cpu_seconds": round(float(user) + float(system), 3),
        "peak_kib": int(peak),
        "packets_per_second": round(counters[1] / elapsed),
    }


def packet_rows(events):
    """Preserve the ordered wire stream, including cross-type flow relationships."""
    labels = {}
    for row in map(json.loads, events):
        if "pcap_cnt" not in row or row.get("pkt_src") == "stream (flow timeout)":
            continue
        row.update(flow_labels(row, labels))
        yield row


def compare_packets(reference, native):
    # Read incrementally outside the timed intervals. A DNS-only replay
    # may have an event per packet even with no alerts at all.
    count = 0
    for left, right in zip_longest(packet_rows(reference), packet_rows(native)):
        if left is None or right is None:
            raise ValueError(f"packet record count differs after {count} records")
        if left != right:
            keys = sorted(k for k in left.keys() | right.keys() if left.get(k) != right.get(k)
                          or (k in left) != (k in right))
            raise ValueError(f"packet records differ at index {count} in fields {keys}")
        count += 1
    return count


def compare(reference, native):
    for label, expected, actual in zip(("counters", "packet alerts", "timeout alerts"), reference, native):
        if expected == actual:
            continue
        if label == "counters":
            raise ValueError("rule load, packet, byte or inline counters differ")
        if len(expected) != len(actual):
            raise ValueError(f"{label} differ in count ({len(expected)} vs {len(actual)})")
        for i, (left, right) in enumerate(zip(expected, actual)):
            if left != right:
                keys = sorted(k for k in left.keys() | right.keys() if left.get(k) != right.get(k)
                              or (k in left) != (k in right))
                raise ValueError(f"{label} differ at index {i} in fields {keys}")


def benchmark(args, path):
    with tempfile.TemporaryDirectory(dir="target", prefix="et-replay.") as scratch:
        root = Path(scratch).resolve()
        source = path.resolve(strict=True)
        if not source.is_file():
            raise ValueError("expected a capture file")
        if args.packets:
            prefix = root / "sample.pcap"
            subprocess.run(["editcap", "-F", "pcap", "-r", source, prefix, f"1-{args.packets}"], check=True)
            source = prefix
        config = args.reference.resolve().parents[1]
        builds = {"reference": args.reference, "rust": args.rust}
        samples = []
        for trial in range(args.repeat):
            # Alternate which implementation warms the file cache.
            order = list(builds) if trial % 2 == 0 else list(reversed(builds))
            with tempfile.TemporaryDirectory(dir=root) as directory:
                outputs = {name: Path(directory) / name for name in order}
                runs = {name: measure(builds[name], config, source, outputs[name], args.inline) for name in order}
                with (outputs["reference"] / "eve.json").open("rb") as c_events, \
                        (outputs["rust"] / "eve.json").open("rb") as rust_events:
                    records = compare_packets(c_events, rust_events)
            reference, left, _ = runs["reference"]
            native, right, _ = runs["rust"]
            compare(reference, native)
            counters, wire, timers = reference
            if not counters[1]:
                raise ValueError("empty replay")
            samples.append({
                "order": order, "rules": counters[0], "packets": counters[1], "bytes": counters[2],
                "packet_records": records, "packet_alerts": len(wire), "timeout_alerts": len(timers),
                "timer_coordinates_changed": sum(a != b for a, b in zip(left, right)),
                **{name: run[2] for name, run in runs.items()},
            })
            del runs, reference, native, wire, timers
        return {
            "inline": args.inline, "samples": samples,
            "median_seconds": {k: median(row[k]["seconds"] for row in samples) for k in builds},
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("rust", type=Path)
    parser.add_argument("captures", nargs="+", type=Path)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--packets", type=int, help="take up to this many packets from each capture")
    parser.add_argument("--inline", action="store_true", help="simulate IPS decisions during offline replay")
    args = parser.parse_args()
    if args.repeat < 1 or (args.packets is not None and args.packets < 1):
        parser.error("repeat and packet count must be positive")
    if not __debug__:
        parser.error("assertions are required for the ET Open checks")
    for path in args.captures:
        print(json.dumps(benchmark(args, path)), flush=True)


if __name__ == "__main__":
    main()
