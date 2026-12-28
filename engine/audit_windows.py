"""Survey paired TCP application replays at small reassembly memory limits.

Use both builds in both saved application profiles to select captures.
Emit field names and counts, never event contents. Exit nonzero on a replay
error or a missing report. Differences are survey results unless --strict.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from itertools import product
import json
from pathlib import Path
import tempfile

from audit_counters import final
from audit_records import compare
from replay_corpus import digest, empty_input, replay, window_config


CAPS = (4, 8, 16, 32, 64, 128, 256)


def select(passive, inline, limit):
    """Retain captures exercising the pool on at least one side of either run."""
    survey = Path((passive / "survey.txt").read_text().splitlines()[0])
    entries = json.loads((passive / "inputs.json").read_text())
    selected = set()
    for root, ips in ((passive, False), (inline, True)):
        profile = json.loads((root / "profile.json").read_text())
        if not profile.get("applications") or profile.get("simulate_ips") is not ips:
            raise ValueError(f"{root} needs --applications with simulate_ips={ips}")
        if json.loads((root / "inputs.json").read_text()) != entries:
            raise ValueError(f"{root} has a different capture inventory")
        for i, entry in enumerate(entries):
            case = root / str(i)
            status = json.loads((case / "status.json").read_text())
            if empty_input(survey / entry["input"], status):
                continue
            if status != {"reference": 0, "rust": 0}:
                raise ValueError(f"{case} failed in the source replay")
            left, right = (final(case / side / "eve.json") for side in ("reference", "rust"))
            if not left or not right:
                raise ValueError(f"{case} missing final statistics")
            if left["decoder.pkts"] < limit and any(s["tcp.segment_from_pool"] for s in (left, right)):
                selected.add(i)
    return survey, [(i, entries[i]) for i in sorted(selected)]


def pair(job, binaries, root, rules):
    i, path, cap, ips = job
    result = {"index": i, "cap_kb": cap, "simulate_ips": ips}
    with tempfile.TemporaryDirectory(dir=root) as work:
        logs = []
        for label, binary in binaries.items():
            out = Path(work) / label
            code = replay(binary, root / f"{cap}.yaml", path, out, simulate_ips=ips, rules=rules)
            if code:
                result["error"] = {label: code}
                return result
            logs.append(out / "eve.json")
        left, right = map(final, logs)
        if not left or not right:
            result["error"] = "missing final statistics"
            return result
        result["counters"] = {
            key: [left.get(key), right.get(key)]
            for key in sorted(left.keys() | right.keys())
            if key.startswith(("tcp.", "app_layer.", "exception_policy.", "ips.",
                               "flow.wrk.flows_injected", "flow.end.tcp_liberal"))
            and left.get(key) != right.get(key)
        }
        result["changes"], a, b = compare(*logs)
        result["records"] = [a, b]
        return result


def run(args, survey, entries):
    binaries = {"reference": args.reference.resolve(strict=True), "rust": args.rust.resolve(strict=True)}
    caps = args.cap or CAPS
    inputs = {}
    for i, entry in entries:
        path = survey / entry["input"]
        if digest(path) != entry["sha256"]:
            raise ValueError(f"{path} changed since the source replay")
        inputs[i] = path
    report = {
        "builds": {side: {"path": str(binary), "sha256": digest(binary)} for side, binary in binaries.items()},
        "profiles": [str(args.passive.resolve()), str(args.inline.resolve())],
        "limit": args.limit, "empty_rules": args.empty_rules, "caps_kb": caps,
        "hold_flows": args.hold_flows,
        "inputs": {i: entry for i, entry in entries},
        "results": [],
    }
    with tempfile.TemporaryDirectory(prefix="windows.") as tmp:
        root = Path(tmp)
        for cap in caps:
            settings = window_config(f"{cap}kb", hold_flows=args.hold_flows)
            (root / f"{cap}.yaml").write_text(settings)
        rules = None
        if args.empty_rules:
            rules = root / "empty.rules"
            rules.touch()
        jobs = ((i, path, cap, ips) for cap, (i, path), ips in product(caps, inputs.items(), (False, True)))
        with ThreadPoolExecutor(args.j) as pool:
            for row in pool.map(lambda job: pair(job, binaries, root, rules), jobs):
                report["results"].append(row)
                if len(report["results"]) % 500 == 0:
                    print(f"Replayed {len(report['results'])} pairs", flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("passive", type=Path, help="saved --applications replay")
    parser.add_argument("inline", type=Path, help="saved --applications --simulate-ips replay")
    parser.add_argument("reference", type=Path)
    parser.add_argument("rust", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cap", type=int, action="append", help="KiB per limit, repeatable")
    parser.add_argument("--limit", type=int, default=20000, help="exclusive reference packet limit")
    parser.add_argument("--index", type=int, action="append", help="restrict to a saved input index, repeatable")
    parser.add_argument("--empty-rules", action="store_true", help="run with -S on an empty file")
    parser.add_argument("--hold-flows", action="store_true",
                        help="set 40-year flow timeouts on both builds to isolate expiry from allocation")
    parser.add_argument("--strict", action="store_true", help="also fail on record or counter differences")
    parser.add_argument("-j", type=int, default=4)
    args = parser.parse_args()
    if min(args.j, args.limit, *(args.cap or CAPS)) <= 0:
        parser.error("workers, packet limit and caps must be positive")
    survey, entries = select(args.passive, args.inline, args.limit)
    if args.index:
        entries = [(i, entry) for i, entry in entries if i in args.index]
        if len(entries) != len(set(args.index)):
            parser.error("requested capture outside the selected inventory")
    if not entries:
        parser.error("no eligible captures")
    print(f"Selected {len(entries)} captures", flush=True)
    report = run(args, survey, entries)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    rows = report["results"]
    errors = sum("error" in row for row in rows)
    counters = sum(bool(row.get("counters")) for row in rows)
    events = sum(bool(row.get("changes")) for row in rows)
    keys = Counter(key for row in rows for key in row.get("counters", {}))
    print(f"{len(rows)} pairs, {errors} errors, {counters} counter differences, {events} record differences")
    print(f"Pairs with differing accepted or blocked totals: {keys['ips.accepted']} accepted, {keys['ips.blocked']} blocked")
    return int(bool(errors or (args.strict and (counters or events))))


if __name__ == "__main__":
    raise SystemExit(main())
