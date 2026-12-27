"""Compare final EVE statistics in two surveys or in a paired capture replay.

Include zero-valued counters and keep missing fields distinct. Keep
time-dependent counters and per-worker or per-engine values in the raw
report. A difference is a prompt for comparison with a reference repeat.
"""
import argparse
from collections import Counter
import json
from pathlib import Path

from audit_events import paired_outputs


def flatten(fields, prefix=""):
    if isinstance(fields, dict) and fields:
        for key, child in fields.items():
            yield from flatten(child, f"{prefix}.{key}" if prefix else key)
    elif isinstance(fields, list) and fields:
        for index, child in enumerate(fields):
            yield from flatten(child, f"{prefix}[{index}]")
    else:
        yield prefix, fields


def final(path):
    if not path.is_file():
        return None
    last = None
    with path.open("rb") as handle:
        for raw in handle:
            if b'"stats"' in raw:
                event = json.loads(raw)
                if event.get("event_type") == "stats":
                    last = event["stats"]
    return None if last is None else dict(flatten(last))


def surveys(reference, rust):
    _, a, _, b, _ = paired_outputs(reference, rust)
    for case in sorted(a.keys() & b.keys()):
        yield case, a[case], b[case]


def corpus(root):
    profile = root / "profile.json"
    single = profile.exists() and json.loads(profile.read_text()).get("applications")
    filename = "eve.json" if single else "eve.1.json"
    for i, entry in enumerate(json.loads((root / "inputs.json").read_text())):
        path = root / str(i)
        yield entry["input"], path / "reference" / filename, path / "rust" / filename


def compare(pairs):
    skipped = []
    changes = {}
    counts = Counter()
    seen = 0
    for name, reference, rust in pairs:
        left, right = final(reference), final(rust)
        if left is None and right is None:
            skipped.append(name)
            continue
        seen += 1
        if left is None or right is None:
            delta = {"<stats>": [left is not None, right is not None]}
        else:
            delta = {}
            for key in sorted(left.keys() | right.keys()):
                if key not in left or key not in right or type(left[key]) is not type(right[key]) or left[key] != right[key]:
                    delta[key] = [values[key] if key in values else {"missing": True}
                                  for values in (left, right)]
        if delta:
            changes[name] = delta
            counts.update(delta.keys())
    return {"compared": seen, "neither": skipped, "fields": dict(counts.most_common()), "changes": changes}


def required(report, trees):
    return {name: count for name, count in report["fields"].items() if trees and (
        name == "<stats>" or any(name == tree or name.startswith((tree + ".", tree + "[")) for tree in trees))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path, help="reference survey or replay_corpus.py directory")
    parser.add_argument("rust", type=Path, nargs="?", help="Rust survey, omit for paired captures")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--require", action="append", default=[], metavar="TREE",
                        help="fail on differences under this stats tree, e.g. decoder (repeatable)")
    args = parser.parse_args()
    pairs = surveys(args.reference, args.rust) if args.rust else corpus(args.reference)
    report = compare(pairs)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Compared {report['compared']} final stats pairs, {len(report['neither'])} without stats, "
          f"{len(report['changes'])} differing pairs, {len(report['fields'])} differing fields")
    if args.require and not report["compared"]:
        raise SystemExit("No stats pairs available")
    if failures := required(report, args.require):
        raise SystemExit(f"Required counters differ: {failures}")


if __name__ == "__main__":
    main()
