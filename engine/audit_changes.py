"""Compare two stock SV runs to one pinned reference without cancelling differences."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from audit_events import paired_outputs
from audit_repeats import identity, outcome
from audit_variation import recorded_banner


def transition(reference, previous, current):
    if current == reference:
        return "matched" if previous == reference else "gained"
    if previous == reference:
        return "lost"
    return "different" if previous == current else "changed"


def details(three):
    # Keep equality of the whole result separate from each component.
    # A new alert difference can otherwise hide behind a flow reason
    # that was already different in the earlier run.
    records, counters = zip(*three)
    result = {"joint": transition(*three), "records": transition(*records),
              "app_layer": transition(*counters)}
    kinds = [summary[0] for present, summary in records]
    for label, items in (("types", kinds), ("counters", counters)):
        changes = {}
        for key in sorted(set().union(*items)):
            state = transition(*(item.get(key) for item in items))
            if state in ("gained", "lost", "changed"):
                changes[key] = state
        if changes:
            result[label] = changes
    return result


def audit(reference, previous, current):
    roots = reference, previous, current
    if len({root.resolve() for root in roots}) != 3:
        raise ValueError("use three distinct survey directories")
    versions = [identity(root) for root in roots]
    if len({version[0] for version in versions}) != 1:
        raise ValueError("survey platforms differ")
    # Unverified banners stay literal in the raw record comparison.
    # Counting those as progress would reward changing only a build stamp.
    builds = {}
    for role, root, version in zip(("reference", "previous", "current"), roots, versions):
        if not recorded_banner(root):
            raise ValueError(f"{role} survey {root}: cannot associate {version[3]!r} "
                             f"with checkout {version[1]}. Rerun from the matching revision.")
        builds[role] = {"revision": version[1],
                        "sha256": next(line.removeprefix("Engine SHA256 ") for line in version
                                       if line.startswith("Engine SHA256 "))}
    rows, base, old_rows, old, sv = paired_outputs(reference, previous)
    _, _, new_rows, new, _ = paired_outputs(reference, current)
    totals = defaultdict(Counter)
    cases, excluded = {}, {}
    for case in sorted(rows):
        statuses = [table[case]["status"] for table in (rows, old_rows, new_rows)]
        if statuses != ["passed"] * 3:
            excluded[case] = statuses
            totals["excluded"][f"{statuses[1]} -> {statuses[2]}"] += 1
            continue
        three = [outcome(paths[case], root, ())[:2]
                 for root, paths in zip(roots, (base, old, new))]
        result = details(three)
        for key in ("joint", "records", "app_layer"):
            totals[key][result[key]] += 1
        if result["joint"] != "matched":
            cases[case] = result
    return {"reference": str(reference), "previous": str(previous), "current": str(current),
            "sv": sv, "builds": builds, "total": len(rows), "shared": len(rows) - len(excluded),
            "summary": totals, "cases": cases, "excluded": excluded}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("reference", "previous", "current"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    result = audit(args.reference, args.previous, args.current)
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(f"Compared {result['shared']} shared passes out of {result['total']} tests")
    for key, totals in result["summary"].items():
        print(key, dict(totals))


if __name__ == "__main__":
    main()
