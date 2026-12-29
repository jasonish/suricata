"""Check which projected Rust outcomes recur in independent reference runs.

Use the residual cases from audit_variation.py. This diagnostic keeps the
original flags intact. A matching field distribution alone cannot establish
that records, their order, or their ownership agree.
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from audit_events import outputs, paired_outputs, read_log
from audit_records import fields, summarize
from audit_variation import project, recorded_banner


def identity(root):
    # The compiler on PATH at survey time can change even when the actual
    # binary is identical. Check the recorded build, platform and hashes.
    lines = (root / "versions.txt").read_text().splitlines()
    for key in ("Engine SHA256 ", "Default YAML SHA256 "):
        if sum(line.startswith(key) for line in lines) != 1:
            raise ValueError(f"{root} lacks a unique {key.strip()} fingerprint")
    if len(lines) < 5:
        raise ValueError(f"{root} lacks a survey version header")
    if any((root / f"{mode}.txt").exists() for mode in ("single", "no-random")):
        raise ValueError(f"{root} overrides replay options")
    return lines[:1] + lines[2:]


def outcome(path, root, names):
    banner = recorded_banner(root)

    values = defaultdict(Counter)
    kinds = {name.split(".", 1)[0] for name in names}

    def transform(_, event):
        project(event, root, banner)
        kind = event["event_type"]
        if kind in kinds:
            for name, index, value in fields(event, kind):
                if name in names:
                    values[name][index, value] += 1

    summary = summarize(path, transform)
    _, app = read_log(path)
    return (path.is_file(), summary), app, values


def classify(candidate, samples, names):
    summary, app, fields_rust = candidate
    checked = []
    matching_records = []
    matching_app = []
    matched = []
    unseen = set(names)
    for index, (other, other_app, fields_ref) in samples:
        checked.append(index)
        if other_app == app:
            matching_app.append(index)
        if other == summary:
            matching_records.append(index)
            if other_app == app:
                matched.append(index)
        unseen = {name for name in unseen if fields_ref[name] != fields_rust[name]}
    return {"checked": checked, "matched": matched, "matching_records": matching_records,
            "matching_app": matching_app, "unseen_fields": sorted(unseen)}


def audit(report, references):
    reference = Path(report["reference"])
    rust = Path(report["rust"])
    _, original, _, candidate, sv = paired_outputs(reference, rust)
    if sv != report["sv"]:
        raise ValueError("unexpected SV revision")
    identity(rust)
    baseline = identity(reference)
    known = {reference.resolve(), rust.resolve()}
    repeats = []
    for root in references:
        if root.resolve() in known or identity(root) != baseline:
            raise ValueError(f"{root} is a duplicate or uses different reference inputs")
        known.add(root.resolve())
        repeats.append(outputs(root)[1])
    cases = {}
    for case, delta in report["residual"].items():
        if case not in original or case not in candidate:
            raise ValueError(f"missing original passing case {case}")
        names = set(delta.get("fields", []))
        result = outcome(candidate[case], rust, names)
        samples = ((i, outcome(paths[case], references[i], names))
                   for i, paths in enumerate(repeats) if case in paths)
        cases[case] = classify(result, samples, names)
    return {"reference": str(reference), "rust": str(rust), "sv": sv,
            "repeats": list(map(str, references)), "cases": cases}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="audit_variation.py report")
    parser.add_argument("references", type=Path, nargs="+", help="full or focused reference surveys")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    result = audit(json.loads(args.report.read_text()), args.references)
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    cases = result["cases"]
    print("Projected differences", len(cases))
    print("No passing repeat", sum(not case["checked"] for case in cases.values()))
    print("Projected records and application counters reproduced", sum(bool(case["matched"]) for case in cases.values()))
    print("Cases with unseen field distributions", sum(bool(case["unseen_fields"]) for case in cases.values()))


if __name__ == "__main__":
    main()
