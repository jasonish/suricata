"""Compare threaded flow records from replay_corpus.py, retaining delivery roles.

Key each flow by its oriented wire tuple, VLAN and start timestamp. Compare
the partitions represented by public IDs and the order of duplicate keys.
Log final timestamps, manager timeout reasons and worker assignment as
separate differences. Never use the file order across two different threads
as capture order.
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from audit_counters import flatten


def identity(event):
    return (event["proto"], event["src_ip"], event.get("src_port"), event["dest_ip"],
            event.get("dest_port"), tuple(event.get("vlan", [])), event["flow"]["start"])


def records(directory, exact_ids=False):
    counts = Counter()
    labels = defaultdict(list)
    children = defaultdict(list)
    table = {}
    for index, owner in ((2, "worker"), (3, "recycler")):
        with (directory / f"eve.{index}.json").open("rb") as stream:
            for line in stream:
                event = json.loads(line)
                assert event["event_type"] == "flow"
                key = identity(event)
                counts[key] += 1
                key = (*key, counts[key])
                labels[event["flow_id"]].append(key)
                if "parent_id" in event:
                    children[event["parent_id"]].append(key)
                if not exact_ids:
                    del event["flow_id"]
                    event.pop("parent_id", None)
                event["owner"] = owner
                table[key] = event
    for parent, keys in children.items():
        # A public ID may denote several flows. Preserve that set as
        # well as shared external parents absent from the flow logs.
        members = labels.get(parent)
        field = "parent" if members else "external_parent_children"
        value = sorted(members or keys, key=repr)
        for key in keys:
            table[key][field] = value
    return table, Counter(frozenset(group) for group in labels.values() if len(group) > 1)


def compare(left, right, *, exact_ids=False):
    a, ids = records(left, exact_ids)
    b, other_ids = records(right, exact_ids)
    fields = Counter()
    examples = {}

    def change(name, key, x, y):
        fields[name] += 1
        examples.setdefault(name, [key, x, y])

    for key, x in a.items():
        y = b.pop(key, None)
        if y is None:
            change("<reference-only>", key, x, None)
            continue
        before, after = dict(flatten(x)), dict(flatten(y))
        for field in sorted(before.keys() | after.keys()):
            if field not in before or field not in after or type(before[field]) is not type(after[field]) or before[field] != after[field]:
                change(field, key, before.get(field), after.get(field))
    for key, y in b.items():
        change("<rust-only>", key, None, y)
    if ids != other_ids:
        change("<shared-ids>", None, sum(ids.values()), sum(other_ids.values()))
    return len(a), len(a) - fields["<reference-only>"] + len(b), fields, examples


def audit(root):
    profile = root / "profile.json"
    settings = json.loads(profile.read_text()) if profile.exists() else {}
    if settings.get("applications"):
        raise ValueError("single-file application profile requires audit_records.py")
    changes, failed = {}, {}
    counts, values = Counter(), Counter()
    total = [0, 0]
    entries = json.loads((root / "inputs.json").read_text())
    for i, entry in enumerate(entries):
        case = entry["input"]
        path = root / str(i)
        status = json.loads((path / "status.json").read_text())
        if any(status.values()):
            failed[case] = status
            continue
        left, right, fields, examples = compare(path / "reference", path / "rust",
                                               exact_ids=settings.get("no_random", False))
        total[0] += left
        total[1] += right
        if fields:
            changes[case] = {"index": i, "fields": fields, "examples": examples}
            counts.update(fields.keys())
            values.update(fields)
    return {"inputs": len(entries), "exits": failed, "records": total,
            "cases": dict(counts.most_common()), "fields": dict(values.most_common()), "changes": changes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    report = audit(args.corpus)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"{report['inputs']} inputs, {len(report['exits'])} nonzero exits, "
          f"{report['records']} flow records, {len(report['changes'])} differing captures")


if __name__ == "__main__":
    main()
