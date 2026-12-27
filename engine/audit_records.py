"""Compare complete non-stats EVE records by flow in paired offline surveys.

Use alongside audit_events.py, which checks the final application counters.
Ignore JSON object order and cross-flow interleaving. Compare flow and parent
ID relationships independently of the generated numbers, including reuse.
Leave timestamps, paths, file IDs, packet indices and log messages intact.
Report cross-flow ordering separately for parent links and reused labels.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path

from audit_events import events, paired_outputs


def fingerprint(value):
    # Keep bounded-size keys even for alerts containing entire payloads.
    text = json.dumps(value, separators=(",", ":"), sort_keys=True)
    return sha256(text.encode()).digest()


def records(path, transform=None):
    for event in events(path):
        if event["event_type"] == "stats":
            continue
        links = {}
        for key in ("flow_id", "parent_id"):
            if key in event:
                value = event[key]
                if type(value) is not int or value < 0:
                    raise ValueError(f"{path}: invalid {key} {value!r}")
                links[key] = value
                event[key] = None
        if transform is not None:
            transform(path, event)
        yield links, event


def summarize(path, transform=None):
    kinds = defaultdict(Counter)
    flows = defaultdict(list)
    engine_threads = defaultdict(list)
    parents = set()
    ends = Counter()
    own, shared, linked = Counter(), Counter(), Counter()
    for links, event in records(path, transform):
        digest = fingerprint(event)
        kinds[event["event_type"]][digest] += 1
        # Keep each emitter's sequence. Two loggers can run concurrently
        # and their messages need not alternate in the same order.
        if event["event_type"] == "engine" and isinstance(event.get("engine"), dict):
            engine_threads[event["engine"].get("thread_name")].append(digest)
        if "flow_id" in links:
            flows[links["flow_id"]].append(b"F" + digest)
            if event["event_type"] == "flow":
                ends[links["flow_id"]] += 1
        if "parent_id" in links:
            parent = links["parent_id"]
            flows[parent].append(b"P" + digest)
            if "flow_id" in links:
                parents.add((links["flow_id"], parent))
    # Label each ID by the multiset of records it owns or is named in.
    # Keep multiplicity even if two IDs have identical label contents.
    labels = {}
    for flow, entries in flows.items():
        # Sibling flows can be drained by different workers. Preserve that
        # ordering as a separate observation from each child's own sequence.
        ordered = sha256(b"".join(entries)).digest()
        if any(value[:1] == b"P" for value in entries):
            linked[ordered] += 1
            ordered = sha256(b"".join(v for v in entries if v[:1] == b"F")).digest()
        # Multiple flow summaries can share a public 51-bit ID. Records
        # with that ID cannot be attributed to one session unambiguously.
        sequence = shared if ends[flow] > 1 else own
        sequence[ordered] += 1
        entries.sort()
        labels[flow] = sha256(b"".join(entries)).digest()
    edges = Counter((labels[child], labels[parent]) for child, parent in parents)
    return kinds, (Counter(labels.values()), edges), (own, shared, linked, engine_threads)


def fields(value, name, index=()):
    """Locate differing fields without writing event contents to the report."""
    if isinstance(value, dict) and value:
        for key, child in value.items():
            yield from fields(child, f"{name}.{key}", index)
    elif isinstance(value, list) and value:
        for pos, child in enumerate(value):
            yield from fields(child, name + "[]", (*index, pos))
    else:
        # Index lists by position. Distinguish true, 1, 1.0, null and absent.
        token = (type(value).__name__, repr(value))
        if isinstance(value, str) and len(value) > 128:
            token = ("str", sha256(value.encode()).digest())
        yield name, index, token


def details(path, changed, transform=None):
    values = defaultdict(Counter)
    for _, event in records(path, transform):
        kind = event["event_type"]
        if kind in changed:
            for name, index, value in fields(event, kind):
                values[name][index, value] += 1
    return values


def compare(left, right, with_fields=True, *, transform=None):
    a, links_a, order_a = summarize(left, transform)
    b, links_b, order_b = summarize(right, transform)
    result = {}
    if left.is_file() != right.is_file():
        result["presence"] = [left.is_file(), right.is_file()]
    changed = {}
    for kind in sorted(a.keys() | b.keys()):
        if a[kind] != b[kind]:
            changed[kind] = [(a[kind] - b[kind]).total(), (b[kind] - a[kind]).total()]
    if changed:
        result["records"] = changed
        if with_fields:
            x, y = details(left, changed, transform), details(right, changed, transform)
            result["fields"] = sorted(k for k in x.keys() | y.keys() if x[k] != y[k])
    # A content change also affects the labels, so only classify an ID
    # or order difference in isolation when the record contents match.
    elif links_a != links_b:
        result["relationships"] = True
    elif order_a[0] != order_b[0]:
        result["within_flow_order"] = True
    elif order_a[1] != order_b[1]:
        result["shared_id_order"] = True
    elif order_a[2] != order_b[2]:
        result["linked_flow_order"] = True
    elif order_a[3] != order_b[3]:
        result["engine_thread_order"] = True
    return result, sum(c.total() for c in a.values()), sum(c.total() for c in b.values())


def audit(reference, rust, with_fields=True):
    rows, left, _, right, sv = paired_outputs(reference, rust)
    shared = left.keys() & right.keys()
    report = {}
    totals = [0, 0]
    for case in sorted(shared):
        diff, a, b = compare(left[case], right[case], with_fields)
        totals[0] += a
        totals[1] += b
        if diff:
            report[case] = diff
    return {"reference": str(reference), "rust": str(rust), "sv": sv, "shared": len(shared),
            "total": len(rows), "records": totals, "differences": report}


def audit_corpus(root, with_fields=True):
    from audit_counters import corpus

    profile = json.loads((root / "profile.json").read_text())
    if not profile.get("applications"):
        raise ValueError("use replay_corpus.py --applications to capture application records")
    report = {}
    totals = [0, 0]
    skipped = []
    shared = 0
    for name, left, right in corpus(root):
        status = json.loads((left.parent.parent / "status.json").read_text())
        if status["reference"] or status["rust"]:
            skipped.append({"input": name, "status": status})
            continue
        if not left.is_file() and not right.is_file():
            raise ValueError(f"{name}: neither replay produced an EVE log")
        diff, a, b = compare(left, right, with_fields)
        totals[0] += a
        totals[1] += b
        shared += 1
        if diff:
            report[name] = diff
    return {"directory": str(root), "profile": profile, "shared": shared,
            "total": shared + len(skipped), "skipped": skipped, "records": totals, "differences": report}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path, help="reference survey or replay_corpus.py --applications directory")
    parser.add_argument("rust", type=Path, nargs="?", help="Rust survey, omit for paired captures")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--no-fields", action="store_true", help="skip the diagnostic pass over changed events")
    args = parser.parse_args()
    result = (audit(args.reference, args.rust, not args.no_fields) if args.rust
              else audit_corpus(args.reference, not args.no_fields))
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(f"Compared {result['records']} non-stats records from {result['shared']} shared passes")
    print(f"{len(result['differences'])} cases with differences")
    for key in ("presence", "records", "relationships", "within_flow_order", "shared_id_order", "linked_flow_order", "engine_thread_order"):
        print(key, sum(key in item for item in result["differences"].values()))
    print(args.out)
    if result.get("skipped"):
        print(f"Skipped {len(result['skipped'])} inputs with nonzero replay status. See the report for both statuses.")
    if result["shared"] == 0:
        raise SystemExit("No successful replay pairs")


if __name__ == "__main__":
    main()
