"""Find differences outside SV assertions in two completed offline surveys.

This report covers the main eve.json. Strict field and ordering comparisons
for individual protocols are in compare.py. Do not treat a clean summary
as proof of equality for arbitrary event fields or local log destinations.
"""
import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path

from survey import batches_for


def read_rows(path):
    with path.open() as stream:
        return {row["test"]: row for row in csv.DictReader(stream, delimiter="\t")}


def outputs(root):
    rows = read_rows(root / "results.tsv")
    index = root / "batches.tsv"
    if index.is_file():
        locations = {case: int(row["batch"]) for case, row in read_rows(index).items()}
    else:
        # Surveys before batches.tsv used the same first-fit grouping.
        batches = batches_for(case for case, row in rows.items()
                              if row["status"] != "deferred" and not row["reason"].startswith("requires feature "))
        locations = {case: n for n, batch in enumerate(batches) for case in batch.values()}
    paths = {}
    for case, row in rows.items():
        if row["status"] != "passed":
            continue
        folder = root / str(locations[case]) / Path(case).name / "output"
        if not folder.is_dir():
            raise ValueError(f"{case} has no output directory at {folder}")
        paths[case] = folder / "eve.json"
    return rows, paths


def app_layer(event):
    """Flatten every registered application counter, retaining explicit zeros."""
    def entries(value, path):
        if isinstance(value, dict):
            for key, child in value.items():
                yield from entries(child, (*path, key))
        else:
            if type(value) is not int:
                raise ValueError(f"invalid counter {'.'.join(path)}: {value!r}")
            yield ".".join(path), value
    return dict(entries(event.get("stats", {}).get("app_layer", {}), ()))


def application_differences(left, right):
    return [[key, left.get(key), right.get(key)] for key in sorted(left.keys() | right.keys())
            if left.get(key) != right.get(key)]


def events(path):
    if not path.is_file():
        return
    with path.open("rb") as stream:
        for number, raw in enumerate(stream, 1):
            if not raw.strip():
                continue
            try:
                event = json.loads(raw.removeprefix(b"@cee:").lstrip())
            except ValueError as err:
                raise ValueError(f"{path}:{number}: {err}") from err
            yield event


def read_log(path):
    """Count events and take the final cumulative application statistics."""
    counts = Counter()
    app = {}
    for event in events(path):
        kind = event["event_type"]
        if kind == "stats":
            app = app_layer(event)
            continue
        counts[("events", kind)] += 1
        if kind == "alert":
            alert = event["alert"]
            key = (alert.get("gid", 1), alert["signature_id"], alert["action"])
            counts[("signature", *key)] += 1
            counts[("delivery", *key, event.get("pcap_cnt"), event.get("direction"), event.get("tx_id"))] += 1
        if kind in ("alert", "fileinfo"):
            files = event.get("files", []) if kind == "alert" else [event["fileinfo"]]
            for info in files:
                keys = tuple(sorted(info))
                counts[(kind + "_metadata", keys, info.get("size"), info.get("state"),
                        info.get("stored"), tuple(info.get("sid", [])))] += 1
        if kind == "flow":
            counts[("protocol", event.get("app_proto"), event.get("app_proto_ts"), event.get("app_proto_tc"))] += 1
            flow = event["flow"]
            counts[("traffic", flow.get("pkts_toserver"), flow.get("pkts_toclient"),
                    flow.get("bytes_toserver"), flow.get("bytes_toclient"))] += 1
        if kind == "anomaly":
            counts[("anomaly", event["anomaly"].get("event"))] += 1
    return counts, app


def count(path):
    return read_log(path)[0]


def paired_outputs(reference, rust):
    rows, left = outputs(reference)
    other, right = outputs(rust)
    ref_meta, rust_meta = [(root / "versions.txt").read_text().splitlines() for root in (reference, rust)]
    if ref_meta[3] != rust_meta[3] or rows.keys() != other.keys():
        raise ValueError("survey test inventories or SV revisions differ")
    # Older survey pairs predate the YAML fingerprint. A missing
    # fingerprint on just one side cannot establish a matched pair.
    def defaults(meta):
        return [line for line in meta if line.startswith("Default YAML SHA256 ")]
    if defaults(ref_meta) != defaults(rust_meta):
        raise ValueError("survey default YAML fingerprints differ, rerun with the same --config")
    return rows, left, other, right, ref_meta[3]


def audit(reference, rust):
    rows, left, other, right, sv = paired_outputs(reference, rust)
    report = defaultdict(dict)
    shared = left.keys() & right.keys()
    registered = 0
    for case in sorted(rows):
        if case not in shared:
            report["excluded"][case] = [rows[case]["status"], other[case]["status"]]
            continue
        a, ref_app = read_log(left[case])
        b, rust_app = read_log(right[case])
        if ref_app or rust_app:
            registered += 1
            changes = application_differences(ref_app, rust_app)
            if changes:
                report["app_layer"][case] = changes
        if left[case].exists() != right[case].exists():
            report["log_presence"][case] = [left[case].exists(), right[case].exists()]
        for key in (a - b) + (b - a):
            report[key[0]].setdefault(case, []).append([key[1:], a[key], b[key]])
    return {"reference": str(reference), "rust": str(rust), "sv": sv,
            "shared": len(shared), "total": len(rows), "app_layer_cases": registered,
            "differences": report}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("rust", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.reference, args.rust)
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(f"Compared {result['shared']} shared passes out of {result['total']} tests")
    print(f"Compared application counters in {result['app_layer_cases']} logs")
    for group, cases in sorted(result["differences"].items()):
        print(f"{group}: {len(cases)}")
    print(args.out)


if __name__ == "__main__":
    main()
