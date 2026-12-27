"""Retain the strict record audit and recheck flagged cases for run variation.

This second comparison is a diagnostic. It never changes a strict result.
Re-run against a second reference and with --single surveys to distinguish
scheduling from repeatable changes. An overlap by case alone proves neither.
"""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re

from audit_events import paired_outputs
from audit_records import compare


def recorded_banner(root):
    # Only identify a build when --build-info names the recorded checkout.
    # A staged binary from a different revision stays visible in the audit.
    path = root / "versions.txt"
    if not path.is_file():
        return None
    lines = path.read_text().splitlines()
    if len(lines) < 5 or not re.fullmatch("[0-9a-f]{40}", lines[2]):
        return None
    match = re.fullmatch(r"(This is Suricata version \S+) \(([0-9a-f]{10}) (\d{4}-\d\d-\d\d)\)", lines[4])
    if not match or not lines[2].startswith(match[2]):
        return None
    try:
        datetime.strptime(match[3], "%Y-%m-%d")
    except ValueError:
        return None
    return lines[4], match[1]


def project(event, root, banner=None):
    """Apply only documented transformations, in place on fresh decoded records."""
    # Absolute paths to copied inputs differ per survey. Preserve traversal,
    # the subdirectory and the filename exactly, including repeated slashes.
    name = event.get("pcap_filename")
    prefix = str(root.absolute() / "tests") + "/"
    if isinstance(name, str) and name.startswith(prefix):
        event["pcap_filename"] = {"survey_input": name[len(prefix):]}

    # rust/src/ike/fields.rs stores payload types in a HashSet. Keep the
    # multiplicity and contents, including unexpected duplicate entries.
    ike = event.get("ike")
    if isinstance(ike, dict):
        payload = ike.get("payload")
        if isinstance(payload, list) and all(isinstance(v, str) for v in payload):
            payload.sort()

    kind = event["event_type"]
    # Keep diagnostics and relative paths byte for byte. Match only the
    # survey's own input, run or output root at a known filename field.
    engine = event.get("engine")
    if kind == "engine" and isinstance(engine, dict) and isinstance(engine.get("message"), str):
        module, message = engine.get("module"), engine["message"]
        if module == "suricata" and re.fullmatch(r"time elapsed \d+\.\d{3}s", message):
            engine["message"] = {"time_elapsed": "seconds_ms"}
        elif module == "suricata" and banner and message.startswith(banner[0]):
            suffix = message[len(banner[0]):]
            if suffix in (" running in USER mode", " running in SYSTEM mode"):
                engine["message"] = {"recorded_build": banner[1], "mode": suffix}
        elif module in ("classification-config", "reference-config"):
            start = 'could not open: "' if module == "classification-config" else 'Error opening file: "'
            directory = start + str(root.absolute() / "run") + "/"
            if message.startswith(directory):
                engine["message"] = {"diagnostic": start, "survey_run": message[len(directory):]}
        elif module in ("pcap", "detect", "log-pcap"):
            start, separator, tail = message.rpartition(str(root.absolute()) + "/")
            if separator and tail.startswith("tests/"):
                capture = module == "pcap" and start in {
                    'Found "', "Failed to init pcap file ", "Argument ", "Starting directory run for ",
                    "Processing pcaps directory ", "Starting file run for ", "pcap file ",
                }
                rules = module == "detect" and (start == "Loading rule file: " or (
                    start.startswith('error parsing signature "') and start.endswith('" from file ')))
                if capture or rules:
                    engine["message"] = {"diagnostic": start, "survey_path": tail}
            elif separator and module == "log-pcap" and start in {
                    "Using log dir ", "Initializing PCAP ring buffer for ", "pcap-log profiling output goes to "
            } and re.fullmatch(r"[0-9]+/.+/output(?:/.*)?", tail):
                engine["message"] = {"diagnostic": start, "survey_path": tail}

    # Only remove the clock component of synthetic or wall-clock logs.
    # Keep timezone, clock precision, flow start/end, packet indices,
    # reason, packet source and all timestamps on ordinary wire records.
    clock = event.get("timestamp")
    synthetic = kind in ("flow", "netflow", "engine") or event.get("pkt_src") == "stream (flow timeout)"
    if synthetic and isinstance(clock, str) and re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}[+-]\d{4}", clock):
        try:
            datetime.fromisoformat(clock)
        except ValueError:
            return
        event["timestamp"] = {"clock_zone": clock[-5:]}


def audit(reference, rust):
    rows, left, _, right, sv = paired_outputs(reference, rust)
    shared = left.keys() & right.keys()
    totals = [0, 0]
    strict, residual = {}, {}
    banners = {r: recorded_banner(r) for r in (reference, rust)}
    for case in sorted(shared):
        a, b = left[case], right[case]
        raw, n, m = compare(a, b)
        totals[0] += n
        totals[1] += m
        if not raw:
            continue
        strict[case] = raw
        roots = {a: reference, b: rust}
        diff, _, _ = compare(a, b, transform=lambda path, event:
                             project(event, roots[path], banners[roots[path]]))
        if diff:
            residual[case] = diff
    return {"reference": str(reference), "rust": str(rust), "sv": sv, "shared": len(shared),
            "total": len(rows), "records": totals, "differences": strict, "residual": residual}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("rust", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.reference, args.rust)
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(f"Compared {result['records']} records from {result['shared']} shared passes")
    print(f"{len(result['differences'])} strict flags, {len(result['residual'])} after projection")
    print(args.out)


if __name__ == "__main__":
    main()
