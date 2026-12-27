"""Compare per-file failure, EOF and packet accounting on short offline reads."""
from itertools import product
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from check_transport_modes import SV


def inputs(root, parts, records):
    folder = root / "input"
    folder.mkdir()
    for index, part in enumerate(parts):
        capture = folder / f"{index}.pcap"
        capture.write_bytes(records[part])
        os.utime(capture, (1600000000 + index,) * 2)
    return folder if len(parts) > 1 else capture


def replay(binary, mode, bpf, capture, rules, out):
    out.mkdir()
    args = [binary, "-c", "engine/suricata.yaml", "-l", out, "-S", rules, "--runmode", mode,
            "-k", "none", "--set", "threading.detect-thread-ratio=0.1", "-r", capture]
    if bpf:
        args.append("icmp")
    with (out / "log").open("wb") as log:
        subprocess.run(args, stdout=log, stderr=subprocess.STDOUT, timeout=30, check=True)
    # Reader names, clock and source locations are build/run specific.
    diagnostics = []
    for line in (out / "suricata.log").read_text().splitlines():
        if match := re.search(r"(\w+: pcap: .*)", line):
            diagnostics.append(match[1].split(" [", 1)[0])
    alerts = [(r["pcap_cnt"], r["alert"]["signature_id"]) for r in
              map(json.loads, (out / "eve.json").read_bytes().splitlines()) if r["event_type"] == "alert"]
    return diagnostics, alerts


def main(reference, native):
    root = Path(tempfile.mkdtemp(dir="target", prefix="dispatch.")).resolve()
    print(root, flush=True)
    rules = root / "test.rules"
    rules.write_text("alert icmp any any -> any any (itype:8; sid:123;)\n")
    source = (SV / "detect-icmp-id-01/input.pcap").read_bytes()
    # Use an intact record, a partial first record, or a short second
    # header/body. The original capture and packet bytes are unchanged.
    records = {"ok": source, "empty": source[:24], "first": source[:-8],
               "header": source + source[24:32], "body": source + source[24:-6]}
    sequences = [("body", "ok"), ("header", "ok", "header"), ("ok", "body"),
                 ("first", "ok"), ("ok", "empty", "ok"), ("body",)]
    for index, (mode, bpf, parts) in enumerate(product(("single", "autofp"), (False, True), sequences)):
        case = root / str(index)
        case.mkdir()
        capture = inputs(case, parts, records)
        expected, actual = [replay(binary, mode, bpf, capture, rules, case / str(i))
                            for i, binary in enumerate((reference, native))]
        count = sum(part not in ("empty", "first") for part in parts)
        assert expected[1] == [(n + 1, 123) for n in range(count)], (case, expected)
        assert any(f"read {parts.count('ok')} file" in line for line in expected[0]), (case, expected)
        assert actual == expected, (case, mode, bpf, parts, expected, actual)
    print(f"Matched {index + 1} short-read and directory dispatch cases")


if __name__ == "__main__":
    main(*sys.argv[1:])
