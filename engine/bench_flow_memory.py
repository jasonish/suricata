"""Measure Linux peak RSS separately from the logical flow and stream pools."""
import argparse
import json
from pathlib import Path
import statistics
import struct
import subprocess
import tempfile
import time

from check_protocol import write_stream
from check_workers import fixture


def workload(path, protocol, count):
    if protocol == "udp":
        fixture(path, hosts=count)
        return 8 * count
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    if protocol == "http":
        frames.extend([(0, 24, b"GET /index HTTP/1.1\r\nHost: demo.example\r\n\r\n"),
                       (1, 24, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")])
    if protocol != "established":
        frames.extend([(0, 17, b""), (1, 17, b""), (0, 16, b"")])
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i in range(count):
            write_stream(out, i, 80 if protocol == "http" else 9001, frames)
    return count * len(frames)


def sample(binary, root, out):
    out.mkdir()
    args = ["/usr/bin/time", "-o", out / "rss", "-f", "%M", binary, "-c", root / "config.yaml",
            "--disable-detection", "-k", "none", "--runmode=single", "--no-random",
            "-r", root / "input.pcap", "-l", out]
    start = time.perf_counter()
    # Wait for EOF to avoid the polling delay of a timed waitpid.
    run = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    elapsed = time.perf_counter() - start
    if run.returncode:
        raise RuntimeError((binary, run.returncode, run.stdout[-1000:]))
    with (out / "eve.json").open() as stream:
        stats = [event["stats"] for event in map(json.loads, stream) if event["event_type"] == "stats"][-1]
    return {"seconds": elapsed, "peak_kib": int((out / "rss").read_text()),
            "packets": stats["decoder"]["pkts"], "flows": stats["flow"]["total"],
            "flow_bytes": stats["flow"]["memuse"], "stream_bytes": stats["tcp"]["memuse"],
            "flow_denied": stats["flow"]["memcap"], "session_denied": stats["tcp"]["ssn_memcap_drop"]}


def compare(args, root):
    (root / "config.yaml").write_text("""%YAML 1.1
---
stats: {enabled: yes}
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [stats]
""")
    results = {}
    for protocol in ("established", "closed", "udp", "http"):
        count = args.http if protocol == "http" else args.flows
        packets = workload(root / "input.pcap", protocol, count)
        results[protocol] = rows = {"reference": [], "rust": []}
        for i in range(args.runs):
            order = list(rows)
            if i % 2:
                order.reverse()
            for side in order:
                row = sample(getattr(args, side), root, root / f"{protocol}-{i}-{side}")
                assert (row["packets"], row["flows"]) == (packets, count), (side, protocol, row)
                assert not row["flow_denied"] and not row["session_denied"], (side, protocol, row)
                rows[side].append(row)
        for side, samples in rows.items():
            peak = statistics.median(s["peak_kib"] for s in samples)
            seconds = statistics.median(s["seconds"] for s in samples)
            print(f"{protocol} {count} {side}: median {peak} KiB, {seconds:.4f} s", flush=True)
    if args.output:
        args.output.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("rust", type=Path)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--flows", type=int, default=40000)
    parser.add_argument("--http", type=int, default=10000)
    parser.add_argument("--output", type=Path)
    options = parser.parse_args()
    if options.runs < 1 or not all(1 <= n <= 55535 for n in (options.flows, options.http)):
        parser.error("use a positive run count and 1 to 55,535 flows per workload")
    with tempfile.TemporaryDirectory(prefix="flow-rss-") as tmp:
        compare(options, Path(tmp))
