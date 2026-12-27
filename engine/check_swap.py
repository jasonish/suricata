"""Swap binaries in a private staged service and time the same offline command."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shlex
import shutil
from statistics import median
import struct
import subprocess
import tempfile
from threading import Event
import time

from check_workers import fixture
from package import ROOT, stage


def workload(root, batches, patterns=1, flows=200):
    if flows % 200 or not 200 <= flows <= 11000:
        raise ValueError("flows must be a multiple of 200 between 200 and 11000")
    sample = root / "sample.pcap"
    # Each fixture block uses fresh client ports. Interleave the blocks
    # within a round so even large populations stay active concurrently.
    blocks = flows // 200
    fixture(sample, batches=blocks)
    data = sample.read_bytes()
    record = 16 + 29
    block = 200 * record
    assert len(data) == 24 + 8 * blocks * block
    with (root / "input.pcap").open("wb") as output:
        output.write(data[:24])
        for second in range(8 * batches):
            for i in range(blocks):
                start = 24 + (8 * i + second % 8) * block
                buf = bytearray(data[start:start + block])
                for j in range(200):
                    struct.pack_into(">II", buf, j * record, 100 + second, i * 200 + j + 1)
                output.write(buf)
    # Keep the capture and expected alert sequence constant while
    # varying the number of competing packet payload signatures.
    with (root / "rules").open("w") as rules:
        rules.write('alert udp any any -> any 9000 (content:"|00|"; sid:1;)\n')
        for sid in range(2, patterns + 1):
            case = "nocase; " if sid % 2 else ""
            rules.write(f'alert udp any any -> any 9000 (content:"test-{sid:08x}"; {case}sid:{sid};)\n')
    return flows * 8 * batches


def first_alert(path, done):
    # This workload's first EVE record is the first alert. Measure when
    # a downstream reader can see a complete line, including log buffering.
    while True:
        finished = done.is_set()
        try:
            with path.open("rb") as source:
                line = source.readline()
            if line.endswith(b"\n"):
                visible = time.perf_counter()
                row = json.loads(line)
                if row["event_type"] != "alert" or row["pcap_cnt"] != 1:
                    raise RuntimeError("expected the first packet's alert before other records")
                return visible
        except FileNotFoundError:
            pass
        if finished:
            raise RuntimeError(f"no complete alert in {path}")
        done.wait(0.0005)


def measure(root, label, args, expected, expected_flows=200, inspect=None):
    result = root / label
    result.mkdir()
    # A pipe lets communicate wait for EOF instead of polling waitpid with
    # exponential backoff, which would distort short configuration checks.
    logs = root / "logs"
    eve = logs / "eve.json"
    with ThreadPoolExecutor(max_workers=1) as reader:
        done = Event()
        if expected:
            if eve.exists() and eve.stat().st_size:
                raise RuntimeError(f"stale EVE records before {label}")
            alert = reader.submit(first_alert, eve, done)
        start = time.perf_counter()
        try:
            run = subprocess.run(["/usr/bin/time", "-o", result / "rss", "-f", "%M", *args],
                                 cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
            elapsed = time.perf_counter() - start
        finally:
            done.set()
    (result / "console").write_bytes(run.stdout)
    run.check_returncode()
    metrics = {"seconds": elapsed, "peak_kib": int((result / "rss").read_text())}
    if not expected:
        return metrics, None
    assert not (root / "installed/var/run/suricata.pid").exists()
    metrics["first_alert_seconds"] = alert.result() - start
    logs.rename(result / "logs")
    logs.mkdir()
    if inspect is not None:
        return inspect(result, metrics, expected, expected_flows)
    ids = {}
    alerts = []
    flows = {}
    counts = None
    with (result / "logs/eve.json").open() as events:
        for line in events:
            row = json.loads(line)
            kind = row["event_type"]
            if kind == "alert":
                # Preserve every field and the alert sequence. Link each
                # generated flow ID to its first appearance in the log.
                row["flow_id"] = ids.setdefault(row["flow_id"], len(ids))
                alerts.append(json.dumps(row, sort_keys=True))
            elif kind == "flow":
                flow = ids[row.pop("flow_id")]
                if flow in flows:
                    raise RuntimeError(f"{label}: duplicate final flow record {flow}")
                flows[flow] = row
            elif kind == "stats":
                stats = row["stats"]
                counts = stats["decoder"]["pkts"], stats["decoder"]["bytes"], stats["detect"]["alert"]
            else:
                raise RuntimeError(f"{label}: unexpected {kind} event")
    if (counts != (expected, expected * 29, expected // 8) or len(alerts) != expected // 8 or
            len(ids) != expected_flows or len(flows) != len(ids)):
        raise RuntimeError(f"{label}: counters {counts}, {len(alerts)} alerts, {len(ids)} IDs, {len(flows)} flows")
    metrics.update(packets=counts[0], alerts=len(alerts), flows=len(flows),
                   lost_packets=expected - counts[0], pps=round(counts[0] / elapsed))
    return metrics, (alerts, flows)


def check(reference, build, batches, runs, patterns=None, flows=200, applications=False, inline=False):
    import swap_applications
    if patterns is None:
        patterns = 3 if applications else 1
    generate = swap_applications.workload if applications else workload
    inspect = swap_applications.inspect if applications else None
    root = Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="swap."))
    print(root, flush=True)
    prefix = root / "installed"
    stage(build, root / "image", prefix).rename(prefix)
    unit = (prefix / "share/suricata/suricata.service").read_text()
    line = next(s.removeprefix("ExecStart=") for s in unit.splitlines() if s.startswith("ExecStart="))
    command = shlex.split(line)
    assert command.pop() == "$OPTIONS"
    binary = Path(command[0])
    assert binary == prefix / "bin/suricata"
    assert Path(command[2]) == prefix / "etc/suricata/suricata.yaml"
    binary.rename(root / "rust")
    (root / "logs").mkdir()
    packets = generate(root, batches, patterns, flows)
    args = [*command, "--runmode", "single", "-r", str(root / "input.pcap"), "-k", "none",
            "-l", str(root / "logs"), "-S", str(root / "rules"), "--set", "unix-command.enabled=no"]
    if applications:
        args.append("--no-random")
    if inline:
        args.append("--simulate-ips")
    (root / "command").write_text(shlex.join(args) + "\n")
    with (root / "build-info").open("w") as report:
        for cmd in [["uname", "-smr"], ["rustc", "-V"], ["git", "rev-parse", "HEAD"],
                    ["git", "-C", ROOT / "../../verify/master", "rev-parse", "HEAD"],
                    ["git", "-C", reference.parent, "rev-parse", "HEAD"],
                    [reference, "--build-info"], [root / "rust", "--build-info"]]:
            subprocess.run(cmd, stdout=report, check=True)
    results = {"reference": [], "rust": []}
    baseline = None
    for index in range(runs + 1):
        for name in (list(results) if index % 2 == 0 else reversed(results)):
            temp = root / "next"
            shutil.copy(reference if name == "reference" else root / "rust", temp)
            os.replace(temp, binary)
            label = f"{name}-{index}"
            test = [*command[:3], "-T", "-S", str(root / "rules"), "-l", str(root / "logs")]
            if inline:
                test.append("--simulate-ips")
            setup, _ = measure(root, label + "-test", test, 0)
            run, events = measure(root, label, args, packets, flows, inspect)
            if baseline is None:
                baseline = events
            if events != baseline:
                raise RuntimeError(f"{label}: alert sequence, flow content or association differs")
            run["config_test_seconds"] = setup["seconds"]
            if index:
                results[name].append(run)
            print(label, run, flush=True)
    (root / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    for name, rows in results.items():
        print(name, "median", {k: median(row[k] for row in rows) for k in rows[0]})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--applications", action="store_true", help="interleave DNS and HTTP flows")
    parser.add_argument("--simulate-ips", action="store_true")
    parser.add_argument("--batches", type=int, help="rounds per flow (default 100 for UDP, 8 for applications)")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--patterns", type=int, help="total rules including matches (minimum 1 or 3)")
    parser.add_argument("--flows", type=int, default=200,
                        help="concurrent flows, a multiple of 200 for UDP or 2 for applications")
    opts = parser.parse_args()
    minimum = 3 if opts.applications else 1
    if opts.patterns is None:
        opts.patterns = minimum
    if opts.batches is None:
        opts.batches = 8 if opts.applications else 100
    group = 2 if opts.applications else 200
    if opts.flows % group or not group <= opts.flows <= 11000:
        parser.error(f"flows must be a multiple of {group} between {group} and 11000")
    if opts.applications and opts.batches > 1000:
        parser.error("application replay accepts at most 1000 rounds")
    if min(opts.runs, opts.batches) < 1 or opts.patterns < minimum:
        parser.error(f"runs and batches must be positive, with at least {minimum} patterns")
    check(opts.reference.resolve(), opts.build.resolve(), opts.batches, opts.runs, opts.patterns,
          opts.flows, opts.applications, opts.simulate_ips)
