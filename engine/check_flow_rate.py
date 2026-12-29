"""Check flow rate tracking, directional alerts and final statistics."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_flow_report import SETTINGS
from check_mac_history import capture
from check_inspection_sizes import run as inspect

DIRECTIONS = ("toserver", "toclient", "either", "both")
TIMES = {
    "steady": list(range(12)),
    "burst": [0] * 12,
    "gap": [0, 1, 5, 5, 6, 7, 9, 9, 10, 11, 12, 12],
    "wrap": [0, 1, 2, 4, 5, 6, 7, 12, 13, 15, 16, 17],
    "earlier": [1, 1, 2, 3, 0, 0, 2, 4, 3, 5, 6, 7],
}


def startup(root, programs):
    (root / "empty.rules").touch()
    cases = []
    for key, other in (("bytes", "interval=10"), ("interval", "bytes=1kb")):
        for value in ("0", "-1", "off", "100", "1.5", "1kb", "10ms", "1e2", "99999", "+3",
                      " 2", "3 ", "0x02", "0KiB", "auto", ""):
            args = [f"flow.rate-tracking.{key}={value}"] if value else []
            cases.append(("", [*args, f"flow.rate-tracking.{other}"]))
        buddy = other.replace("=", ": ")
        for value in ("0", "off", '"1.5"', '"3 "', '" 2"', "65535", "65536",
                      "1kb", "0x02", "1e2", "0KiB", "null", '""', ""):
            cases.append((f"flow:\n  rate-tracking:\n    {key}: {value}\n    {buddy}\n", []))
    cases.append(("", ["flow.rate-tracking=yes"]))
    for root_value in ("yes", "no", "{}", "null", '""', "", "[]", "0"):
        cases.append((f"flow:\n  rate-tracking: {root_value}\n", []))
    failed = 0
    for i, (extra, args) in enumerate(cases):
        (root / "test.yaml").write_text(SETTINGS + extra)
        a, b = [inspect(binary, root, f"startup-{i}-{j}", args) for j, binary in enumerate(programs)]
        assert a == b, (extra, args, a, b)
        failed += a[0]
    print(f"Matched {len(cases)} rate settings including {failed} failures")


def traffic(path, times, start=1000):
    # Two independent UDP flows. One alternates direction and the other
    # stays one way. Advance both frames for each sample together.
    capture(path, len(times))
    data = bytearray(path.read_bytes())
    offset = 24
    for second in times:
        for _ in range(2):
            struct.pack_into(">I", data, offset, start + second)
            offset += 16 + struct.unpack_from(">I", data, offset + 8)[0]
    assert offset == len(data)
    path.write_bytes(data)


def report(binary, out, config, rules, source, threshold, seconds):
    out.mkdir()
    args = [binary, "-c", config, "-k", "none", "-S", rules, "-r", source, "-l", out,
            "--runmode", "single", "--no-random", "--init-errors-fatal",
            "--set", f"flow.rate-tracking.interval={seconds}", "--set", f"flow.rate-tracking.bytes={threshold}"]
    proc = subprocess.run(args, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, (args, proc.stderr[-350:])
    events = list(map(json.loads, (out / "eve.json").read_bytes().splitlines()))
    alerts = []
    owners, flows = {}, {}
    for event in events:
        if event["event_type"] == "stats":
            stats = event["stats"]
            continue
        key = max(event["src_port"], event["dest_port"])
        assert owners.setdefault(event["flow_id"], key) == key
        if event["event_type"] == "flow":
            assert key not in flows
            flows[key] = event["flow"]
        else:
            alerts.append((key, event["pcap_cnt"], event["alert"]["signature_id"], event["direction"]))
    assert len(flows) == len(owners) == 2
    regular = Counter((k, p, sid, d) for k, p, sid, d in alerts if sid <= 4)
    filtered = Counter((k, p, sid - 10, d) for k, p, sid, d in alerts if sid > 10)
    assert regular == filtered and 2 * regular.total() == len(alerts)
    counts = {key: value for key, value in stats["flow"].items() if key.startswith("elephant")}
    return alerts, flows, counts


def check(reference, native):
    with tempfile.TemporaryDirectory(dir="target", prefix="flow-rate-") as tmp:
        root = Path(tmp).resolve()
        startup(root, (reference, native))
        rules, config = root / "test.rules", root / "test.yaml"
        rules.write_text("".join(
            f"alert udp any any -> any any (flow.elephant:{direction}; {prefilter}sid:{sid};)\n"
            for i, direction in enumerate(DIRECTIONS)
            for sid, prefilter in ((i + 1, ""), (i + 11, "prefilter; "))))
        config.write_text("""%YAML 1.1
---
unix-command: {enabled: no}
flow-timeouts:
  udp: {new: 60, established: 60}
outputs:
  - eve-log:
      enabled: yes
      types: [alert, flow, stats]
""")
        cases = []
        for start in (0, 1000):
            for pattern, times in TIMES.items():
                name = f"{pattern}-{start}"
                source = root / f"{name}.pcap"
                traffic(source, times, start)
                for interval in (1, 2, 3, 5):
                    for threshold in (0, 43, 44, 86, 87, 129, 130, 172, 215, 259):
                        cases.append((name, source, interval, threshold))

        # Rewind immediately after filling the last bucket. Non-power-
        # of-two intervals distinguish the width of unsigned seconds.
        for interval in (3, 5, 7, 11, 13, 15, 17):
            name = f"rewind-{interval}"
            source = root / f"{name}.pcap"
            traffic(source, list(range(1, interval + 1)) + [0] * 12)
            for packets in range(2, 24):
                cases.append((name, source, interval, 43 * packets))

        def pair(case):
            name, source, interval, threshold = case
            a, b = [report(binary, root / f"{name}-{interval}-{threshold}-{i}", config, rules,
                           source, threshold, interval) for i, binary in enumerate((reference, native))]
            assert a == b, (name, interval, threshold, [x[2] for x in (a, b)])
            return len(a[0])

        with ThreadPoolExecutor(4) as pool:
            total = sum(pool.map(pair, cases))
        assert total > 0
        print(f"Matched {total} directional flow rate alerts and counters across {len(cases)} replays")


if __name__ == "__main__":
    check(*sys.argv[1:])
