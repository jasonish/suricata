"""Validate the packet chosen for each shared Lua dataset key across workers."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from check_shipped_rules import TESTS

FIXTURE = TESTS / "datasets/datasets-lua-01"
CAPTURE = TESTS / "bug-2482-01/proxyCONNECT_443.pcap"
RULES = FIXTURE / "dataset-lua.rules"


def replay(binary, rules, workers):
    with tempfile.TemporaryDirectory(prefix="dataset.") as folder:
        cmd = [binary, "-c", FIXTURE / "suricata.yaml", "-l", folder, "-r", CAPTURE,
               "--set", "outputs.0.eve-log.types.29.stats.threads=yes",
               "-k", "none", "-S", rules, "--no-random", "--init-errors-fatal",
               "--set", f"default-rule-path={FIXTURE}",
               "--runmode", "autofp" if workers else "single"]
        if workers:
            cmd.extend(["--set", "threading.set-cpu-affinity=yes",
                        "--set", f"threading.cpu-affinity.worker-cpu-set.threads={workers}"])
        p = subprocess.run(cmd, capture_output=True, timeout=60, env=dict(os.environ, TZ="UTC"))
        assert p.returncode == 0, (binary, workers, p.stderr[-260:])
        with (Path(folder) / "eve.json").open() as stream:
            records = [json.loads(line) for line in stream]

    if workers:
        threads = [e["stats"]["threads"] for e in records if e["event_type"] == "stats"][-1]
        assert sorted(s for s in threads if s.startswith("W#")) == [
            f"W#{n:02}" for n in range(1, workers + 1)], (binary, workers)
    return selected(records)


def selected(records):
    flows = {e["flow_id"]: e for e in records if e["event_type"] == "flow"}
    alerts = {}
    seen = set()
    for event in records:
        if event["event_type"] != "alert":
            continue
        flow = event.pop("flow_id")
        packet = event["pcap_cnt"]
        assert flow not in seen and packet not in alerts
        seen.add(flow)
        assert event["direction"] == "to_server" and event["flow"]["pkts_toserver"] == 1
        assert event["metadata"]["flowbits"] == ["dataset_added"]
        for key in ("src_ip", "dest_ip", "src_port", "dest_port", "proto"):
            assert event[key] == flows[flow][key]
        assert event["flow"]["start"] == flows[flow]["flow"]["start"]
        alerts[packet] = event
    return alerts


def key(event):
    # The fixture deliberately omits the source port when claiming a key.
    return tuple(event[name] for name in ("ip_v", "src_ip", "dest_ip", "dest_port"))


def check(reference, native, *logs):
    # Remove just the shared add to get every first packet that can win.
    with tempfile.TemporaryDirectory(prefix="keys.") as folder:
        control = Path(folder) / "control.rules"
        rule = RULES.read_text()
        assert rule.count("lua:dataset.lua;") == 1
        control.write_text(rule.replace("lua:dataset.lua;", ""))
        choices = replay(reference, control, 0)
        assert choices == replay(native, control, 0)
    first = {}
    for packet, row in sorted(choices.items()):
        first.setdefault(key(row), packet)
    assert len(first) == 43 and len(choices) > len(first)
    def verify(name, alerts, serial=False):
        winners = {}
        for packet, row in alerts.items():
            identity = key(row)
            assert choices[packet] == row, (name, packet)
            assert identity not in winners, (name, packet)
            winners[identity] = packet
        assert winners.keys() == first.keys(), (name, len(winners))
        if serial:
            assert winners == first, name
        return sum(value != first[k] for k, value in winners.items())

    totals = changed = 0
    for workers in (0, 1, 2, 4, 8):
        for binary in (reference, native):
            alerts = replay(binary, RULES, workers)
            changed += verify((binary, workers), alerts, workers <= 1)
            totals += len(alerts)
    for log in logs:
        with Path(log).open() as stream:
            alerts = selected([json.loads(line) for line in stream])
        print(f"{log}: {verify(log, alerts)} of {len(alerts)} keys differ from serial order")
    print(f"Checked {len(choices)} first packets and {totals} dataset alerts, "
          f"{changed} concurrent winners differed from serial order")


if __name__ == "__main__":
    check(*sys.argv[1:])
