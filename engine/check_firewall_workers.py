"""Compare packet firewall decisions and worker ownership on a fixed burst."""
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from audit_records import compare
from check_workers import fixture


CONFIG = """%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      types:
        - alert
        - flow
        - stats:
            threads: yes
            totals: yes
"""


def run(root, binary, workers, name):
    folder = root / name
    folder.mkdir()
    cmd = [binary, "-c", root / "suricata.yaml", "-l", folder, "-k", "none",
           "--simulate-ips", "--no-random", "--init-errors-fatal",
           "--firewall-rules-exclusive", root / "firewall.rules",
           "--runmode", "autofp", "--set", "threading.set-cpu-affinity=yes",
           "--set", f"threading.cpu-affinity.worker-cpu-set.threads={workers}",
           "-r", root / "burst.pcap"]
    result = subprocess.run(cmd, capture_output=True, timeout=60, env=dict(os.environ, TZ="UTC"))
    assert result.returncode == 0, (cmd, result.stderr[-600:])
    log = folder / "eve.json"
    rows = list(map(json.loads, log.read_text().splitlines()))
    stats = [r["stats"] for r in rows if r["event_type"] == "stats"][-1]
    owners = {k: v for k, v in stats["threads"].items() if k.startswith("W#")}
    assert sorted(owners) == [f"W#{i+1:02}" for i in range(workers)], (name, workers, owners.keys())
    return log, rows, stats, owners

def counters(sample):
    return sample["flow"]["total"], sample["detect"]["alert"], sample["firewall"], sample["ips"]


def check(root, ref, native, workers, mixed):
    root.mkdir()
    fixture(root / "burst.pcap", burst=True)
    (root / "suricata.yaml").write_text(CONFIG)
    accept = "accept:packet udp:all any any -> any any (alert; sid:101;)\n"
    drop = "drop:packet udp:all any 10001:10100 -> any 9000 (alert; sid:102;)\n"
    (root / "firewall.rules").write_text((drop if mixed else "") + accept)
    left, right = [run(root, binary, workers, name) for name, binary in
                   (("reference", ref), ("rust", native))]
    diff, expected, observed = compare(left[0], right[0])
    assert not diff and expected == observed == 1800, (workers, mixed, expected, observed, diff)
    assert counters(left[2]) == counters(right[2]), (workers, mixed, counters(left[2]), counters(right[2]))
    blocked = 400 if mixed else 0
    alerts = [r for r in right[1] if r["event_type"] == "alert"]
    assert sorted(r["pcap_cnt"] for r in alerts) == list(range(1, 1601))
    assert Counter(r["alert"]["signature_id"] for r in alerts) == +Counter({101: 1600 - blocked, 102: blocked})
    for name, stats in left[3].items():
        a, b = counters(stats), counters(right[3][name])
        assert a == b, (workers, mixed, name, a, b)
        assert a[0] > 0 and a[0] * 8 == a[1] == a[2]["accepted"] + a[2]["blocked"], a


def native_reload(native, root):
    # Combined UDP detection and firewall reload is a Rust-only invariant.
    # Keep this separate from the paired policy-only comparison above.
    from control_replay import active, with_traffic

    root.mkdir()
    pcap = root / "burst.pcap"
    fixture(pcap, burst=True)
    policy = root / "policy.rules"
    accept = "accept:packet udp:all any any -> any any (alert; sid:101;)\n"
    alert = "alert udp any any -> any any (dsize:1; sid:201;)\n"
    policy.write_text(accept)
    config = CONFIG + "unix-command: {enabled: yes}\n"
    config += f"default-rule-path: {root}\nrule-files: [test.rules]\n"
    config += f"firewall:\n  rule-path: {root}\n  rule-files: [policy.rules]\n"
    (root / "test.rules").write_text(alert)
    extra = ["--simulate-ips", "--firewall"]
    with active(native, root, config, None, mode="autofp", seed=pcap, extra=extra) as (command, feed, _, _):
        first = command("ruleset-reload-time")
        (root / "test.rules").write_text(alert.replace("201", "202"))
        policy.write_text("invalid policy\n")
        assert with_traffic(feed, command, "reload-rules") == "done"
        assert command("ruleset-reload-time") == first
        feed(pcap)
        policy.write_text(accept.replace("101", "102"))
        assert with_traffic(feed, command, "reload-rules") == "done"
        assert command("ruleset-reload-time") != first
        feed(pcap)
    rows = list(map(json.loads, (root / "eve.json").read_text().splitlines()))
    alerts = Counter(r["alert"]["signature_id"] for r in rows
                     if r["event_type"] == "alert" and r.get("proto") == "UDP")
    assert alerts == {101: 3200, 201: 3200, 102: 1600, 202: 1600}, alerts
    pairs = {}
    for row in rows:
        if row["event_type"] == "alert" and row.get("proto") == "UDP":
            pairs.setdefault(row["flow_id"], []).append(row["alert"]["signature_id"])
    assert len(pairs) == 200
    for sequence in pairs.values():
        assert sequence == [101, 201] * 16 + [102, 202] * 8, sequence
    print("Checked AutoFP firewall and detection reload and rollback on 200 flows")


if __name__ == "__main__":
    reference, rust = sys.argv[1:]
    with tempfile.TemporaryDirectory(prefix="firewall-workers.") as folder:
        for count in (1, 2, 4, 8):
            for partial in (False, True):
                check(Path(folder) / f"{count}-{partial}", reference, rust, count, partial)
        native_reload(rust, Path(folder) / "reload")
    print("Matched 8 AutoFP firewall profiles, 14400 EVE records and per-worker verdicts")
