"""Compare cumulative text and EVE stats on an unchanged replay."""
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from check_workers import fixture


def counters(path):
    lines = path.read_text().splitlines()
    assert lines[0] == lines[2] == lines[4] == "-" * 99
    assert lines[3] == f"{'Counter':<60} | {'TM Name':<25} | Value"
    assert re.fullmatch(r"Date: \d{1,2}/\d{1,2}/\d{4} -- \d\d:\d\d:\d\d "
                        r"\(uptime: \d+d, \d\dh \d\dm \d\ds\)", lines[1]), lines[1]
    records = {}
    for line in lines[5:]:
        name, thread, value = (field.strip() for field in line.split("|"))
        width = 60 if thread == "Total" else 45
        assert line == f"{name:<{width}} | {thread:<25} | {int(value)}", line
        assert (name, thread) not in records
        records[name, thread] = int(value)
    return records


def options(names, spaces):
    return "".join(f"{' ' * spaces}{key}: {value}\n" for key, value in names.items())


def run(binary, root, capture, profile, mode, settings, global_stats, text, eve, failure):
    out = root / f"{profile}-{mode}"
    out.mkdir()
    path = out / "suricata.yaml"
    path.write_text("%YAML 1.1\n---\n" + global_stats + "outputs:\n"
                    "  - stats:\n      filename: counters.log\n      enabled: " + text + "\n"
                    + options(settings, 6) + "  - eve-log:\n      enabled: yes\n      types:\n"
                    + ("        - stats:\n" + options(settings, 12) if eve else "        - alert\n"))
    args = [binary, "-c", path, "-l", out, "-r", capture, "-k", "none", "--runmode", mode,
            "-S", root.parent / "test.rules", "--set", "threading.detect-thread-ratio=0.2"]
    command = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, timeout=30)
    (out / "log").write_text(command.stdout)
    assert command.returncode == int(bool(failure)), (args, command.stdout[-400:])
    if failure:
        assert failure in command.stdout, (failure, command.stdout[-400:])
        return
    logfile = out / "counters.log"
    assert logfile.exists() == (text == "yes")
    if not eve:
        assert not logfile.exists() or not logfile.stat().st_size
        return
    data = json.loads((out / "eve.json").read_text())["stats"]
    assert isinstance(data["uptime"], int)
    rows = counters(logfile) if logfile.exists() else {}
    totals = settings.get("totals") != "no"
    threads = settings.get("threads") == "yes"
    assert ("decoder" in data) == totals
    assert ("threads" in data) == threads
    if text == "yes":
        assert any(thread == "Total" for _, thread in rows) == totals
        assert any(thread != "Total" for _, thread in rows) == threads
        if settings.get("null-values") != "yes":
            assert all(rows.values())
    if totals:
        assert ("tcp" in data["decoder"]) == (settings.get("null-values") != "no")
        if text == "yes":
            assert (("decoder.tcp", "Total") in rows) == (settings.get("null-values") == "yes")
    expected = {"decoder.pkts": 1600, "decoder.bytes": 46400, "decoder.ipv4": 1600,
                "decoder.raw": 1600, "decoder.udp": 1600, "decoder.avg_pkt_size": 29, "decoder.max_pkt_size": 29,
                "flow.total": 200, "flow.udp": 200, "detect.alert": 1600}
    for name, value in expected.items():
        group, key = name.split(".")
        if totals:
            assert data[group][key] == value, (name, data[group][key], value)
            if settings.get("deltas") == "yes":
                assert data[group][key + "_delta"] == value
            if text == "yes":
                assert rows[name, "Total"] == value
        if threads:
            values = Counter()
            for thread, table in data["threads"].items():
                n = table.get(group, {}).get(key, 0)
                if n:
                    values[thread] = n
                    if settings.get("deltas") == "yes":
                        assert table[group][key + "_delta"] == n
            assert sum(values.values()) == value, (name, values, value)
            prefix = "RX" if mode == "autofp" and group == "decoder" else "W"
            assert all(t.startswith(prefix + "#") for t in values), (name, values)
            if text == "yes":
                assert values == Counter({t: n for (k, t), n in rows.items()
                                          if n and t != "Total" and k == name})
    if totals:
        engine = data["detect"]["engines"][0]
        assert engine["rules_loaded"] == 1 and engine["last_reload"]
        assert data["app_layer"]["flow"]["failed_udp"] == 200
        assert data["flow"]["recycler"]["recycled"] == 200


def worker_counts(binary, out, capture):
    # Count actual readers and workers without supplying --runmode.
    # The ratio depends on the host, so use the counts in the reference
    # replay rather than assuming the number of available processors.
    profiles = [
        ("yes", 4, "0.1"), ("no", 4, "0.1"), ("yes", 2, "0.1"),
        ("yes", 0, "0.1"), ("yes", "auto", "0.1"), ("no", "auto", "0.1"),
        ("no", 4, "bad"), ("no", 4, "0"), ("no", 4, "-1"),
        ("yes", 3, "0.1", "--set", "threading.cpu-affinity.worker-cpu-set.threads=5"),
        ("yes", 3, "0.1", "--set", "runmode=single"),
        ("yes", 3, "0.1", "--runmode", "single"),
    ]
    counts = []
    for i, (enabled, threads, ratio, *extra) in enumerate(profiles):
        folder = out / f"workers-{i}"
        folder.mkdir()
        config = folder / "suricata.yaml"
        config.write_text(f"""%YAML 1.1
---
threading:
  set-cpu-affinity: {enabled}
  detect-thread-ratio: {ratio}
  cpu-affinity:
    worker-cpu-set:
      threads: {threads}
outputs:
  - eve-log:
      enabled: yes
      types:
        - stats:
            threads: yes
            null-values: yes
""")
        with (folder / "log").open("w") as log:
            subprocess.run([binary, "-c", config, "-l", folder, "-k", "none",
                            "-r", capture, "-S", out.parent / "test.rules", *extra],
                           stdout=log, stderr=subprocess.STDOUT, timeout=30, check=True)
        stats = json.loads((folder / "eve.json").read_text())["stats"]
        assert stats["decoder"]["pkts"] == 1600 and stats["flow"]["total"] == 200
        assert stats["detect"]["alert"] == 1600
        counts.append(tuple(sum(k.startswith(prefix) for k in stats["threads"])
                            for prefix in ("W#", "RX#")))
    assert counts[0] == (4, 1) and counts[-3:] == [(5, 1), (1, 0), (1, 0)], counts
    return counts


def maintenance(binary, root, capture):
    # Use real clock and queue data. Hash placement and the amount of
    # work on each recycler are allowed to differ between runs.
    folder = root / "maintenance"
    folder.mkdir()
    cfg = root / "threads-single" / "suricata.yaml"
    args = [binary, "-c", cfg, "-l", folder, "-S", root.parent / "test.rules", "-k", "none",
            "--runmode", "single", "-r", capture, "--set", "flow.managers=2",
            "--set", "flow.recyclers=3", "--set", "outputs.1.eve-log.types.0.stats.totals=yes"]
    with (folder / "log").open("w") as log:
        subprocess.run(args, stdout=log, stderr=log, timeout=30, check=True)
    stats = json.loads((folder / "eve.json").read_text().splitlines()[-1])["stats"]
    total, threads = stats["flow"], stats["threads"]
    managers = [v["flow"] for k, v in threads.items() if k.startswith("FM#")]
    recyclers = [v["flow"] for k, v in threads.items() if k.startswith("FR#")]
    assert [len(managers), len(recyclers)] == [2, 3]
    assert sum(v["spare"] for v in managers) == total["spare"]
    for name, value in total["mgr"].items():
        parts = [v["mgr"][name] for v in managers]
        assert value == (max(parts) if name == "rows_maxlen" else sum(parts)), (name, value, parts)
    for f in managers:
        m = f["mgr"]
        assert m["rows_per_sec"] > 0
        assert m["flows_checked"] == m["flows_notimeout"] + m["flows_timeout"]
    for f in recyclers:
        r = f["recycler"]
        assert -f["active"] == f["end"]["state"]["established"] == r["recycled"]
        assert 0 <= r["queue_avg"] <= r["queue_max"]
    assert sum(f["recycler"]["recycled"] for f in recyclers) == total["recycler"]["recycled"] == 200
    assert max(f["recycler"]["queue_max"] for f in recyclers) == total["recycler"]["queue_max"]
    worker = threads["W#01"]["flow"]["wrk"]
    assert worker["spare_sync"] == 2 and worker["spare_sync_avg"] == 100
    assert worker["spare_sync_incomplete"] == worker["spare_sync_empty"] == 0
    return [total["mgr"]["rows_per_sec"], total["memuse"], total["wrk"]]


def shutdown_queues(binary, root):
    # The reference publishes whole rows after collecting at least 25
    # flows. Multiple batches can share one wakeup on a busy host.
    cfg = root / "shutdown.yaml"
    cfg.write_text("%YAML 1.1\n---\noutputs:\n  - eve-log:\n      enabled: yes\n      types: [flow, stats]\n")
    for n in (1, 2, 24, 25, 26, 50, 51):
        out = root / f"shutdown-{n}"
        out.mkdir()
        capture = out / "input.pcap"
        fixture(capture, hosts=n)
        args = [binary, "-c", cfg, "-l", out, "-r", capture, "-k", "none",
                "--runmode", "single", "--no-random", "--disable-detection"]
        subprocess.run(args, check=True, capture_output=True, timeout=30)
        rows = list(map(json.loads, (out / "eve.json").read_text().splitlines()))
        assert [row["event_type"] for row in rows] == ["flow"] * n + ["stats"], out
        assert len({row["flow_id"] for row in rows[:-1]}) == n, out
        queue = rows[-1]["stats"]["flow"]["recycler"]
        assert queue["recycled"] == n and min(n, 25) <= queue["queue_max"] <= n, (out, queue)
        assert 0 <= queue["queue_avg"] <= queue["queue_max"], (out, queue)


def main():
    root = Path(tempfile.mkdtemp(prefix="stats.", dir="target")).resolve()
    print(root, flush=True)
    capture = root / "input.pcap"
    fixture(capture)
    (root / "test.rules").write_text("alert udp any any -> any any (dsize:1; sid:1;)\n")
    enabled = "stats:\n  enabled: yes\n  interval: 3600\n"
    disabled = "stats:\n  enabled: no\n"
    invalid = {"threads": "no", "totals": "no"}
    cases = [
        ("defaults", {}, "", "yes", True, None),
        ("nonzero", {"threads": "yes", "deltas": "yes", "null-values": "no"}, enabled, "yes", True, None),
        ("threads", {"threads": "yes", "totals": "no", "null-values": "yes"}, enabled, "yes", True, None),
        ("eve", {"deltas": "yes"}, enabled, "no", True, None),
        ("disabled", {}, disabled, "yes", False, None),
        ("legacy-disabled", {}, "", "no", True, "stats are disabled globally"),
        ("global-disabled", {}, disabled, "yes", True, "stats are disabled globally"),
        ("invalid-eve", invalid, enabled, "no", True, "Cannot disable both totals and threads"),
        ("invalid-text", invalid, enabled, "yes", False, None),
        ("uptime-only", {"totals": "no"}, enabled, "yes", True, None),
    ]
    counts = []
    transfers = []
    for label, binary in zip(("reference", "rust"), sys.argv[1:], strict=True):
        out = root / label
        out.mkdir()
        for profile, settings, global_stats, text, eve, failure in cases:
            for mode in ("single", "autofp") if settings.get("threads") == "yes" else ("single",):
                run(binary, out, capture, profile, mode, settings, global_stats, text, eve, failure)
        shutdown_queues(binary, out)
        transfers.append(maintenance(binary, out, capture))
        counts.append(worker_counts(binary, out, capture))
        print(label, "passed stats.log, EVE stats, worker counters and validation")
    assert transfers[0] == transfers[1], transfers
    print("Matched seven shutdown batch sizes, worker spare reservations, two manager ranges and three recycler queues")
    assert counts[0] == counts[1], counts
    print(f"Matched {len(counts[0])} offline worker and reader configurations")


if __name__ == "__main__":
    main()
