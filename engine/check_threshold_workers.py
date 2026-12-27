"""Compare shared threshold windows, local caches and the bitmap budget."""
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from check_flow_memory import CASE
from check_flow_report import SETTINGS
from check_workers import fixture


def run(program, root, mode, settings):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        out = Path(tmp)
        cmd = [program, "-c", root / "config.yaml", "-l", out, "-S", root / "test.rules",
               "-k", "none", "-r", root / "traffic.pcap", "--no-random", "--runmode", mode,
               "--set", "threading.set-cpu-affinity=yes",
               "--set", "threading.cpu-affinity.worker-cpu-set.threads=4"]
        for option in settings:
            cmd.extend(["--set", option])
        p = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
        assert p.returncode == 0, (cmd, p.stderr[-400:])
        reports = []
        with (out / "engine.log").open() as f:
            for row in map(json.loads, f):
                message = row["engine"]["message"]
                if not message.startswith("threshold thread cache stats: "):
                    continue
                assert row["engine"]["module"] == "detect" and row["log_level"] == "Perf", row
                fields = tuple(map(int, re.findall(r"\d+", message)))
                count, unsupported, stale, missed, hits, entries, checks, expired = fields
                assert count == unsupported + stale + missed + hits
                assert entries <= 256 and expired <= checks
                reports.append(fields)
        assert len(reports) == (1 if mode == "single" else 4), (program, mode, reports)
        alerts, stats = [], None
        with (out / "eve.json").open() as f:
            for row in map(json.loads, f):
                if row["event_type"] == "stats":
                    stats = row["stats"]["detect"]
                elif row["event_type"] == "alert":
                    packet, port = row["pcap_cnt"], row["src_port"]
                    assert row["dest_port"] == 9000 and port == 10001 + (packet - 1) % 200
                    assert (packet - 1) // 200 in (0, 2, 4, 6)
                    alerts.append((packet, row["alert"]["signature_id"]))
        assert stats["alert"] == len(alerts)
        # The hash spreads the 200 flows differently on every run.
        return sorted(alerts), stats["alerts_suppressed"], stats["thresholds"], tuple(map(sum, zip(*reports)))


def check(reference, native):
    with tempfile.TemporaryDirectory(dir="target", prefix="threshold-workers-") as tmp:
        root = Path(tmp).resolve()
        fixture(root / "traffic.pcap")
        output = (CASE / "suricata.yaml").read_text().split("---", 1)[1]
        (root / "config.yaml").write_text(SETTINGS + output)
        matched = 0

        def compare(expressions, expected, race=False, settings=(), modes=("single", "autofp")):
            nonlocal matched
            (root / "test.rules").write_text("".join(
                f"alert udp any any -> any 9000 (dsize:1; {expr}; sid:{sid};)\n"
                for sid, expr in enumerate(expressions, 1)))
            for mode in modes:
                a, b = [run(program, root, mode, settings) for program in (reference, native)]
                assert a[1:] == b[1:], (mode, expressions, a[1:], b[1:])
                for result in (a, b):
                    assert Counter(sid for _, sid in result[0]) == Counter(expected), (expressions, result[1:])
                    assert result[1] + len(result[0]) == len(expressions) * 800
                # With competing flows the particular packet crossing a
                # shared threshold or getting the last bitmap varies.
                if mode == "single" or not race:
                    assert a[0] == b[0], (mode, expressions, sorted(set(a[0]) ^ set(b[0]))[:4])
                matched += 1
            return a

        limit = "threshold:type limit,track by_src,count 1,seconds "
        base = compare([limit + "60"], {1: 200})[2]["memuse"]
        # The concurrent reference flow manager can expire trackers
        # ahead of a lagging worker. Check exact expiry and the inclusive
        # boundary in capture order. All long windows span the full run.
        assert compare([limit + "3"], {1: 400}, modes=("single",))[3][2] == 198
        assert compare([limit + "4"], {1: 400}, modes=("single",))[3][2] == 198
        compare(["threshold:type limit,track by_dst,count 1,seconds 60"], {1: 1}, True)
        compare(["threshold:type both,track by_dst,count 2,seconds 60"], {1: 1}, True)
        compare(["threshold:type threshold,track by_rule,count 5,seconds 60"], {1: 160}, True)
        compare(["threshold:type threshold,track by_flow,count 2,seconds 60"], {1: 400})
        compare(["threshold:type limit,track by_both,count 1,seconds 60"], {1: 200})
        compare([limit + "60", limit + "61"], {1: 200, 2: 200}, settings=["thresholds.prealloc=0"])
        distinct = "detection_filter:track {},count 1,seconds 60,unique_on src_port"
        compare([distinct.format("by_dst")], {1: 799}, True)
        compare([distinct.format("by_src")], {})
        limited = compare([distinct.format("by_src")], {1: 588}, True,
                          [f"detect.thresholds.memcap={base + 4 * 8192}"])
        assert limited[2]["bitmap_alloc_fail"] == 196 and limited[2]["bitmap_memuse"] == 32768
        print(f"Matched {matched} threshold replays including cache reports and shared bitmap pressure")


if __name__ == "__main__":
    check(*sys.argv[1:])
