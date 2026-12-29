"""Compare HTTP CONNECT handoff and protocol packet alerts on both TCP paths."""
from collections import Counter
from datetime import datetime
from pathlib import Path
import subprocess
import sys
import tempfile

from audit_events import events
from audit_records import fingerprint
from check_protocol_packets import configuration, pair


RULES = """alert tcp any any -> any any (sid:1;)
alert http any any -> any any (sid:2;)
alert tls any any -> any any (sid:3;)
alert tcp any any -> any any (app-layer-protocol:http; sid:4;)
alert tcp any any -> any any (app-layer-protocol:tls; sid:5;)
alert tcp any any -> any any (dsize:>0; sid:6;)
"""


def clock_records(log, workers):
    # A completed tunnel hands the transaction off on a wire packet.
    # The unclaimed response is delivered at retirement and shares its
    # worker clock with the flow record. Preserve all ordinary times.
    rows = list(events(log))
    stats = next(row["stats"] for row in reversed(rows) if row["event_type"] == "stats")
    assert sorted(k for k in stats["threads"] if k.startswith("W#")) == [
        f"W#{n:02}" for n in range(1, workers + 1)], log
    owners = {}
    for row in rows:
        if row["event_type"] == "flow":
            assert row["flow_id"] not in owners, log
            owners[row["flow_id"]] = row
    records = Counter()
    retired = 0
    for row in rows:
        if row["event_type"] != "http":
            continue
        flow = owners[row.pop("flow_id")]
        row["owner"] = [flow[k] for k in ("src_ip", "src_port", "dest_ip", "dest_port", "proto", "app_proto")]
        row["owner"].append(flow["flow"]["start"])
        if row["http"].get("http_method") == "CONNECT":
            assert row["pkt_src"] == "stream (detect/log)" and "pcap_cnt" not in row, log
            if flow["app_proto"] == "http":
                assert row["timestamp"] == flow["timestamp"], log
                stamp = datetime.strptime(row["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
                assert stamp.strftime("%Y-%m-%dT%H:%M:%S.%f%z") == row["timestamp"], log
                row["timestamp"] = {"retired": stamp.strftime("%z")}
                retired += 1
        records[fingerprint(row)] += 1
    assert (retired, records.total()) == (1, 123), (log, retired, records.total())
    return records


def clocks(reference, native, root, capture):
    config = root / "clock.yaml"
    config.write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types:
        - http:
            extended: yes
        - flow
        - stats:
            totals: yes
            threads: yes
""")
    rules = root / "empty.rules"
    rules.touch()
    for workers in (1, 2, 4, 8):
        outcomes = []
        for side, binary in enumerate((reference, native)):
            dest = root / f"clock-{workers}-{side}"
            dest.mkdir()
            args = [binary, "-l", dest, "-c", config, "-S", rules, "-r", capture,
                    "-k", "none", "--runmode", "autofp", "--set", "threading.set-cpu-affinity=yes",
                    "--set", f"threading.cpu-affinity.worker-cpu-set.threads={workers}"]
            subprocess.run(args, capture_output=True, check=True, timeout=45)
            outcomes.append(clock_records(dest / "eve.json", workers))
        assert outcomes[0] == outcomes[1], (workers, (outcomes[0] - outcomes[1]).total())
    print("Matched all 123 HTTP records and the EOF clock relationship with 1, 2, 4 and 8 workers")


def check(reference, native):
    capture = Path("../../verify/master/tests/bug-2482-01/proxyCONNECT_443.pcap")
    root = Path(tempfile.mkdtemp(prefix="connect.", dir="target")).resolve()
    print(root, flush=True)
    clocks(reference, native, root, capture)
    configuration(root)
    rules = root / "connect.rules"
    rules.write_text(RULES)
    pairs = alerts = flows = guesses = 0
    for inline in (False, True):
        # Include late protocol changes, guessed transactions during the
        # switch, and TLS alerts emitted on ACKs, resets and at timeout.
        expected = (522, 1138, 12119, 407, 675, 1144) if inline else (524, 1008, 11945, 141, 334, 1157)
        for limit in (None, 0, 1, 4, 16, 255):
            label = f"{'inline' if inline else 'passive'}-{limit}"
            wire, grouped, count, total, guessed = pair(
                reference, native, root, label, capture, rules, inline, limit, limit is not None)
            rules_seen = Counter(r["alert"]["signature_id"] for rows in grouped.values()
                                 for r in rows if r["event_type"] == "alert")
            assert tuple(rules_seen[i] for i in range(1, 7)) == expected, (label, rules_seen)
            assert (len(wire), total) == (15731 if inline else 14833, 265), label
            assert bool(guessed) == bool(limit), (label, guessed)
            pairs += 1
            alerts += count
            flows += total
            guesses += guessed
    print(f"Matched {pairs} proxy replays with {alerts} alerts, {guesses} guessed transactions and {flows} flows")


if __name__ == "__main__":
    check(*sys.argv[1:])
