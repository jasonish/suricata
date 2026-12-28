"""Compare partial TCP handshakes, one-sided capture and returning peers."""
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path
import sys
import tempfile

from check_application_shutdown import final
from check_frames import CONFIG


CASES = ("tcp-async-01", "issue-4220-01-ids", "issue-4220-02-ips", "http-async-cli",
         "http-async-srv", "bug-8629-async-oneside", "alert-testmyids-async")
SIZES = ("0", ">0", ">1024", "<1024", "!0", ">=1", "1<>2048", "<=1024", "1")
RULES = "".join(f"alert tcp any any -> any any (dsize:{value}; sid:{sid};)\n"
                for sid, value in enumerate(SIZES, 1))


def observed(events):
    alerts, http, anomalies = [], [], []
    for event in events:
        packet = event.get("pcap_cnt")
        if event["event_type"] == "alert":
            alerts.append((packet, event["alert"]["signature_id"]))
        elif event["event_type"] == "http":
            http.append((packet, event.get("tx_id"), event["http"]))
        elif event["event_type"] == "anomaly" and event["anomaly"].get("app_proto") == "http":
            anomalies.append((packet, event.get("tx_id"), event["anomaly"]["event"]))
    return {"alerts": alerts, "http": http, "anomalies": anomalies}


def check(reference, rust):
    suite = Path(__file__).with_name("stream-cases.txt").read_text().split()
    cases = sorted(set(CASES) | {case.lstrip("/") for case in suite if "async" in case})
    config = CONFIG.replace("        - frame\n", "").replace("        - dcerpc",
        "        - drop\n        - flow\n        - http\n        - stats")
    config = config.replace("stats:\n  enabled: no", "stats:\n  enabled: yes")

    def compare(job):
        case, rules, midstream, one_side, inline = job
        options = ["--no-random", "--init-errors-fatal", "--set", f"stream.midstream={midstream}",
                   "--set", f"stream.async-oneside={one_side}"]
        if inline:
            options.append("--simulate-ips")
        for state in ("new", "established", "closed"):
            options.extend(["--set", f"flow-timeouts.tcp.{state}=315360000"])
        with tempfile.TemporaryDirectory(prefix="pickup.", dir="target") as temp:
            root = Path(temp)
            (root / "test.rules").write_text(RULES if rules else "")
            (root / "check.yaml").write_text(config)
            records = []
            for name, binary in (("reference", reference), ("rust", rust)):
                events = []
                counts = final(binary, root, case, root / name, options, events)
                records.append(counts | observed(events))
            a, b = records
            different = sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))
            if different:
                raise AssertionError((job, different))
            return len(counts), len(a["alerts"]), len(a["http"])

    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = product(cases, (False, True), ("false", "true"), ("false", "true"), (False, True))
        results = list(pool.map(compare, jobs))
    counters, alerts, http = map(sum, zip(*results))
    print(f"Matched {counters} counters, {alerts} alerts and {http} HTTP records "
          f"in {len(results)} TCP pickup comparisons on {len(cases)} captures")


if __name__ == "__main__":
    check(*sys.argv[1:])
