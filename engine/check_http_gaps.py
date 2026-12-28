"""Compare HTTP gap and unmatched response events on both inspection paths."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from itertools import product
import json
from pathlib import Path
import sys
import tempfile

from audit_records import compare
from check_application_records import HTTP_GAPS, counters
from replay_corpus import SETTINGS, replay


CONFIG = SETTINGS.replace("threaded: yes", "threaded: no") + """
flow-timeouts:
  tcp: {new: 86400, established: 86400, closed: 86400}
  udp: {new: 86400, established: 86400}
"""
EVENTS = ("invalid_gap", "unable_to_match_response_to_request")


def check(root, programs, job):
    case, inline, http, files, direction = job
    path = root / f"{case}-{int(inline)}-{int(http)}-{int(files)}-{direction}"
    path.mkdir()
    config = path / "suricata.yaml"
    types = "flow, stats, alert, anomaly" + (", http" if http else "") + (", files" if files else "")
    config.write_text(CONFIG.replace("flow, stats", types))
    rules = None
    if direction != "off":
        rules = path / "test.rules"
        flow = "" if direction == "both" else f"flow:{direction}; "
        rules.write_text("".join(
            f"alert http any any -> any any ({flow}app-layer-event:http.{event}; sid:{sid};)\n"
            for sid, event in enumerate(EVENTS, 1)))
    logs = []
    for name, binary in zip(("reference", "rust"), programs):
        out = path / name
        capture = Path("../../verify/master/tests") / HTTP_GAPS[case]
        status = replay(binary, config, capture, out, simulate_ips=inline, rules=rules)
        if status != 0:
            raise AssertionError((job, out, status))
        logs.append(out / "eve.json")
    diff, count, _ = compare(*logs)
    if diff or not count:
        raise AssertionError((job, path, diff))
    left, right = map(counters, logs)
    if left != right:
        raise AssertionError((job, path, sorted(k for k in left.keys() | right.keys() if left.get(k) != right.get(k))))
    seen = Counter()
    with logs[0].open() as stream:
        for line in stream:
            event = json.loads(line)
            if event["event_type"] == "alert":
                seen[event["alert"]["signature_id"]] += 1
            if event["event_type"] == "anomaly":
                seen[event["anomaly"].get("event")] += 1
    return count, seen


def main(reference, rust):
    root = Path(tempfile.mkdtemp(prefix="http-gaps.", dir="target")).resolve()
    print(root, flush=True)
    jobs = list(product(range(len(HTTP_GAPS)), (False, True), (False, True), (False, True),
                        ("off", "both", "to_server", "to_client")))
    total = 0
    events = Counter()
    with ThreadPoolExecutor(max_workers=3) as pool:
        for count, seen in pool.map(lambda job: check(root, (reference, rust), job), jobs):
            total += count
            events.update(seen)
    assert all(events[i] and events[event.upper()] for i, event in enumerate(EVENTS, 1)), events
    print(f"Matched {total} EVE records in {len(jobs)} HTTP gap comparisons, "
          f"{events[1]} gap alerts and {events[2]} unmatched response alerts")


if __name__ == "__main__":
    main(*sys.argv[1:])
