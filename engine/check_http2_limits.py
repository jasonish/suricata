"""Check HTTP/2 frame and stream limits on the unmodified SV captures."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path
import sys
import tempfile

from check_frames import CONFIG, capture_path, frame_order, records
from paired_limits import check_limits


CONFIG = CONFIG.replace("        - frame", "        - http\n        - http2\n        - files")
FRAME = "alert http2 any any -> any any (app-layer-event:http2.too_many_frames; sid:10;)\n"
STREAM = "alert http2 any any -> any any (app-layer-event:http2.too_many_streams; sid:20;)\n"


def replay(binary, case, root, name, options):
    flows = {}
    rows = []
    counts = Counter()
    for event in records(binary, root, case, root / name, options):
        key = event["flow_id"]
        event["flow_id"] = flows.setdefault(key, len(flows))
        counts[event["event_type"]] += 1
        rows.append(event)
    # Preserve wire order and shutdown order within each connection.
    # Independent flow hashes can drain in a different order.
    return frame_order(rows), counts


def check(programs, job):
    case, frames, inline, streams, policy, dns = job
    options = ["--init-errors-fatal", "--set", f"app-layer.protocols.http2.max-frames={frames}"]
    if inline:
        options.append("--simulate-ips")
    if streams:
        options.extend(["--set", f"app-layer.protocols.http2.max-streams={streams}",
                        "--set", f"app-layer.error-policy={policy}"])
    with tempfile.TemporaryDirectory(prefix="http2-limits.", dir="target") as tmp:
        root = Path(tmp)
        (root / "test.rules").write_text(FRAME + (STREAM if streams else ""))
        config = CONFIG.replace("        - http2", f"        - http2\n        - {dns}") if dns else CONFIG
        (root / "check.yaml").write_text(config)
        (a, ca), (b, cb) = [replay(p, case, root, name, options)
                            for p, name in zip(programs, ("reference", "rust"), strict=True)]
        if a != b:
            delta = next(((i, x["event_type"], y["event_type"], x.get("pcap_cnt"),
                           sorted(k for k in x.keys() | y if x.get(k) != y.get(k)))
                          for i, (x, y) in enumerate(zip(a[0], b[0])) if x != y), None)
            raise AssertionError((job, ca, cb, delta))
        return ca


HEADER_CAPTURES = (
    "http2-basic", "http2-auth-continuation", "http2-continuation",
    "http2-continuation-priority", "http2-padded-continuation", "http2-diff-host-auth",
    "http2-header", "http2-multi-headers", "http2-files", "http2-push-promise-padding",
    "http2-tx-log", "dns-over-http2", "dns-over-http2-post",
)
HEADER_EVENTS = ("invalid_header", "invalid_frame_data", "header_table_overflow",
                 "reassembly_limit_reached", "too_many_headers", "too_many_frames")


def header_cases(rules):
    for case in HEADER_CAPTURES:
        capture = capture_path(case)
        for key in ("max-table-size", "max-reassembly-size"):
            if rules:
                for limit in (1, 32, 128):
                    for extra in ([], ["max-header-count=2"], ["max-frames=1"]):
                        yield capture, ["enabled=yes", f"{key}={limit}", *extra]
            else:
                for limit in (0, 1, 4, 16, 64, 256, 4096):
                    yield capture, ["enabled=yes", f"{key}={limit}"]


def headers(programs):
    rules = "".join(f"alert http2 any any -> any any (app-layer-event:http2.{name}; sid:{i};)\n"
                    for i, name in enumerate(HEADER_EVENTS, 1))
    # The second connection in http2-diff-host-auth starts 32 seconds
    # later. Keep both closed flows until shutdown on both builds.
    config = """flow-timeouts:
  tcp:
    closed: 120
stream:
  reassembly:
    randomize-chunk-size: no
"""
    for inline, text in product((False, True), ("", rules)):
        types = "alert,http2,http" if text else "http2,http"
        with tempfile.TemporaryDirectory(prefix="http2-headers.", dir="target") as work:
            check_limits(programs, Path(work).resolve(), "http2", types, [],
                         list(header_cases(text)), extra=config, inline=inline, rules_text=text)


def main(reference, rust):
    cases = Path(__file__).with_name("h2-cases.txt").read_text().splitlines()
    jobs = list(product([case.lstrip("/") for case in cases], (0, 1, 2, 6),
                        (False, True), (None,), (None,), (False,)))
    # A DNS event can retain its outer stream ID even with no stored
    # headers. Check suppressed directions and question types as well.
    for job in jobs.copy():
        if "doh2" in job[0] or job[0].startswith("dns-over-http2"):
            jobs.append((*job[:-1], "doh2"))
            if job[1] <= 1:
                for option in ("requests: no", "responses: no", "types: []"):
                    jobs.append((*job[:-1], f"doh2: {{{option}}}"))
    jobs.extend(product(("http2-basic",), (0, 1), (False, True), (1, 2, 3, 5),
                        ("auto", "ignore"), (False,)))
    counts = Counter()
    with ThreadPoolExecutor(max_workers=3) as pool:
        for result in pool.map(lambda job: check((reference, rust), job), jobs):
            counts.update(result)
    assert all(counts[k] for k in ("http", "dns", "alert", "anomaly", "fileinfo")), counts
    print(f"Matched {len(jobs)} HTTP/2 limit comparisons, {counts.total()} records, "
          f"{counts['alert']} alerts, {counts['dns']} DNS events and {counts['fileinfo']} files")


if __name__ == "__main__":
    main(*sys.argv[1:])
    headers(sys.argv[1:])
