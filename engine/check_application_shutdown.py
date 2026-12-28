"""Check parser and TCP shutdown work with and without frame consumers."""
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path
import sys
import tempfile

from audit_counters import flatten
from check_frames import CONFIG, records
from check_hooks import CASES


# An incomplete transaction can hold an ungrouped peer's cursor even
# when the sender has already seen EOF. Exercise both asymmetric groups
# and a server port with no applicable group.
GROUPS = {
    "empty": "",
    "both": "alert tcp any any -> any any (dsize:>1024; sid:1;)\n",
    "client": "alert tcp any any -> any any (flow:to_server; dsize:>1024; sid:1;)\n",
    "server": "alert tcp any any -> any any (flow:to_client; dsize:>1024; sid:1;)\n",
    "other": "alert tcp any any -> any 9911 (dsize:>1024; sid:1;)\n",
}
MAIL = ("imap-parser-events", "smtp-bdat-bad-tail-next-mail", "smtp-errors",
        "file-data-depth-inspection")
DIRECTIONAL = ("nfs4-01", "ja4-tls", "smtp-startssl", "smtp-tls-protodetect")
# An ACK can finish the other direction before its inspection group
# runs. Repeat these fixtures with a shared logger cursor as well.
H2_FILES = ("http2-errorcode", "detect-bidir-doh2-tc-fast-pattern")
FILE_CASES = H2_FILES + (
    "bug-9117-doh2-split-data", "detect-bidir-http2-filedata-directions", "dns-over-http2",
    "output-eve-ftp-data", "ftp-epsv", "ftp/ftp-upload-passive", "ftp/ftp-download-active",
    "http2-basic", "http2-range", "http-not09", "http-evader/http-evader-027",
    "streamsize-rst-invalid-ack",
)
TRANSACTIONS = FILE_CASES + (
    "dcerpc/dcerpc-3109", "dcerpc/dcerpc-ctxids", "filestore-filecontainer-smb1-data-offset",
    "flow-tx-cnt", "http-multiple-cl", "http1-connect-second-9201",
    "smb-version-keyword", "smb2-07-frames", "truncate-applayer-test-02",
    "detect-flow-pkts", "elephant-flow-toclient-only",
    "engine-state/detect-engine-state-01", "http-request-invalid",
)
COUNTERS = ("decoder.", "tcp.", "app_layer.", "ips.", "flow.total", "flow.active", "flow.end.",
            "flow.wrk.flows_evicted_needs_work", "flow.wrk.flows_evicted_pkt_inject",
            "flow.wrk.flows_injected", "detect.alert")


def final(binary, root, case, out, args, events=None):
    stats = None
    for event in records(binary, root, case, out, args):
        if event["event_type"] == "stats":
            stats = event["stats"]
        elif events is not None:
            events.append(event)
    assert stats and stats["decoder"]["pkts"] > 0, (case, out)
    return {k: v for k, v in flatten(stats)
            if k.startswith(COUNTERS) and k != "flow.wrk.flows_injected_max" and
            not any(part in k for part in ("mem", "cache", "pool"))}


def check(reference, rust):
    cases = sorted({case for names in CASES.values() for case in names.split()} | set(TRANSACTIONS + MAIL))
    jobs = [(case, "empty", ()) for case in cases if case not in MAIL]
    jobs.extend(product(DIRECTIONAL + TRANSACTIONS, [name for name in GROUPS if name != "empty"], [()]))
    jobs.extend(product(TRANSACTIONS, GROUPS, [("http", "http2", "ftp", "smb", "dcerpc")]))
    jobs.extend(product(FILE_CASES, GROUPS, [("files",)]))
    jobs.extend(product(H2_FILES, GROUPS, [("http2", "files")]))
    jobs.extend(product(MAIL, GROUPS, [(), ("imap", "smtp"), ("files",)]))
    config = CONFIG.replace("        - dcerpc", "        - drop\n        - flow\n        - stats")
    config = config.replace("stats:\n  enabled: no", "stats:\n  enabled: yes")
    args = ["--no-random", "--init-errors-fatal", "--set", "stream.midstream=true"]
    for name in ("template", "pgsql", "modbus", "dnp3", "enip"):
        args.extend(["--set", f"app-layer.protocols.{name}.enabled=yes"])

    def compare(job):
        (case, group, logged), frames, inline = job
        options = args.copy()
        if inline:
            options.append("--simulate-ips")
        if case in TRANSACTIONS + MAIL or case in ("modbus", "smb1-02"):
            # Keep these long captures on the worker until shutdown.
            for state in ("new", "established", "closed"):
                options.extend(["--set", f"flow-timeouts.tcp.{state}=315360000"])
        with tempfile.TemporaryDirectory(prefix="shutdown.", dir="target") as temp:
            root = Path(temp)
            (root / "test.rules").write_text(GROUPS[group])
            settings = config if frames else config.replace("        - frame\n", "")
            if logged:
                additions = "".join(f"\n        - {name}" for name in logged)
                settings = settings.replace("        - stats", "        - stats" + additions)
            (root / "check.yaml").write_text(settings)
            a = final(reference, root, case, root / "reference", options)
            b = final(rust, root, case, root / "rust", options)
            if a != b:
                diff = {k: (a.get(k), b.get(k)) for k in sorted(a.keys() | b.keys()) if a.get(k) != b.get(k)}
                raise AssertionError((case, group, logged, frames, inline, diff))
            return len(a)

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(compare, product(jobs, (False, True), (False, True))))
    print(f"Matched {sum(results)} counter values in {len(results)} shutdown comparisons "
          f"on {len(cases)} captures with {len(GROUPS)} rule groups")


if __name__ == "__main__":
    check(*sys.argv[1:])
