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
DIRECTIONAL = ("nfs4-01", "ja4-tls", "smtp-startssl", "smtp-tls-protodetect")
COUNTERS = ("decoder.", "tcp.", "app_layer.", "ips.", "flow.total", "flow.active", "flow.end.",
            "flow.wrk.flows_evicted_needs_work", "flow.wrk.flows_evicted_pkt_inject",
            "flow.wrk.flows_injected", "detect.alert")


def final(binary, root, case, out, args):
    stats = None
    for event in records(binary, root, case, out, args):
        if event["event_type"] == "stats":
            stats = event["stats"]
    assert stats and stats["decoder"]["pkts"] > 0, (case, out)
    return {k: v for k, v in flatten(stats)
            if k.startswith(COUNTERS) and k != "flow.wrk.flows_injected_max" and
            not any(part in k for part in ("mem", "cache", "pool"))}


def check(reference, rust):
    cases = sorted({case for names in CASES.values() for case in names.split()})
    jobs = [(case, "empty") for case in cases]
    jobs.extend(product(DIRECTIONAL, [name for name in GROUPS if name != "empty"]))
    config = CONFIG.replace("        - dcerpc", "        - drop\n        - flow\n        - stats")
    config = config.replace("stats:\n  enabled: no", "stats:\n  enabled: yes")
    args = ["--no-random", "--init-errors-fatal", "--set", "stream.midstream=true"]
    for name in ("template", "pgsql", "modbus", "dnp3", "enip"):
        args.extend(["--set", f"app-layer.protocols.{name}.enabled=yes"])

    def compare(job):
        (case, group), frames, inline = job
        options = args.copy()
        if inline:
            options.append("--simulate-ips")
        if case in ("modbus", "smtp-errors", "output-eve-ftp-data", "smb1-02"):
            # Keep these long captures on the worker until shutdown.
            for state in ("new", "established", "closed"):
                options.extend(["--set", f"flow-timeouts.tcp.{state}=315360000"])
        with tempfile.TemporaryDirectory(prefix="shutdown.", dir="target") as temp:
            root = Path(temp)
            (root / "test.rules").write_text(GROUPS[group])
            (root / "check.yaml").write_text(config if frames else config.replace("        - frame\n", ""))
            a = final(reference, root, case, root / "reference", options)
            b = final(rust, root, case, root / "rust", options)
            if a != b:
                diff = {k: (a.get(k), b.get(k)) for k in sorted(a.keys() | b.keys()) if a.get(k) != b.get(k)}
                raise AssertionError((case, group, frames, inline, diff))
            return len(a)

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(compare, product(jobs, (False, True), (False, True))))
    print(f"Matched {sum(results)} counter values in {len(results)} shutdown comparisons "
          f"on {len(cases)} captures with {len(GROUPS)} rule groups")


if __name__ == "__main__":
    check(*sys.argv[1:])
