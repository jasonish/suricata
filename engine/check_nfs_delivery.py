"""Compare NFS request, stream and hook inspection across both delivery modes."""
from datetime import datetime
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile

import yaml

from audit_events import events
from audit_records import compare
from audit_variation import project
from check_frames import capture_path, capture_times, nfs_cases
from check_message_hooks import STATES, check_declarations, compare_logs, debug_config
from check_shipped_rules import TESTS
from paired_limits import check_limits
from paired_profiles import SIZE, STREAM, batch


CASE = "nfs3-readdirplus"
ENABLE = ("--set", "app-layer.protocols.nfs.enabled=yes")


def eviction_cases(root, tests):
    """Keep request-map pressure separate from the transaction limit."""
    from check_transaction_logging import CONFIG

    raw = 'alert tcp any any -> any any (content:"HTTP"; sid:1;)\n'
    groups = {
        "empty": "", "disabled": "", "both": raw,
        "request": raw.replace("content:", "flow:to_server; content:"),
        "response": raw.replace("content:", "flow:to_client; content:"),
    }
    counters = ("flow.wrk.flows_evicted_needs_work", "flow.wrk.flows_evicted_pkt_inject",
                "tcp.pseudo", "tcp.reassembly_gap", "tcp.segment_from_pool", "tcp.segment_from_cache",
                "detect.alerts_suppressed", "detect.alert_queue_overflow")
    no_files = CONFIG.replace("tls, files,", "tls,")
    configs = {
        "both": CONFIG, "files": CONFIG.replace("rdp, nfs,", "rdp,"),
        "nfs": no_files, "neither": no_files.replace("rdp, nfs,", "rdp,"),
    }
    assert len(set(configs.values())) == len(configs)
    for label in ("requestmap-eviction", "tx-eviction", "eviction-boundary", "closed-file"):
        case = "issue-9192-nfs-read-" + label
        folder = tests / case
        test = yaml.safe_load((folder / "test.yaml").read_text())
        options = ["--no-random", "--init-errors-fatal"]
        for arg in test["args"]:
            options.extend(shlex.split(arg))
        shutil.copyfile(folder / test.get("pcap", "input.pcap"), root / "test.pcap")
        stock = (folder / "suricata.yaml").read_text()
        stock_rules = (folder / "test.rules").read_text()
        for output, config in [("sv", stock), *configs.items()]:
            (root / "test.yaml").write_text(config)
            for group, text in [("sv", stock_rules), *groups.items()]:
                (root / "test.rules").write_text(text)
                args = options + (["--disable-detection"] if group == "disabled" else [])
                for mode, flags in (("passive", []), ("inline", ["--simulate-ips"])):
                    yield f"nfs-{label}-{output}-{group}-{mode}", args + flags, *counters


def declarations():
    for proto in ("nfs", "tcp", "udp", "ip", *(f"nfs:{s}" for s in STATES)):
        for key in ("nfs_version:3", "nfs.version:3", "nfs_procedure:17", "app-layer-event:nfs.unsupported_version",
                    'file.name; content:"test"', 'file.data; content:"test"'):
            for direction in ("", "flow:to_client; ", "flow:to_server; "):
                yield f"alert {proto} any any -> any any ({direction}{key};"


def profiles():
    request, response = (TESTS / CASE / "test.rules").read_text().splitlines()
    raw = response.replace("alert nfs ", "alert tcp ")

    def change(rule, sid):
        return rule.replace("sid:2;", f"sid:{sid};")

    # The passive request and response both arrive on flow timeout.
    # A queue for one direction must never reorder the other direction.
    for rules in (
        [request], [response, request], [request, response],
        [request.replace("alert nfs ", "alert nfs:request_started "), response],
        [request, response, "alert nfs:response_complete any any -> any any (sid:3;)"],
        [request, response, "alert nfs:request_complete any any -> any any (sid:3;)"],
        [response], [raw, request],
        [request.replace("alert nfs ", "alert tcp "), response],
        [request.replace("alert nfs ", "alert ip "), response],
        [raw], [raw, request, change(response, 3)],
        [request, change(response, 5), response, change(raw, 3), change(response, 4), change(response, 6)],
        [change(response, 3).replace("sid:3;", "sid:3; noalert;"), response],
    ):
        for guess in (False, True):
            yield rules, guess, None
    # Header matches keep their PACKET label on the synthetic stream
    # ends. The transaction ID is independent of the inspection location.
    for proto in ("nfs", "tcp", "ip"):
        for test in ("flow:to_server", "flow:to_client", "dsize:>0", "flow:established"):
            for guess in (False, True):
                yield [f"alert {proto} any any -> any any ({test}; sid:1;)"], guess, None
    # A silent signature also consumes one of the transaction log slots.
    for rule in (raw, response):
        for first in (rule, rule.replace("sid:2;", "noalert; sid:2;")):
            for limit in (0, 1, 2):
                yield [first, change(response, 3)], True, limit


def traces():
    # A group with packet-only rules behaves differently from both
    # an empty ruleset and a worker running with detection disabled.
    for case in nfs_cases():
        for inline in (False, True):
            for signatures in (None, "", STREAM, SIZE):
                yield "nfs", case, None, inline, signatures, ()


def limits(programs, root):
    invalid = ["max-requests=bad", "max-names=0", "max-tx=0", "max-read-queue-size=5GiB",
               "max-read-queue-cnt=bad", "max-write-queue-size=bad", "max-write-queue-cnt=4kb",
               "max-read-size=bad", "max-write-size=5gb", "max-metadata-size=5gb"]
    # TCP reads both cache sizes, UDP reads max-tx. Both registrations
    # read all seven data limits, even in detection-only mode.
    startup = [(invalid, 17), (invalid + ["enabled=no"], 0),
               (invalid + ["tcp.enabled=no"], 8), (invalid + ["udp.enabled=no"], 9),
               (invalid + ["tcp.enabled=no", "udp.enabled=no"], 0),
               (invalid + ["tcp.enabled=detection-only", "udp.enabled=no"], 9),
               (invalid + ["enabled=no", "udp.enabled=yes"], 8),
               (["max-requests=0", "max-names=bad", "max-tx=bad"], 3),
               (["max-names=1", "max-tx=1", "max-requests=1", "max-read-size=0"], 0)]
    captures = ["nfs3-01/input.pcap", "nfs3-readdirplus-partial-metadata-over-read-limit/input.pcap",
                "nfs3-readdirplus/input.pcap", "issue-3277-nfsv2-filestore/nfsv2.pcap"]
    cases = [[], invalid, ["max-names=1"], ["max-names=2"], ["max-names=3"], ["max-names=4"],
             ["max-requests=1"], ["max-tx=1"], ["max-tx=1", "udp.enabled=no"],
             ["max-names=1", "tcp.enabled=no"], ["max-requests=1", "tcp.enabled=no"],
             ["max-requests=0"], ["max-read-size=1"], ["max-write-size=1"], ["max-metadata-size=5"]]
    replays = [(capture, opts) for capture in captures for opts in cases]
    # CREATE spans 72 bytes with its record marker. The metadata
    # allowance is 64 bytes, so seven skips it and eight retains it.
    segmented = ["nfs3-create-segmented", "nfs3-lookup-segmented", "nfs3-readdirplus-segmented"]
    first = len(replays)
    replays.extend((case + "/input.pcap", [f"max-metadata-size={n}"])
                   for case in segmented for n in (0, 1, 7, 8, 64, 128))
    check_limits(programs, root, "nfs", "nfs,files", startup, replays)
    # The first capture includes a failed LOOKUP with an empty handle.
    # That entry can displace a name needed by a later ACCESS and READ.
    def named(index):
        return sum(bool(row["nfs"]["filename"]) for row in events(root / f"limits-{index}-0/eve.json")
                   if row["event_type"] == "nfs")

    assert [named(i) for i in (0, 1, 3, 5)] == [37, 37, 35, 37]
    assert [named(first + i) for i in range(4)] == [2, 1, 1, 2]


def windows(programs, root, inline):
    # nfs3-procedure spans 19 years. Keep even its earliest flows
    # alive so the comparison includes timestamps and final reasons.
    extra = "\nflow-timeouts:\n" + "".join(
        f"  {p}: {{new: 1261440000, established: 1261440000, closed: 1261440000}}\n"
        for p in ("tcp", "udp", "icmp", "default"))
    depths = ("4kb", "8kb", "16kb", "64kb", "1mb")
    replays = [(capture_path(case), [f"stream.reassembly.depth={depth}"])
               for case in nfs_cases() for depth in depths]
    # Reject each response before opening a file. Another read can
    # extend a transaction even when no response data can be delivered.
    for case in ("nfs3-ooo-read-queue", "nfs4-ooo-read-queue"):
        for depth in (*depths, "0"):
            replays.append((capture_path(case), [f"stream.reassembly.depth={depth}", "max-read-size=1"]))
    dest = root / ("inline" if inline else "passive")
    dest.mkdir()
    check_limits(programs, dest, "nfs", "nfs,files", [], replays, extra=extra, inline=inline)


def reassembled(programs, root):
    case = TESTS / "nfs2-ooo-read-queue"
    capture = case / "input.pcap"
    times = capture_times(capture)
    rules = root / "empty.rules"
    rules.touch()
    for mode in ("single", "autofp"):
        logs = []
        for side, program in enumerate(programs):
            out = root / f"queue-{mode}-{side}"
            out.mkdir()
            args = [program, "-c", case / "suricata.yaml", "-l", out, "-r", capture, "-S", rules,
                    "--runmode", mode, "--set", "app-layer.protocols.nfs.max-read-queue-size=65536",
                    "--set", "app-layer.protocols.nfs.max-read-queue-cnt=16"]
            subprocess.run(args, cwd=out, capture_output=True, check=True, timeout=60)
            logs.append(out / "eve.json")

        # A reassembled datagram spans multiple capture records. The C
        # packet pool can supply a count belonging to an unrelated frame.
        # Retain the strict comparison and count only demonstrably stale
        # reference indices separately. No Rust index is expected here.
        invalid = 0

        def project_queue(path, row):
            nonlocal invalid
            if row["event_type"] == "anomaly" and row.get("pkt_src") == "defrag" and "pcap_cnt" in row:
                assert path == logs[0], (path, row["pcap_cnt"])
                if times.get(row["pcap_cnt"]) != datetime.fromisoformat(row["timestamp"]):
                    invalid += 1
                    del row["pcap_cnt"]
            project(row, root)

        strict, count, _ = compare(*logs)
        delta, _, _ = compare(*logs, transform=project_queue)
        assert count == 512 and not delta, (mode, count, delta)
        if mode == "single":
            assert not strict, strict
        print(f"NFS {mode}, {count} records, {invalid} unrelated C packet numbers, strict differences {strict}")


def check(programs):
    root = Path(tempfile.mkdtemp(prefix="nfs-delivery.", dir="target")).resolve()
    print(root, flush=True)
    limits(programs, root)
    for inline in (False, True):
        windows(programs, root, inline)
    reassembled(programs, root)
    declarations_with_sid = [f"{line} sid:{sid};)" for sid, line in enumerate(declarations(), 1)]
    check_declarations(programs, root, declarations_with_sid, firewall=False, options=ENABLE)
    config = root / "test.yaml"
    config.write_text(debug_config())
    count = total = size = 0
    for rows, guess, limit in profiles():
        rules = root / f"{count}.rules"
        rules.write_text("\n".join(rows) + "\n")
        for inline in (False, True):
            paths = []
            for side, prog in enumerate(programs):
                out = root / f"case{count}.{side}"
                out.mkdir()
                args = [prog, "-c", config, "-l", out, "--runmode=single", "-k", "none", "--no-random",
                        "--init-errors-fatal", "-r", TESTS / CASE / "input.pcap", "-S", rules,
                        "--set", "stream.midstream=true", *ENABLE]
                if inline:
                    args.append("--simulate-ips")
                if guess:
                    args.extend(("--set", "detect.guess-applayer-tx=true"))
                if limit is not None:
                    args.extend(("--set", f"detect.stream-tx-log-limit={limit}"))
                with (out / "log").open("wb") as log:
                    subprocess.run(args, cwd=out, stdout=log, stderr=subprocess.STDOUT, timeout=60, check=True)
                paths.append(out)
            records, length = compare_logs(paths, CASE, count)
            count += 1
            total += records
            size += length
    print(f"Matched {count} NFS profiles, {total} EVE records, counters and {size} text log bytes", flush=True)
    # nfs3-procedure spans over 19 years of capture time. Use the same
    # timeout on both sides to hold all streams through shutdown.
    batch(programs, root / "NFS-stream", traces(), trace=True, timeout=1_261_440_000)


if __name__ == "__main__":
    check([Path(path).resolve() for path in sys.argv[1:]])
