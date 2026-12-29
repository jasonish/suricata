"""Compare flow maintenance settings, thread ownership and shutdown records."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time

import audit_flow_files
import replay_corpus
from check_flow_report import SETTINGS
from check_workers import fixture


ALL = "alert,flow,netflow,stats"


def records(out, mode, types, processed, batches, clock_sweep):
    total = 200 * batches
    reasons = Counter()
    alerts, closures, ids = {}, {}, {}
    rows = defaultdict(list)
    stats = []
    kinds = set(types.split(","))
    files = sorted(out.glob("eve.*.json"))
    workers = 1 if mode == "single" else 4
    closing = bool(kinds & {"flow", "netflow"})
    expected = int("stats" in kinds) + workers * bool(kinds - {"stats"})
    if closing:
        expected += len(processed) + int(mode == "autofp")
    assert {p.name for p in files} == {f"eve.{i}.json" for i in range(1, expected + 1)}, files
    for path in files:
        with path.open() as stream:
            for event in map(json.loads, stream):
                kind = event["event_type"]
                assert kind in kinds
                if kind == "stats":
                    assert path.name == "eve.1.json"
                    stats.append((event["stats"]["flow"]["total"], event["stats"]["detect"]["alert"]))
                    continue
                ident = event.pop("flow_id")
                port = max(event["src_port"], event["dest_port"])
                batch, host = divmod(port - 10000, 1000)
                assert 0 <= batch < batches and 1 <= host <= 200 and ids.setdefault(port, ident) == ident
                if kind == "alert":
                    assert event["src_port"] == port and event["dest_port"] == 9000
                    assert alerts.setdefault(port, path) == path
                    assert event["pcap_cnt"] in range(batch * 1600 + host, (batch + 1) * 1600 + 1, 400)
                    rows[port].append((kind, event["pcap_cnt"], event["alert"]["signature_id"]))
                else:
                    assert closures.setdefault(port, path) == path
                    time = datetime.fromisoformat(event.pop("timestamp")).timestamp()
                    # A short offline run can finish before the C manager
                    # scans these rows. Check the reason against the clock
                    # in each run before comparing the remaining fields.
                    if kind == "flow" and batches > 1:
                        reason = event["flow"].pop("reason")
                        reasons[batch, reason] += 1
                        assert reason in ("timeout", "shutdown")
                        if reason == "timeout":
                            # An AutoFP worker can still publish its last
                            # first-batch timestamp during the clock jump.
                            old = mode == "autofp" and not clock_sweep and 100 <= time < 107.001
                            assert batch == 0 and (old or 1100 <= time < 1107.001), (batch, time)
                        else:
                            assert 1107 <= time < 1107.001
                    elif batches == 1:
                        assert 107 <= time < 107.001, time
                    rows[port].append((kind, event))
    if batches > 1:
        assert reasons[1, "shutdown"] == 200, reasons
        if clock_sweep:
            assert reasons[0, "timeout"] == 200, reasons
    assert stats == ([(total, total * 4)] if "stats" in kinds else [])
    if kinds - {"stats"}:
        assert len(ids) == len(set(ids.values())) == total
    if "alert" in kinds:
        assert len(alerts) == total and len(set(alerts.values())) == workers
    if closing:
        assert len(closures) == total
        assert not set(closures.values()) & set(alerts.values())
        assert sorted(Counter(closures.values()).values()) == sorted(n for n in processed if n)
    for row in rows.values():
        # File number does not order a worker relative to a recycler.
        # Retain the order within each file, including both directions.
        row.sort(key=lambda item: item[0] != "alert")
        assert [e[0] for e in row] == (["alert"] * 4 * ("alert" in kinds)
            + ["flow"] * ("flow" in kinds) + ["netflow"] * 2 * ("netflow" in kinds))
    # With a single owner and recycler, shutdown must traverse hash
    # rows in order and the newest flow first within a shared row.
    # Multiple senders or receivers can interleave their deliveries.
    shutdown = list(closures) if workers == len(processed) == batches == 1 else None
    return dict(rows), ids, {port: file.name for port, file in alerts.items()}, shutdown


def run(binary, root, mode, args, types, batches=1, clock_sweep=False):
    cfg = root / "config.yaml"
    cfg.write_text(SETTINGS + f"""
outputs:
  - eve-log:
      enabled: yes
      threaded: yes
      filename: eve.json
      types: [{types}]
""")
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        out = Path(tmp)
        cmd = [binary, "-c", cfg, "-l", out, "-S", root / "test.rules", "-k", "none",
               "--no-random", "--set", "threading.set-cpu-affinity=yes",
               "--set", "threading.cpu-affinity.worker-cpu-set.threads=4"]
        cmd += ["-T"] if mode == "test" else ["--runmode", mode, "-r", root / "traffic.pcap"]
        for option in args:
            cmd.extend(["--set", option])
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        assert p.returncode in (0, 1), (cmd, p.stderr[-300:])
        logs, totals = [], {}
        with (out / "engine.log").open() as stream:
            for row in map(json.loads, stream):
                engine = row["engine"]
                message = engine["message"]
                if engine["module"] == "flow-manager":
                    match = re.fullmatch(r"(\d+) flows processed", message)
                    if match:
                        name = engine["thread_name"]
                        assert row["log_level"] == "Perf" and name not in totals
                        totals[name] = int(match[1])
                        continue
                elif engine["module"] == "conf" and re.search(r"for flow\.(managers|recyclers)", message):
                    assert row["log_level"] == "Error"
                elif not message.startswith("Threads created ->"):
                    continue
                logs.append((row["log_level"], engine["module"], message))
        if mode == "test":
            assert p.returncode == 0 and not totals and not logs
            return 0, [], {}
        if p.returncode:
            assert logs[-1][0] == "Error" and not totals, logs
            return 1, logs, {}
        assert sum(totals.values()) == 200 * batches and set(totals) == {
            f"FR#{number:02}" for number in range(1, len(totals) + 1)}
        return 0, logs, records(out, mode, types, list(totals.values()), batches, clock_sweep)


def ownership(reference, rust, root):
    # The same inner tuple on two unmapped transports belongs to a
    # single flow. The SV invocations with decoder.tunnels configured
    # check that distinct tunnel IDs separate it again.
    captures = ["defrag/bug-8997-recursion/input.pcap",
                "output-eve-anomaly-packethdr/anomaly.pcap", "transform-base64-7296/input.pcap",
                "decoder-tunnels-01/tunnels.pcap", "decoder-tunnels-10-erspan3/tunnels.pcap",
                "bug-2482-01/proxyCONNECT_443.pcap", "tls/tls-cert-issuer/tls.pcap",
                "tls/tls-bypass-missing-event/tor_bl.pcap", "tls/tls-fin-close-data-01/debug-s13.pcap",
                "tls-fragmented-9167/input.pcap", "tls-extra-alert/input.pcap"]
    cfg = root / "ownership.yaml"
    cfg.write_text(replay_corpus.SETTINGS)
    total = 0
    tests = [(case, False) for case in captures] + [(case, True) for case in captures if case.startswith("tls")]
    for i, (case, inline) in enumerate(tests):
        dirs = [root / f"{i}-{j}" for j in range(2)]
        for binary, folder in zip((reference, rust), dirs):
            capture = Path("../../verify/master/tests") / case
            assert replay_corpus.replay(binary, cfg, capture, folder, inline=inline) == 0, case
        left, right, fields, examples = audit_flow_files.compare(*dirs, exact_ids=True)
        assert left == right and left > 0, (case, left, right)
        # Check the flow keys, thread ownership and traffic. A reference
        # repeat can vary the manager clock and exception metadata.
        for name in fields:
            if name in ("timestamp", "flow.reason") or name.startswith("flow.exception_policy["):
                continue
            raise AssertionError((case, inline, name, examples[name]))
        total += left
    return total


def replay_files(binary, folder, mode, files, settings=()):
    # Feed a new file only after the previous one has been processed.
    from check_directory import wait_for

    source = folder / "next"
    inputs = folder / "inputs"
    inputs.mkdir()
    config = folder / "test.yaml"
    config.write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [flow,stats]
""")
    rules, pid, eve = folder / "empty.rules", folder / "pid", folder / "eve.json"
    rules.touch()
    args = [binary, "-l", folder, "-c", config, "-k", "none", "-S", rules, "--no-random",
            "-r", inputs, "--runmode", mode, "--pidfile", pid, "--pcap-file-continuous",
            "--pcap-file-delete", "--set", "pcap-file.delay=1", "--set", "pcap-file.poll-interval=1",
            "--set", "threading.set-cpu-affinity=yes", "--set", "threading.cpu-affinity.worker-cpu-set.threads=4"]

    for setting in settings:
        args.extend(("--set", setting))

    def published():
        # Only complete lines can be compared while the logger is open.
        with eve.open("rb") as stream:
            return sum(json.loads(line)["event_type"] == "flow" for line in stream if line.endswith(b"\n"))

    mtime = int(time.time()) - 60
    with (folder / "run.log").open("wb") as log:
        proc = subprocess.Popen(args, stdout=log, stderr=log)
        try:
            wait_for(proc, lambda: pid.exists() and pid.read_text().strip() == str(proc.pid))
            for i, (second, count, data) in enumerate(files):
                source.write_bytes(data)
                os.utime(source, (mtime + i, mtime + i))
                ready = inputs / f"{i}.pcap"
                source.rename(ready)
                wait_for(proc, lambda: not ready.exists())
                wait_for(proc, lambda: published() >= count)
                assert published() == count, (binary, mode, second, count)
            proc.terminate()
            assert proc.wait(timeout=15) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    rows = list(map(json.loads, eve.read_bytes().splitlines()))
    stats = [row["stats"] for row in rows if row["event_type"] == "stats"][-1]
    return stats, [row for row in rows if row["event_type"] == "flow"]


def refreshed(binary, folder, kind):
    # Use one row so every eligible poll visits the same flow. The
    # deadline advances by one second on each packet. The previous
    # deadline still prompts the next check. A reply makes the flow
    # established, requiring an earlier check on the second packet.
    folder.mkdir()
    capture = folder / "sample"
    fixture(capture, tcp=kind == "tcp", hosts=1, burst=True)
    data = capture.read_bytes()
    size = 16 + struct.unpack_from(">I", data, 32)[0]
    files = []
    for i in range(11):
        start = 24 + (i % 2 if kind == "reply" else 0) * size
        packet = struct.pack(">I", 100 + i) + data[start + 4:start + size]
        files.append((100 + i, 0, data[:24] + packet))
    settings = ("flow.hash-size=1", "flow-timeouts.udp.new=3", "flow-timeouts.tcp.new=3",
                "flow-timeouts.udp.established=3")
    stats, flows = replay_files(binary, folder, "single", files, settings)
    assert stats["decoder"]["pkts"] == 11 and len(flows) == 1
    assert flows[0]["flow"]["reason"] == "shutdown"
    assert flows[0]["flow"]["state"] == ("established" if kind == "reply" else "new")
    flows[0].pop("flow_id")
    mgr = stats["flow"]["mgr"]
    checks = 5 if kind == "reply" else 4
    assert mgr["flows_checked"] == mgr["flows_notimeout"] == checks, (binary, kind, mgr)
    assert mgr["flows_timeout"] == mgr["full_hash_pass"] == 0, (binary, kind, mgr)
    assert mgr["rows_maxlen"] == mgr["rows_per_sec"] == 1
    return flows[0], mgr


def continuous(binary, folder, mode, *, paired=False):
    # The first file fills the manager rows. A single packet in a new
    # flow then advances the clock without refreshing the old tuples.
    folder.mkdir()
    source = folder / "next"
    fixture(source, hosts=200, burst=True)
    first = source.read_bytes()
    fixture(source, hosts=1, batches=2, burst=True)
    data = source.read_bytes()
    # Use the first frame from the second batch for each clock update.
    size = 16 + struct.unpack_from(">I", data, 32)[0]
    packet = data[24 + size * 8:24 + size * 9]
    clock = [(100, 0), (1100, 44), (1100, 44), (1101, 87), (1102, 124), (1103, 165), (1104, 200)]
    # The reference wakes on a timer. Use one packet per file there
    # so the poll always sees each distinct clock. A Rust worker must
    # also sample the first and last clocks of a short resumed batch.
    batches = [clock[:1], clock[1:2], clock[2:3], clock[3:5], clock[5:]] if paired else [
        [item] for item in clock]
    files = []
    for i, batch in enumerate(batches):
        contents = first if not i else data[:24] + b"".join(
            struct.pack(">I", stamp) + packet[4:] for stamp, _ in batch)
        files.append((*batch[-1], contents))
    stats, flows = replay_files(binary, folder, mode, files)
    assert stats["decoder"]["pkts"] == 1600 + len(clock) - 1
    assert stats["flow"]["mgr"]["flows_timeout"] == 200
    owners = {row.pop("flow_id") for row in flows}
    assert len(flows) == len(owners) == 201
    return sorted(flows, key=lambda row: row["src_port"])


def proxy_log(reference, rust, root):
    """Compare the recycler count with idle TCP retirement held back."""
    from audit_events import events
    tests = Path(__file__).resolve().parents[3] / "verify/master/tests"
    config = tests / "pcap-log-uncompressed-03-multi-bpf/suricata.yaml"
    capture = tests / "bug-2482-01/proxyCONNECT_443.pcap"

    def replay(binary, held, index):
        out = root / f"proxy-{held}-{index}"
        out.mkdir()
        command = [binary, "--runmode=single", "--init-errors-fatal", "-l", out,
                   "-c", config, "-r", capture, "--disable-detection"]
        if held:
            for state in ("new", "established", "closed"):
                command += ["--set", f"flow-timeouts.tcp.{state}=100000"]
        with (out / "log").open("w") as log:
            subprocess.run(command, check=True, stdout=log, stderr=log, timeout=45)
        rows = list(events(out / "eve.json"))
        processed, = [int(match[1]) for row in rows if row.get("engine", {}).get("module") == "flow-manager"
                      if (match := re.fullmatch(r"(\d+) flows processed", row["engine"]["message"]))]
        stats = [row["stats"] for row in rows if row["event_type"] == "stats"][-1]
        assert stats["flow"]["total"] == 265, out
        assert stats["pcap_log"] == {"written": 38, "filtered_bpf": 14063}, out
        assert processed in ((117,) if held else (116, 117)), (out, processed)
        output, = out.glob("log.pcap.*")
        return processed, (stats["flow"]["end"], stats["pcap_log"], output.read_bytes())

    control = None
    for held in (True, False):
        counts = []
        for index, program in enumerate((reference, rust)):
            count, result = replay(program, held, index)
            if control is None:
                control = result
            assert result == control, (held, index)
            counts.append(count)
        print(f"Proxy log with {'long' if held else 'default'} timeouts processed {counts} flows, "
              "matched final states and all 38 selected records")


def retirement(reference, rust, root, repeats=2):
    """Check the same short captures with and without EOF expiry eligibility."""
    from audit_events import events, read_log
    from audit_records import compare
    from audit_variation import project

    def clocks(path, event):
        project(event, root)

    def after_deadline_check(path, event):
        clocks(path, event)
        if event["event_type"] == "flow":
            del event["flow"]["reason"]

    tests = Path(__file__).resolve().parents[3] / "verify/master/tests"
    ordinary = matched = held = 0
    for name, capture, timeout, expected in [
        ("dnp3/issue-8980-dnp3-framing-recovery", "input.pcap", 10, 3),
        ("issue-9194-nfs-xdr-pad-split", "input.pcap", 10, 7),
        ("smb1-02", "smb1_osx.pcap", 60, 6),
    ]:
        case = tests / name
        if name == "smb1-02":
            config = Path(reference).resolve().parents[1] / "suricata.yaml"
            options = ["-S", os.devnull, "--set", "stream.reassembly.depth=0"]
        else:
            config = case / "suricata.yaml"
            options = ["-S", case / "test.rules"]
        for mode in ("single", "autofp"):
            args = ["-c", config, "-r", case / capture, "-k", "none", "--runmode", mode, "--no-random", *options]
            if mode == "autofp":
                args += ["--set", "threading.set-cpu-affinity=yes",
                         "--set", "threading.cpu-affinity.worker-cpu-set.threads=4"]
            # The largest gap on either trace is less than 4,400 s.
            # The long control must close all flows at shutdown.
            for index in range(repeats + 1):
                paths = []
                for side, binary in enumerate((reference, rust)):
                    out = root / f"{case.name}-{mode}-{index}-{side}"
                    out.mkdir()
                    command = [binary, *args, "-l", out]
                    if index == 0:
                        command.extend(["--set", "flow-timeouts.tcp.closed=10000"])
                    with (out / "log").open("w") as log:
                        subprocess.run(command, check=True, stdout=log, stderr=log, timeout=30)
                    path = out / "eve.json"
                    paths.append(path)
                    flows = [e for e in events(path) if e["event_type"] == "flow"]
                    assert len(flows) == expected, (path, len(flows))
                    # AutoFP can stamp the summary with an earlier worker
                    # clock. Use the final wire time for the eligibility bound.
                    last = max(datetime.fromisoformat(e["flow"]["end"]) for e in flows)
                    for event in flows:
                        flow = event["flow"]
                        if flow["reason"] != "shutdown":
                            assert index and flow["reason"] == "timeout", (path, flow["reason"])
                            assert (event["proto"], flow["state"]) == ("TCP", "closed"), path
                            assert (last - datetime.fromisoformat(flow["end"])).total_seconds() >= timeout, path
                delta, left, right = compare(*paths, transform=clocks)
                assert left == right and left > expected, paths
                assert read_log(paths[0])[1] == read_log(paths[1])[1], paths
                if index == 0:
                    assert not delta, (paths, delta)
                    controls = paths
                    held += 1
                else:
                    ordinary += 1
                    matched += int(not delta)
                    for path, control in zip(paths, controls):
                        change, _, _ = compare(path, control, transform=after_deadline_check)
                        assert not change, (path, change)
    print(f"Matched {held} long timeout controls. With default deadlines {matched}/{ordinary} pairs matched "
          f"including flow reasons, {ordinary - matched} differed only on eligible expiry")


def check(reference, rust):
    with tempfile.TemporaryDirectory(dir="target", prefix="maintenance-") as tmp:
        root = Path(tmp).resolve()
        proxy_log(reference, rust, root)
        retirement(reference, rust, root)
        fixture(root / "traffic.pcap")
        (root / "test.rules").write_text("alert udp any any -> any 9000 (dsize:1; sid:1;)\n")
        cases = [("test", ["flow.managers=0", "flow.recyclers=-1"], ALL)]
        for mode in ("single", "autofp"):
            for name in ("managers", "recyclers"):
                for value in ("0", "-1", "1025", "bogus", "99999999999999999999999", "0x2"):
                    cases.append((mode, [f"flow.{name}={value}"], ALL))
            cases.append((mode, [], ALL))
            cases.append((mode, ["flow.hash-size=7"], ALL))
            cases.append((mode, ["flow.hash-size=1"], ALL))
            for types in ("alert", "stats", "flow", "netflow", "stats,alert", "stats,flow", ALL):
                cases.append((mode, ["flow.managers=2", "flow.recyclers=3"], types))
        for case in cases:
            expected = run(reference, root, *case)
            actual = run(rust, root, *case)
            assert actual == expected, (case, actual[:2], expected[:2])
        fixture(root / "traffic.pcap", batches=2)
        for mode in ("single", "autofp"):
            args = ["flow.recyclers=2", "max-pending-packets=64", "flow-timeouts.udp.established=10"]
            expected = run(reference, root, mode, args, ALL, batches=2)
            actual = run(rust, root, mode, args, ALL, batches=2, clock_sweep=True)
            assert actual == expected, (mode, actual[:2], expected[:2])
        total = ownership(reference, rust, root)
        for mode in ("single", "autofp"):
            expected, actual = [continuous(binary, root / f"series-{mode}-{side}", mode)
                                for side, binary in enumerate((reference, rust))]
            assert expected == actual, (mode, "continuous flow ownership or clock differs")
            if mode == "single":
                resumed = continuous(rust, root / "series-resumed", mode, paired=True)
                assert resumed == expected, "replay skipped a clock after waiting for input"
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = {kind: [pool.submit(refreshed, binary, root / f"refresh-{kind}-{i}", kind)
                              for i, binary in enumerate((reference, rust))]
                       for kind in ("udp", "reply", "tcp")}
            for kind, (before, after) in results.items():
                assert before.result() == after.result(), kind
        print("Matched deadline checks and shutdown on refreshed TCP and UDP flows")
        print("Matched idle timeouts over seven files and 201 flows in single and AutoFP")
        print("Matched the same timeout clocks with two short batches on resume in single mode")
    print(f"Matched thread ownership on {total} flows across unmapped tunnels, CONNECT and direct TLS")
    print(f"Matched {len(cases)} settings with 200 UDP flows and two 400-flow idle and shutdown replays")


if __name__ == "__main__":
    check(*sys.argv[1:])
