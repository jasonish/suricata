"""Compare startup diagnostics, severity thresholds and early log creation."""
import re
from pathlib import Path
import json
import subprocess
import sys
import tempfile

from check_dataset_limits import fixture


def check_dispositions(reference, native):
    # Inspect the kernel's dispositions in a running service. SIGSEGV
    # can already be caught by the Rust runtime for stack overflow.
    # SIGABRT tells us when Suricata has installed its own handlers.
    import signal
    from control_replay import active

    if not Path("/proc/self/status").exists():
        return
    cases = (("", (), True), ("no", (), False), ("yes", (), True),
             ("no", ("--set", "logging.stacktrace-on-signal=true"), True),
             ("yes", ("--set", "logging.stacktrace-on-signal=false"), False))
    for binary in (reference, native):
        for trace, extra, enabled in cases:
            config = "%YAML 1.1\n---\nunix-command: {enabled: yes}\n"
            if trace:
                config += f"logging:\n  stacktrace-on-signal: {trace}\n"
            with tempfile.TemporaryDirectory(prefix="sc-trace-") as tmp:
                with active(binary, Path(tmp), config, "", extra=extra) as (_, _, _, proc):
                    status = Path(f"/proc/{proc.pid}/status").read_text().splitlines()
                    caught = int(next(line.split()[1] for line in status if line.startswith("SigCgt:")), 16)
                    assert bool(caught & (1 << (signal.SIGABRT - 1))) == enabled, (binary, trace, extra)
                    if enabled:
                        assert caught & (1 << (signal.SIGSEGV - 1)), (binary, trace, extra)
    print(f"Matched {len(cases)} active signal configurations without raising a fatal signal")


def run(binary, args, outputs, global_level, settings, invalid):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp).resolve()
        config = "%YAML 1.1\n---\nlogging:\n" + global_level + "  outputs:\n" + outputs + settings
        (root / "test.yaml").write_text(config)
        (root / "test.rules").write_text("alert tcp any any -> any any (flowbits:set,x; flowbits:isset,x; sid:1;)\n" if not invalid else "alert tcp any any -> any any (sid:0;)\n")
        fixture(root / "input.pcap", [b"example.test"])
        p = subprocess.run([Path(binary).resolve(), "-c", "test.yaml", "-S", "test.rules", "-l", ".", *args],
                           cwd=root, text=True, capture_output=True, timeout=10)
        logs = {f.name: records(f) for f in root.glob("*.log")}
        return p.returncode, (root / "eve.json").exists(), logs


FILE = """    - file:
        type: json
        filename: events.log
"""

ANALYSIS = "engine-analysis:\n  rules: yes\n"
EVE = "outputs:\n  - eve-log:\n      enabled: yes\n      types: [alert]\n"


def records(path):
    if path.name == "warnings.log":
        return path.read_text().splitlines()
    rows = []
    for event in map(json.loads, path.read_text().splitlines()):
        assert event["event_type"] == "engine" and event["timestamp"]
        engine = event["engine"]
        message = engine["message"]
        # Verbose builds report different sets of internal initialization
        # steps. Compare output setup, rule and alert totals at Info level.
        if event["log_level"] in {"Info", "Perf", "Config", "Debug"} and not re.match(
                r"\d+ (rule files processed|signatures processed)|\S+ output device |Alerts: ", message):
            continue
        message = re.sub(r" \([0-9a-f]+ [0-9-]+\) running in ", " running in ", message)
        rows.append((event["log_level"], engine["module"], engine["thread_name"], message))
    return rows


def check(reference, native):
    count = 0
    for cmd in [["-T"], ["--engine-analysis"], ["-r", "input.pcap", "--runmode", "single"]]:
        for extra, outputs, level, settings, invalid in [
            ([], FILE, "", ANALYSIS, False),
            ([], FILE + "        enabled: yes\n", "", ANALYSIS + EVE, False),
            ([], FILE + "        enabled: no\n", "", ANALYSIS, False),
            ([], FILE + "        level: warning\n", "", ANALYSIS, False),
            ([], FILE + "        level: Error\n", "", ANALYSIS, False),
            ([], FILE, "  default-log-level: None\n", ANALYSIS, False),
            ([], FILE, "  default-log-level: info\n", ANALYSIS, False),
            ([], FILE, "  default-log-level: info\n", ANALYSIS + EVE, False),
            ([], FILE, "  default-log-level: info\n", ANALYSIS + EVE.replace("[alert]", "[alert, stats]"), False),
            ([], FILE, "  default-log-level: info\n", ANALYSIS + EVE +
             "  - fast:\n      enabled: yes\n      filename: fast.txt\n"
             "  - stats:\n      enabled: yes\n      filename: counters.txt\n", False),
            ([], FILE, "", ANALYSIS + "stats:\n  enabled: no\n", False),
            ([], FILE, "", ANALYSIS + EVE.replace("[alert]", "[stats]"), False),
            ([], FILE + "        level: invalid\n", "", ANALYSIS, False),
            ([], FILE, "  default-log-level: invalid\n", ANALYSIS, False),
            ([], FILE.replace("        filename: events.log\n", ""), "", ANALYSIS, False),
            (["-v"], FILE + "        level: error\n", "", ANALYSIS, False),
            ([], FILE + """    - file:
        enabled: yes
        level: warning
        format: "%T|%D|%d|%S|%M"
        filename: warnings.log
""", "", ANALYSIS, False),
            (["--init-errors-fatal"], FILE, "", ANALYSIS + EVE, True),
        ]:
            args = [*cmd, *extra]
            a, b = [run(binary, args, outputs, level, settings, invalid) for binary in (reference, native)]
            assert a == b, (count, args, outputs, level, settings, a, b)
            count += 1
    print(f"Matched {count} engine log configurations")


def startup(binary, mode, verbose, ips, section=ANALYSIS, trace='no', catalog=None, fatal=False, packets=1):
    # Keep paths the same, including their spelling in engine messages.
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp).resolve()
        (root / "config.yaml").write_text("""%YAML 1.1
---
logging:
  default-log-level: config
""" + (f"  stacktrace-on-signal: {trace}\n" if trace else "") + """  outputs:
""" + FILE + EVE.replace("types: [alert]", "types: [alert, stats]") + section)
        (root / "test.rules").write_text("alert udp any any -> any any (sid:1;)\n")
        fixture(root / "input.pcap", [b"example.test"] * packets)
        args = [Path(binary).resolve(), "-c", "config.yaml", "-l", ".", "-S", "test.rules",
                "--no-random", "--set", "threading.detect-thread-ratio=0.2", "-k", "none"]
        if catalog:
            key, contents = catalog
            path = root / "catalog file"
            if contents == "directory":
                path.mkdir()
            elif contents is not None:
                path.write_text(contents)
            args.extend(["--set", f"{key}={path.name}"])
        if fatal:
            args.append("--init-errors-fatal")
        if verbose:
            args.append("-vvv")
        if ips:
            args.append("--simulate-ips")
        if mode in ("single", "autofp"):
            args.extend(["-r", "input.pcap", "--runmode", mode])
        else:
            args.extend(mode.split())
        result = subprocess.run(args, cwd=root, capture_output=True, timeout=30)
        rows = []
        workers = []
        with (root / "events.log").open() as log:
            for row in map(json.loads, log):
                assert row["event_type"] == "engine" and row["timestamp"]
                entry = row["engine"]
                message = re.sub(r" \([0-9a-f]+ [0-9-]+\) running in ", " running in ", entry["message"])
                message = re.sub(r"^time elapsed \d+\.\d+s$", "time elapsed", message)
                # On a short capture the reader can report EOF
                # before the coordinator announces the thread counts.
                target = workers if entry["module"] == "threads" else rows
                target.append((row["log_level"], entry["module"], entry.get("thread_name"), message))
        return (result.returncode, sorted(p.name for p in root.iterdir()), rows, workers)


def check_startup(reference, native):
    from difflib import unified_diff
    count = 0

    def pair(*options, failure=False, **settings):
        nonlocal count
        a, b = [startup(binary, *options, **settings) for binary in (reference, native)]
        assert a[0] == b[0] == int(failure), (options, settings, a[:2], b[:2])
        assert a[1] == b[1] and a[3] == b[3], (options, a[1::2], b[1::2])
        if a[2] != b[2]:
            delta = unified_diff(list(map(str, a[2])), list(map(str, b[2])), n=1)
            raise AssertionError((options, list(delta)[:12]))
        count += 1
        return a[2]

    for mode in ("single", "autofp", "-T", "--engine-analysis"):
        for verbose in (False, True):
            for ips in (False, True):
                pair(mode, verbose, ips)
    for mode in ("single", "autofp"):
        for packets in (999, 1000, 1001):
            rows = pair(mode, True, False, packets=packets)
            samples = [i for i, row in enumerate(rows) if row[1] == "checksum"]
            assert len(samples) == int(packets >= 1000), (mode, packets, samples)
            if samples:
                assert samples[0] < next(i for i, row in enumerate(rows) if "end of file reached" in row[-1])
    for mode in ("--engine-analysis", "-T --engine-analysis", "--engine-analysis --dump-features"):
        for section in ("", "engine-analysis: {}\n", "engine-analysis: no\n",
                        "engine-analysis: {rules: warnings-only, rules-fast-pattern: On}\n"):
            pair(mode, False, False, section, failure=not section)
    # Only configuration test mode requires both catalogs to load.
    # Analysis takes precedence over -T. A line ending quoted inside an
    # error must stay in a single JSON record, even for multiple errors.
    for key in ("classification-file", "reference-config-file"):
        name = "classification" if key == "classification-file" else "reference"
        oversized = f"config {name}: " + ("x" * 64) + (", test, 2\n" if name == "classification" else " test\n")
        for contents in (None, "unknown\nanother\n", oversized, "directory", "# empty\n"):
            malformed = contents not in ("directory", "# empty\n")
            for mode in ("-T", "-T --set engine.init-failure-fatal=no", "single", "--engine-analysis -T"):
                failure = malformed and mode.startswith("-T")
                rows = pair(mode, True, False, catalog=(key, contents), fatal=mode == "single", failure=failure)
                assert any(r[-1] == "initializing detection engine failed." for r in rows) == failure
    # Compare the default and explicit opt-in where both builds have the
    # optional local unwinder. No signals are sent to either process.
    if sys.platform.startswith("linux") and all(
            "libunwind.so" in subprocess.check_output(["readelf", "-d", binary], text=True)
            for binary in (reference, native)):
        check_dispositions(reference, native)
        for mode in ("-T", "single", "autofp"):
            for trace in ("", "yes", "no"):
                rows = pair(mode, True, False, ANALYSIS, trace)
                messages = [row[-1] for row in rows]
                assert messages.count("Preparing unexpected signal handling") == int(trace != "no")
    print(f"Matched {count} full engine logging sequences and output inventories")


if __name__ == "__main__":
    check(*sys.argv[1:])
    check_startup(*sys.argv[1:])
