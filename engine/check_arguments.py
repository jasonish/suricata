"""Check release argv handling without starting a service or capture device."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def probes(options):
    # Use a valid local argument where getopt does immediate validation.
    values = {"--set": "test.setting=one", "-q": "0", "-k": "none", "--runmode": "single",
              "-l": ".", "--data-dir": ".", "--user": "nobody", "--group": "nobody",
              "--pcap-buffer-size": "4096", "--pcap-file-buffer-size": "8192",
              "--list-keywords": "csv", "--strict-rule-keywords": "classtype",
              "--pidfile": "test.pid", "--pfring-cluster-id": "2", "-d": "1000",
              "-F": "filter.txt", "-r": "filter.txt", "--reject-dev": "lo", "--unix-socket": "test.sock"}
    seen = set()
    for flag, kind in options.items():
        value = values.get(flag, "7" if "simulate-" in flag else "none0")
        long = flag.startswith("--")
        joined = flag + ("=" if long else "") + value
        valid = joined if kind != "0" else flag
        yield flag, "base", [valid, "-h"]
        if kind == "required_argument":
            yield flag, "separate", [flag, value, "-h"]
        elif kind == "optional_argument":
            yield flag, "bare", [flag, "-h"]
        elif long:
            yield flag, "extra", [joined, "-h"]
        if flag.startswith("--service-"):
            continue
        yield flag, "repeat", [valid, valid, "-h"]
        if long:
            for n in range(3, len(flag)):
                name = flag[:n]
                if name not in seen and name not in options:
                    seen.add(name)
                    yield flag, "prefix", [name + ("=" + value if kind != "0" else ""), "-h"]
    for flag in ["-r", "-l", "--data-dir", "-F", "--set"]:
        yield flag, "invalid", [flag, "missing", "-h"]
    for args in [["--version"], ["-V", "--build-info"], ["--build-info", "-V"], ["-Vh"], ["-hV"],
                 ["-vV", "--bad-option"], ["--build-i", "--unknown"], ["--help", "--unknown"],
                 ["--bad-option", "--help"], ["--runmode=bad", "--build-info"]]:
        yield args[0], "early", args

    for args in ([], ["-hvV"], ["-vvvvvh"], ["-vvvvv", "--help"], ["--list-runmodes", "-V"],
                 ["--list-run", "--bad"], ["--list-app-layer-hooks", "--list-runmodes"],
                 ["--list-keywords", "--list-runmodes"], ["-T", "--list-runmodes"],
                 ["-z"], ["-vZ"], ["-c"], ["-U"], ["-q"], ["--runmode"], ["--runm"],
                 ["--ca"], ["--set"], ["--bad=1"], ["--n", "-h"], ["-k", "bad", "-h"]):
        yield args[0] if args else "", "report", args


# Check the program name, version and messages before removing the build-specific
# fields. In particular, don't discard an extra warning or move it across streams.
LOCATION = re.compile(r" \[(?:(?:SCParseCommandLine|SetBpfStringFromFile):suricata\.c|GetIfaceMTU:util-ioctl\.c|"
                      r"suricata:engine/logging\.rs|ioctl:engine/pcap\.rs):\d+\]$", re.MULTILINE)


def output(program, version, build, proc, reference):
    def normalize(text):
        text = LOCATION.sub("", text)
        if reference:
            # Cargo has no configure switches. Preserve the disabled-feature
            # errors without the old instructions to reconfigure the C build.
            text = re.sub(r"(?<=not enabled\.) Make sure to pass --enable-(?:pfring|ipfw|unittests)"
                          r" to configure when building\.?$", "", text, flags=re.MULTILINE)
            text = text.replace("send reject packets from this interface",
                                "check the reject interface MTU (transmission unavailable)")
            text = text.replace("will descend into subdirectories when running in replay mode (-r)",
                                "check replay mode compatibility (scans top-level files only)")
        return text.replace(str(program), "SURICATA").replace(version, "VERSION")

    # Feature and build reports have their own inventory. A short-circuit
    # must still print exactly this binary's entire report.
    return ("BUILD" if proc.stdout == build else normalize(proc.stdout), normalize(proc.stderr))


def check(programs, options, out):
    # Includes Linux and disabled Windows options in the Linux reference.
    if not sys.platform.startswith("linux"):
        return
    programs = [p.resolve() for p in programs]
    versions, builds = [], []
    for program in programs:
        version = subprocess.check_output([program, "-V"], text=True, timeout=10)
        assert version.startswith("This is Suricata version ") and version.count("\n") == 1
        versions.append(version.removeprefix("This is Suricata version ").strip())
        build = subprocess.check_output([program, "--build-info"], text=True, timeout=10)
        assert build.startswith(version) and "Features:" in build
        builds.append(build)
    rows = ["option\tform\targv\tstatus"]
    with tempfile.TemporaryDirectory(dir=out) as folder:
        (Path(folder) / "filter.txt").write_text("udp\n")
        for flag, form, argv in probes(options):
            results = [subprocess.run([p, *argv], cwd=folder, text=True, capture_output=True, timeout=10)
                       for p in programs]
            statuses = [r.returncode for r in results]
            if statuses[0] != statuses[1]:
                raise AssertionError((argv, statuses, [r.stderr[:220] for r in results]))
            reports = [output(p, version, build, proc, i == 0)
                       for i, (p, version, build, proc) in enumerate(zip(programs, versions, builds, results))]
            if reports[0] != reports[1]:
                for stream, left, right in zip(("stdout", "stderr"), *reports):
                    if left == right:
                        continue
                    offset = next((i for i, (a, b) in enumerate(zip(left, right)) if a != b),
                                  min(len(left), len(right)))
                    raise AssertionError((argv, stream, offset, left[offset:offset+155], right[offset:offset+155]))
            rows.append(f"{flag}\t{form}\t{json.dumps(argv)}\t{statuses[0]}")
    (out / "argument-cases.tsv").write_text("\n".join(rows) + "\n")
    print(f"Matched {len(rows) - 1} option, prefix, repetition and early report cases including stdout and stderr")


def settings(programs, folder, pair):
    small = folder / "small.yaml"
    small.write_text("%YAML 1.1\n---\ncheckpoint: x\n")
    filt = folder / "filter"
    filt.write_text("# comment\r\nudp # another\n  and port 123 \t \r\n")
    capture = Path("../../verify/master/tests/detect-icmp-id-01/input.pcap").resolve()
    empty = folder / "empty.pcap"
    empty.write_bytes(capture.read_bytes()[:24])
    cases = [
        ["-r", capture, "-F", filt, "--set", "pcap-file.checksum-checks=no"],
        ["-F", filt, "-r", empty, "--set", "x = two", "--set", f"pcap-file.file={capture}"],
        ["--pcap-buffer-size=8192", "--set", "x=one", "--pcap-buffer-size", "3MiB"],
        ["--pcap-buffer-size=-1", "--set", "pcap.buffer-size=1024"],
        ["--init-errors-fatal", "--set", "engine.init-failure-fatal=0"],
        ["--set", "engine.init-failure-fatal=no", "--init-errors-fatal"],
        ["--runmode=unavailable", "--strict-rule-keywords=classtype", "--no-random"],
        ["--pcap-file-continuous", "--set", "pcap-file.continuous=no", "--pcap-file-recursive"],
        ["--pcap-file-recursive", "--set", "x=1", "--pcap-file-delete", "--pcap-file-recursive"],
        ["--set", "pcap-file.buffer-size=1kb", "--pcap-file-buffer-size", "128kb"],
        ["-F", filt, "--set", "bpf-filter=ip", "--", "icmp"],
        ["--set", "x=1", "--", "udp", "-V", "or", "tcp"],
    ]
    if sys.platform.startswith("linux"):
        cases.extend([["--unix-socket=here", "--set", "unix-command.filename=other"],
                      ["--unix-socket"], ["--unix-socket="], ["--reject-dev=lo"]])
    for index, args in enumerate(cases):
        pair(f"ordered-{index}", ["-c", small, "--dump-config", *args], dump=True)

    rules = folder / "ordered.rules"
    rules.write_text("alert icmp any any -> any any (itype:8; sid:123;)\n" +
                     "".join(f'alert udp any any -> any any (content:"sample{i}"; sid:{200+i};)\n'
                             for i in range(20)))
    runs = [
        (["-r", capture, "--set", f"pcap-file.file={empty}"], 0),
        (["-r", empty, "--set", f"pcap-file.file={capture}"], 1),
        (["--set", f"pcap-file.file={empty}", "-r", capture], 1),
        (["-r", capture, "-F", filt], 0),
        (["-r", capture, "-F", filt, "icmp"], 1),
        (["-r", capture, "--set", "bpf-filter=udp", "--", "icmp"], 1),
        (["-r", capture, "--qa-skip-prefilter"], 1),
    ]
    for args, packets in runs:
        for binary in programs:
            with tempfile.TemporaryDirectory(dir=folder) as log:
                cmd = [binary, "-c", "engine/suricata.yaml", "-l", log, "-S", rules, "-k", "none", *args]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                assert result.returncode == 0, (args, result.stderr[-240:])
                events = list(map(json.loads, (Path(log) / "eve.json").read_text().splitlines()))
                sids = [e["alert"]["signature_id"] for e in events if e["event_type"] == "alert"]
                assert sids == [123] * packets, (binary, args, sids)
                stats = [e["stats"] for e in events if e["event_type"] == "stats"][-1]
                assert stats["decoder"]["pkts"] == packets, (binary, args)
    print(f"Matched {len(cases)} ordered dumps and {len(runs)} effective file and filter selections")

def rule_startup(programs, folder, pair):
    capture = Path("../../verify/master/tests/detect-icmp-id-01/input.pcap").resolve()
    mixed = folder / "startup.rules"
    mixed.write_text("alert icmp any any -> any any (unknown:1; sid:1;)\n"
                     "alert icmp any any -> any any (itype:8; sid:2;)\n"
                     "alert icmp any any -> any any (sid:0;)\n")
    missing = folder / "absent.rules"
    threshold = folder / "invalid.threshold"
    threshold.write_text("not a threshold directive\n")
    disable = ["--set", "engine.init-failure-fatal=no"]
    strict = ["--init-errors-fatal"]
    replay = ["-r", capture, "-k", "none"]
    base = ["-c", "engine/suricata.yaml", "-l", folder]
    checks = [
        (["-T"], False), (["-T", *disable], True), ([*disable, "-T"], False),
        (["--engine-analysis"], True), (["--engine-analysis", *strict], False),
        ([*replay, *strict], False), ([*replay, *disable, *strict], False),
    ]
    for index, (args, success) in enumerate(checks):
        for flag in ("-S", "-s"):
            for path in (mixed, missing):
                pair(f"startup-{index}{flag}-{path.stem}", [*base, flag, path, *args], success=success)
    small = folder / "small.yaml"
    good = folder / "ordered.rules"
    for index, (args, success) in enumerate([
        ([], True), (["-S", good], False), (["-S", good, *disable], True),
        (["-S", good, "--set", f"threshold-file={folder / 'missing.config'}"], True),
    ]):
        pair(f"threshold-startup-{index}", ["-c", small, "-l", folder, "-T",
                                           "--set", f"threshold-file={threshold}", *args], success=success)
    for binary in programs:
        for args in ([], [*strict, *disable]):
            with tempfile.TemporaryDirectory(dir=folder) as log:
                cmd = [binary, "-c", "engine/suricata.yaml", "-l", log, "-S", mixed, *replay, *args]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                assert result.returncode == 0, (binary, result.stderr[-240:])
                events = list(map(json.loads, (Path(log) / "eve.json").read_text().splitlines()))
                assert [e["alert"]["signature_id"] for e in events if e["event_type"] == "alert"] == [2]
                stats = [e["stats"] for e in events if e["event_type"] == "stats"][-1]
                engine = stats["detect"]["engines"][0]
                assert (engine["rules_loaded"], engine["rules_failed"]) == (1, 2), (binary, engine)
    print("Matched 32 rule and threshold startup cases and two mixed-rule replays")
