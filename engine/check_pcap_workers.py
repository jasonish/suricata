"""Check capture ownership, packet ordering, profiles and accounting under AutoFP."""
from collections import defaultdict
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from check_workers import fixture


CONFIG = """%YAML 1.1
---
threading:
  set-cpu-affinity: yes
  cpu-affinity:
    worker-cpu-set:
      threads: 4
profiling:
  pcap-log:
    enabled: yes
    filename: profile.txt
    append: no
outputs:
  - eve-log:
      enabled: yes
      types:
        - stats:
            threads: yes
            null-values: yes
  - pcap-log:
      enabled: yes
      filename: {pattern}
      mode: {mode}
      compression: {compression}
      conditional: {conditional}
      ts-format: usec
      {options}
"""


def run(binary, root, label, mode, compression, conditional, pattern, options):
    out = root / label
    out.mkdir()
    config = out / "test.yaml"
    config.write_text(CONFIG.format(**locals()))
    args = [binary, "-c", config, "-l", out, "-r", root / "in.pcap", "--runmode", "autofp",
            "-S", root / "test.rules", "-k", "none", "--no-random"]
    with (out / "run.log").open("w") as log:
        subprocess.run(args, check=True, stdout=log, stderr=subprocess.STDOUT, timeout=30)
    stats = json.loads((out / "eve.json").read_text())["stats"]
    workers = [v for k, v in sorted(stats["threads"].items()) if k.startswith("W#")]
    assert len(workers) == 4 and stats["detect"]["alert"] == 100, out
    assert stats["decoder"]["pkts"] == 1600, out
    filtered = "bpf-filter" in options
    frames = 1600 if conditional == "all" else 600
    kept = frames // 2 if filtered else frames
    assert stats["pcap_log"] == {"written": kept, "filtered_bpf": frames - kept}, out
    per_worker = [w["pcap_log"]["written"] for w in workers]
    assert sum(per_worker) == kept, out
    for part in workers:
        counts = part["pcap_log"]
        assert counts["filtered_bpf"] == (counts["written"] if filtered else 0), out

    # File numbers reflect writer startup order. Compare the partition
    # of conversations across files, wire order within each conversation
    # and the counters for each named worker, including after compression.
    flows, sizes, numbers, tids = {}, [], set(), set()
    partitions = []
    for path in out.glob("trace.pcap.*"):
        assert (path.suffix == ".lz4") == (compression == "lz4"), path
        match = re.fullmatch(re.escape(pattern).replace("%n", r"(?P<n>\d+)").replace(
            "%i", r"(?P<i>\d+)").replace("%t", r"\d+\.\d+") +
            (r"\.\d+\.\d+" if mode == "normal" else ""), path.name.removesuffix(".lz4"))
        assert match, path
        if "%n" in pattern:
            numbers.add(int(match["n"]))
        if "%i" in pattern:
            tids.add(int(match["i"]))
        data = subprocess.check_output(["lz4", "-dc", str(path)]) if compression == "lz4" else path.read_bytes()
        assert struct.unpack_from("<IHHIIII", data) == (0xA1B2C3D4, 2, 4, 0, 0, 262144, 101), path
        parts = records(data, "<")
        assert not flows.keys() & parts.keys(), path
        sizes.append(sum(map(len, parts.values())))
        partitions.append(sorted(parts))
        flows.update(parts)
    assert sorted(sizes) == sorted(per_worker if mode == "multi" else [kept]), out
    if "%n" in pattern:
        assert numbers == set(range(1, 5)), out
    if "%i" in pattern:
        assert len(tids) == 4 and min(tids) > 0, out
    source = records((root / "in.pcap").read_bytes(), ">")
    if conditional == "alerts":
        source = {host: seq[2:] for host, seq in source.items() if host <= 100}
    if filtered:
        direction = int("src port" in options)
        source = {host: seq[direction::2] for host, seq in source.items()}
    assert flows == source, out

    profile = (out / "profile.txt").read_text()
    assert profile.count("Operation ") == 1, out
    assert f"Overall: {45 * frames} bytes written, average 45 bytes per write." in profile, out
    ops = dict(re.findall(r"^(open|close|handles|write|lock|unlock)\s+(\S+)", profile, re.M))
    for key in ("open", "close", "handles"):
        assert int(ops[key]) == len(sizes), (out, ops)
    assert ops["write"] == ("1.6k" if frames == 1600 else "600"), (out, ops)
    assert ops["lock"] == ops["unlock"], (out, ops)
    assert (ops["lock"] == "0") == (mode == "multi"), (out, ops)
    return flows, ops, stats["pcap_log"], sorted(partitions), per_worker


def records(data, order):
    # check_workers.fixture uses the host number as the microsecond field.
    frames = defaultdict(list)
    offset = 24
    while offset < len(data):
        seconds, host, caplen, length = struct.unpack_from(order + "IIII", data, offset)
        assert caplen == length == 29
        offset += 16
        packet = data[offset:offset + length]
        assert len(packet) == length
        frames[host].append((seconds, packet))
        offset += length
    return frames


def validate(binary, root, side):
    cases = [("multi", "trace.pcap", ""), ("normal", "trace.pcap.%x", ""),
             ("multi", "trace.%n-%n-%n-%n-%t", ""), ("normal", "trace.pcap", "max-files: 0"),
             ("normal", "trace.pcap", "max-files: 4294967296")]
    for i, (mode, pattern, options) in enumerate(cases):
        out = root / f"invalid-{side}-{i}"
        out.mkdir()
        config = out / "test.yaml"
        config.write_text(CONFIG.format(mode=mode, compression="none", conditional="all",
                                        pattern=pattern, options=options))
        with (out / "run.log").open("w") as log:
            status = subprocess.run([binary, "-c", config, "-l", out, "-r", root / "in.pcap",
                                     "-S", root / "test.rules", "-k", "none"],
                                    stdout=log, stderr=subprocess.STDOUT, timeout=30)
        assert status.returncode == 1 and not list(out.glob("trace*")), out


def restarts(binary, root, side):
    out = root / f"rings-{side}"
    out.mkdir()
    config = out / "test.yaml"
    config.write_text(CONFIG.format(mode="multi", compression="lz4", conditional="all",
                                    pattern="trace.pcap.%t-%n", options="max-files: 2"))
    source = out / "input.pcap"
    original = (root / "in.pcap").read_bytes()
    for offset in (0, 1000, 2000):
        data = bytearray(original)
        for pos in range(24, len(data), 45):
            seconds, = struct.unpack_from(">I", original, pos)
            struct.pack_into(">I", data, pos, seconds + offset)
        source.write_bytes(data)
        with (out / "run.log").open("a") as log:
            subprocess.run([binary, "-c", config, "-l", out, "-r", source, "--runmode", "autofp",
                            "-S", root / "test.rules", "-k", "none", "--no-random"],
                           check=True, stdout=log, stderr=subprocess.STDOUT, timeout=30)
        rings = defaultdict(list)
        owners = defaultdict(dict)
        for path in out.glob("trace.pcap.*"):
            match = re.fullmatch(r"trace\.pcap\.(\d+)\.\d+-(\d+)\.lz4", path.name)
            assert match, path
            secs, number = map(int, match.groups())
            rings[number].append(secs)
            part = records(subprocess.check_output(["lz4", "-dc", str(path)]), "<")
            assert not owners[secs].keys() & part.keys(), path
            owners[secs].update(part)
        assert sorted(rings) == [1, 2, 3, 4], out
        for times in rings.values():
            assert sorted(times) == list(range(max(0, offset - 1000) + 100, offset + 101, 1000)), (out, rings)
        assert owners[100 + offset] == records(data, ">"), out


def main(reference, native):
    root = Path(tempfile.mkdtemp(prefix="pcap-workers.", dir="target"))
    print(root, flush=True)
    fixture(root / "in.pcap")
    (root / "test.rules").write_text('alert udp any 10001:10100 -> any 9000 (content:"|02|"; sid:1;)\n')
    for i, job in enumerate([
            ("normal", "none", "all", "trace.pcap", ""),
            ("multi", "lz4", "all", "trace.pcap.%n-%t", "bpf-filter: dst port 9000"),
            ("multi", "none", "alerts", "trace.pcap.%t-%n-%i", ""),
            ("normal", "lz4", "alerts", "trace.pcap", "bpf-filter: src port 9000")]):
        assert run(reference, root, f"{i}-ref", *job) == run(native, root, f"{i}-rust", *job), job
    restarts(reference, root, "ref")
    restarts(native, root, "rust")
    validate(reference, root, "ref")
    validate(native, root, "rust")
    print("Matched 4 AutoFP PCAP replays on 4 workers, packet bytes, profiles, 3 restarts and 5 option errors")


if __name__ == "__main__":
    main(*sys.argv[1:])
