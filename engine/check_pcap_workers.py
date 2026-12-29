"""Check capture ownership, packet ordering, profiles and accounting under AutoFP."""
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from audit_records import compare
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
    for (seconds, host), packet in indexed_packets(data, order, 29):
        frames[host].append((seconds, packet))
    return frames


def indexed_packets(data, order, size):
    offset = 24
    while offset < len(data):
        seconds, host, caplen, length = struct.unpack_from(order + "IIII", data, offset)
        assert caplen == length == size
        offset += 16
        packet = data[offset:offset + length]
        assert len(packet) == length
        yield (seconds, host), packet
        offset += length


def alert_paths(binary, out, source, first, compression, collision=False):
    out.mkdir()
    pattern = "trace.pcap.%n" if collision else "trace.pcap.%n-%t"
    config = CONFIG.format(mode="multi", compression=compression, conditional="all",
                           pattern=pattern, options="limit: 1")
    config = config.replace("        - stats:", "        - alert\n        - stats:")
    if first:
        eve = config.index("  - eve-log:")
        pcap = config.index("  - pcap-log:")
        config = config[:eve] + config[pcap:] + config[eve:pcap]
    (out / "test.yaml").write_text(config)
    args = [binary, "-c", out / "test.yaml", "-l", out, "-r", out.parent / "large.pcap",
            "--runmode", "autofp", "--set", "max-pending-packets=10", "--no-random", "-k", "none",
            "-S", out.parent / "all.rules"]
    subprocess.run(args, check=True, capture_output=True, timeout=30)
    log = out / "eve.json"
    events = [json.loads(line) for line in log.read_text().splitlines()]
    stats = events.pop()["stats"]
    assert stats["pcap_log"]["written"] == stats["detect"]["alert"] == len(events) == len(source)

    # Compare writer partitions using the actual packets. The worker
    # number and the timestamp from the shared replay clock may vary.
    streams = defaultdict(list)
    names = {}
    for path in out.glob("trace.pcap.*"):
        worker = int(path.name.split(".")[2].split("-")[0])
        data = subprocess.check_output(["lz4", "-dc", path]) if compression == "lz4" else path.read_bytes()
        indexes = []
        for stamp, frame in indexed_packets(data, "<", 1024):
            index, original = source[stamp]
            assert frame == original, (path, index)
            indexes.append(index)
        assert indexes and indexes == sorted(indexes), path
        streams[worker].append((indexes[0], indexes, path))
        names[str(path)] = indexes[0]
    assert set(streams) == {1, 2, 3, 4}, out
    expected = {}
    for files in streams.values():
        assert len(files) == (2 if compression == "none" else 1), files[0][2]
        previous = None
        for _, indexes, path in sorted(files):
            for index in indexes:
                assert index not in expected
                expected[index] = str(path) if first else previous
                previous = str(path)
        if collision:
            assert previous.endswith(".1"), previous
    assert len(expected) == len(source)
    for event in events:
        index = event["pcap_cnt"]
        path = expected.pop(index)
        if path is None:
            assert "capture_file" not in event, (log, index)
        else:
            assert event.get("capture_file") == path, (log, index, path, event.get("capture_file"))
    assert not expected, log
    return log, names


def rotation(reference, native, root):
    # Give each worker enough packets to rotate once after the replay
    # clock advances. Check both outputs around the rotation boundary.
    capture = root / "large.pcap"
    fixture(capture, batches=4, udp_padding=995)
    source = {stamp: (i, packet) for i, (stamp, packet)
              in enumerate(indexed_packets(capture.read_bytes(), ">", 1024), 1)}
    assert len(source) == 6400
    (root / "all.rules").write_text('alert udp any any -> any any (dsize:>0; sid:1;)\n')

    def normalize(path, event):
        if "capture_file" in event:
            event["capture_file"] = names[path][event["capture_file"]]

    for first in (True, False):
        for compression in ("none", "lz4"):
            folder = f"rotate-{first}-{compression}"
            a, left = alert_paths(reference, root / (folder + "-ref"), source, first, compression)
            b, right = alert_paths(native, root / (folder + "-rust"), source, first, compression)
            names = {a: left, b: right}
            diff, n, m = compare(a, b, transform=normalize)
            assert not diff and n == m == len(source), (folder, diff)
        # The Rust writer protects existing files when the same name
        # would be used again. Keep every packet across both openings.
        alert_paths(native, root / f"collision-{first}", source, first, "none", collision=True)
    print("Matched 25,600 worker alert paths and checked 12,800 more across protected rotations")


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


def failed_open(binary, root, label, compression, mode, *, recover=False, random=False):
    from check_directory import wait_for

    out = root / label
    out.mkdir()
    files = out / "pcaps"
    files.mkdir(mode=0o555)
    # Run PCAP before EVE so the alerts include the selected file.
    pattern = "trace.pcap" if mode == "normal" else "trace.pcap.%n-%t"
    config = CONFIG.format(mode=mode, pattern=pattern, compression=compression,
                           conditional="all", options="dir: pcaps")
    config = config.replace("      types:", "      types:\n        - alert")
    eve, pcap = config.index("  - eve-log:"), config.index("  - pcap-log:")
    config = config[:eve] + config[pcap:] + config[eve:pcap]
    config += """
logging:
  outputs:
    - file:
        enabled: yes
        level: info
        filename: engine.json
        type: json
"""
    (out / "test.yaml").write_text(config)
    source, events = out / "traffic.pcap", out / "eve.json"
    fixture(source, hosts=1)
    args = [binary, "-c", out / "test.yaml", "-l", out, "--runmode", "single" if recover else "autofp",
            "-k", "none", "-S", root / "denied.rules"]
    if not random:
        args.append("--no-random")
    with (out / "run.log").open("w") as log:
        if not recover:
            subprocess.run([*args, "-r", source], check=True, stdout=log, stderr=subprocess.STDOUT, timeout=30)
        else:
            inputs = out / "inputs"
            inputs.mkdir()
            args += ["-r", inputs, "--pcap-file-continuous", "--pcap-file-delete",
                     "--set", "pcap-file.delay=1", "--set", "pcap-file.poll-interval=1"]
            proc = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
            try:
                data = bytearray(source.read_bytes())
                for index in range(3):
                    # Repeat the open, change errno, then allow recovery.
                    # Use a distinct second so a renamed capture is visible.
                    if index == 1:
                        assert not any(files.iterdir())
                        files.rename(out / "readonly")
                    if index == 2:
                        files.mkdir()
                    for i in range(8):
                        struct.pack_into(">I", data, 24 + i * (16 + 29), 100 + 10 * index + i)
                    source.write_bytes(data)
                    os.utime(source, (100 + index, 100 + index))
                    ready = inputs / f"{index}.pcap"
                    source.rename(ready)
                    wait_for(proc, lambda: not ready.exists())
                proc.terminate()
                assert proc.wait(timeout=15) == 0
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

    rows = list(map(json.loads, events.read_bytes().splitlines()))
    stats = rows.pop()["stats"]
    count = 24 if recover else 8
    assert stats["decoder"]["pkts"] == count and stats["detect"]["alert"] == count // 2, out
    assert stats["pcap_log"] == {"written": 8 if recover else 0, "filtered_bpf": 0}, out
    profile = (out / "profile.txt").read_text()
    ops = dict(re.findall(r"^(open|close|handles|write|lock|unlock)\s+(\S+)", profile, re.M))
    locks = count + (1 if recover else 4) if mode == "normal" else 0
    assert ops == {"open": "1", "close": str(int(recover)), "handles": str(int(recover)),
                   "write": "8" if recover else "0", "lock": str(locks), "unlock": str(locks)}, (out, ops)
    names = {Path(row["capture_file"]) for row in rows if row["event_type"] == "alert"}
    assert len(names) == 1 and len(rows) == count // 2, (out, names)
    path = names.pop()
    suffix = ".lz4" if compression == "lz4" else ""
    prefix = r"trace\.pcap\." + (r"\d+-" if mode == "multi" else "")
    assert path.parent == files and re.fullmatch(prefix + r"100\.1" + re.escape(suffix), path.name), path
    if recover:
        assert list(files.iterdir()) == [path]
        stored = subprocess.check_output(["lz4", "-dc", path]) if suffix else path.read_bytes()
        assert records(stored, "<") == records(data, ">"), out
    else:
        assert not any(files.iterdir()), out

    engine = list(map(json.loads, (out / "engine.json").read_bytes().splitlines()))
    errors = [row["engine"] for row in engine if row.get("log_level") == "Error"]
    if suffix:
        expected = ["Error opening file for compressed output: Permission denied"]
        if recover:
            expected.append("Error opening file for compressed output: No such file or directory")
    else:
        expected = [f"Error opening dump file {path}: Permission denied"]
    assert [err["message"] for err in errors] == expected, (out, errors)
    assert all(err["module"] == "log-pcap" for err in errors), errors
    if not recover:
        workers = {k: v for k, v in stats["threads"].items() if k.startswith("W#")}
        assert len(workers) == 4
        owner, = [k for k, v in workers.items() if v["detect"]["alert"] == 4 and v["flow"]["udp"] == 1]
        assert errors[0]["thread_name"] == owner, (out, errors, owner)
        return owner


def open_errors(reference, rust, root):
    if os.geteuid() == 0:
        print("Skipping read-only PCAP directory checks as root")
        return
    (root / "denied.rules").write_text('alert udp any any -> any 9000 (dsize:1; sid:1;)\n')
    for compression in ("none", "lz4"):
        for mode in ("normal", "multi"):
            label = f"denied-{mode}-{compression}"
            for random in (False, True):
                owners = [failed_open(program, root, f"{label}-{random}-{side}", compression, mode,
                                      random=random) for side, program in enumerate((reference, rust))]
                assert random or owners[0] == owners[1], (label, owners)
        for side, program in enumerate((reference, rust)):
            failed_open(program, root, f"recover-{compression}-{side}", compression, "normal", recover=True)
    print("Matched 8 PCAP open errors by worker and 2 directory replay recoveries")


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
    rotation(reference, native, root.resolve())
    restarts(reference, root, "ref")
    restarts(native, root, "rust")
    validate(reference, root, "ref")
    validate(native, root, "rust")
    open_errors(reference, native, root.resolve())
    print("Matched 4 AutoFP PCAP replays on 4 workers, packet bytes, profiles, 3 restarts and 5 option errors")


if __name__ == "__main__":
    main(*sys.argv[1:])
