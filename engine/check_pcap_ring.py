"""Compare retained PCAPs across restarts and verify input ownership."""
from pathlib import Path
import json
import os
import struct
import subprocess
import sys
import tempfile

from check_dataset_limits import fixture


CONFIG = """%YAML 1.1
---
stats:
  enabled: no
logging:
  default-log-level: info
  outputs:
    - file:
        type: json
        filename: engine.log
outputs:
  - pcap-log:
      enabled: yes
      filename: {pattern}
      mode: {mode}
      ts-format: {resolution}
      compression: {compression}
      max-files: {maximum}
"""


def capture(binary, out, pattern, mode, resolution, compression, source, maximum):
    config = out / "test.yaml"
    config.write_text(CONFIG.format(**locals()))
    args = [binary, "-c", config, "-l", out, "-r", source, "--runmode", "single",
            "-k", "none", "--disable-detection"]
    subprocess.run(args, check=True, capture_output=True, timeout=15)
    logs = [row["engine"] for row in map(json.loads, (out / "engine.log").read_text().splitlines())
            if row["engine"]["message"].startswith("Ring buffer initialized")]
    assert logs[-1]["thread_name"] == "W#01", (out, logs[-1])
    return logs[-1]["message"]


def packets(path):
    data = subprocess.check_output(["lz4", "-dc", str(path)]) if path.suffix == ".lz4" else path.read_bytes()
    assert data[:4] == bytes.fromhex("d4c3b2a1") and len(data) >= 40, path
    seconds, micros, length, wire = struct.unpack_from("<IIII", data, 24)
    assert len(data) == 40 + length and length == wire, path
    return seconds, micros, data[40:]


def replay(binary, out, mode, resolution, compression, worker_first=False):
    out.mkdir()
    pattern = "trace.pcap.%t-%n" if mode == "multi" else "trace.pcap"
    if worker_first:
        pattern = "trace.pcap.%n-%t"
    source = out / "input.pcap"
    fixture(source, [b"example.test"])
    data = bytearray(source.read_bytes())
    rows = []
    for i, (seconds, usec, limit) in enumerate([(102, 8, 4), (100, 95, 4), (101, 900, 4),
                                                (104, 2, 2), (105, 17, 2)]):
        struct.pack_into(">II", data, 24, seconds, usec)
        source.write_bytes(data)
        log = capture(binary, out, pattern, mode, resolution, compression, source, limit)
        files = sorted((p.name, packets(p)) for p in out.glob("trace.pcap*"))
        assert len(files) == min(i + 1, limit), (out, i, files)
        assert any(record == (seconds, usec, data[40:]) for _, record in files), out
        if i == 3 and not worker_first:
            assert sorted(record[0] for _, record in files) == [102, 104], files
        rows.append((files, log))
    return rows


def idle_workers(binary, out, mode):
    out.mkdir()
    source = out / "input.pcap"
    fixture(source, [b"example.test"])
    pattern = "trace.pcap.%n-%t" if mode == "multi" else "trace.pcap"
    config = out / "test.yaml"
    config.write_text(CONFIG.format(mode=mode, pattern=pattern, resolution="sec", compression="none",
                                    maximum=2) + """threading:
  set-cpu-affinity: yes
  cpu-affinity:
    worker-cpu-set:
      threads: 4
""")
    args = [binary, "-c", config, "-l", out, "-r", source, "--runmode", "autofp",
            "-k", "none", "--disable-detection"]
    subprocess.run(args, check=True, capture_output=True, timeout=15)
    entries = [json.loads(line)["engine"] for line in (out / "engine.log").read_text().splitlines()]
    reports = [e["thread_name"] for e in entries if e["message"] == "Ring buffer initialized with 0 files."]
    if mode == "multi":
        assert sorted(reports) == ["W#01", "W#02", "W#03", "W#04"], (out, reports)
    else:
        assert len(reports) == 1 and reports[0].startswith("W#"), (out, reports)
    # All rings are initialized, only the worker handling this flow opens a file.
    assert len(list(out.glob("trace.pcap.*"))) == 1, out


def protected(native, out):
    out.mkdir()
    source = out / "trace.pcap.20"
    fixture(source, [b"example.test"])
    before = source.read_bytes()
    note = out / "trace.pcap.10"
    note.write_text("unrelated file with a numeric suffix")
    link = out / "trace.pcap.5"
    link.symlink_to(source)
    settings = (native, out, "trace.pcap", "normal", "sec", "none")
    capture(*settings, link, 1)
    assert link.is_symlink() and source.read_bytes() == before
    hard = out / "trace.pcap.6"
    os.link(source, hard)
    capture(*settings, source, 1)
    assert link.is_symlink() and source.read_bytes() == before and hard.read_bytes() == before
    assert note.read_text() == "unrelated file with a numeric suffix"
    assert (out / "trace.pcap.100.1").is_file()

    replay_dir = out / "replay"
    replay_dir.mkdir()
    inputs = [replay_dir / f"trace.pcap.{i}" for i in range(3)]
    for path in inputs:
        path.write_bytes(before)
    config = out / "test.yaml"
    config.write_text(CONFIG.format(mode="normal", pattern="trace.pcap", resolution="sec",
                                    compression="none", maximum=1))
    args = [native, "-c", config, "-l", replay_dir, "-k", "none", "--disable-detection"]
    subprocess.run([*args, "-T"], check=True, capture_output=True, timeout=15)
    assert all(path.read_bytes() == before for path in inputs)
    subprocess.run([*args, "-r", replay_dir], check=True, capture_output=True, timeout=15)
    assert all(path.read_bytes() == before for path in inputs)
    assert (replay_dir / "trace.pcap.100").is_file()


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="pcap-ring.", dir="target"))
    print(root, flush=True)
    for i, settings in enumerate([("normal", "sec", "none"), ("normal", "usec", "lz4"),
                                  ("multi", "sec", "lz4"), ("multi", "usec", "none"),
                                  ("multi", "sec", "lz4", True), ("multi", "usec", "none", True)]):
        expected = replay(reference, root / f"reference-{i}", *settings)
        actual = replay(native, root / f"native-{i}", *settings)
        assert actual == expected, (settings, [[p for p, _ in files] for files, _ in expected],
                                    [[p for p, _ in files] for files, _ in actual])
    for side, binary in (("reference", reference), ("native", native)):
        for mode in ("normal", "multi"):
            idle_workers(binary, root / f"idle-{side}-{mode}", mode)
    protected(native, root / "ownership")
    print("Matched 30 restarts and idle worker reports, protected inputs, aliases and unrelated files")


if __name__ == "__main__":
    check(*sys.argv[1:])
