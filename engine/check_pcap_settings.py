"""Check PCAP logging options, including nonfatal startup and runtime errors."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import re
import struct
import subprocess
import sys
import tempfile

from check_workers import fixture


OPTIONS = {
    "compression": ("none", "lz4", "NONE", "LZ4", "zstd"),
    "conditional": ("all", "ALL", "Tag", "Alerts", "unknown"),
    "ts-format": ("Usec", "sEc", "sec", "invalid"),
    "mode": ("nOrmal", "Multi", "unknown"),
    "use-stream-depth": ("y", "n", "1", "0", "oN", "off", "invalid"),
    "honor-pass-rules": ("ON", "off", "y", "n", "1", "0", "invalid"),
    "limit": ("0", "1", "4096", "3mb", "4MiB", "4 MB", "bad"),
    "max-files": ("0", "1", "02", "3MB", "-1", "4x"),
    "bpf-filter": ("", "port 9000", "udp port 123", "bad-filter"),
    "dir": ("pcaps", "missing", "file"),
    "filename": ("trace.pcap", "trace.pcap.%t", "trace.%z", "trace.pcap.%n.%n.%n.%n.%n"),
    "lz4-level": ("0", "16", "-1", "bad"),
    "lz4-checksum": ("yes", "no", "invalid"),
}


def messages(out, text):
    # Strip the source location suffix. Preserve the two output streams,
    # diagnostic ordering, option spelling, log module and relative paths.
    return [re.sub(r" \[[^]]+:\d+\]$", "", line.replace(str(out), "{out}"))
            for line in text.splitlines() if "log-pcap: " in line or
            line.startswith(("Error:", "Warning: runmodes:", "Fatal:"))]


def run(binary, out, config, root, args, rules="test.rules"):
    out.mkdir()
    (out / "pcaps").mkdir()
    (out / "file").write_bytes(b"existing")
    command = [binary, "-c", config, "-l", out, "-S", root / rules,
               "-k", "none", "--no-random", "-v", *args]
    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert result.returncode in (0, 1), (out, result.returncode)
    (out / "stdout").write_text(result.stdout)
    (out / "stderr").write_text(result.stderr)
    assert (out / "file").read_bytes() == b"existing"
    logs = [messages(out, stream) for stream in (result.stdout, result.stderr)]
    captures = {p.relative_to(out): p.read_bytes() for p in out.rglob("trace*")}
    alerts = (out / "fast.log").read_bytes() if (out / "fast.log").exists() else b""
    return result.returncode, logs, alerts, captures


def ordering(root, binaries, replay, *, offset=0, packets=40):
    # The filter is compiled on the first selected packet. Only the
    # preceding loggers commit that packet if compilation fails.
    (root / "empty.rules").touch()
    fast = "  - fast: {enabled: yes, filename: fast.log}\n"
    eve = "  - eve-log: {enabled: yes, types: [alert]}\n"
    count = 0
    prefix = f"{replay[-1]}-{offset}"
    disabled = "  - fast: {enabled: no}\n" * offset
    for position in range(3):
        for condition in ("all", "alerts", "tag"):
            outputs = [fast, eve]
            outputs.insert(position, f"""  - pcap-log:
      enabled: yes
      filename: trace.pcap
      conditional: {condition}
      bpf-filter: bad-filter
""")
            config = root / f"order-{prefix}-{position}-{condition}.yaml"
            config.write_text("%YAML 1.1\n---\nunix-command: {enabled: no}\noutputs:\n" + disabled + "".join(outputs))
            for rules in ("test.rules", "empty.rules"):
                results = []
                for side, binary in enumerate(binaries):
                    out = root / f"order-{prefix}-{count}-{side}"
                    status, logs, alerts, files = run(binary, out, config, root, replay, rules)
                    events = list(map(json.loads, (out / "eve.json").read_bytes().splitlines()))
                    selected = condition == "all" or condition == "alerts" and rules == "test.rules"
                    assert status == int(selected) and not files, out
                    expected = packets // 2 if rules == "test.rules" else 0
                    if selected:
                        expected = min(1, expected)
                    assert len(alerts.splitlines()) == (expected if position >= 1 or not selected else 0), out
                    assert len(events) == (expected if position == 2 or not selected else 0), out
                    results.append((logs, alerts, events))
                assert results[0] == results[1], (config, rules)
                count += 1
    return count


def collisions(root, binaries, wire):
    # At limit zero C reuses a name on each timestamp collision. Each
    # resulting file contains the last packet at that time. Keep the
    # extra Rust files and verify every one against the original wire.
    source = root / "same-clock.pcap"
    source.write_bytes(wire)
    config = root / "zero.yaml"
    config.write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - pcap-log: {enabled: yes, filename: trace.pcap, limit: 0}
""")
    for side, binary in enumerate(binaries):
        out = root / f"zero-{side}"
        status, _, _, files = run(binary, out, config, root, ["-r", source, "--runmode", "single"])
        assert status == 0 and len(files) == (40 if side else 8), out
        for i in range(40):
            second, offset = divmod(i, 5)
            if not side and offset != 4:
                continue
            name = f"trace.pcap.{100 + second}" + (f".{offset}" if side and offset else "")
            data = files[Path(name)]
            start = 24 + 45 * i
            header = struct.unpack_from(">IIII", wire, start)
            assert data[24:] == struct.pack("<IIII", *header) + wire[start + 16:start + 45], (out, name)


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="pcap-settings.", dir="target")).resolve()
    print(root, flush=True)
    capture = root / "in.pcap"
    fixture(capture, hosts=5)
    wire = capture.read_bytes()
    # Give every packet a unique filename at a zero rotation limit.
    data = bytearray(wire)
    for i in range(40):
        struct.pack_into(">I", data, 24 + i * 45, 100 + i)
    capture.write_bytes(data)
    (root / "test.rules").write_text('alert udp any any -> any 9000 (dsize:1; sid:1;)\n')
    replay = ["-r", capture, "--runmode", "single"]
    cases = [(key, val, args) for key, values in OPTIONS.items() for val in values
             for args in (["-T"], replay)]
    # An unsupported compression format disables only this logger unless
    # the final init-failure setting makes setup errors fatal.
    for value in ("LZ4", "zstd"):
        for args in [["-T", "--set", "engine.init-failure-fatal=no"],
                     [*replay, "--init-errors-fatal"],
                     [*replay, "--init-errors-fatal", "--set", "engine.init-failure-fatal=no"]]:
            cases.append(("compression", value, args))

    def pair(index):
        key, value, args = cases[index]
        base = root / str(index)
        base.mkdir()
        config = base / "test.yaml"
        settings = {"filename": "trace.pcap", key: value}
        if key.startswith("lz4-"):
            settings["compression"] = "lz4"
        config.write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - fast: {enabled: yes, filename: fast.log}
  - pcap-log:
      enabled: yes
""" + "".join(f"      {k}: {v}\n" for k, v in settings.items()))
        a, b = [run(binary, base / side, config, root, args)
                for side, binary in (("reference", reference), ("rust", native))]
        assert a[:2] == b[:2], (base, key, value, a[:2], b[:2])
        assert a[2:] == b[2:], (base, key, value, "alert or PCAP files differ")
        if a[0] == 0 and "-r" in args:
            assert len(a[2].splitlines()) == 20, base
            if key == "compression" and value not in ("none", "lz4"):
                assert not a[3], base
            if (key, value) == ("limit", "0"):
                assert len(a[3]) == 40, base
        return bool(a[0])

    with ThreadPoolExecutor(4) as pool:
        failed = sum(pool.map(pair, range(len(cases))))
    print(f"Matched {len(cases)} PCAP option comparisons, including {failed} rejections, diagnostics and capture bytes")
    programs = (reference, native)
    count = ordering(root, programs, replay)
    count += ordering(root, programs, replay, offset=9)
    # Keep the AutoFP abort on one flow. Other queues must not race to
    # emit a different packet first.
    single = root / "one.pcap"
    fixture(single, hosts=1)
    count += ordering(root, programs, ["-r", single, "--runmode", "autofp"], packets=8)
    collisions(root, (reference, native), wire)
    print(f"Matched {count} PCAP filter dispatch orders and verified all 40 packets at a zero rotation limit")


if __name__ == "__main__":
    check(*sys.argv[1:])
