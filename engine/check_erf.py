"""Compare native and legacy Ethernet ERF replay using an existing SV frame."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


# Keep the reference RX thread active through AutoFP startup. A short
# file can reach EOF before the reference checks all thread states.
ROUNDS = 1024


def fixture(path, pcap):
    data = pcap.read_bytes()
    assert struct.unpack_from("<I", data)[0] == 0xA1B2C3D4
    assert struct.unpack_from("<I", data, 20)[0] == 1
    size, original = struct.unpack_from("<II", data, 32)
    frame = data[40:40 + size]
    assert len(frame) == size
    with path.open("wb") as out:
        for index, kind in enumerate([2, 11, 1, 16, 20] * ROUNDS):
            extensions = b"\x81" + bytes(15) if index % 2 else b""
            body = extensions + bytes(2) + frame
            ts = (1700000000 + index // 5 * 6 + index % 5) << 32 | [0, 0x80000000, 0, 0xFFFFFFFF, 0x12345678][index % 5]
            out.write(struct.pack("<Q", ts))
            out.write(struct.pack(">BBHHH", kind | (128 if extensions else 0), 0, len(body) + 16, 0, original))
            out.write(body)


def replay(binary, mode, root, rules):
    folder = root / mode
    folder.mkdir(parents=True)
    args = [binary, "-c", "engine/suricata.yaml", "-k", "none", "-S", rules, "-l", folder,
            "--set", "max-pending-packets=64", "--runmode", mode, "--erf-in", root.parent / "capture.erf"]
    with (folder / "console").open("w") as console:
        subprocess.run(args, stdout=console, stderr=console, check=True, timeout=60)
    records = list(map(json.loads, (folder / "eve.json").read_text().splitlines()))
    alerts = [e for e in records if e["event_type"] == "alert"]
    assert len(alerts) == 4 * ROUNDS, (folder, len(alerts))
    assert len({a["flow_id"] for a in alerts}) == 1
    return alerts


def selections(root, pcap):
    erf = root / "capture.erf"
    for option, path, count in (("--erf-in", erf, 4 * ROUNDS), ("-r", pcap, 1)):
        for settings, args, status in (
                ("runmode: auto", [], 0),
                ("", ["--set", "runmode=auto"], 0),
                ("runmode: worker", ["--runmode", "single"], 0),
                ("", ["--runmode", "single", "--set", "runmode=auto"], 0),
                ("runmode: single", ["--runmode", "auto"], 1),
                ("", ["--set", "runmode=workers"], 1),
                ("", ["--runmode", "workers"], 1),
                ("", ["--runmode", "worker"], 1),
                ("", ["--runmode", "invalid"], 1),
                ("", ["--set", "runmode=worker"], 1),
                ("runmode: worker", [], 1),
                ("runmode: worker", ["-T"], 0),
                ("", ["--runmode", "workers", "-T"], 0)):
            yield settings, [option, path, *args], status, count if not status and "-T" not in args else 0

    # A genuine missing path makes the selected source observable even
    # when no alerts are written. Keep whitespace in the value.
    missing = root / "missing recording.erf"
    for mode in ("single", "autofp"):
        for args, status in (
                (["--erf-in", erf], 0),
                (["--erf-in", missing, "--erf-in", erf], 0),
                (["--set", f"erf-file.file={missing}", "--erf-in", erf], 0),
                (["--erf-in", missing, "--set", f"erf-file.file={erf}"], 0),
                (["--erf-in", erf, "--set", f"erf-file.file={missing}"], 1),
                (["--erf-in", erf, "--erf-in", missing], 1),
                (["--erf-in", missing], 1),
                (["--erf-in", missing, "-T"], 0)):
            yield "erf-file:\n  file: yaml.erf", ["--runmode", mode, *args], status, (
                4 * ROUNDS if not status and "-T" not in args else 0)


def selection(binary, folder, config, args, rules, status, count):
    folder.mkdir()
    cmd = [binary, "-c", config, "-S", rules, "-k", "none", "-l", folder,
           "--set", "max-pending-packets=64", *args]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    (folder / "stderr").write_text(result.stderr)
    (folder / "stdout").write_text(result.stdout)
    assert result.returncode == status, (cmd, result.returncode, status)
    # Keep the channel, text and multiplicity. The source location after
    # the diagnostic names the implementation that emitted it.
    messages = [(stream, line.rsplit(" [", 1)[0])
                for stream in ("stdout", "stderr") for line in getattr(result, stream).splitlines()
                if line.startswith(("Error: erf-file:", "Error: runmodes:", "Warning: runmodes:"))]
    if status:
        assert any(stream == "stderr" and line.startswith("Error:") for stream, line in messages), (cmd, messages)
    eve = folder / "eve.json"
    alerts = [e for e in map(json.loads, eve.read_text().splitlines()) if e["event_type"] == "alert"] if eve.exists() else []
    assert len(alerts) == count, (cmd, len(alerts), count)
    if alerts:
        assert len({e.pop("flow_id") for e in alerts}) == 1
    return messages, alerts


def check_selection(binaries, root, case):
    template = Path("engine/suricata.yaml").read_text()
    total = 0
    for i, (settings, args, status, count) in enumerate(selections(root, case / "input.pcap"), 1):
        config = root / f"{i}.yaml"
        config.write_text(template + "\n" + settings + "\n")
        left, right = [selection(binary, root / f"{i}-{side}", config, args, case / "test.rules", status, count)
                       for side, binary in enumerate(binaries)]
        assert left[0] == right[0], (args, left[0], right[0])
        assert left[1] == right[1], (args, "different alerts")
        total += count
    print("Matched", i, "ERF and PCAP source and run mode checks with", total, "alerts")


if __name__ == "__main__":
    case = Path("../../verify/master/tests/detect-icmp-id-01")
    root = Path(tempfile.mkdtemp(prefix="erf.", dir="target")).resolve()
    print(root, flush=True)
    fixture(root / "capture.erf", case / "input.pcap")
    for mode in ("single", "autofp"):
        baseline, actual = [replay(Path(binary).resolve(), mode, root / name, case / "test.rules")
                            for binary, name in zip(sys.argv[1:], ("reference", "rust"))]
        for left, right in zip(baseline, actual):
            for record in (left, right):
                record.pop("flow_id")
            assert left == right, sorted(k for k in left.keys() | right.keys() if left.get(k) != right.get(k))
        print(mode, "matched", len(actual), "alerts")
    check_selection([Path(binary).resolve() for binary in sys.argv[1:]], root, case)
