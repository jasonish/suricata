"""Compare directory replay, checksum decisions and their engine log records."""
from collections import Counter
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from check_dataset_limits import fixture


CONFIG = """%YAML 1.1
---
logging:
  default-log-level: info
  outputs:
    - file:
        type: json
        filename: engine.log
outputs:
  - eve-log:
      enabled: yes
      types: [alert, stats]
"""
RULES = """alert tcp any any -> any any (tcpv4-csum:invalid; sid:1;)
alert tcp any any -> any any (ipv4-csum:invalid; sid:2;)
"""


def checksum(data):
    total = sum(item[0] for item in struct.iter_unpack(">H", data))
    while total >> 16:
        total = (total >> 16) + (total & 65535)
    return struct.pack(">H", total ^ 65535)


def segments(path, length, bad, ipv4=False):
    addresses = struct.pack(">II", 0xc0000201, 0xc6336401)
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i in range(length):
            head = struct.pack(">BBHHHBB", 0x45, 0, 40, i, 0, 64, 6)
            ip = head + (b"\0\0" if ipv4 else checksum(head + b"\0\0" + addresses)) + addresses
            tcp = struct.pack(">HHIIHH", 20000 + i, 12345, 1, 0, 0x5002, 1024)
            check = checksum(addresses + struct.pack(">HH", 6, 20) + tcp + bytes(4))
            if i < bad:
                check = bytes([check[0] ^ 1, check[1]])
            out.write(struct.pack(">IIII", 100, i, 40, 40) + ip + tcp + check + b"\0\0")


def replay(binary, path, out, *args):
    out.mkdir()
    cmd = [Path(binary).resolve(), "-c", "test.yaml", "-l", out, "-S", "test.rules",
           "--runmode", "single", "-r", path, *args]
    subprocess.run(cmd, cwd=out.parent, timeout=30, check=True, capture_output=True)
    rows = []
    for event in map(json.loads, (out / "engine.log").read_text().splitlines()):
        assert event["event_type"] == "engine" and event["timestamp"]
        module = event["engine"]["module"]
        message = event["engine"]["message"]
        if module == "pcap":
            assert event["engine"]["thread_name"] == "W#01", event
        if module == "log-maintenance" and message.startswith("HB: performed"):
            assert event["engine"]["thread_name"] == "HB", event
        if module in ("pcap", "log-maintenance", "checksum", "cpu", "log-pcap") or (
                module == "suricata" and message.startswith(("Setting engine mode", "No 'host-mode'",
                                                          "Invalid conf entry", "time elapsed", "Signal Received."))):
            message = re.sub(r"^time elapsed \d+\.\d+s$", "time elapsed", message)
            rows.append((event["log_level"], module, message))
    # Directory enumeration and messages from different threads may interleave.
    events = list(map(json.loads, (out / "eve.json").read_text().splitlines()))
    invalid = [e["stats"]["tcp"].get("invalid_checksum", 0) for e in events if "stats" in e]
    alerts = [(e["pcap_cnt"], e["alert"]["signature_id"]) for e in events if "alert" in e]
    filenames = Counter((e["event_type"], e.get("pcap_filename")) for e in events)
    return Counter(rows), invalid, alerts, filenames


def first_packet(binary, root, mode, deletion, length, expression):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        out = Path(tmp)
        config, rules, pcap = out / "config.yaml", out / "rules", out / "capture.pcap"
        config.write_text(CONFIG)
        rules.write_text("alert tcp any any -> any 12345 (flags:S; sid:9;)\n")
        segments(pcap, length, 0)
        cmd = [binary, "-c", config, "-S", rules, "-l", out, "-k", "none", "--runmode", mode,
               "-r", pcap, "--set", "pcap-file.delete-when-done=" + deletion, *expression.split()]
        result = subprocess.run(cmd, capture_output=True, timeout=90)
        assert result.returncode in (0, 1), (cmd, result.stderr[-300:])
        messages = []
        with (out / "engine.log").open() as stream:
            for row in map(json.loads, stream):
                engine = row["engine"]
                if engine["module"] == "pcap":
                    assert engine["thread_name"] == ("W#01" if mode == "single" else "RX#01"), row
                    messages.append((row["log_level"], engine["message"].replace(str(pcap), "{capture}")))
        alerts, totals = [], []
        if not result.returncode or mode == "single":
            with (out / "eve.json").open() as stream:
                for event in map(json.loads, stream):
                    if event["event_type"] == "alert":
                        alerts.append((event["pcap_cnt"], event["src_port"]))
                    if event["event_type"] == "stats":
                        totals.append(event["stats"]["decoder"]["pkts"])
        return result.returncode, pcap.exists(), messages, sorted(alerts), totals


def check_filters(reference, rust, root):
    for deletion in ("no", "yes", "non-alerts"):
        for length, expression, count in [(0, "", 0), (10, "udp", 0), (10, "tcp", 10),
                                           (10, "tcp src port 20005", 1)]:
            args = root, "autofp", deletion, length, expression
            expected = first_packet(reference, *args)
            actual = first_packet(rust, *args)
            assert expected == actual, (args, expected, actual)
            assert actual[0] == 0 and actual[4] == [count]
            assert actual[1] == (deletion == "no" or (deletion == "non-alerts" and count > 0))
            assert actual[3] == ([(1, 20005)] if count == 1 else [(i + 1, 20000 + i) for i in range(count)])
            if expression == "udp":
                # The C single-mode startup barrier waits 61s per failure.
                # Reuse its AutoFP diagnostics, and test the single-mode
                # failure status and deletion policy on Rust directly.
                assert first_packet(rust, root, "single", deletion, length, expression) == (
                    1, expected[1], expected[2], [], [0])
    print("Matched 12 empty and filtered captures and three single-mode startup errors")


def threaded(binary, root, deletion, reverse, native):
    folder = root / "series"
    folder.mkdir(parents=True)
    fixture(folder / "raw.pcap", [b"example.test"] * 128)
    ether = folder / "ether.pcap"
    fixture(ether, [b"quiet.test"] * 128)
    raw = ether.read_bytes()
    with ether.open("wb") as out:
        out.write(raw[:20] + struct.pack(">I", 1))
        offset = 24
        while offset < len(raw):
            sec, us, size, length = struct.unpack_from(">IIII", raw, offset)
            offset += 16
            out.write(struct.pack(">IIII", sec + 1, us, size + 14, length + 14))
            out.write(bytes(12) + b"\x08\x00" + raw[offset:offset + size])
            offset += size
    inputs = [folder / "raw.pcap", ether]
    if reverse:
        inputs.reverse()
    for index, path in enumerate(inputs):
        os.utime(path, (100 + index, 100 + index))
    config = root / "series.yaml"
    config.write_text(CONFIG.replace("[alert, stats]", "[alert, flow, stats]"))
    rules = root / "series.rules"
    rules.write_text('alert udp any any -> any 53 (content:"example"; sid:9;)\n')
    cmd = [binary, "-l", root, "-c", config, "-S", rules, "-r", folder, "-k", "none",
           "--runmode", "autofp", "--set", "outputs.0.eve-log.threaded=yes",
           "--set", "outputs.0.eve-log.pcap-file=yes", "--set", "threading.set-cpu-affinity=yes",
           "--set", "threading.cpu-affinity.worker-cpu-set.threads=4",
           "--set", "pcap-file.delete-when-done=" + deletion]
    result = subprocess.run(cmd, capture_output=True, timeout=30)
    assert result.returncode == 0, (cmd, result.stderr[-300:])
    expected = {"no": {"raw.pcap", "ether.pcap"}, "non-alerts": {"raw.pcap"}, "yes": set()}
    assert {p.name for p in folder.iterdir()} == expected[deletion], cmd
    ids, flows, alerts, owners = {}, {}, {}, set()
    counters = []
    for file in root.glob("eve.*.json"):
        with file.open() as stream:
            for event in map(json.loads, stream):
                name = event["pcap_filename"]
                if event["event_type"] == "stats":
                    assert name == str(inputs[-1])
                    decoder = event["stats"]["decoder"]
                    counters.append([decoder[k] for k in ("pkts", "bytes", "ethernet", "raw", "udp")])
                    continue
                port = event["src_port"]
                assert ids.setdefault(port, event["flow_id"]) == event["flow_id"]
                if event["event_type"] == "alert":
                    # C reads a shared filename at log time. Its next file
                    # can already be open when an earlier packet alerts.
                    assert name in {"unknown", *map(str, inputs)}
                    if native:
                        assert name == str(folder / "raw.pcap")
                    assert port not in alerts
                    owners.add(file)
                    alerts[port] = (event["pcap_cnt"], event["alert"]["signature_id"])
                else:
                    assert name == str(inputs[-1]) and event["event_type"] == "flow"
                    assert port not in flows and event["flow"]["pkts_toserver"] == 2
                    flows[port] = event["flow"]
    assert len(owners) == 4 and len(set(ids.values())) == len(flows) == len(alerts) == 128
    assert counters == [[256, 16384, 128, 128, 256]]
    return alerts, flows


def check(reference, rust):
    root = Path(tempfile.mkdtemp(prefix="capture-diagnostics.", dir="target")).resolve()
    print(root, flush=True)
    check_filters(reference, rust, root)
    (root / "test.yaml").write_text(CONFIG)
    (root / "test.rules").write_text(RULES)
    directory = root / "pcaps"
    directory.mkdir()
    (directory / "notes").write_text("plain text entry in a directory of captures\n")
    fixture(directory / "one.pcap", [b"example.test"])
    fixture(directory / "two.pcap", [b"example.test"] * 16)
    for i, path in enumerate(sorted(directory.iterdir())):
        os.utime(path, (100 + i, 100 + i))

    count = 0

    def pair(path, *args):
        nonlocal count
        a, b = [replay(binary, path, root / f"{count}-{tag}", *args)
                for tag, binary in [("reference", reference), ("rust", rust)]]
        assert a[0] == b[0], (count, a[0] - b[0], b[0] - a[0])
        assert a[1] == b[1], (count, a[1], b[1])
        assert a[2] == b[2], (count, len(a[2]), len(b[2]), a[2][-3:], b[2][-3:])
        assert a[3] == b[3], (count, a[3] - b[3], b[3] - a[3])
        count += 1
        return a

    logs, _, _, _ = pair(directory)
    assert ("Notice", "pcap", "read 2 files, 17 packets, 986 bytes") in logs
    pair(directory / "one.pcap", "--set", "host-mode=bridge")
    pair(directory / "one.pcap", "--set", "host-mode=other")
    pair(directory, "--set", "logging.default-log-level=warning")
    cap = root / "segments.pcap"
    for length, bad, ipv4 in [(10, 1, False), (10, 2, False), (1001, 0, True),
                              (1001, 100, False), (1001, 101, False), (1001, 1001, False)]:
        segments(cap, length, bad, ipv4)
        _, invalid, alerts, _ = pair(cap)
        assert invalid == [min(bad, 999)] and len(alerts) == min(bad, 999) + length * ipv4
    pair(cap, "--set", "pcap-file.checksum-checks=no")
    pair(cap, "--set", "pcap-file.checksum-checks=yes")
    pair(cap, "-k", "none")
    pair(cap, "--set", "stream.checksum-validation=off")
    pair(cap, "--set", "pcap-file.checksum-checks=OFF")
    pair(cap, "--set", "capture.checksum-validation=none", "-k", "all")
    pair(cap, "--set", "stream.checksum-validation=off", "-k", "all")
    pair(cap, "-k", "none", "--set", "stream.checksum-validation=YES")
    pair(cap, "--set", "stream.checksum-validation=1", "--set", "capture.checksum-validation=none")
    pair(cap, "--set", "stream.checksum-validation=off", "--set", "capture.checksum-validation=all")
    # Replay the same tuple from two files. Alerts see the current
    # file and a flow drained at shutdown sees the last capture.
    (root / "test.yaml").write_text(CONFIG.replace("[alert, stats]", "[alert, flow, stats]"))
    (root / "test.rules").write_text("alert udp any any -> any 53 (dsize:>0; sid:3;)\n")
    *_, names = pair(directory, "--set", "outputs.0.eve-log.pcap-file=yes")
    # Single mode dispatches each prefetched first packet before
    # publishing the new filename, including the initial "unknown".
    assert names["alert", "unknown"] == 1
    assert names["alert", str(directory / "one.pcap")] == 1
    assert names["alert", str(directory / "two.pcap")] == 15
    assert names["stats", str(directory / "two.pcap")] == 1
    assert names["flow", str(directory / "two.pcap")] == 16
    pair(directory / "one.pcap", "--set", "outputs.0.eve-log.pcap-file=yes")
    print(f"Matched {count} directory, host mode and TCP checksum replays")
    for mode in ("no", "yes", "non-alerts"):
        for reverse in (False, True):
            expected = threaded(reference, root / f"reference-{mode}-{reverse}", mode, reverse, False)
            actual = threaded(rust, root / f"rust-{mode}-{reverse}", mode, reverse, True)
            assert expected == actual, (mode, reverse)
    print("Matched six four-worker directory replays with raw IP and Ethernet captures")


if __name__ == "__main__":
    check(*sys.argv[1:])
