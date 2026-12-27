"""Exercise host-owned devices through the versioned C worker API."""
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile


def flow_labels(record, labels):
    """Keep the capture-time bits and relationships across independently seeded runs."""
    for key in ("flow_id", "parent_id"):
        if key not in record:
            continue
        value = record[key]
        assert type(value) is int and 0 <= value < 1 << 51, (key, value)
        # Only the low 32 bits come from the per-process tuple hash.
        prefix, tag = divmod(value, 1 << 32)
        yield key, (prefix << 32) | labels.setdefault(tag, len(labels))


def command_output(path):
    """Preserve serialized bytes except for tuple hashes, stats and load times."""
    labels = {}
    lines = path.read_bytes().splitlines(keepends=True)
    for i, line in enumerate(lines):
        record = json.loads(line)
        if record["event_type"] != "stats":
            for key, normalized in flow_labels(record, labels):
                field = f'"{key}":'.encode()
                original = field + str(record[key]).encode()
                assert line.count(original) == 1, (path, key)
                line = line.replace(original, field + str(normalized).encode(), 1)
            lines[i] = line
            continue
        timestamp = record["timestamp"]
        now = datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%S.%f%z")
        line = line.replace(json.dumps(timestamp).encode(), b'"stats-time"', 1)
        for engine in record["stats"]["detect"]["engines"]:
            last = engine["last_reload"]
            loaded = datetime.strptime(last, "%Y-%m-%dT%H:%M:%S.%f%z")
            assert loaded <= now, (path, loaded, now)
            line = line.replace(json.dumps(last).encode(), b'"load-time"', 1)
        lines[i] = line
    return b"".join(lines)


def packets(path):
    """Seven independent DLT_RAW flows with a mark, a replacement and a rate change."""
    with path.open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for index, data in enumerate((b"allow", b"deny", b"allow", b"label", b"key=blue",
                                      b"allow", b"other")):
            packet = struct.pack("!BBHHHBBH4s4sHHHH", 0x45, 0, len(data)+28, 1, 0, 64, 17, 0,
                                 socket.inet_aton("192.0.2.1"), socket.inet_aton("192.0.2.2"),
                                 12000 + index, 42551, len(data)+8, 0) + data
            out.write(struct.pack("<IIII", 1690000000, index, len(packet), len(packet)))
            out.write(packet)


def check(binary, config, out):
    out.mkdir()
    capture = out / "input.pcap"
    packets(capture)
    rules = out / "test.rules"
    rules.write_text('drop udp any any -> any 42551 (content:"deny"; sid:1;)\n'
                     'alert udp any any -> any 42551 (content:"allow"; sid:2; rev:7;)\n'
                     'alert udp any any -> any 42551 (content:"label"; nfq_set_mark:0x42/0xff; sid:3;)\n'
                     'alert udp any any -> any 42551 (content:"blue"; replace:"****"; sid:4;)\n')
    threshold = out / "threshold.config"
    threshold.write_text("rate_filter gen_id 1, sig_id 2, track by_src, count 1, seconds 60, new_action drop, timeout 1000\n")
    command = [binary, "-c", config, "-S", rules, "-k", "none", "-l", out, "--simulate-ips",
               "--set", f"threshold-file={threshold}"]
    run = subprocess.run([*command, "--", capture], capture_output=True, text=True, timeout=20)
    (out / "log").write_text(run.stdout + run.stderr)
    assert run.returncode == 0, run.stderr
    assert "frames=7 alerts=6 blocked=3 replaced=1 marked=1 rate_changes=2" in run.stderr, run.stderr
    assert run.stderr.count("Rate filter 1:2:7 1 -> 2") == 2
    events = [json.loads(line) for line in (out / "eve.json").read_text().splitlines()]
    alerts = [e for e in events if e["event_type"] == "alert"]
    assert [(e["alert"]["signature_id"], e["alert"]["action"]) for e in alerts] == [
        (2, "allowed"), (1, "blocked"), (2, "blocked"),
        (3, "allowed"), (4, "allowed"), (2, "blocked")]
    assert all(e["in_iface"] == "lib0" and "pcap_cnt" not in e for e in alerts)
    flows = {e["flow_id"]: e for e in events if e["event_type"] == "flow"}
    assert len(flows) == 7
    assert all(flows[e["flow_id"]]["src_port"] == e["src_port"] for e in alerts)
    stats = next(e["stats"] for e in reversed(events) if e["event_type"] == "stats")
    assert stats["decoder"]["pkts"] == 7 and stats["detect"]["alert"] == 6
    assert stats["ips"]["blocked"] == 3 and stats["ips"]["replaced"] == 1
    # A host cannot supply its own frames and select another capture source.
    run = subprocess.run([*command, "-r", capture, "--", capture], capture_output=True, timeout=10)
    assert run.returncode != 0 and b"another capture source" in run.stderr, run.stderr
    print(binary, "host decisions, device, rate changes, counters and shutdown passed")


def live(binary):
    from check_multidevice import setup
    from check_live import wait_for
    setup()
    out = Path(tempfile.mkdtemp(prefix="live-host.", dir="target")).resolve()
    print(out, flush=True)
    rules = out / "test.rules"
    rules.write_text("alert udp any any -> any [42551,42552] (content:\"host-frame\"; sid:717;)\n")
    log = out / "log"
    eve = out / "eve.json"
    with log.open("w") as stderr, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 42551))
        proc = subprocess.Popen([binary, "-i", "lo", "-i", "rx-interface31", "-c", "engine/suricata.yaml",
                                 "-l", out, "-k", "none", "-S", rules], stdout=stderr, stderr=stderr)
        try:
            wait_for(proc, log, "Capture started")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                for i in range(3):
                    sock.sendto(b"host-frame", sock.getsockname())
                    sender.sendto(b"host-frame", ("192.0.2.2", 42552))
                    wait_for(proc, eve, '"signature_id":717', (i+1)*2)
            proc.terminate()
            assert proc.wait(timeout=8) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    events = [json.loads(line) for line in eve.read_text().splitlines()]
    alerts = [e for e in events if e["event_type"] == "alert"]
    seen = Counter((e["in_iface"], e["dest_port"], e["alert"]["signature_id"]) for e in alerts)
    assert seen == {("lo", 42551, 717): 3, ("rx-interface31", 42552, 717): 3}, seen
    assert {e["flow_id"] for e in alerts} == {e["flow_id"] for e in events
        if e["event_type"] == "flow" and e.get("dest_port") in (42551, 42552)}
    assert events[-1]["stats"]["detect"]["alert"] == 6
    assert "alerts=6 blocked=0" in log.read_text()
    print(binary, "live two-device capture, alert delivery and shutdown passed")


if __name__ == "__main__":
    if sys.argv[1] == "--compare":
        left, right = map(Path, sys.argv[2:])
        assert command_output(left) == command_output(right), (left, right)
    elif sys.argv[1] == "--live":
        live(Path(sys.argv[2]))
    else:
        check(Path(sys.argv[1]), Path("engine/suricata.yaml"), Path(sys.argv[2]))
