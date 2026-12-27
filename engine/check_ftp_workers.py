"""Check FTP handoffs against ordered replay and verify per-flow ownership."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_ftp_channels import SYN
from check_protocol import write_stream
from check_shipped_rules import BASE, ROOT, TESTS


def replay(program, capture, rules, mode):
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        args = [program, "-c", BASE, "-k", "none", "-r", capture, "-l", tmp, "-S", rules, "--runmode", mode]
        if mode == "autofp":
            args.extend(["--set", "outputs.1.eve-log.threaded=yes", "--set", "threading.set-cpu-affinity=yes",
                         "--set", "threading.cpu-affinity.worker-cpu-set.threads=4"])
        result = subprocess.run(args, capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, result.stderr
        records = [(file.name, json.loads(line)) for file in Path(tmp).glob("eve*.json")
                   for line in file.read_text().splitlines()]
    flows = [(file, event) for file, event in records if event["event_type"] == "flow"]
    ids = {e["flow_id"]: (e["src_ip"], e["src_port"], e["dest_ip"], e["dest_port"]) for _, e in flows}
    assert len(flows) == len(ids) == len(set(ids.values())) > 0
    times = {e["flow"][key] for _, e in flows for key in ("start", "end")}
    # A recycler can own the final record of a fully closed connection.
    # Its file number has no ordering relationship with the packet log.
    owners, closed = {}, set()
    events = {}
    counters = None
    for file, event in records:
        kind = event["event_type"]
        if kind == "stats":
            assert counters is None
            counters = event["stats"]["app_layer"]
            continue
        if "parent_id" in event:
            event["parent_id"] = ids[event["parent_id"]]
        if kind == "flow":
            closed.add((file, event["flow_id"]))
            continue
        flow = event.pop("flow_id")
        assert (file, flow) not in closed
        assert owners.setdefault(flow, file) == file
        events.setdefault(ids[flow], []).append(event)
    workers = set(owners.values())
    recyclers = set()
    for file, event in flows:
        flow = event.pop("flow_id")
        if event["flow"]["reason"] == "shutdown":
            assert event.pop("timestamp") in times
        if file != owners.get(flow, file):
            assert event["tcp"]["state"] == "closed"
            assert file not in workers
            recyclers.add(file)
        events.setdefault(ids[flow], []).append(event)
    assert len(recyclers) <= 1 and counters
    return (events, counters), len(workers)


def compare(reference, rust, capture, rules, count):
    # The reference dispatch queues can let data overtake its FTP command.
    # Use the serial reader as the oracle for complete transfer delivery.
    expected, _ = replay(reference, capture, rules, "single")
    assert replay(rust, capture, rules, "single")[0] == expected
    transfers = [event for flow in expected[0].values() for event in flow if event["event_type"] == "ftp_data"]
    assert len(transfers) == count
    for event in transfers:
        assert any(e["event_type"] == "ftp" for e in expected[0][event["parent_id"]])
    spread = []
    for _ in range(6):
        found, workers = replay(rust, capture, rules, "autofp")
        assert found == expected, (capture, found, expected)
        spread.append(workers)
    if count:
        assert max(spread) > 1, (capture, spread)


def check(reference, rust):
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        root = Path(tmp)
        empty = root / "empty.rules"
        empty.touch()
        for operation in ["upload", "download"]:
            for mode in ["active", "passive"]:
                folder = TESTS / "ftp" / f"ftp-{operation}-{mode}"
                rules = folder / "test.rules"
                compare(reference, rust, folder / "input.pcap", rules if rules.is_file() else empty, 3)
        compare(reference, rust, TESTS / "ftp-epsv/input.pcap", empty, 0)
        path = root / "sessions.pcap"
        with path.open("wb") as out:
            out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
            for index in range(128):
                write_stream(out, index, 80, SYN + [(0, 24, b"GET / HTTP/1.0\r\n\r\n"),
                                                     (1, 24, b"HTTP/1.0 204 OK\r\n\r\n"), (0, 16, b"")])
        expected, _ = replay(reference, path, empty, "single")
        found, workers = replay(rust, path, empty, "autofp")
        assert found == expected and len(found[0]) == 128 and workers == 4, workers
    print("Matched 30 threaded FTP replays and 128 same-peer TCP flows on four workers")


if __name__ == "__main__":
    check(*sys.argv[1:])
