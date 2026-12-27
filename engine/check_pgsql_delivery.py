"""Compare PostgreSQL port selection, partial replies and shutdown."""
from collections import Counter
from itertools import product
from pathlib import Path
import struct
import sys
import tempfile

from check_probe_ports import CLOSE, CONFIG, OPTIONS, arguments
from check_protocol import write_stream
from transaction_replay import compare_replay


QUERY = b"Q\x00\x00\x00\x0dSELECT 1\x00"
COMMAND = b"C\x00\x00\x00\x0dSELECT 1\x00"
READY = b"Z\x00\x00\x00\x05I"
END = b"X\x00\x00\x00\x04"
EXCHANGES = {
    "unanswered": [(0, QUERY), (1, b"")],
    "whole": [(0, QUERY), (1, COMMAND + READY), (0, b"")],
    "command": [(0, QUERY), (1, COMMAND), (0, b"")],
    "second": [(0, QUERY), (1, COMMAND + READY), (0, QUERY), (1, b"")],
    "ready": [(1, READY), (0, b"")],
    "split-query": [(0, QUERY[:5]), (1, b""), (0, QUERY[5:]), (1, b"")],
    "split-reply": [(0, QUERY), (1, COMMAND[:5]), (0, b""), (1, COMMAND[5:] + READY), (0, b"")],
    "terminate": [(0, END), (1, b"")],
    "complete": [(0, QUERY), (1, COMMAND + READY), (0, END), (1, b"")],
    "pipeline": [(0, QUERY + QUERY), (1, COMMAND + READY), (0, b"")],
}
PORTS = (*range(19000, 19005), 5432)


def fixture(path, messages, end):
    packets = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    packets.extend((side, 24 if data else 16, data) for side, data in messages)
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, port in enumerate(PORTS):
            write_stream(stream, i, port, packets + CLOSE[end])


def check(reference, rust):
    totals = Counter()
    pairs = 0
    with tempfile.TemporaryDirectory(prefix="pgsql-delivery.") as directory:
        root = Path(directory).resolve()
        (root / "test.yaml").write_text("{}\n")
        (root / "test.rules").touch()
        (root / "check.yaml").write_text(CONFIG.replace("types: [", "types: [pgsql,"))
        for exchange, messages in EXCHANGES.items():
            for end in CLOSE:
                fixture(root / "input.pcap", messages, end)
                options = OPTIONS if exchange == "unanswered" and end == "fin" else {"default": {}}
                for option, midstream, inline in product(options, ("no", "yes"), (False, True)):
                    name = f"{exchange}-{end}-{option}-{midstream}-{inline}"
                    args = arguments("pgsql", "tcp", options[option], midstream, inline)
                    counts, events = compare_replay(reference, rust, root, name, args)
                    assert counts["flow"] == len(PORTS), name
                    if exchange == "unanswered" and option in ("default", "group", "disabled"):
                        expected = {"default": {5432}, "group": {19001, 19004}, "disabled": set()}
                        detected = {e["dest_port"] for e in events if e["event_type"] == "flow"
                                    and e.get("app_proto") == "pgsql"}
                        assert detected == expected[option], (name, detected)
                    totals.update(counts)
                    pairs += 1
    print(f"Matched {pairs} PostgreSQL comparisons, {totals['pgsql']} transaction logs, "
          f"{totals['frame']} frames, {totals['flow']} flows and counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
