"""Check SMTP response detection and inspection on close and capture shutdown."""
from collections import Counter
from itertools import product
from pathlib import Path
import struct
import sys
import tempfile

from check_ftp_probes import CONFIG
from check_protocol import write_stream
from check_transaction_bits import rulesets
from transaction_replay import compare_replay


def fixture(path):
    # A response can remain below the detection depth even after an ACK.
    # Try both FIN orders, a single FIN, a reset, and an open capture.
    close = [(), ((0, 17), (1, 17), (0, 16)), ((1, 17), (0, 17), (1, 16)),
             ((0, 20),), ((1, 20),), ((0, 17),), ((1, 17),)]
    requests = [b"EHLO local\r\n", b"QUIT\r\n", b"EHLO local\r\nRSET\r\n",
                b"EHLO local\r\nRSET\r\nSTARTTLS\r\n"]
    replies = [b"250 OK\r\n", b"221 Goodbye\r\n", b"250 A\r\n250 OK\r\n", b"221 Good day today\r\n"]
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        cases = product(requests, replies, (False, True), close)
        for index, (request, reply, ack, end) in enumerate(cases):
            data = [(0, 2, b""), (1, 18, b""), (0, 16, b""),
                    (0, 24, request), (1, 16, b""), (1, 24, reply)]
            if ack:
                data.append((0, 16, b""))
            data.extend((side, flags, b"") for side, flags in end)
            write_stream(stream, index, 25, data, start=32 * index)
    return index + 1


def check(reference, rust):
    hooks = [f"smtp:{direction}_{phase}" for direction in ("request", "response")
             for phase in ("started", "data", "complete")]
    rules = [("event", "alert tcp any any -> any any "
              "(app-layer-event:APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION; sid:57;)\n"),
             ("hook", rulesets(hooks)["silent"])]
    total = Counter()
    with tempfile.TemporaryDirectory(prefix="smtp-shutdown.", dir="target") as temp:
        root = Path(temp).resolve()
        (root / "test.yaml").write_text("pcap: input.pcap\n")
        count = fixture(root / "input.pcap")
        variants = product(rules, (False, True), (False, True), (False, True))
        for (kind, text), frames, midstream, inline in variants:
            name = f"{kind}-{frames}-{midstream}-{inline}"
            (root / "test.rules").write_text(text)
            config = CONFIG if frames else CONFIG.replace("        - frame\n", "")
            (root / "check.yaml").write_text(config)
            args = ["--no-random", "--init-errors-fatal", "--set",
                    f"stream.midstream={str(midstream).lower()}"]
            if inline:
                args.append("--simulate-ips")
            counts, events = compare_replay(reference, rust, root, name, args)
            assert counts["flow"] == counts["smtp"] == count, (name, counts)
            ids = {e["alert"]["signature_id"] for e in events if "alert" in e}
            assert ids == ({57} if kind == "event" else {2, 4, 6, 8, 10, 12}), (name, ids)
            total.update(counts)
    print(f"Matched {total['flow']} SMTP flows, {total['alert']} alerts, {total['frame']} frames, "
          f"{total['anomaly']} anomalies and shutdown counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
