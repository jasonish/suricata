"""Compare HTTP transactions when the first recognized message is a response."""
from collections import Counter
from itertools import product
from pathlib import Path
import struct
import sys
import tempfile

from check_frames import records
from check_protocol import write_stream
from check_protocol_packets import compare_order, ordered


CONFIG = """%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - frame
        - http:
            extended: yes
        - anomaly
        - drop
        - flow
        - stats
stats:
  enabled: yes
stream:
  reassembly:
    randomize-chunk-size: no
"""

RULES = """alert http any any -> any any (http.method; content:"SUBSCRIBE"; sid:1;)
alert http any any -> any any (http.stat_code; content:"200"; sid:2;)
"""

CLIENT_FIN = [(0, 17, b""), (1, 17, b""), (0, 16, b"")]
SERVER_FIN = [(1, 17, b""), (0, 17, b""), (1, 16, b"")]
ENDINGS = [
    CLIENT_FIN, SERVER_FIN, [(0, 20, b"")], [(1, 20, b"")],
    [(1, 17, b""), (0, 20, b"")], [], CLIENT_FIN + [(1, 17, b"")],
    CLIENT_FIN + [(1, 17, b""), (0, 4, b"")],
]


def fixture(path):
    # Keep independent ACKs, close order and response framing orthogonal.
    # SUBSCRIBE leaves the request unrecognized, POST is the control.
    options = product(("SUBSCRIBE", "POST"), (80, 8008), ENDINGS, range(2), range(2), range(2))
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for i, (method, port, end, ack, post, size) in enumerate(options):
            request = f"{method} /news HTTP/1.1\r\nHost: test.example\r\n\r\n".encode()
            response = b"HTTP/1.1 200 OK\r\n" + b"Content-Length: 0\r\n" * size + b"\r\n"
            frames = [(0, 2, b""), (1, 18, b""), (0, 16, b""), (0, 24, request)]
            frames += [(1, 16, b"")] * ack + [(1, 24, response)] + [(0, 16, b"")] * post
            write_stream(stream, i, port, frames + end, start=16 * i)
    return i + 1


def replay(binary, root, out, args):
    events = []
    stats = None
    for event in records(binary, root, root, out, args):
        if event["event_type"] == "stats":
            stats = event["stats"]
        else:
            events.append(event)
    assert stats, out
    counts = Counter(event["event_type"] for event in events)
    worker = stats["flow"]["wrk"]
    counters = (stats["app_layer"], stats.get("ips"), stats["detect"]["alert"],
                worker["flows_evicted_needs_work"], worker["flows_evicted_pkt_inject"])
    assert counts["http"] == stats["app_layer"]["tx"]["http"]
    assert counts["flow"] == stats["app_layer"]["flow"]["http"]
    return ordered(events), counts, counters


def profiles():
    for frames, inline, probe in product((False, True), (False, True), ("off", "default", "moved")):
        config = CONFIG if frames else CONFIG.replace("        - frame\n", "")
        args = ["--no-random", "--init-errors-fatal", "--set",
                f"stream.midstream={'false' if probe == 'off' else 'true'}"]
        if probe == "moved":
            args.extend(["--set", "app-layer.protocols.http2.detection-ports.dp=8008"])
        if inline:
            args.append("--simulate-ips")
        name = f"{probe}-inline-{int(inline)}-frames-{int(frames)}"
        yield name, probe, inline, config, args


def cases(root):
    fixture(root / "test.pcap")
    (root / "test.rules").write_text(RULES)
    for name, _, _, config, args in profiles():
        (root / "test.yaml").write_text(config)
        yield f"http-response-{name}", ["-k", "none", *args], "flow.wrk.flows_evicted_needs_work", "flow.wrk.flows_evicted_pkt_inject"


def check(reference, rust):
    total = Counter()
    with tempfile.TemporaryDirectory(prefix="http-probes.", dir="target") as temp:
        root = Path(temp).resolve()
        (root / "test.yaml").write_text("pcap: input.pcap\n")
        (root / "test.rules").write_text(RULES)
        count = fixture(root / "input.pcap")
        for name, probe, inline, config, args in profiles():
            (root / "check.yaml").write_text(config)
            a, expected, left = replay(reference, root, root / (name + "-reference"), args)
            b, actual, right = replay(rust, root, root / (name + "-rust"), args)
            assert expected["flow"] == count and expected["alert"] > count, name
            assert expected["http"] == count + (0 if probe == "off" else 40 if inline else 44), name
            assert expected == actual, (name, expected, actual)
            compare_order(name, a, b)
            assert left == right, (name, left[-3:], right[-3:])
            total.update(expected)
    print(f"Matched {total['flow']} HTTP flows, {total['http']} transactions, {total['alert']} alerts, "
          f"{total['frame']} frames, anomalies and shutdown counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
