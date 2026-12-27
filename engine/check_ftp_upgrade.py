"""Compare FTP detection, upgrade, reply inspection and timeout delivery."""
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
        - ftp
        - tls
        - anomaly
        - flow
        - stats
stats:
  enabled: yes
stream:
  reassembly:
    randomize-chunk-size: no
"""

RULES = """alert ftp any any -> any any (flow:to_server; ftp.command; content:"AUTH_TLS"; sid:2;)
alert ftp any any -> any any (flow:to_client; ftp.completion_code; content:"234"; sid:3;)
alert ftp any any -> any any (flow:to_server; ftp.command; content:"NOOP"; sid:4;)
alert tcp any any -> any any (app-layer-event:APPLAYER_NO_TLS_AFTER_STARTTLS; sid:5;)
"""


def session(command=b"AUTH_TLS", reply=b"234 Ready", *, feat=True, ack=True, after=None, close=True):
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b""), (1, 24, b"220 FTP ready\r\n"), (0, 16, b"")]
    if feat:
        frames.extend([(0, 24, b"FEAT\r\n"), (1, 24, b"211 OK\r\n"), (0, 16, b"")])
    frames.extend([(0, 24, command + b"\r\n"), (1, 16, b""), (1, 24, reply + b"\r\n")])
    if ack:
        frames.append((0, 16, b""))
    if after == "tls":
        # A pair of close_notify alerts suffices for protocol recognition.
        alert = bytes([21, 3, 3, 0, 2, 1, 0])
        frames.extend([(0, 24, alert), (1, 16, b""), (1, 24, alert), (0, 16, b"")])
    elif after == "ftp":
        frames.extend([(0, 24, b"NOOP\r\n"), (1, 24, b"200 OK\r\n"), (0, 16, b"")])
    if close:
        frames.extend([(0, 17, b""), (1, 17, b""), (0, 16, b"")])
    return frames


def fixture(path, port):
    # A banner can be detected before the request probe completes.
    cases = [session(name, feat=False) for name in
             (b"AUTH_TLS", b"AUTH TLS", b"NOOP", b"SYST", b"FEAT", b"QUIT", b"HELP", b"HELP ABCDEFGHIJ")]
    cases.extend([session(), session(after="tls"), session(ack=False, after="tls"),
                  session(b"auth_tls", close=False), session(b"AUTH TLS", after="ftp"),
                  session(reply=b"534 Declined", after="ftp"), session(after="ftp"),
                  session(after="ftp", close=False)])
    for name, reply in [(b"AUTH_TLS", b"234 Ready"), (b"AUTH_TLS", b"534 Declined"),
                        (b"NOOP", b"200 Ready"), (b"AUTH TLS", b"234 Ready"), (b"NOOP", b"234 Ready")]:
        cases.append(session(name, reply, ack=False, close=False))
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, frames in enumerate(cases):
            write_stream(stream, i, port, frames, start=32 * i)
    return len(cases)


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
    counters = (stats["app_layer"], stats.get("ips"), stats["detect"]["alert"], stats["tcp"]["pseudo"],
                worker["flows_evicted_needs_work"], worker["flows_evicted_pkt_inject"])
    assert {event["alert"]["signature_id"] for event in events if "alert" in event} == {2, 3, 4, 5}
    assert sum(event.get("app_proto_orig") == "ftp" and event.get("app_proto") == "tls"
               for event in events if event["event_type"] == "flow") == 2
    return ordered(events), counts, counters


def check(reference, rust):
    total = Counter()
    with tempfile.TemporaryDirectory(prefix="ftp-upgrade.", dir="target") as temp:
        root = Path(temp).resolve()
        (root / "test.yaml").write_text("pcap: input.pcap\n")
        (root / "test.rules").write_text(RULES)
        for port, frames, inline in product((21, 2121), (False, True), (False, True)):
            count = fixture(root / "input.pcap", port)
            config = CONFIG if frames else CONFIG.replace("        - frame\n", "")
            (root / "check.yaml").write_text(config)
            args = ["--no-random", "--init-errors-fatal", "--set", "stream.midstream=true"]
            if port != 21:
                args.extend(["--set", f"app-layer.protocols.ftp.detection-ports.dp={port}"])
            if inline:
                args.append("--simulate-ips")
            name = f"{port}-{frames}-{inline}"
            a, expected, left = replay(reference, root, root / (name + "-reference"), args)
            b, actual, right = replay(rust, root, root / (name + "-rust"), args)
            assert expected["flow"] == count and expected["ftp"] > count, name
            assert expected == actual, (name, expected, actual)
            compare_order(name, a, b)
            assert left == right, (name, left, right)
            total.update(expected)
    print(f"Matched {total['flow']} FTP flows, {total['ftp']} transactions, {total['alert']} alerts, "
          f"{total['frame']} frames, {total['anomaly']} anomalies and shutdown counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
