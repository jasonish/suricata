"""Compare FTP and SMTP selection, response depth and terminal inspection."""
from collections import Counter
from itertools import product
from pathlib import Path
import struct
import sys
import tempfile

from check_ftp_upgrade import CONFIG as FTP_CONFIG
from check_protocol import write_stream
from transaction_replay import compare_replay


CONFIG = FTP_CONFIG.replace("        - tls\n", "        - smtp\n")
RULES = """alert ftp any any -> any any (ftp.reply_received:no; sid:45;)
alert ftp any any => any any (ftp.command; content:"HELP"; ftp.reply_received:no; sid:46;)
alert ftp any any => any 21 (ftp.command; content:"NOOP"; ftp.reply; content:"Ready"; sid:7;)
alert ftp any any => any any (ftp.command; content:"HELP"; ftp.reply_received:yes; sid:8;)
alert ftp any any => any 21 (ftp.command_data; content:"sample"; ftp.reply; content:"details"; sid:9;)
alert ftp any any -> any any (ftp.completion_code; content:"200"; sid:50;)
alert tcp any any -> any any (app-layer-event:APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION; sid:57;)
"""


def exchanges(port):
    greeting = (1, b"220 FTP ready\r\n")
    feat = (0, b"FEAT\r\n")
    ok = (1, b"211 OK\r\n")
    help_cmd, details = (0, b"HELP sample\r\n"), (1, b"214 details\r\n")
    noop, ready = (0, b"NOOP\r\n"), (1, b"200 Ready\r\n")
    quit_cmd, bye = (0, b"QUIT\r\n"), (1, b"221 Bye\r\n")
    for data in ([greeting, feat, ok], [feat, ok], [feat, ok, help_cmd, details],
                 [feat, ok, help_cmd], [greeting, feat, ok, help_cmd, details],
                 [greeting, help_cmd, details], [greeting, noop, ready],
                 [greeting], [noop, ready], [(1, b"220 (ready)\r\n"), noop, ready],
                 [quit_cmd, bye], [feat, (1, b"211 Features\r\n")]):
        yield port, data
    # An unrecognized reply can exhaust the response patterns in
    # one delivery or across several lines. Try both sides of 10 and
    # 17 bytes, the two depths used with and without midstream pickup.
    for length in (8, 9, 10, 11, 12, 14, 15, 16, 17, 18):
        yield port, [feat, (1, b"211 " + b"Y" * (length - 6) + b"\r\n")]
    for length in range(14, 21):
        yield port, [feat, (1, b"211 X\r\n"), help_cmd, (1, b"214 " + b"Y" * (length - 13) + b"\r\n")]
    hello = (0, b"EHLO local\r\n")
    for data in ([quit_cmd, bye], [quit_cmd, (1, b"221 End of transaction\r\n")],
                 [hello, (1, b"250 OK\r\n")], [hello, (1, b"250 example\r\n")], [quit_cmd]):
        yield 25, data
    for length in (9, 10, 16, 17, 18):
        yield 25, [hello, (1, b"250 " + b"Y" * (length - 6) + b"\r\n")]


def fixture(path, port):
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, (server, exchange) in enumerate(exchanges(port)):
            packets = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
            for side, data in exchange:
                packets.extend([(side, 24, data), (1 - side, 16, b"")])
            packets.extend([(0, 17, b""), (1, 17, b""), (0, 16, b"")])
            write_stream(stream, i, server, packets, start=64 * i)
        # End an established control connection before the last reply.
        # Timeout must log both stream frames in request/response order.
        packets = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
        for side, data in [(1, b"220 FTP ready\r\n"), (0, b"FEAT\r\n"),
                           (1, b"211 Features ready\r\n"), (0, b"HELP sample\r\n")]:
            packets.extend([(side, 24, data), (1 - side, 16, b"")])
        write_stream(stream, i + 1, port, packets, start=64 * (i + 1))
    return i + 2


def check(reference, rust):
    total = Counter()
    with tempfile.TemporaryDirectory(prefix="ftp-probes.", dir="target") as temp:
        root = Path(temp).resolve()
        (root / "test.yaml").write_text("pcap: input.pcap\n")
        (root / "test.rules").write_text(RULES)
        for port, probe in product((21, 2121), repeat=2):
            count = fixture(root / "input.pcap", port)
            for frames, inline, midstream in product((False, True), repeat=3):
                config = CONFIG if frames else CONFIG.replace("        - frame\n", "")
                (root / "check.yaml").write_text(config)
                args = ["--no-random", "--init-errors-fatal", "--set",
                        f"stream.midstream={str(midstream).lower()}"]
                if probe != 21:
                    args.extend(["--set", f"app-layer.protocols.ftp.detection-ports.dp={probe}"])
                if inline:
                    args.append("--simulate-ips")
                name = f"{port}-{probe}-{frames}-{inline}-{midstream}"
                expected, events = compare_replay(reference, rust, root, name, args)
                assert expected["flow"] == count and expected["smtp"] and expected["ftp"], name
                assert any(e.get("alert", {}).get("signature_id") == 57 for e in events)
                total.update(expected)
    print(f"Matched {total['flow']} flows, {total['ftp']} FTP and {total['smtp']} SMTP records, "
          f"{total['alert']} alerts, {total['frame']} frames, {total['anomaly']} anomalies and counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
