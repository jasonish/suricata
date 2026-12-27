"""Compare FTP control requests, preliminary replies and completion events."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_protocol import write_stream


def exchanges():
    yield b"USER anonymous     \r\n", b"230 OK\r\n"
    yield b"PORT 192,168,1,1,0,80          \r\n", b"227 OK\r\n"
    yield b"USER anonymous\r\n", b"150 \r\n" * 100 + b"226 done\r\n"
    yield b"FEAT\r\n", b"211-Features:\r\n" + b"211-SIZE\r\n" * 100 + b"211 End\r\n"
    yield b"USER anonymous\r\n", b"150 \r\n" * 16 + (b"150 " + b"x" * 72 + b"\r\n") * 3 + b"226 done\r\n"
    yield b"USER one\r\n", b"150\r\n"
    yield b"USER two\r\n", b"150\tworking\r\n226 ok\r\n"
    yield b"USER three\r\n", b"150-Features\r\n150-end\r\n226 done\r\n"


def fixture(path):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, (request, replies) in enumerate(exchanges()):
            write_stream(out, i, 21, [
                (0, 2, b""), (1, 18, b""), (0, 16, b""), (1, 24, b"220 ready\r\n"),
                (0, 24, request), (1, 24, replies), (0, 16, b""),
                (0, 17, b""), (1, 17, b""), (0, 16, b""),
            ])


def replay(binary, root, settings):
    with tempfile.TemporaryDirectory(dir=root) as run:
        args = [binary, "-c", "engine/suricata.yaml", "-l", run, "-S", root / "test.rules",
                "-k", "none", "--runmode", "single", "--init-errors-fatal", "-r", root / "input.pcap"]
        for value in settings:
            args.extend(["--set", f"app-layer.protocols.ftp.{value}"])
        proc = subprocess.run(args, text=True, capture_output=True, timeout=30)
        assert proc.returncode == 0, (binary, proc.stderr)
        rows = []
        with (Path(run) / "eve.json").open() as events:
            for e in map(json.loads, events):
                kind = e["event_type"]
                if kind not in ("alert", "ftp", "anomaly"):
                    continue
                data = e[kind]
                if kind == "alert":
                    data = (data["signature_id"], data["action"], e.get("ftp"))
                rows.append((e.get("pcap_cnt"), e.get("tx_id"), kind, data))
        return rows


def check(reference, native):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp)
        fixture(root / "input.pcap")
        (root / "test.rules").write_text(
            "alert ftp any any -> any any (flow:to_client; app-layer-event:ftp.too_many_preliminary_responses; sid:1;)\n"
            "alert ftp any any -> any any (flow:to_client; app-layer-event:ftp.response_command_too_long; sid:2;)\n"
            'alert ftp any any -> any any (flow:to_server; ftp.command_data; content:"anonymous"; endswith; sid:3;)\n'
            'alert ftp any any -> any any (flow:to_server; ftp.command_data; content:"anonymous|00|"; endswith; sid:4;)\n')
        total = 0
        for settings in [[], ["max-preliminary-responses=4"], ["max-line-length=48"],
                         ["max-preliminary-responses=4", "max-line-length=48"]]:
            a, b = (replay(binary, root, settings) for binary in (reference, native))
            assert any(row[2] == "anomaly" for row in a)
            assert any(row[2] == "alert" for row in a)
            assert any(row[2] == "ftp" and "226" in row[3].get("completion_code", []) for row in a)
            assert len(a) == len(b), (settings, len(a), len(b))
            for x, y in zip(a, b):
                assert x == y, (settings, x, y)
            total += len(a)
        print(f"Matched {total} ordered FTP records, alerts and anomalies")


if __name__ == "__main__":
    check(Path(sys.argv[1]), Path(sys.argv[2]))
