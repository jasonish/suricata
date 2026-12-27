"""Compare FTP data flow closures, transfer linkage and detector events."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_protocol import write_stream


SYN = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]


def fixture(path, command, data):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        write_stream(out, 0, 21, SYN + [
            (1, 24, b"220 hello\r\n"), (0, 24, b"USER anonymous\r\n"), (1, 24, b"230 OK\r\n"),
            (0, 24, b"PASV\r\n"), (1, 24, b"227 Entering Passive Mode (198,51,100,1,234,96).\r\n"),
            (0, 24, command + b" example.txt\r\n"), (1, 24, b"150 Open\r\n226 Done\r\n"), (0, 16, b""),
        ])
        write_stream(out, 10, 60000, SYN + data)


def replay(binary, root):
    with tempfile.TemporaryDirectory(dir=root) as dest:
        cmd = [binary, "-c", "engine/suricata.yaml", "-k", "none", "-l", dest,
               "-r", root / "input.pcap", "-S", root / "test.rules", "--runmode", "single"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, proc.stderr
        with (Path(dest) / "eve.json").open() as stream:
            events = list(map(json.loads, stream))
    flows = {e["dest_port"]: e["flow_id"] for e in events if e["event_type"] == "flow"}
    assert flows[21] != flows[60000]
    rows = []
    for e in events:
        if 60000 not in (e.get("src_port"), e.get("dest_port")):
            continue
        assert e["flow_id"] == flows[60000]
        kind = e["event_type"]
        if kind in ("ftp_data", "fileinfo"):
            if e.get("ftp_data"):
                assert e["parent_id"] == flows[21]
            else:
                assert "parent_id" not in e
        rows.append((kind, e.get("pcap_cnt"), e.get("pkt_src"), e["src_port"], e["dest_port"],
                     e.get("app_proto"), e.get("app_proto_ts"), e.get("app_proto_tc"),
                     e.get("flow", {}).get("tx_cnt"), e.get("anomaly"), e.get("ftp_data"),
                     e.get("fileinfo"), e.get("alert", {}).get("signature_id"), e.get("direction")))
    return rows


def check(reference, native):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp)
        (root / "test.rules").write_text(
            "alert tcp any any -> any any (app-layer-event:applayer_wrong_direction_first_data; sid:1;)\n")
        total = 0
        for command in [b"RETR", b"STOR"]:
            for side in (0, 1):
                close = [(side, 17, b""), (1 - side, 17, b""), (side, 16, b"")]
                for source in [None, 0, 1]:
                    data = [] if source is None else [(source, 24, b"hi"), (1 - source, 16, b"")]
                    fixture(root / "input.pcap", command, data + close)
                    a, b = [replay(binary, root) for binary in (reference, native)]
                    assert a == b, (command, side, source, a, b)
                    kinds = [row[0] for row in a]
                    if source is None:
                        assert kinds == ["alert", "anomaly", "flow"], kinds
                    else:
                        assert ("fileinfo" in kinds) == (source == int(command == b"RETR")), kinds
                        assert "ftp_data" in kinds
                    total += len(a)
        print(f"Matched {total} records on 12 FTP data connections")


if __name__ == "__main__":
    check(*sys.argv[1:])
