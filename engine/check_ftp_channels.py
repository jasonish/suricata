"""Compare FTP data flow closures, transfer linkage and detector events."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from audit_counters import final
from audit_records import compare
from check_protocol import write_stream


SYN = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]


def fixture(path, command, data, *, opening=3, index=10):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        write_stream(out, 0, 21, SYN + [
            (1, 24, b"220 hello\r\n"), (0, 24, b"USER anonymous\r\n"), (1, 24, b"230 OK\r\n"),
            (0, 24, b"PASV\r\n"), (1, 24, b"227 Entering Passive Mode (198,51,100,1,234,96).\r\n"),
            (0, 24, command + b" example.txt\r\n"), (1, 24, b"150 Open\r\n226 Done\r\n"), (0, 16, b""),
        ])
        write_stream(out, index, 60000, SYN[:opening] + data, start=30 if opening < 3 else None)


def handoff(path, command, first=(), *, opening=3, retry=True, index=10):
    """Open a data stream, optionally followed by another on the same port."""
    fixture(path, command, list(first), opening=opening, index=index)
    if retry:
        side = int(command == b"RETR")
        data = [(side, 24, b"hi"), (1 - side, 16, b""),
                (side, 17, b""), (1 - side, 17, b""), (side, 16, b"")]
        with path.open("ab") as out:
            write_stream(out, 11, 60000, SYN + data, start=150)


def compare_handoffs(reference, native, root):
    (root / "test.rules").write_text("")
    path = root / "input.pcap"

    def run(binary, dest, inline):
        args = [binary, "-c", "engine/suricata.yaml", "-k", "none", "-l", dest, "-r", path,
                "-S", root / "test.rules", "--runmode", "single", "--no-random"]
        if inline:
            args.append("--simulate-ips")
        subprocess.run(args, check=True, capture_output=True, timeout=30)
        return Path(dest) / "eve.json"

    def counters(path):
        stats = final(path)
        return {k: v for k, v in stats.items() if k.startswith(("app_layer.", "ips.")) or
                k in ("decoder.pkts", "decoder.bytes", "detect.alert")}

    setups = [(1, []), (2, []), (3, []), (3, [(0, 16, b""), (1, 16, b"")])]
    for side in (0, 1):
        close = [(side, 17, b""), (1 - side, 17, b""), (side, 16, b"")]
        setups.extend((3, close[:n]) for n in range(1, 4))
        setups.append((3, [(side, 20, b"")]))
        # A peer ACK exposes these bytes to passive inspection. A
        # second connection can claim the transfer before that ACK.
        for ack in ([], [(1 - side, 16, b"")]):
            for fin in ([], close[:1]):
                setups.append((3, [(side, 24, b"part")] + ack + fin))
    def scenarios(command):
        for opening, first in setups:
            for retry in (False, True):
                yield opening, first, retry
        # A directional protocol signature can win before the FTP
        # lookup. Replay the same file contents in both directions.
        side = int(command == b"RETR")
        for body in (b"Hello, world.\n", b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
                     b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", b"220 Hello\r\n",
                     b"SSH-2.0-example\r\n", b"HELO example\r\n", b"STOR file\r\n",
                     b"OPTIONS * SIP/2.0\r\nContent-Length: 0\r\n\r\n"):
            yield 3, [(side, 24, body), (1 - side, 16, b""),
                      (side, 17, b""), (1 - side, 17, b""), (side, 16, b"")], False

    pairs = 0
    for command in (b"RETR", b"STOR"):
        for opening, first, retry in scenarios(command):
            handoff(path, command, first, opening=opening, retry=retry)
            for inline in (False, True):
                with tempfile.TemporaryDirectory(dir=root) as left, tempfile.TemporaryDirectory(dir=root) as right:
                    a, b = run(reference, left, inline), run(native, right, inline)
                    diff, n, _ = compare(a, b)
                    label = command, opening, first, retry, inline
                    assert not diff and n, (label, diff)
                    assert counters(a) == counters(b), label
                    pairs += 1
    print(f"Matched {pairs} FTP negotiation and retry cases with application and IPS counters")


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
        compare_handoffs(reference, native, root)


if __name__ == "__main__":
    check(*sys.argv[1:])
