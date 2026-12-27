"""Compare native and legacy Ethernet ERF replay using an existing SV frame."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


# With four alerts, the reference RX thread can already be in shutdown
# during the autofp startup check. Exercise the same formats over a burst.
ROUNDS = 256


def fixture(path, pcap):
    data = pcap.read_bytes()
    assert struct.unpack_from("<I", data)[0] == 0xA1B2C3D4
    assert struct.unpack_from("<I", data, 20)[0] == 1
    size, original = struct.unpack_from("<II", data, 32)
    frame = data[40:40 + size]
    assert len(frame) == size
    with path.open("wb") as out:
        for index, kind in enumerate([2, 11, 1, 16, 20] * ROUNDS):
            extensions = b"\x81" + bytes(15) if index % 2 else b""
            body = extensions + bytes(2) + frame
            ts = (1700000000 + index // 5 * 6 + index % 5) << 32 | [0, 0x80000000, 0, 0xFFFFFFFF, 0x12345678][index % 5]
            out.write(struct.pack("<Q", ts))
            out.write(struct.pack(">BBHHH", kind | (128 if extensions else 0), 0, len(body) + 16, 0, original))
            out.write(body)


def replay(binary, mode, root, rules):
    folder = root / mode
    folder.mkdir(parents=True)
    args = [binary, "-c", "engine/suricata.yaml", "-k", "none", "-S", rules, "-l", folder,
            "--runmode", mode, "--erf-in", root.parent / "capture.erf"]
    with (folder / "console").open("w") as console:
        subprocess.run(args, stdout=console, stderr=console, check=True, timeout=60)
    records = list(map(json.loads, (folder / "eve.json").read_text().splitlines()))
    alerts = [e for e in records if e["event_type"] == "alert"]
    assert len(alerts) == 4 * ROUNDS, (folder, len(alerts))
    assert len({a["flow_id"] for a in alerts}) == 1
    return alerts


if __name__ == "__main__":
    case = Path("../../verify/master/tests/detect-icmp-id-01")
    root = Path(tempfile.mkdtemp(prefix="erf.", dir="target")).resolve()
    print(root, flush=True)
    fixture(root / "capture.erf", case / "input.pcap")
    for mode in ("single", "autofp"):
        baseline, actual = [replay(Path(binary).resolve(), mode, root / name, case / "test.rules")
                            for binary, name in zip(sys.argv[1:], ("reference", "rust"))]
        for left, right in zip(baseline, actual):
            for record in (left, right):
                record.pop("flow_id")
            assert left == right, sorted(k for k in left.keys() | right.keys() if left.get(k) != right.get(k))
        print(mode, "matched", len(actual), "alerts")
