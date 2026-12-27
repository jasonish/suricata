"""Compare DNP3 port registration, directional probes and parser delivery."""
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_host import flow_labels
from check_protocol import write_stream
from check_transport_modes import SV, prepare


def dnp3_records():
    # Re-segment the first request and response from the SV Ethernet
    # capture without changing the application data.
    with (SV / "dnp3/dnp3-eve/input.pcap").open("rb") as source:
        assert struct.unpack("<IHHIIII", source.read(24))[-1] == 1
        records = []
        for _ in range(6):
            n = struct.unpack("<4I", source.read(16))[2]
            frame = source.read(n)
            assert frame[12:14] == b"\x08\x00" and frame[23] == 6
            tcp = 14 + 4 * (frame[14] & 15)
            offset = tcp + 4 * (frame[tcp + 12] >> 4)
            data = frame[offset:14 + int.from_bytes(frame[16:18], "big")]
            if data:
                records.append(data)
        request, response = records
        return request, response


def split_dnp3(path, dest, split, response_only):
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    for direction, data in enumerate(dnp3_records()):
        if response_only and direction == 0:
            continue
        parts = [data] if not split else ([data[:split], data[split:]] if split > 0 else
                                          [data[i:i + 1] for i in range(len(data))])
        for part in parts:
            if part:
                frames.extend([(direction, 24, part), (1 - direction, 16, b"")])
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        write_stream(out, 0, dest, frames)



def cases():
    for key, ports, dest, matched in (
            ("dp", "20000", 20000, True),
            ("dp", "20000,20100:20102", 20101, True),
            ("dp", '"[20000,20102]"', 20102, True),
            ("dp", "[20000,20102]", 20102, False),
            ("dp", "[20000,20102]", 20000, False),
            ("dp", "0", 20101, True),
            ("sp", "10000", 20101, True),
            ("toserver", "20101", 20101, True),
            ("toclient", "10000", 20101, True),
            ("sp", "9000", 20000, False),
            ("dp", "20000", 20101, False)):
        for split in (0, 1, 2, 3, 5, 9, 10, 12, 16, 23, -1):
            yield key, ports, dest, matched, split, "yes", False, False
    for mode, inline, response in product(("yes", "detection-only"), (False, True), (False, True)):
        if mode == "yes" and not inline and not response:
            continue
        for split in (0, 1, 3, 5, 9, 10, -1):
            yield "dp", "20000", 20000, True, split, mode, inline, response


def collect(binary, root, side, mode, inline):
    out = root / side
    out.mkdir()
    args = [binary, "-r", root / "sample.pcap", "-c", root / "test.yaml",
            "-S", root / "test.rules", "-l", out, "-k", "none", "--runmode", "single",
            "--set", f"app-layer.protocols.dnp3.enabled={mode}"]
    if inline:
        args.append("--simulate-ips")
    with (out / "console").open("wb") as log:
        subprocess.run(args, stdout=log, stderr=log, check=True, timeout=15)
    rows = []
    ids = {}
    for row in map(json.loads, (out / "eve.json").read_bytes().splitlines()):
        if row["event_type"] == "stats":
            app = row["stats"]["app_layer"]
            rows.append({k: v["dnp3"] for k, v in app.items() if isinstance(v, dict) and "dnp3" in v})
        else:
            row.update(dict(flow_labels(row, ids)))
            rows.append(row)
    return rows


def check(reference, native):
    root = Path(tempfile.mkdtemp(dir="target", prefix="dnp3-detection.")).resolve()
    print(root, flush=True)
    prepare(root)
    config = (root / "config.yaml").read_text()
    assert config.count("dp: 20000") == 1
    for i, case in enumerate(cases(), 1):
        key, ports, dest, matched, split, mode, inline, response = case
        folder = root / str(i)
        folder.mkdir()
        (folder / "test.rules").write_text("alert tcp any any -> any any (app-layer-protocol:dnp3; sid:1;)\n")
        (folder / "test.yaml").write_text(config.replace("dp: 20000", f"{key}: {ports}"))
        split_dnp3(folder / "sample.pcap", dest, split, response)
        left = collect(reference, folder, "reference", mode, inline)
        right = collect(native, folder, "rust", mode, inline)
        flow, = (row for row in left if row.get("event_type") == "flow")
        assert (flow.get("app_proto") == "dnp3") == matched, (folder, case, flow)
        assert left == right, (folder, case, left, right)
    print(f"Matched {i} DNP3 detection, TCP segmentation and application replays")


if __name__ == "__main__":
    check(*sys.argv[1:])
