"""Compare raw IP captures, packet info and the files written by pcap-log."""
from io import BytesIO
from ipaddress import IPv6Address
from itertools import product
from pathlib import Path
import struct
import sys
import tempfile

from check_eve_addresses import ip
from check_frames import records
from check_protocol import write_stream
from check_protocol_packets import compare_order, ordered


CONFIG = """%YAML 1.1
---
stats: {enabled: yes}
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types:
        - alert:
            packet: yes
        - http
        - flow
        - stats
"""
PCAP = """  - pcap-log:
      enabled: yes
      filename: trace.pcap
"""
RULES = 'alert tcp any any -> any any (msg:"Link"; sid:1;)\n'
LINKS = {12: (12, "RAW"), 101: (12, "RAW"), 228: (228, "IPv4"),
         229: (229, "IPv6"), 778: (778, "GRE_RAW")}


def exchange(version):
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b""),
              (0, 24, b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"),
              (1, 24, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), (0, 16, b"")]
    pair = [IPv6Address(f"2001:db8::{i}").packed for i in (1, 2)]
    conn = BytesIO()
    write_stream(conn, 0, 80, frames)
    conn.seek(0)
    for direction, _, _ in frames:
        sec, usec, length, _ = struct.unpack(">IIII", conn.read(16))
        data = conn.read(length)
        if version == 6:
            data = ip(pair[direction], pair[1 - direction], 6, data[20:])
        yield sec, usec, data


def fixture(path, link, version, ng=False):
    with path.open("wb") as out:
        def block(kind, data):
            size = 12 + len(data)
            out.write(struct.pack("<II", kind, size) + data + struct.pack("<I", size))

        if ng:
            block(0x0a0d0d0a, struct.pack("<IHHq", 0x1a2b3c4d, 1, 0, -1))
            block(1, struct.pack("<HHI", link, 0, 65535))
        else:
            out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, link))
        for sec, usec, data in exchange(version):
            n = len(data)
            if ng:
                ts = sec * 1000000 + usec
                block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xffffffff, n, n) + data + bytes(-n % 4))
            else:
                out.write(struct.pack(">IIII", sec, usec, n, n) + data)


def replay(program, root, output, mode, args, link):
    events = list(records(program, root, root, output, args, mode=mode))
    stats = events.pop()["stats"]
    paths = sorted(output.glob("trace.pcap.*"))
    for event in events:
        if event["event_type"] == "alert":
            info = event["packet_info"]
            assert (info["linktype"], info["linktype_name"]) == LINKS[link], (link, info)
        if "capture_file" in event:
            path = Path(event["capture_file"])
            # Some libpcap builds cannot dump DLT 778. The reference
            # can still report the selected path in the EVE alert.
            if not paths and link == 778 and output.name.endswith("-c"):
                assert path.parent == output and path.name == "trace.pcap.100", path
            else:
                assert path in paths, (path, paths)
            event["capture_file"] = path.name
    files = [p.read_bytes() for p in paths]
    return ordered(events), stats["decoder"], stats["app_layer"], stats["detect"]["alert"], files


def check(reference, rust):
    count = missing = 0
    with tempfile.TemporaryDirectory(prefix="raw-links.", dir="target") as tmp:
        root = Path(tmp).resolve()
        print(root, flush=True)
        (root / "test.rules").write_text(RULES)
        (root / "check.yaml").write_text(CONFIG + PCAP)
        (root / "test.yaml").write_text("pcap: input.pcap\n")
        for link, version, ng in product(LINKS, (4, 6), (False, True)):
            fixture(root / "input.pcap", link, version, ng)
            profiles = list(product(("single", "autofp"), (False, True), (False,)))
            if not ng and (link in (12, 101) or (link, version) in ((228, 4), (229, 6))):
                profiles.extend([("single", False, True), ("single", True, True)])
            for mode, inline, filtered in profiles:
                name = f"{link}-{version}-{ng}-{mode}-{inline}-{filtered}"
                args = ["--init-errors-fatal", "--no-random", "--set", "threading.detect-thread-ratio=0.01"]
                if inline:
                    args.append("--simulate-ips")
                if filtered:
                    args.append("tcp")
                left, right = (replay(binary, root, root / (name + side), mode, args, link)
                               for binary, side in ((reference, "-c"), (rust, "-rust")))
                compare_order(name, left[0], right[0])
                assert left[1:4] == right[1:4], (name, "decoder, application or alert counters")
                assert left[1]["raw"] == left[1][f"ipv{version}"] == 6 and left[3] > 0, name
                if link == 778 and not left[4]:
                    missing += 1
                    assert len(right[4]) == 1, (name, "native pcap-log")
                    data = right[4][0]
                    assert struct.unpack_from("=I", data, 20)[0] == 778
                    expected = b"".join(struct.pack("=IIII", s, u, len(p), len(p)) + p
                                        for s, u, p in exchange(version))
                    assert data[24:] == expected, (name, "native packet bytes")
                else:
                    assert len(left[4]) == 1 and left[4] == right[4], (name, "pcap-log")
                count += 1
    print(f"Matched {count} raw PCAP and PCAPNG replays, packet metadata and counters")
    print(f"Matched {count - missing} PCAP files and checked {missing} GRE_RAW files against input")


if __name__ == "__main__":
    check(*sys.argv[1:])
