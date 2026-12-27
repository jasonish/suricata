"""Check reassembled UDP payloads under configured host OS policies."""
import base64
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def fixture(path):
    # The Sturges/Novak unit vector and the BSD tie after left trimming
    # in fragment.rs, using one octet group per eight payload bytes.
    vectors = [
        [(0, "AAA"), (4, "BB"), (6, "CCC"), (10, "D"), (13, "EE"), (15, "FFF"),
         (18, "GG"), (20, "HH"), (22, "I"), (1, "JJJJ"), (6, "KKK"), (9, "LLL"),
         (12, "MMM"), (16, "N"), (19, "O"), (20, "P"), (22, "QQ")],
        [(4, "aaaa"), (8, "bbbb"), (12, "cccc"), (2, "0" * 12), (4, "1" * 6),
         (12, "2" * 6), (0, "333"), (18, "z")],
    ]
    with path.open("wb") as f:
        f.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for index, vector in enumerate(vectors):
            size = (1 + vector[-1][0] + len(vector[-1][1])) * 8
            udp = struct.pack(">HHHH", 12345 + index, 9001, size, 0)
            for i, (offset, text) in enumerate(vector):
                body = b"".join(bytes([b]) * 8 for b in text.encode())
                if offset:
                    offset += 1
                else:
                    body = udp + body
                if i + 1 != len(vector):
                    offset |= 0x2000
                ip = struct.pack(">BBHHHBBHII", 0x45, 0, 20 + len(body), 20 + index,
                                 offset, 64, 17, 0, 0xc0000201, 0xc6336401)
                length = len(ip) + len(body)
                f.write(struct.pack(">IIII", 1700000000 + index, i, length, length))
                f.write(ip + body)


def replay(binary, root, mode):
    with tempfile.TemporaryDirectory(dir=root) as log:
        p = subprocess.run([binary, "-c", root / "test.yaml", "-S", root / "test.rules",
                            "-l", log, "-k", "none", "--runmode", mode, "-r", root / "input.pcap"],
                           text=True, capture_output=True, timeout=30)
        assert p.returncode == 0, (binary, p.stderr)
        with (Path(log) / "eve.json").open() as f:
            return sorted((e.get("pcap_cnt"), e["src_port"], base64.b64decode(e["payload"]))
                          for e in map(json.loads, f) if e["event_type"] == "alert")


def check(reference, native):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp)
        fixture(root / "input.pcap")
        (root / "test.rules").write_text("alert udp any any -> any 9001 (dsize:>0; sid:1;)\n")
        cfg = Path("engine/suricata.yaml").read_text().replace(
            "tagged-packets: yes", "tagged-packets: yes\n            payload: yes")
        total = 0
        for policy in ["bsd", "linux", "old-linux", "windows", "windows2k3", "vista", "solaris",
                       "hpux10", "hpux11", "irix", "macos", "old-solaris", "bsd-right"]:
            default = "windows" if policy == "bsd" else "bsd"
            text = (f"\nhost-os-policy:\n  {default}: [default]\n"
                    f"  {policy}: [198.51.100.1]\n")
            (root / "test.yaml").write_text(cfg + text)
            for mode in ("single", "autofp"):
                a, b = [replay(binary, root, mode) for binary in (reference, native)]
                assert len(a) == 2 and a == b, (policy, mode, a, b)
                total += len(a)
        print(f"Matched {total} reassembled UDP payloads under 13 destination policies")


if __name__ == "__main__":
    check(*sys.argv[1:])
