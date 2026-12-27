"""Compare scheduler validation, startup reports and flow ownership."""
from collections import defaultdict
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_flow_report import SETTINGS
from check_ftp_channels import SYN
from check_protocol import write_stream


PORTS = [20, 21, 80, 1023, 1024, 40000]


def run(binary, root, mode, name):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        out = Path(tmp)
        args = [binary, "-c", root / "test.yaml", "-l", out, "-S", root / "test.rules",
                "--no-random", "-k", "none", "--set", "threading.set-cpu-affinity=yes",
                "--set", "threading.cpu-affinity.worker-cpu-set.threads=4"]
        # Offline capture and -T always force immediate detection.
        args.extend(["--set", "detect.delayed-detect=yes"])
        if name is not None:
            args += ["--set", "autofp-scheduler=" + name]
        if mode == "test":
            args.append("-T")
        else:
            args += ["-r", root / "test.pcap", "--runmode", mode]
        result = subprocess.run(args, capture_output=True, text=True, timeout=30)
        assert result.returncode in (0, 1), (binary, result.returncode, result.stderr[-300:])
        with (out / "engine.log").open() as f:
            log = [(row["log_level"], row["engine"]["message"]) for row in map(json.loads, f)
                   if row["engine"]["module"] == "tmqh-flow" or
                   row["engine"]["message"].startswith("Delayed detect ")]
        if result.returncode or mode == "test":
            return result.returncode, log, {}
        # One session owns all three packets including the reverse SYN/ACK.
        # --no-random fixes the flow seed. Match both the actual
        # worker file and the public ID of every packet.
        owners, files = {}, defaultdict(set)
        for path in out.glob("eve*.json"):
            with path.open() as f:
                for event in map(json.loads, f):
                    if event["event_type"] != "alert":
                        continue
                    index = event["pcap_cnt"] - 1
                    port = PORTS[index // (64 * len(SYN))]
                    client = 10000 + index // len(SYN)
                    expected = (port, client) if index % len(SYN) == 1 else (client, port)
                    assert expected == (event["src_port"], event["dest_port"])
                    assert index not in owners
                    owners[index] = path.name, event["flow_id"]
                    files[port].add(path)
        assert set(owners) == set(range(len(PORTS) * 64 * len(SYN))), (binary, name, len(owners))
        assert all(owners[n] == owners[n - n % len(SYN)] for n in owners)
        high = set().union(*(files[port] for port in PORTS if port >= 1024 or port in (20, 21)))
        groups = {port: len(paths) for port, paths in files.items()} | {"ftp": len(high)}
        return 0, log, groups, owners


def check(reference, native):
    with tempfile.TemporaryDirectory(dir="target", prefix="scheduler-") as tmp:
        root = Path(tmp).resolve()
        (root / "test.yaml").write_text(SETTINGS + """outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      threaded: yes
      types: [alert]
""")
        (root / "test.rules").write_text("alert tcp-pkt any any -> any any (dsize:0; sid:1;)\n")
        with (root / "test.pcap").open("wb") as out:
            out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
            for k, port in enumerate(PORTS):
                for i in range(64):
                    write_stream(out, k * 64 + i, port, SYN)
        total = 0
        for mode in ["test", "single", "autofp"]:
            for name in [None, "hash", "ROUND-robin", "active-packets", "IPpair", "ftp-Hash",
                         "", "ip-pair", "ftp_hash", "none"]:
                a, b = [run(program, root, mode, name) for program in (reference, native)]
                assert a[:3] == b[:3], (mode, name, a[:3], b[:3])
                if len(a) > 3:
                    for packet, expected in a[3].items():
                        assert b[3][packet] == expected, (mode, name, packet + 1, expected, b[3][packet])
                assert a[0] == int(name in ("", "ip-pair", "ftp_hash", "none"))
                if not a[0]:
                    assert ("Config", "Delayed detect disabled") in a[1]
                if mode == "autofp" and not a[0]:
                    assert a[2][80] == (1 if name == "IPpair" else 4)
                    assert a[2]["ftp"] == (1 if name in ("IPpair", "ftp-Hash") else 4)
                total += 1
        print(f"Matched {total} scheduler settings and ownership of 384 TCP handshakes")


if __name__ == "__main__":
    check(*sys.argv[1:])
