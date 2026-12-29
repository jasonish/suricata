"""Check MAC address retention, compact UDP flows and per-direction maxima."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def capture(path, changes):
    with path.open("wb") as f:
        f.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i in range(1, changes + 1):
            for host in (1, 2):
                first = (bytes([2, 0, 0, 0, host, i]), 0xc0000200 + host, 34000 + host)
                last = (bytes([2, 0, 0, 1, host, i // 2]), 0xc6336401, 9000)
                src, dst = (last, first) if host == 1 and i % 2 == 0 else (first, last)
                header = struct.pack(">BBHHHBBHII", 0x45, 0, 29, i, 0, 64, 17, 0, src[1], dst[1])
                frame = dst[0] + src[0] + b"\x08\x00" + header + struct.pack(">HHHHB", src[2], dst[2], 9, 0, i)
                f.write(struct.pack(">IIII", 1000, 2 * i + host, len(frame), len(frame)) + frame)


def run(binary, config, source, mode, options=()):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        out = Path(tmp)
        args = [binary, "-c", config, "-r", source, "-l", out, "-k", "none",
                "--disable-detection", "--runmode", mode, *options]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, (binary, proc.stderr)
        events = list(map(json.loads, (out / "eve.json").read_text().splitlines()))
        flows = {e["src_ip"]: e.get("ether") for e in events if e["event_type"] == "flow"}
        assert len(flows) == 2, flows
        stats = [e["stats"] for e in events if e["event_type"] == "stats"][-1]
        maxima = tuple(stats["decoder"].get("max_mac_addrs_" + k, 0) for k in ("src", "dst"))
        return (flows, maxima, stats["flow"]["memuse"], stats["memcap"]["pressure"],
                stats["memcap"]["pressure_max"])


def check(reference, native):
    count = 0
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp)
        cfg, source = root / "test.yaml", root / "input.pcap"
        for enabled in ["yes", "no"]:
            cfg.write_text(f"""%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      ethernet: {enabled}
      types:
        - flow
        - stats
""")
            for changes in (1, 3, 10, 22):
                capture(source, changes)
                for mode in ["single", "autofp"]:
                    a, b = [run(binary, cfg, source, mode) for binary in (reference, native)]
                    assert a == b, (enabled, changes, mode, a, b)
                    count += 1
                # Keep enough slots that neither of the two flows can
                # trigger a spare refill. A manager can sample spare
                # counts on either side of a worker taking a block.
                for limited in (False, True):
                    for rate in (False, True):
                        baseline = None
                        for mode, workers in (("single", 1), ("autofp", 1), ("autofp", 4)):
                            args = ["--no-random", "--set", "threading.set-cpu-affinity=yes",
                                    "--set", f"threading.cpu-affinity.worker-cpu-set.threads={workers}"]
                            if limited:
                                args += ["--set", "flow.hash-size=128", "--set", "flow.memcap=1mb",
                                         "--set", "flow.prealloc=2000"]
                            if rate:
                                args += ["--set", "flow.rate-tracking.bytes=100",
                                         "--set", "flow.rate-tracking.interval=10"]
                            a, b = [run(binary, cfg, source, mode, args) for binary in (reference, native)]
                            if baseline is None:
                                baseline = a
                            assert a == b == baseline, (enabled, changes, mode, args, a, b, baseline)
                            count += 1
    print(f"Matched {count} MAC history pairs with final flow memory, pressure and decoder maxima")


if __name__ == "__main__":
    check(*sys.argv[1:])
