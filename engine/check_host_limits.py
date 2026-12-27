"""Compare the host and IP-pair configuration, quotas and bit lifetimes."""
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


CONFIG = """%YAML 1.1
---
stats:
  enabled: no
logging:
  default-log-level: config
  outputs:
    - file:
        type: json
        filename: engine.log
outputs:
  - eve-log:
      enabled: yes
      types: [alert]
"""
RULES = """alert udp any any -> any 53 (content:"write"; xbits:set,seen, track ip_src, expire 5; noalert; sid:1;)
alert udp any any -> any 53 (content:"write"; xbits:set,seen_pair, track ip_pair, expire 5; noalert; sid:2;)
alert udp any any -> any 53 (content:"read"; xbits:isset,seen, track ip_src; sid:3;)
alert udp any any -> any 53 (content:"read"; xbits:isset,seen_pair, track ip_pair; sid:4;)
"""


def fixture(path):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, (host, time, payload) in enumerate([
                (1, 100, b"write"), (1, 101, b"read"), (2, 102, b"write"),
                (2, 103, b"read"), (1, 104, b"read"), (2, 108, b"read")]):
            udp = struct.pack(">HHHH", 20000 + i, 53, len(payload) + 8, 0) + payload
            ip = struct.pack(">BBHHHBBHII", 0x45, 0, len(udp) + 20, i, 0, 64, 17, 0,
                             0xc0000200 + host, 0xc6336401) + udp
            out.write(struct.pack(">IIII", time, 0, len(ip), len(ip)) + ip)


def run(binary, out, settings, test):
    out.mkdir()
    args = ["-T"] if test else ["-r", "input.pcap", "-k", "none", "--runmode", "single"]
    opts = [part for value in settings for part in ("--set", value)]
    result = subprocess.run([Path(binary).resolve(), "-c", "test.yaml", "-l", out,
                             "-S", "test.rules", "--no-random", *args, *opts], cwd=out.parent,
                            capture_output=True, text=True, timeout=15)
    assert result.returncode in (0, 1), (out, result.stderr[:250])
    rows = Counter()
    for event in map(json.loads, (out / "engine.log").read_text().splitlines()):
        module = event["engine"]["module"]
        if module in ("host", "ippair"):
            rows[event["log_level"], module, event["engine"]["message"]] += 1
    hits = []
    if not test and result.returncode == 0:
        hits = [(row["pcap_cnt"], row["alert"]["signature_id"])
                for row in map(json.loads, (out / "eve.json").read_text().splitlines())
                if row["event_type"] == "alert"]
    return result.returncode, rows, hits


def check(reference, rust):
    root = Path(tempfile.mkdtemp(dir="target", prefix="host-limits.")).resolve()
    print(root, flush=True)
    (root / "test.yaml").write_text(CONFIG)
    (root / "test.rules").write_text(RULES)
    fixture(root / "input.pcap")
    count = 0

    def pair(options, test):
        nonlocal count
        a, b = [run(binary, root / f"{count}-{tag}", options, test)
                for tag, binary in [("reference", reference), ("native", rust)]]
        assert a[0] == b[0], (count, options, a, b)
        assert a[1] == b[1], (count, options, a[1] - b[1], b[1] - a[1])
        assert a[2] == b[2], (count, options, a[2], b[2])
        count += 1
        return a

    for key in ("host", "ippair"):
        for value, status in [("memcap=1kb", 1), ("memcap=bad", 1), ("memcap=262150", 1),
                              ("prealloc=bad", 0), ("hash-size=bad", 0), ("prealloc=0", 0),
                              ("hash-size=17", 0), ("memcap=1MiB", 0)]:
            assert pair([f"{key}.{value}"], True)[0] == status, (key, value)
    assert pair([], False)[2] == [(2, 3), (2, 4), (4, 3), (4, 4), (5, 3), (5, 4)]
    for rows in (1, 4096):
        for hosts in (1, 2):
            for pairs in (1, 2):
                settings = [f"host.hash-size={rows}", "host.prealloc=0", f"ippair.hash-size={rows}",
                            "ippair.prealloc=0", f"host.memcap={64 * rows + hosts * 120}",
                            f"ippair.memcap={64 * rows + pairs * 136}"]
                assert pair(settings, False)[0] == 0
    print(f"Matched {count} host and IP-pair configurations and timed bit checks")


if __name__ == "__main__":
    check(*sys.argv[1:])
