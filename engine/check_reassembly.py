"""Compare TCP region policy decisions, event order, flow summaries and IPS counters."""
from pathlib import Path
import io
import json
import struct
import subprocess
import sys
import tempfile
from check_protocol import write_stream
from compare import check_stream_regions


def traffic(path):
    # Four consecutive TCP segments. Record the first, third and fourth
    # before the second to exercise an out-of-order block on a healthy flow.
    buf = io.BytesIO()
    write_stream(buf, 0, 9001, [
        (0, 2, b""), (1, 18, b""), (0, 16, b""),
        (0, 24, b"AAAA"), (0, 24, b"B"*1200), (0, 24, b"C"*1200),
        (0, 24, b"D"*1200), (1, 16, b""), (0, 17, b""), (1, 17, b""), (0, 16, b""),
    ])
    buf.seek(0)
    records = []
    while (header := buf.read(16)):
        records.append(buf.read(struct.unpack(">IIII", header)[2]))
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for n, i in enumerate([0, 1, 2, 3, 5, 6, 4, 7, 8, 9, 10]):
            payload = records[i]
            out.write(struct.pack(">IIII", 100, n, len(payload), len(payload)) + payload)


def setup(root):
    (root / "test.yaml").write_text("""%YAML 1.1
---
stats:
  exception-policy:
    per-app-proto: true
outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      types:
        - alert
        - drop:
            verdict: yes
            flows: all
        - flow
        - anomaly:
            types:
              stream: yes
        - stats
""")
    (root / "test.rules").write_text("""alert tcp any any -> any any (stream-event:reassembly_region_limit; sid:1;)
alert tcp any any -> any any (flow:no_stream; content:"AAAA"; sid:2;)
alert tcp any any -> any any (flow:no_stream; content:"BBBB"; sid:3;)
alert tcp any any -> any any (flow:no_stream; content:"CCCC"; sid:4;)
alert tcp any any -> any any (flow:no_stream; content:"DDDD"; sid:5;)
""")
    traffic(root / "test.pcap")


def replay(binary, root, label, options, inline=True, check=False):
    directory = root / label
    directory.mkdir()
    args = [binary, "-c", root / "test.yaml", "-l", directory, "-S", root / "test.rules",
            "--runmode=single", "-k", "none", "-r", root / "test.pcap"]
    if check:
        args.append("-T")
    if inline:
        args.append("--simulate-ips")
    for o in options:
        args.extend(["--set", "stream.reassembly." + o])
    run = subprocess.run(args, capture_output=True, timeout=30, text=True)
    if check:
        return run.returncode
    if run.returncode:
        raise RuntimeError(run.stderr[-700:])
    rows = [json.loads(line) for line in (directory / "eve.json").read_text().splitlines()]
    return rows


def project(rows):
    events = []
    for row in rows:
        kind = row["event_type"]
        if kind == "alert":
            events.append((row["pcap_cnt"], "alert", row["alert"]["signature_id"]))
        elif kind == "drop":
            events.append((row["pcap_cnt"], "drop", row["drop"]["reason"], row.get("verdict")))
        elif kind == "anomaly":
            events.append((row["pcap_cnt"], "anomaly", row["anomaly"]["event"]))
        elif kind == "flow":
            flow = row["flow"]
            events.append(("flow", [flow.get(k) for k in [
                "pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient",
                "state", "bypass", "action", "exception_policy"]], row["tcp"]["state"]))
        elif kind == "stats":
            stats = row["stats"]
            ips = stats.get("ips", {})
            events.append(("stats", stats["tcp"].get("reassembly_region_cap", 0),
                           stats.get("exception_policy", {}).get("tcp", {}).get("reassembly", {}),
                           [ips.get(k) for k in ("accepted", "blocked", "rejected")],
                           {k: v for k, v in ips.get("drop_reason", {}).items() if v}))
    return events


def trace(rows):
    result = []
    for row in rows:
        if row["event_type"] == "alert":
            result.append((row["pcap_cnt"], "alert", row["alert"]["signature_id"]))
        elif row["event_type"] == "stream_tcp":
            record = row["stream_tcp"]
            check_stream_regions(record)
            result.append((row["pcap_cnt"], "stream_tcp", record))
    return result


def check(reference, native):
    with tempfile.TemporaryDirectory(prefix="stream-regions-", dir="target") as tmp:
        root = Path(tmp)
        setup(root)
        binaries = [reference, native]
        values = ["max-regions=" + s for s in ["0", "1", "8", "256", "257", "65535", "65536", "bad"]]
        values += ["max-region-size=" + s for s in [
            "0", "1", "2047", "2048", "4 MiB", "1gb", "1073741825", "wrong"]]
        for i, value in enumerate(values):
            a, b = [replay(binary, root, f"config-{i}-{side}", [value], check=True)
                    for side, binary in enumerate(binaries)]
            assert a == b, (value, a, b)
        policies = ["auto", "ignore", "pass-flow", "drop-flow", "drop-packet",
                    "pass-packet", "bypass", "reject", "rejectboth"]
        for inline in (False, True):
            for policy in policies:
                options = ["max-region-size=2048", "memcap-policy=" + policy]
                a, b = [project(replay(binary, root, f"{inline}-{policy}-{side}", options, inline))
                        for side, binary in enumerate(binaries)]
                assert any(e[1] == "anomaly" and e[2] == "stream.reassembly_region_limit" for e in a)
                assert a == b, (inline, policy, a, b)
        config = root / "test.yaml"
        config.write_text(config.read_text().replace(
            "        - alert", "        - alert\n        - stream:\n            all: yes"))
        with (root / "test.rules").open("a") as rules:
            for sid, size in enumerate((2405, 3605, 3606), 6):
                rules.write(f"alert tcp any any -> any any (stream_size:client,=,{size}; sid:{sid};)\n")
        records = 0
        for inline in (False, True):
            for cap in (0, 2048):
                options = [f"max-region-size={cap}"]
                a, b = [trace(replay(binary, root, f"trace-{inline}-{cap}-{side}", options, inline))
                        for side, binary in enumerate(binaries)]
                assert a and any(kind == "stream_tcp" for _, kind, _ in a)
                if cap == 0:
                    assert (5, "alert", 6) in a and (6, "alert", 7) in a
                assert len(a) == len(b), (inline, cap, len(a), len(b))
                for left, right in zip(a, b):
                    assert left == right, (inline, cap, left, right)
                records += sum(kind == "stream_tcp" for _, kind, _ in a)
        print(f"Reassembly matched {len(values)} declarations, {2 * len(policies)} policy replays "
              f"and {records} TCP traces")


if __name__ == "__main__":
    check(*sys.argv[1:])
