"""Compare packet decisions at the flow cap against the Suricata 9 release."""
from datetime import datetime, timedelta, timezone
import json
from itertools import zip_longest
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_workers import fixture


CASE = Path("../../verify/master/tests/threshold/threshold-cache-bounded").resolve()
CAPTURE = CASE / "threshold-cache-bounded.pcap"
SMALL = ["hash-size=1", "prealloc=0", "memcap=32768"]


def prefix(destination):
    # A copy of the first 200 three-packet tuples keeps policy checks cheap.
    with CAPTURE.open("rb") as src, destination.open("wb") as dst:
        header = src.read(24)
        endian = "<" if header[0] in (0xd4, 0x4d) else ">"
        dst.write(header)
        for _ in range(600):
            record = src.read(16)
            size = struct.unpack(endian + "IIII", record)[2]
            dst.write(record + src.read(size))


def replay(binary, directory, capture, config, options, inline, rules, threshold, exact_ids=False):
    directory.mkdir()
    args = [binary, "-c", config, "-S", rules, "-l", directory, "-k", "none",
            "--runmode=single", "-r", capture]
    if exact_ids:
        args.append("--no-random")
    if threshold:
        args.extend(["--set", f"threshold-file={threshold}"])
    if inline:
        args.append("--simulate-ips")
    for value in options:
        args.extend(["--set", value if value.startswith("exception-policy=") else "flow." + value])
    result = subprocess.run(args, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise AssertionError((args, result.stderr[-1000:]))
    return directory / "eve.json"


def counters(stats):
    # Ignore asynchronous manager passes, worker spare refills and uptime.
    keys = {
        "flow": ["total", "active", "udp", "memuse", "memcap", "emerg_mode_entered"],
        "memcap": ["pressure", "pressure_max"],
        "detect": ["alert", "alerts_suppressed"],
        "ips": ["accepted", "blocked", "rejected"],
        "decoder": ["pkts", "bytes"],
    }
    values = {k + "." + name: stats[k][name]
              for k, names in keys.items() if k in stats for name in names}
    values["flow.end.new"] = stats["flow"]["end"]["state"]["new"]
    values["ips.flow_memcap"] = stats.get("ips", {}).get("drop_reason", {}).get("flow_memcap")
    values["policy"] = stats.get("exception_policy", {}).get("flow")
    return values


def events(path, exact_ids=False):
    # Preserve grouping for repeated alerts on the same tuple. The reference
    # uses a random hash in the numeric flow id, which can collide between
    # distinct tuples. Never normalize an absent id into a present one.
    ids = {}
    last = None
    with path.open() as stream:
        for line in stream:
            event = json.loads(line)
            if event["event_type"] == "stats":
                last = counters(event["stats"])
                continue
            if not exact_ids and "flow_id" in event:
                key = (event["flow_id"], event["src_ip"], event["src_port"],
                       event["dest_ip"], event["dest_port"])
                event["flow_id"] = ids.setdefault(key, len(ids))
            yield event
    assert last is not None, path
    yield last


def check(directory, binaries, label, capture, config, options, inline=False,
          rules=CASE / "test.rules", threshold=None, exact_ids=False):
    paths = [replay(binary, directory / (label + str(i)), capture, config, options, inline, rules, threshold, exact_ids)
             for i, binary in enumerate(binaries)]
    for index, (c, rust) in enumerate(zip_longest(*(events(p, exact_ids) for p in paths))):
        if c != rust:
            raise AssertionError((label, index, c, rust))
    assert c["detect.alert"] > 0
    return c


def mixed_replay(binary, out, capture, config, rules, cap, inline):
    options = ["hash-size=1", "prealloc=0", f"memcap={cap}"]
    path = replay(binary, out, capture, config, options, inline, rules, None)
    ids, packet_events, flows = {}, [], []
    with path.open() as stream:
        for line in stream:
            event = json.loads(line)
            if event["event_type"] == "stats":
                stats = event["stats"]
                continue
            if "flow_id" in event:
                endpoints = sorted((event[side + "_ip"], event[side + "_port"]) for side in ("src", "dest"))
                key = (event["flow_id"], event["proto"], *endpoints)
                event["flow_id"] = ids.setdefault(key, len(ids))
            (flows if event["event_type"] == "flow" else packet_events).append(event)
    # The shutdown hash order depends on the random seed. Preserve all
    # per-packet event order and the IDs linking those events to flows.
    flows.sort(key=lambda e: (e["proto"], e["src_ip"]))
    counts = {k: stats["flow"][k] for k in ("tcp", "udp", "total", "memuse", "memcap", "end", "active")}
    return counts, stats.get("ips"), stats["detect"]["alert"], packet_events, flows


def mixed(root, binaries):
    # Alternate a UDP rule variable write and a TCP SYN for each host.
    # All eight tuples stay active. Holding the only row rules out reuse.
    records = []
    for tcp, length in [(False, 29), (True, 40)]:
        source = root / f"worker-{length}.pcap"
        fixture(source, tcp=tcp, hosts=4)
        data = source.read_bytes()
        size = 16 + length
        records.append([data[i:i + size] for i in range(24, len(data), size)])
    capture = root / "mixed.pcap"
    capture.write_bytes(data[:24] + b"".join(udp + tcp for udp, tcp in zip(*records, strict=True)))
    rules = root / "mixed.rules"
    rules.write_text("alert udp any any -> any any (flowbits:set,marked; flowbits:noalert; sid:1;)\n"
                     "alert udp any any -> any any (flowbits:isset,marked; sid:2;)\n"
                     "alert tcp any any -> any any (flags:S; sid:3;)\n")
    config = root / "mixed.yaml"
    budgets = [(slots, 0, False, min(slots, 8)) for slots in (1, 2, 3, 4, 7, 8, 9)]
    budgets += [(4, 2, False, 3), (4, 0, True, 3), (4, 5, True, 2), (9, 5, True, 5)]
    for index, (slots, interval, ethernet, expected) in enumerate(budgets):
        settings = f"""%YAML 1.1
---
stats: {{enabled: yes}}
unix-command: {{enabled: no}}
outputs:
  - eve-log:
      enabled: yes
      ethernet: {"yes" if ethernet else "no"}
      types: [flow, stats, {{alert: {{verdict: yes}}}}, {{drop: {{verdict: yes}}}}]
"""
        if interval:
            settings += f"flow:\n  rate-tracking: {{bytes: 100, interval: {interval}}}\n"
        config.write_text(settings)
        for inline in (False, True):
            label = f"mixed-{index}-{inline}"
            a, b = [mixed_replay(binary, root / f"{label}-{i}", capture, config, rules, 64 + slots * 296, inline)
                    for i, binary in enumerate(binaries)]
            assert a[0]["total"] == expected and a[0]["memcap"] == 8 * (8 - expected), (label, a[0])
            assert len(a[-1]) == expected and a[2] > 0, label
            assert a == b, (label, a[:3], b[:3])
    print(f"Matched {2 * len(budgets)} mixed flow caps, storage options and IDS/IPS decisions")


def pool_capture(path, arrivals):
    """UDP conversations with a controlled worker clock and tuple count."""
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 1500, 101))
        for i, (port, second) in enumerate(arrivals):
            frame = struct.pack(">BBHHHBBHIIHHHH", 0x45, 0, 31, 0, 0, 64, 17, 0,
                                0xc0000201, 0xc6336401, 10000 + port, 9999, 11, 0) + b"day"
            out.write(struct.pack(">IIII", 100 + second, i, len(frame), len(frame)) + frame)


def pool_replay(binary, base, name, rows, target, slots):
    out = base / name
    out.mkdir()
    args = [binary, "-c", base.parent / "pool.yaml", "--disable-detection",
            "-l", out, "-r", base / "pool.pcap", "--runmode=single", "--no-random",
            "--init-errors-fatal", "-k", "none", "--set", f"flow.hash-size={rows}",
            "--set", f"flow.prealloc={target}", "--set", f"flow.memcap={64 * rows + 296 * slots}"]
    with (out / "log").open("wb") as log:
        subprocess.run(args, stdout=log, stderr=log, timeout=30, check=True)
    with (out / "eve.json").open() as events:
        records = list(map(json.loads, events))
    stats, = [e["stats"] for e in records if e["event_type"] == "stats"]
    flow = stats["flow"]
    selected = {k: flow[k] for k in ("total", "active", "end", "memcap", "memuse", "get_used", "get_used_failed",
                                     "get_used_eval", "get_used_eval_busy", "get_used_eval_reject",
                                     "emerg_mode_entered", "emerg_mode_over")}
    forced = [e for e in records if e["event_type"] == "flow" and e["flow"]["reason"] == "forced"]
    selected["forced"] = [e["src_port"] - 10000 for e in forced]
    selected["forced_times"] = [(e["timestamp"], e["flow"]["end"]) for e in forced]
    if target:
        selected["spare"] = flow["spare"]
        selected["rows_per_sec"] = flow["mgr"]["rows_per_sec"]
        selected["worker"] = {k: v for k, v in flow["wrk"].items() if k.startswith("spare_sync")}
    return selected


def pools(root, binaries):
    (root / "pool.yaml").write_text("""%YAML 1.1
---
stats: {enabled: yes}
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [flow, stats]
""")
    # Cross the 90 percent threshold, including a final partial block.
    # Keep the worker running on a single tuple after the clock changes.
    sizes = [(10, 20, 20000, 200), (90, 100, 20000, 300), (999, 10000, 20000, 10000),
             (1001, 10000, 20000, 11200), (1100, 3000, 3500, 3500), (1300, 3000, 3250, 3250)]
    for n, target, cap, expected in sizes:
        base = root / f"spares-{n}"
        base.mkdir()
        pool_capture(base / "pool.pcap", ((min(n - 1, j), 0 if j < n + 1250 else 3)
                                         for j in range(n + 2500)))
        a, b = [pool_replay(binary, base, str(i), 1000, target, cap) for i, binary in enumerate(binaries)]
        assert a["memuse"] == 64000 + 296 * expected and a["total"] == n, (base, a)
        assert a == b, (base, a, b)

    # The packet lookup holds one row. One row cannot recycle its
    # own head. Two rows permit recycling the opposite head.
    for rows, forced in [(1, []), (2, [4, 3]), (4, [2, 4, 3])]:
        base = root / f"admission-{rows}"
        base.mkdir()
        pool_capture(base / "pool.pcap", [(i, 0 if i <= 4 else 3) for i in range(1, 10)])
        # The C flow manager can hold a bucket during the packet
        # thread's try-lock, changing the busy/rejected split or
        # even the victim. Select a strict majority of complete C
        # outcomes independently of the candidate. Retain every run.
        reference, rust = binaries
        runs = [pool_replay(reference, base, f"ref-{i}", rows, 0, 4) for i in range(5)]
        a = max(runs, key=runs.count)
        if runs.count(a) != len(runs):
            print("Variable admission reference", base, runs.count(a), "of", len(runs), flush=True)
        assert 2 * runs.count(a) > len(runs), (base, runs)
        b = pool_replay(rust, base, "rust", rows, 0, 4)
        assert a["active"] == len(forced) and a["end"]["state"]["new"] == 4, (base, a)
        assert a["forced"] == forced and a["get_used_failed"] == 5 - len(forced), (base, a)
        # A victim keeps its own last packet time. Lookup logs it on
        # the previous packet clock, including across the 3-second jump.
        start = datetime.fromtimestamp(100, timezone.utc)
        for i, (port, (stamp, end)) in enumerate(zip(forced, a["forced_times"], strict=True)):
            assert datetime.fromisoformat(stamp) == start + timedelta(seconds=3 if i else 0, microseconds=i + 3)
            assert datetime.fromisoformat(end) == start + timedelta(microseconds=port - 1)
        assert a == b, (base, a, b)
    print("Matched six spare pool sizes and three forced flow admission cases")


def main(binaries):
    with tempfile.TemporaryDirectory(prefix="flow-memory-", dir="target") as tmp:
        root = Path(tmp)
        pools(root, binaries)
        mixed(root, binaries)
        capture = root / "small.pcap"
        prefix(capture)
        config = root / "suricata.yaml"
        config.write_text((CASE / "suricata.yaml").read_text().replace(
            "        - alert", "        - alert:\n            verdict: yes\n        - drop:\n            verdict: yes"))
        sizes = [[], ["prealloc=0"], ["hash-size=1", "prealloc=0"],
                 ["hash-size=1000", "prealloc=0"], ["hash-size=1", "prealloc=20"],
                 ["hash-size=1", "prealloc=2500"]]
        for i, options in enumerate(sizes):
            check(root, binaries, f"capacity-{i}-", capture, config, options)
        policies = ["auto", "ignore", "pass-packet", "drop-packet", "pass-flow",
                    "drop-flow", "bypass", "reject", "rejectboth"]
        for inline in (False, True):
            for policy in policies:
                stats = check(root, binaries, f"{inline}-{policy}-", capture, config,
                              SMALL + ["memcap-policy=" + policy], inline)
                assert stats["flow.memcap"] > 0
            # The built-in IPS fallback and an explicit auto switch
            # have the same verdict but different policy hit counters.
            for value in (None, "auto", "pass-flow", "drop-flow", "ignore"):
                options = [] if value is None else ["exception-policy=" + value]
                stats = check(root, binaries, f"master-{inline}-{value}-", capture, config,
                              SMALL + options, inline)
                assert stats["flow.memcap"] > 0
        # Repeat with a fixed seed to compare the actual labels, including
        # any reuse across unrelated tuples, without renumbering them.
        exact = check(root, binaries, "fixed-", CAPTURE, CASE / "suricata.yaml", [], exact_ids=True)
        assert exact["detect.alert"] == 100001, exact
        print(f"Matched exact flow IDs across {exact['detect.alert']} ordered threshold alerts")
        stats = check(root, binaries, "full-", CAPTURE, CASE / "suricata.yaml", [])
        print(f"Matched {len(sizes)} flow budgets, {2 * len(policies)} resource and 10 master policies and "
              f"{stats['detect.alert']} ordered alerts with {stats['flow.memcap']} flowless packets")


if __name__ == "__main__":
    main(sys.argv[1:3])
