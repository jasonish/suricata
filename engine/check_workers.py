"""Compare per-flow records, capture numbering and totals across run modes."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile


def fixture(path, tcp=False, batches=1, hosts=200, udp_padding=0, *, burst=False):
    # Interleave both directions of enough UDP conversations to fill the queues.
    size = 40 if tcp else 29 + udp_padding
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, max(64, size), 101))
        for frame in range(8 * batches):
            batch, seq = divmod(frame, 8)
            # A clock jump and fresh ports distinguish idle expiration
            # from an expired entry encountered during a packet lookup.
            offset = 1000 * batch
            for host in range(1, hosts + 1):
                a, b = (0xC0000200 + host, 10000 + offset + host), (0xC6336401, 9000)
                if seq % 2:
                    a, b = b, a
                ip = struct.pack(">BBHHHBBHII", 0x45, 0, size, 0, 0, 64, 6 if tcp else 17, 0, a[0], b[0])
                udp = struct.pack(">HHHHB", a[1], b[1], 9 + udp_padding, 0, seq) + bytes(udp_padding)
                segment = struct.pack(">HHIIHHHH", a[1], b[1], 1, 0, 0x5002, 1024, 0, 0)
                # Pack a batch into one clock interval when measuring a
                # single manager step. Preserve the order of every frame.
                sec, usec = (0, seq * hosts + host) if burst else (seq, host)
                stream.write(struct.pack(">IIII", 100 + offset + sec, usec, size, size) + ip + (segment if tcp else udp))


def replay(root, capture, mode, rules, checksum='none'):
    folder = root / mode
    folder.mkdir()
    args = [os.environ.get("SURICATA_BIN", "target/debug/suricata"), "-c", "engine/suricata.yaml",
            "-l", folder, "-r", capture, "-S", rules, "--runmode", mode, "--no-random",
            "--set", "threading.set-cpu-affinity=yes",
            "--set", "threading.cpu-affinity.worker-cpu-set.threads=4"]
    if checksum == "yes":
        args.extend(["--set", "pcap-file.checksum-checks=yes"])
    elif checksum:
        args.extend(["-k", checksum])
    start = datetime.now(timezone.utc)
    result = subprocess.run(args, capture_output=True, text=True, timeout=30, check=True)
    end = datetime.now(timezone.utc)
    workers = 1
    if mode == "autofp":
        started = re.search(r"Started ([0-9]+) offline flow workers", result.stderr)
        assert started, result.stderr
        workers = int(started[1])
        assert workers == 4, result.stderr
    flows = defaultdict(list)
    with (folder / "eve.json").open() as stream:
        for line in stream:
            event = json.loads(line)
            flows[event.get("flow_id")].append(event)
    if sum(e["event_type"] == "stats" for e in flows[None]) != 1:
        raise AssertionError("expected one cumulative stats record")
    # Both stats timestamps belong to the process wall clock. Check
    # their range and ordering before comparing the counter payload.
    summary = next(e for e in flows[None] if e["event_type"] == "stats")
    published = datetime.fromisoformat(summary.pop("timestamp"))
    reload_time = datetime.fromisoformat(summary["stats"]["detect"]["engines"][0].pop("last_reload"))
    assert start <= reload_time <= published <= end
    assert 0 <= summary["stats"].pop("uptime") <= (end - start).total_seconds() + 1
    # Check each per-worker reservation before comparing the dynamic
    # part of the counters. Default TCP pools have 2048 slots each and
    # the threshold cache has 256 buckets. The slot sizes are ABI-specific.
    ptr = struct.calcsize("P")
    session = 304 if ptr == 8 else (288 if struct.calcsize("@BQ") == 16 else 260)
    stats = summary["stats"]
    for table, key, per_worker in [
        (stats["tcp"], "memuse", 2048 * session),
        (stats["tcp"], "reassembly_memuse", 2048 * (24 + 4 * ptr)),
        (stats["detect"]["thresholds"]["cache"], "memuse", (136 if ptr == 8 else 104) + 256 * ptr),
    ]:
        reserved = per_worker * workers
        assert table[key] >= reserved, (mode, key, table[key], reserved)
        if capture.name == "mixed.pcap":
            assert table[key] == reserved, (mode, key, table[key], reserved)
        table[key] -= reserved
    # Each owner draws separate batches from the global spare pool.
    # Reconstruct its initial size, including batches held at shutdown.
    flow = stats["flow"]
    work = flow["wrk"]
    batches = work.pop("spare_sync")
    assert work["spare_sync_incomplete"] == work["spare_sync_empty"] == 0
    assert work["spare_sync_avg"] == (100 if batches else 0)
    assert batches <= (flow["total"] + 99) // 100 + workers - 1
    flow["spare"] += 100 * batches
    assert flow["spare"] == 10000, (mode, batches, flow["spare"])
    if capture.name in {"mixed.pcap", "bad.pcap"}:
        assert batches >= 2 and (workers != 1 or batches == 2)
    # Hash placement and worker clocks change which rows are sampled.
    # Check its sample accounting and keep all retirement totals.
    manager = flow["mgr"]
    active = manager.pop("flows_notimeout")
    assert manager.pop("flows_checked") == active + manager["flows_timeout"]
    assert manager.pop("full_hash_pass") >= 0 and active >= 0
    assert 0 <= manager.pop("rows_maxlen") <= flow["total"]
    assert manager.pop("rows_per_sec") > 0
    # Arrival order at the recycler depends on worker scheduling.
    queue = flow["recycler"]
    assert 0 <= queue.pop("queue_avg") <= queue.pop("queue_max") <= queue["recycled"]
    # A worker can reuse only its own retired slots. Compare all
    # acquisitions here. check_segment_pool.py checks individual sources.
    for kind in ("ssn", "segment"):
        cache = stats["tcp"].pop(kind + "_from_cache")
        pool = stats["tcp"].pop(kind + "_from_pool")
        assert cache >= 0 and pool >= 0 and (not cache or pool), (kind, cache, pool)
        stats["tcp"][kind + "_acquired"] = pool + cache
    # The reference uses one packet clock for shutdown. In single mode
    # that is the last capture timestamp. With flow affinity it is the
    # minimum of participating worker clocks and varies with the hash.
    shutdown = [e for rows in flows.values() for e in rows if e["event_type"] == "flow"
                and e["flow"]["reason"] == "shutdown"]
    times = {e["timestamp"] for e in shutdown}
    if len(times) > 1:
        raise AssertionError(f"{mode}: shutdown flows have different clocks")
    if capture.name in {"mixed.pcap", "bad.pcap"}:
        # The generated final record is second 107, microsecond 200.
        last = datetime.fromtimestamp(107, timezone.utc).replace(microsecond=200).astimezone().strftime("%Y-%m-%dT%H:%M:%S.%f%z")
        if mode == "single" and times != {last}:
            raise AssertionError(f"{mode}: expected shutdown at {last}, got {times}")
        # Each worker's last packet is in the eighth burst.
        if times and not times.issubset({e["flow"]["end"] for e in shutdown}):
            raise AssertionError(f"{mode}: shutdown clock outside final burst")
    for e in shutdown:
        del e["timestamp"]
    # Both runs use --no-random. Check the timestamp portion on each
    # flow, then compare numeric IDs and parent links across run modes.
    for ident, events in flows.items():
        if ident is None:
            continue
        records = [event["flow"] for event in events if event["event_type"] == "flow"]
        assert records, (mode, ident, events[0]["event_type"])
        for record in records:
            start = datetime.fromisoformat(record["start"])
            assert ident >> 32 == ((int(start.timestamp()) & 7) << 16 | (start.microsecond & 65535))
    assert all(e["parent_id"] in flows for rows in flows.values() for e in rows if "parent_id" in e)
    return dict(flows), Counter((folder / "fast.log").read_text().splitlines())


def check():
    out = Path(tempfile.mkdtemp(prefix="workers.", dir="target")).resolve()
    print(out)
    sv = Path("../../verify/master/tests")
    paths = [out / "mixed.pcap", sv / "icmpv4-error-embedded-addr/input.pcap",
             sv / "defrag/bug-6887-defrag-ipv6-tcp/frag-ip-tcp.pcap",
             sv / "decode-teredo-01/input.pcap",
             sv / "defrag/bug-8997-recursion/input.pcap",
             sv / "dns/dns-udp-double-request-response/dns-udp-double-request-response.pcap",
             sv / "mqtt5-unsub-userpass/input.pcap",
             sv / "bittorrent-dht/input.pcap",
             sv / "dcerpc/dcerpc-dce-iface-02/input.pcap",
             sv / "pgsql/pgsql-5000-query-results/input.pcap"]
    fixture(paths[0])
    rules = out / "test.rules"
    rules.write_text("alert udp any any <> any any (dsize:>0; sid:1;)\n"
                     "alert tcp-pkt any any <> any any (sid:2;)\n")
    for i, path in enumerate(paths):
        root = out / str(i)
        root.mkdir()
        expected = replay(root, path, "single", rules)
        actual = replay(root, path, "autofp", rules)
        if expected != actual:
            raise AssertionError(f"{path} differs between single and autofp")
        if i == 0:
            flows, fast = actual
            if len(flows) != 201 or fast.total() != 1600:
                raise AssertionError("missing UDP conversations or alerts")
            if sorted(e["pcap_cnt"] for f in flows.values() for e in f if e["event_type"] == "alert") != list(range(1, 1601)):
                raise AssertionError("packet numbers changed")
        print(f"{path.name} matched {len(actual[0]) - 1} flows")


    # All IPv4 headers in bad.pcap have a zero checksum. Automatic
    # validation switches off at packet 1000. Forced validation never does.
    bad = out / "bad.pcap"
    fixture(bad, tcp=True)
    for checksum, count in [(None, 999), ("none", 0), ("yes", 1600)]:
        root = out / (checksum or "auto")
        root.mkdir()
        expected = replay(root, bad, "single", rules, checksum)
        actual = replay(root, bad, "autofp", rules, checksum)
        invalid = next(e["stats"]["tcp"]["invalid_checksum"] for e in actual[0][None] if "stats" in e)
        if expected != actual or invalid != count:
            raise AssertionError(f"checksum {checksum} yielded {invalid} invalid packets")


if __name__ == "__main__":
    check()
