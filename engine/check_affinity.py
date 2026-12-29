"""Exercise passive workers and idle expiry in a loopback-only network namespace."""
from collections import Counter, defaultdict
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from check_live import wait_for


def check(binary, client, out, mode, backend, reference):
    out.mkdir()
    control = out / "ctl"
    config = out / "check.yaml"
    eve = out / "eve.json"
    rules = out / "test.rules"
    log = out / "log"
    template = Path("engine/suricata.yaml").read_text().replace(
        "        - stats\n", "        - stats:\n            threads: yes\n            deltas: yes\n")
    config.write_text(template + f"""
stats:
  enabled: yes
  interval: 1
af-packet:
  - interface: lo
    threads: 2
    cluster-id: 3825
    cluster-type: cluster_flow
    disable-promisc: yes
pcap:
  - interface: lo
    threads: 2
    promisc: no
unix-command:
  enabled: yes
  filename: {control}
""")
    rules.write_text("alert udp any any -> any any (dsize:>0; sid:17;)\n")
    args = [binary, "-c", config, "-l", out, "--runmode", mode, f"--{backend}=lo",
            "--set", "threading.detect-thread-ratio=0.2", "--set", "flow-timeouts.udp.established=1",
            "--set", "flow-timeouts.udp.new=1", "-S", rules, "-k", "none", "udp", "port", "42551"]

    def command(name):
        result = subprocess.check_output([client, control, "-c", name], timeout=6)
        response = json.loads(result)
        assert response["return"] == "OK", response
        return response["message"]

    with ExitStack() as stack:
        def channel(port):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind(("127.0.0.1", port))
            sock.settimeout(2)
            return sock

        server = channel(42551)
        peers = [channel(0) for _ in range(24)]
        stderr = stack.enter_context(log.open("w"))
        proc = subprocess.Popen(args, stdout=stderr, stderr=stderr)
        try:
            messages = out / "suricata.log" if reference else log
            wait_for(proc, messages, "Engine started")
            assert command("running-mode") == mode
            assert command("iface-list") == {"count": 1, "ifaces": ["lo"]}
            assert command("ruleset-stats") == [
                {"id": 0, "rules_loaded": 1, "rules_failed": 0, "rules_skipped": 0}]
            assert command("ruleset-failed-rules") == []
            loaded = command("ruleset-reload-time")
            assert len(loaded) == 1 and loaded[0]["id"] == 0 and loaded[0]["last_reload"]
            assert command("capture-mode") == ("PCAP_DEV" if backend == "pcap" else "AF_PACKET_DEV")
            if not reference and mode == "workers":
                kind = "capture" if backend == "af-packet" else "shared pcap"
                assert f"Started 2 {kind} flow workers" in log.read_text()
            for peer in peers:
                peer.sendto(b"query", server.getsockname())
                assert server.recvfrom(16) == (b"query", peer.getsockname())
                server.sendto(b"answer", peer.getsockname())
                assert peer.recvfrom(16) == (b"answer", server.getsockname())
            # On loopback each independent pcap handle receives a copy.
            # AF_PACKET fanout distributes each frame to one socket.
            copies = 2 if backend == "pcap" else 1
            expected = len(peers) * 2 * copies
            wait_for(proc, eve, '"signature_id":17', expected)
            deadline = time.monotonic() + 15
            while eve.read_text().count('"reason":"timeout"') < len(peers):
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"idle flows did not expire in {eve}")
                time.sleep(0.05)
            wait_for(proc, eve, '"event_type":"stats"')
            latest = command("dump-counters")
            # An idle reference capture thread can defer synchronization
            # until the next packet. The socket returns the latest published
            # sample. The shutdown sample below must include every packet.
            published = [s["stats"] for s in map(json.loads, eve.read_text().splitlines())
                         if s["event_type"] == "stats"]
            keys = [("decoder", "pkts"), ("flow", "total"), ("detect", "alert")]
            observed = tuple(latest[group][key] for group, key in keys)
            assert observed in {tuple(s[group][key] for group, key in keys) for s in published}, observed
            if not reference:
                assert observed == (expected, len(peers), expected), observed
            assert "pkts_delta" not in latest["decoder"] and latest["threads"]
            assert latest["detect"]["engines"][0]["last_reload"] == loaded[0]["last_reload"]
            interface = command("iface-stat lo")
            (out / "interface.json").write_text(json.dumps(interface))
            assert interface["drop"] == 0 and interface["bypassed"] == 0, interface
            assert interface["pkts"] == expected * (2 if backend == "af-packet" else 1), interface
            command("shutdown")
            assert proc.wait(timeout=10) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        flows = defaultdict(list)
        samples = []
        for line in eve.read_text().splitlines():
            event = json.loads(line)
            if event["event_type"] == "stats":
                samples.append(event["stats"])
            elif event["event_type"] in ("flow", "alert"):
                flows[event["flow_id"]].append(event)
                assert "pcap_cnt" not in event
        assert len(flows) == len(peers), len(flows)
        assert len(samples) >= 2, len(samples)
        stats = samples[-1]
        assert stats["decoder"]["pkts"] == expected, stats["decoder"]["pkts"]
        assert stats["flow"]["total"] == len(peers)
        # Linux loopback passes both directions through the kernel filter.
        # libpcap suppresses the outgoing copy before the decoder.
        assert stats["capture"]["kernel_packets"] == 2 * expected, stats["capture"]
        assert stats["capture"]["kernel_drops"] == 0
        assert sum(t.get("capture", {}).get("kernel_packets", 0)
                   for t in stats["threads"].values()) == 2 * expected
        for group, key in (("decoder", "pkts"), ("flow", "total"), ("detect", "alert")):
            values = [s[group][key] for s in samples]
            assert values == sorted(values), (group, values)
            assert sum(s[group][key + "_delta"] for s in samples) == values[-1], (group, values)
            assert sum(t.get(group, {}).get(key, 0) for t in stats["threads"].values()) == values[-1]
        readers = "RX" if mode == "autofp" else "W"
        suffix = "-lo" if mode == "workers" or backend == "pcap" else ""
        per_reader = [stats["threads"][f"{readers}#{i:02}{suffix}"]["decoder"]["pkts"] for i in (1, 2)]
        assert sum(per_reader) == expected
        if backend == "pcap":
            assert per_reader == [expected // 2] * 2
        assert stats["app_layer"]["flow"]["failed_udp"] == len(peers)
        log_stats = (out / "stats.log").read_text().splitlines()
        assert sum(line.startswith("Date: ") for line in log_stats) == len(samples)
        assert int(next(line for line in reversed(log_stats) if line.startswith("decoder.pkts ")).split("|")[-1]) == expected
        ports = []
        for rows in flows.values():
            assert Counter(e["event_type"] for e in rows) == {"alert": 2 * copies, "flow": 1}
            end = rows[-1]
            endpoints = Counter((row["src_port"], row["dest_port"]) for row in rows[:-1])
            assert endpoints == {(end["src_port"], 42551): copies, (42551, end["src_port"]): copies}
            assert end["flow"]["reason"] == "timeout"
            assert end["flow"]["pkts_toserver"] == end["flow"]["pkts_toclient"] == copies
            ports.append(end["src_port"])
        assert sorted(ports) == sorted(peer.getsockname()[1] for peer in peers)
        print(binary, mode, backend, "matched 24 request/reply flows, periodic stats, idle expiry and socket shutdown", flush=True)


def before_report(binary, client, out, mode):
    """The live-device counters are readable before the first stats interval."""
    out.mkdir()
    control = out / "ctl"
    config = out / "check.yaml"
    config.write_text(Path("engine/suricata.yaml").read_text() + f"""
stats:
  enabled: yes
  interval: 60
pcap:
  - interface: lo
    threads: 1
    promisc: no
unix-command:
  enabled: yes
  filename: {control}
""")
    rules = out / "test.rules"
    rules.write_text("alert udp any any -> any any (dsize:>0; sid:17;)\n")
    args = [binary, "-c", config, "-l", out, "--runmode", mode, "--pcap=lo",
            "--set", "threading.detect-thread-ratio=0.2", "-S", rules, "-k", "none",
            "udp", "port", "42551"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, (out / "log").open("w") as log:
        sock.bind(("127.0.0.1", 42551))
        proc = subprocess.Popen(args, stdout=log, stderr=log)
        try:
            wait_for(proc, out / "log", "Engine started")
            sock.sendto(b"query", sock.getsockname())
            deadline = time.monotonic() + 5
            while True:
                result = subprocess.check_output([client, control, "-c", "iface-stat lo"], timeout=6)
                reply = json.loads(result)
                assert reply["return"] == "OK", reply
                counters = reply["message"]
                if counters["pkts"] or time.monotonic() >= deadline:
                    break
                time.sleep(0.02)
            assert counters["pkts"] == 1 and counters["drop"] == 0, counters
            assert '"event_type":"stats"' not in (out / "eve.json").read_text()
            # Stop immediately, before libpcap retires the last block.
            sock.sendto(b"final", sock.getsockname())
            proc.terminate()
            assert proc.wait(timeout=5) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    events = list(map(json.loads, (out / "eve.json").read_text().splitlines()))
    assert sum(e["event_type"] == "alert" for e in events) == 2
    assert events[-1]["stats"]["decoder"]["pkts"] == 2
    print(binary, mode, "early iface-stat and final capture batch verified", flush=True)


def main():
    if [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("Run in a private network namespace with only loopback")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    root = Path(tempfile.mkdtemp(prefix="affinity.", dir="target")).resolve()
    print(root, flush=True)
    programs = Path(os.environ.get("SURICATA_BIN_DIR", "target/debug"))
    for mode in ("single", "autofp", "workers"):
        for i, binary in enumerate([programs / "suricata", *map(Path, sys.argv[1:])]):
            before_report(binary, programs / "suricatasc", root / f"early-{mode}-{i}", mode)
    for mode, backend in [("workers", "pcap"), ("workers", "af-packet"), ("autofp", "pcap"), ("autofp", "af-packet")]:
        label = f"{mode}-{backend}"
        check(programs / "suricata", programs / "suricatasc", root / label, mode, backend, False)
        if len(sys.argv) > 1:
            check(Path(sys.argv[1]), programs / "suricatasc", root / (label + "-ref"), mode, backend, True)


if __name__ == "__main__":
    main()
