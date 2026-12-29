"""Compare two capture interfaces in an empty, disposable Linux network namespace."""
from collections import Counter
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from check_live import wait_for


def setup():
    if (not os.environ.get("PARENT_NETNS") or os.readlink("/proc/self/ns/net") == os.environ["PARENT_NETNS"] or
            [n for _, n in socket.if_nameindex()] != ["lo"]):
        raise SystemExit("Use unshare --user --map-root-user --net with only loopback")

    def ip(*args):
        subprocess.run(["ip", *args], check=True)

    ip("link", "add", "send0", "type", "veth", "peer", "name", "rx-interface31")
    for dev in ("lo", "send0", "rx-interface31"):
        ip("link", "set", dev, "up")
    ip("addr", "add", "192.0.2.1/24", "dev", "send0")
    mac = json.loads(subprocess.check_output(["ip", "-j", "link", "show", "rx-interface31"]))[0]["address"]
    ip("neigh", "add", "192.0.2.2", "dev", "send0", "lladdr", mac, "nud", "permanent")


def check(binary, client, out, mode, backend, flags, reference):
    out.mkdir()
    ctl = out / "ctl"
    cfg = out / "capture.yaml"
    rules = out / "test.rules"
    log = out / "log"
    eve = out / "eve.json"
    template = Path("engine/suricata.yaml").read_text().replace(
        "        - stats\n", "        - stats:\n            threads: yes\n")
    cfg.write_text(template + f"""
stats:
  enabled: yes
  interval: 1
unix-command:
  enabled: yes
  filename: {ctl}
{backend}:
  - interface: lo
    threads: 1
    cluster-id: 740
    bpf-filter: "udp dst port 42551"
  - interface: rx-interface31
    threads: 1
    cluster-id: 741
    bpf-filter: "udp dst port 42552"
  - interface: default
    disable-promisc: yes
    promisc: no
    checksum-checks: no
""")
    rules.write_text("alert udp any any -> any any (dsize:>0; sid:717;)\n")
    args = [binary, "-c", cfg, "-l", out, "--runmode", mode, *flags, "--init-errors-fatal",
            "--set", "threading.detect-thread-ratio=0.2", "-S", rules, "-k", "none"]

    def command(name):
        response = json.loads(subprocess.check_output([client, ctl, "-c", name], timeout=6))
        assert response["return"] == "OK", response
        return response["message"]

    with log.open("w") as stderr:
        proc = subprocess.Popen(args, stdout=stderr, stderr=stderr)
        try:
            if mode == "single":
                assert proc.wait(timeout=10) != 0
                return
            messages = out / "suricata.log" if reference else log
            wait_for(proc, messages, "Engine started")
            devices = command("iface-list")
            assert devices["count"] == 2 and sorted(devices["ifaces"]) == ["lo", "rx-interface31"], devices
            assert command("running-mode") == mode
            if mode == "workers":
                tasks = Path(f"/proc/{proc.pid}/task")
                names = {f.read_text().strip() for f in tasks.glob("*/comm")}
                assert {"W#01-lo", "W#01-rx-i~ace31"} <= names, names
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                for port in (42551, 42552):
                    for _ in range(3):
                        sender.sendto(b"test", ("127.0.0.1", port))
                        sender.sendto(b"test", ("192.0.2.2", port))
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                interfaces = {name: command("iface-stat " + name) for name in devices["ifaces"]}
                if all(dev["pkts"] >= 3 for dev in interfaces.values()):
                    break
                time.sleep(0.25)
            (out / "interfaces.json").write_text(json.dumps(interfaces))
            command("shutdown")
            assert proc.wait(timeout=10) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    events = [json.loads(line) for line in eve.read_text().splitlines()]
    alerts = [e for e in events if e["event_type"] == "alert"]
    seen = Counter((e["in_iface"], e["dest_port"], e["alert"]["signature_id"]) for e in alerts)
    assert seen == {("lo", 42551, 717): 3, ("rx-interface31", 42552, 717): 3}, (out, seen)
    assert all("pcap_cnt" not in e for e in alerts)
    flows = [e for e in events if e["event_type"] == "flow"]
    assert len(flows) == 2 and {e["flow_id"] for e in flows} == {e["flow_id"] for e in alerts}
    assert all(e["flow"]["pkts_toserver"] == 3 for e in flows)
    stats = [e["stats"] for e in events if e["event_type"] == "stats"][-1]
    assert stats["decoder"]["pkts"] == 6 and stats["detect"]["alert"] == 6, out
    assert stats["capture"]["kernel_drops"] == 0
    for dev, expected in (("lo", 6 if backend == "af-packet" else 3), ("rx-interface31", 3)):
        assert interfaces[dev] == {"pkts": expected, "invalid-checksums": 0, "drop": 0, "bypassed": 0}, interfaces
    assert all(e["in_iface"] == ("lo" if e["src_ip"] == "127.0.0.1" else "rx-interface31") for e in flows)
    # The number of idle polls depends on scheduling. Compare delivery
    # and kernel error counters independently of the poll frequency.
    capture = dict(stats["capture"])
    polling = capture.pop("afpacket", {})
    if backend == "af-packet":
        assert polling["poll_errors"] == polling["send_errors"] == 0
        assert polling["polls"] >= polling["poll_data"] > 0
    prefix = "RX" if mode == "autofp" else "W"
    for name in devices["ifaces"]:
        reader = stats["threads"][f"{prefix}#01-{name}"]
        assert reader["decoder"]["pkts"] == 3, reader
        assert reader["capture"]["kernel_packets"] == (6 if name == "lo" else 3)
        if mode == "workers":
            assert reader["flow"]["total"] == 1
    return seen, interfaces, capture


def main():
    setup()
    root = Path(tempfile.mkdtemp(prefix="multidev.", dir="target")).resolve()
    print(root, flush=True)
    programs = Path(os.environ.get("SURICATA_BIN_DIR", "target/debug"))
    for mode, backend, flags in (
            ("single", "af-packet", ["-i", "lo", "-i", "rx-interface31"]),
            ("single", "pcap", ["--pcap"]),
            ("workers", "af-packet", ["-i", "lo", "-i", "rx-interface31"]),
            ("autofp", "af-packet", ["--af-packet"]),
            ("workers", "pcap", ["--pcap=lo", "--pcap=rx-interface31"]),
            ("autofp", "af-packet", ["--af-packet", "--set", "af-packet.live-interface=none0"]),
            ("workers", "pcap", ["--pcap=lo", "--pcap=rx-interface31", "--set", "pcap.single-pcap-dev=none0"]),
            ("autofp", "pcap", ["--pcap"])):
        label = f"{mode}-{backend}" + ("-override" if "--set" in flags else "")
        result = check(programs / "suricata", programs / "suricatasc", root / label, mode, backend, flags, False)
        if len(sys.argv) > 1:
            baseline = check(Path(sys.argv[1]), programs / "suricatasc", root / (label + "-ref"),
                             mode, backend, flags, True)
            assert result == baseline, (result, baseline)
        print(label, "OK", flush=True)


if __name__ == "__main__":
    main()
