"""Exercise AF_PACKET disconnect and retry in an isolated network namespace."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from check_live import wait_for
from check_multidevice import setup


DEVICE = "rx-interface31"


def link(state):
    subprocess.run(["ip", "link", "set", DEVICE, state], check=True)


def check(binary, client, out, reference, mode, threads, second=False, initially_down=False):
    out.mkdir()
    ctl = out / "control"
    cfg = out / "capture.yaml"
    rules = out / "test.rules"
    eve = out / "eve.json"
    log = out / "log"
    v3 = mode == "workers"
    cfg.write_text(Path("engine/suricata.yaml").read_text() + f"""
stats:
  enabled: yes
  interval: 1
max-pending-packets: 64
capture:
  disable-offloading: no
unix-command:
  enabled: yes
  filename: {ctl}
af-packet:
  - interface: {DEVICE}
    threads: {threads}
    tpacket-v3: {"yes" if v3 else "no"}
    ring-size: 128
    bpf-filter: "udp dst port 42557"
  - interface: lo
    threads: 1
    bpf-filter: "udp dst port 42558"
  - interface: default
    disable-promisc: yes
""")
    rules.write_text("alert udp any any -> any any (dsize:>0; sid:723;)\n")
    args = [binary, "-c", cfg, "-l", out, "--runmode", mode, f"--af-packet={DEVICE}",
            "--set", "threading.detect-thread-ratio=0.2", "-S", rules, "-k", "none"]
    if second:
        args.append("--af-packet=lo")

    def command(name):
        reply = json.loads(subprocess.check_output([client, ctl, "-c", name], timeout=5))
        assert reply["return"] == "OK", reply
        return reply["message"]

    def batch():
        for _ in range(2):
            for _ in range(2):
                sender.sendto(b"excluded", ("192.0.2.2", 42556))
                sender.sendto(b"included", ("192.0.2.2", 42557))
            # Let V3 retire one block before the next batch.
            time.sleep(0.06)

    if initially_down:
        link("down")
    with log.open("w") as stream, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        proc = subprocess.Popen(args, stdout=stream, stderr=stream)
        try:
            messages = out / "suricata.log"
            wait_for(proc, messages if reference else log, "Engine started" if reference else "Capture started")
            if not initially_down:
                batch()
                wait_for(proc, eve, '"signature_id":723', 4)
                # Wait for the pre-disconnect stats sample, since Linux
                # resets these counters on a successful PACKET_STATISTICS read.
                deadline = time.monotonic() + 6
                while command("iface-stat " + DEVICE)["pkts"] < 4:
                    if time.monotonic() >= deadline:
                        raise AssertionError(("missing original sample", out))
                    time.sleep(0.1)
                link("down")
                wait_for(proc, messages, "failed to poll interface", threads)
            # Keep the link down past a full reopen interval. Management
            # and other active readers must remain available throughout.
            time.sleep(0.65)
            assert command("running-mode") == mode
            assert DEVICE in command("iface-list")["ifaces"]
            if second:
                sender.sendto(b"other", ("127.0.0.1", 42558))
                wait_for(proc, eve, '"signature_id":723', 5)
            link("up")
            wait_for(proc, messages, "interface is back up", threads)
            batch()
            expected = (4 if initially_down else 8) + int(second)
            wait_for(proc, eve, '"signature_id":723', expected)
            command("shutdown")
            assert proc.wait(timeout=12) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            link("up")

    events = [json.loads(line) for line in eve.read_text().splitlines()]
    alerts = [e for e in events if e["event_type"] == "alert"]
    assert len(alerts) == expected
    primary = [e for e in alerts if e["in_iface"] == DEVICE]
    assert len(primary) == expected - int(second) and all(e["dest_port"] == 42557 for e in primary)
    assert len({e["flow_id"] for e in primary}) == 1
    final = next(e["stats"] for e in reversed(events) if "stats" in e)
    totals = (final["decoder"]["pkts"], final["capture"]["kernel_packets"], final["capture"]["kernel_drops"])
    assert totals == (expected, expected + int(second), 0), (out, totals)
    return totals


def main(reference=None):
    setup()
    base = Path(tempfile.mkdtemp(prefix="packet-recovery.", dir="target")).resolve()
    print(base, flush=True)
    bins = Path(os.environ.get("SURICATA_BIN_DIR", "target/debug")).resolve()
    for name, args in [("single", ("single", 1)), ("workers", ("workers", 2)),
                       ("multi", ("autofp", 1, True)), ("startup", ("workers", 1, False, True))]:
        result = check(bins / "suricata", bins / "suricatasc", base / (name + "-rust"), False, *args)
        if reference:
            baseline = check(Path(reference).resolve(), bins / "suricatasc", base / (name + "-ref"), True, *args)
            assert result == baseline
        print(name, result, flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
