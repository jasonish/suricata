"""Compare passive AF_PACKET ring settings in a fresh loopback-only namespace."""
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile

from check_live import wait_for
from check_multidevice import setup


def cases(page):
    # Small rings force wraparound and allow MAP_LOCKED below the normal
    # user limit. The default entry supplies per-device settings.
    small = {"ring-size": 32, "block-size": 2 * page, "block-timeout": 5, "tpacket-v3": "yes"}
    v2 = {"ring-size": 16, "v2-block-size": 2 * page, "tpacket-v3": "no"}
    yield "v3-short", "workers", 1, 96, {**small, "ring-size": 128}
    yield "v2-short", "workers", 1, 96, {**v2, "ring-size": 128}
    yield "v2-autofp-short", "autofp", 1, 96, {**v2, "ring-size": 128}
    yield "v3-inherit", "workers", 1, 1514, {**small, "cluster-type": "cluster_round_robin"}
    yield "v3-locked", "workers", 1, 1514, {**small, "mmap-locked": "yes"}
    yield "v3-fanout", "workers", 2, 1536, {**small, "ring-size": 4, "enable-hwtimestamp": "yes"}
    yield "v3-auto", "workers", 1, None, {"block-size": 32 * page + 1, "block-timeout": 2}
    yield "v2-locked", "single", 1, 2048, {**v2, "mmap-locked": "yes", "use-emergency-flush": "yes"}
    yield "v2-fanout", "workers", 2, None, {**v2, "v2-block-size": 8 * page, "defrag": "yes"}
    yield "v2-fallback", "autofp", 1, 4096, {**small, "v2-block-size": 4 * page}
    yield "v2-pages", "workers", 1, 2048, {**v2, "v2-block-size": page + 1}


def check(binary, out, reference, name, mode, threads, snap, options):
    out.mkdir()
    cfg = out / "live.yaml"
    rules = out / "test.rules"
    log = out / "log"
    eve = out / "eve.json"
    template = Path("engine/suricata.yaml").read_text().replace("level: info", "level: perf")
    # Exercise V2 wraparound with incoming traffic only. Linux
    # presents each loopback packet twice to the V3 receiver.
    loopback = name == "v3-auto"
    iface = "lo" if loopback else "rx-interface31"
    size = f"default-packet-size: {snap}\n" if snap else ""
    short = name.endswith("-short")
    inherit = name == "v3-inherit"
    overrides = ("    buffer-size: 128kb\n    block-size: 4kb\n    ring-size: 8k\n" if inherit else "")
    pending = 48 if name == "v3-fanout" else 16
    cfg.write_text(template + f"""
{size}max-pending-packets: {pending}
unix-command:
  enabled: no
capture:
  disable-offloading: no
af-packet:
  - interface: {iface}
{overrides}    threads: {"auto" if inherit else threads}
    cluster-id: 749
    bpf-filter: "udp dst port 42553"
  - interface: default
    disable-promisc: yes
    checksum-checks: kernel
    buffer-size: 262144
""" + "".join(f"    {key}: {value}\n" for key, value in options.items()))
    if short:
        rules.write_text("alert pkthdr any any -> any any (decode-event:afpacket.trunc_pkt; sid:719;)\n")
    else:
        rules.write_text("alert udp any any -> any 42553 (dsize:>0; sid:719;)\n")
    args = [binary, "-c", cfg, "-l", out, "--runmode", mode, f"--af-packet={iface}",
            "--set", "threading.detect-thread-ratio=0.2", "-S", rules, "--init-errors-fatal", "-vvv"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, log.open("w") as stream:
        local = "127.0.0.1" if loopback else "192.0.2.1"
        peer = local if loopback else "192.0.2.2"
        sock.bind((local, 42553))
        sock.settimeout(2)
        proc = subprocess.Popen(args, stdout=stream, stderr=stream)
        try:
            wait_for(proc, out / "suricata.log" if reference else log,
                     "Engine started" if reference else "Capture started")
            status = Path(f"/proc/{proc.pid}/status").read_text()
            locked = int(re.search(r"^VmLck:\s+(\d+)", status, re.M)[1]) * 1024
            # Some kernels exclude packet socket mappings from VmLck.
            # Also record the actual receive mapping sizes in /proc.
            maps = Path(f"/proc/{proc.pid}/maps").read_text()
            mappings = sorted(int(end, 16) - int(start, 16) for start, end in
                              re.findall(r"^([0-9a-f]+)-([0-9a-f]+) rw-s .*socket:\[", maps, re.M))
            # Each batch fits both rings, including outgoing loopback copies.
            sock.sendto(b"excluded", (peer, 42554))
            for batch in range(24):
                for i in range(4):
                    data = bytes([i + batch]) * 80
                    sock.sendto(data, (peer, 42553))
                    if loopback:
                        assert sock.recv(128) == data
                wait_for(proc, eve, '"signature_id":719', 4 * (batch + 1))
            proc.send_signal(signal.SIGINT)
            assert proc.wait(timeout=15) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    content = (out / "suricata.log").read_text()
    if inherit:
        for key in ("buffer-size", "block-size", "ring-size"):
            assert f"malformed integer value for {key} with base 0" in content, (key, out)
        assert "setting socket buffer to 262144" in content
    dims = re.findall(r"rx ring( params)?: block_size=(\d+) block_nr=(\d+) frame_size=(\d+) frame_nr=(\d+)", content)
    assert len(dims) == threads and len(set(dims)) == 1, (name, dims, out)
    v3, size, blocks, frame, frames = dims[0]
    assert bool(v3) == name.startswith("v3")
    assert mappings == [int(size) * int(blocks)] * threads, (name, mappings, dims)
    page = os.sysconf("SC_PAGE_SIZE")
    configured = options.get("block-size" if v3 else "v2-block-size", 32 * page)
    assert int(size) == (32 * page if configured % page else configured)
    if snap is not None:
        frame_size = snap + (82 if v3 else 66)
        assert int(frame) == ((frame_size + 15) // 16) * 16
    per_block = int(size) // int(frame)
    requested = options.get("ring-size", 2 * pending // threads)
    if requested * threads < pending:
        requested = pending // threads + 1
    assert int(blocks) == requested // per_block + 1
    assert int(frames) == int(blocks) * per_block
    expected = threads * int(size) * int(blocks) if "mmap-locked" in options else 0
    assert locked in (0, expected), (name, locked, expected)
    events = [json.loads(line) for line in eve.read_text().splitlines()]
    alerts = [e for e in events if "alert" in e]
    assert len(alerts) == 96 and {e["in_iface"] for e in alerts} == {iface}
    if short:
        assert all("src_ip" not in e and "dest_ip" not in e and "flow_id" not in e for e in alerts)
    else:
        assert len({e["flow_id"] for e in alerts}) == 1
    final = next(e["stats"] for e in reversed(events) if "stats" in e)
    if short:
        assert final["decoder"]["invalid"] == 96
        assert final["decoder"]["event"]["afpacket"]["trunc_pkt"] == 96
    capture = final["capture"]
    totals = (final["decoder"]["pkts"], final["decoder"]["bytes"], capture["kernel_packets"],
              capture["kernel_drops"], capture["errors"])
    assert totals == (96, 96 * (snap if short else 122), 192 if loopback else 96, 0, 0), (name, totals, out)
    return dims, locked, totals


def main(reference=None, rust=None):
    if (not os.environ.get("PARENT_NETNS") or os.readlink("/proc/self/ns/net") == os.environ["PARENT_NETNS"] or
            [name for _, name in socket.if_nameindex()] != ["lo"]):
        raise SystemExit("Use unshare --user --map-root-user --net with only loopback")
    setup()
    base = Path(tempfile.mkdtemp(prefix="packet-ring.", dir="target")).resolve()
    print(base, flush=True)
    if rust is None:
        rust = Path(os.environ.get("SURICATA_BIN_DIR", "target/debug")) / "suricata"
    for case in cases(os.sysconf("SC_PAGE_SIZE")):
        name = case[0]
        port = check(Path(rust).resolve(), base / (name + "-rust"), False, *case)
        if reference:
            original = check(Path(reference).resolve(), base / (name + "-ref"), True, *case)
            assert original == port, (name, original, port)
        print(name, port[0][0][1:], port[1], port[2], flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
