"""Exercise two-ended AF_PACKET forwarding only in disposable network namespaces."""
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

from check_live import wait_for


LEFT, RIGHT = "192.0.2.1", "192.0.2.2"
ALLOW, BLOCK = 42551, 42552


def isolated():
    if (not os.environ.get("PARENT_NETNS") or os.readlink("/proc/self/ns/net") == os.environ["PARENT_NETNS"] or
            [dev for _, dev in socket.if_nameindex()] != ["lo"]):
        raise SystemExit("Use unshare --user --map-root-user --net with only loopback")


def ip(*args):
    subprocess.run(["ip", *args], check=True, timeout=5)


def connect(device, local, other, mac):
    # Finish endpoint UDP checksums before the packet reaches the sensor.
    # A tap copies the frame without the veth checksum offload metadata.
    subprocess.run(["ethtool", "-K", device, "tx", "off"], check=True, timeout=5, stdout=subprocess.DEVNULL)
    ip("link", "set", device, "up")
    ip("addr", "add", local + "/24", "dev", device)
    ip("neigh", "replace", other, "lladdr", mac, "nud", "permanent", "dev", device)
    endpoints = {}
    for port in (ALLOW, BLOCK):
        endpoint = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        endpoint.bind((local, port))
        endpoint.settimeout(0.45)
        endpoints[port] = endpoint
    return endpoints


def receive(endpoint):
    try:
        data, (source, port) = endpoint.recvfrom(4096)
        assert port == ALLOW
        return [source, data.decode()]
    except TimeoutError:
        return None


def endpoint():
    isolated()
    print("ready", flush=True)
    assert input() == "connect"
    endpoints = connect("right", RIGHT, LEFT, "02:00:00:00:00:01")
    print("ready", flush=True)
    for line in sys.stdin:
        action, port, value = line.split()
        if action == "send":
            endpoints[ALLOW].sendto(value.encode(), (LEFT, int(port)))
            print("sent", flush=True)
        else:
            assert action == "read"
            print(json.dumps(receive(endpoints[int(port)])), flush=True)


def request(child, text):
    child.stdin.write(text + "\n")
    child.stdin.flush()
    response = child.stdout.readline()
    assert response, child.poll()
    return response.strip()


def setup(child):
    assert child.stdout.readline().strip() == "ready"
    for index, device in enumerate(["left", "right"], start=1):
        peer = "sensor" + str(index)
        ip("link", "add", device, "address", f"02:00:00:00:00:0{index}", "type", "veth", "peer", "name", peer)
        ip("link", "set", peer, "up")
    ip("link", "set", "right", "netns", str(child.pid))
    assert request(child, "connect") == "ready"
    return connect("left", LEFT, RIGHT, "02:00:00:00:00:02")


def wait_for_sample(process, path):
    # Replacing a packet socket loses any kernel counters not yet
    # sampled. Wait for the first two packets before taking a link down.
    deadline = time.monotonic() + 8
    while process.poll() is None and time.monotonic() < deadline:
        if path.exists():
            for line in path.read_bytes().splitlines(keepends=True):
                if not line.endswith(b"\n"):
                    break
                stats = json.loads(line).get("stats", {})
                if stats.get("capture", {}).get("kernel_packets") == 2 and stats["decoder"]["pkts"] == 2:
                    return
        time.sleep(0.1)
    raise AssertionError(("missing pre-disconnect sample", path))


def rings(path, mode, version, threads, recover, block):
    text = (path / "suricata.log").read_text()
    dims = re.findall(r"rx ring( params)?: block_size=(\d+) block_nr=(\d+) frame_size=(\d+) frame_nr=(\d+)", text)
    assert text.count("Enabling a BPF filter in IPS mode") == 2 * threads, path
    # Only one of the two devices leaves and rejoins the group.
    assert len(dims) == (2 + int(recover)) * threads, (path, dims)
    use_v3 = version == 3 and mode == "workers"
    assert all(bool(row[0]) == use_v3 for row in dims), (path, dims)
    assert ("using tpacket-v3 in IPS or TAP mode will result in high latency" in text) == use_v3, path
    if version:
        assert all(int(row[1]) == block and int(row[4]) >= 32 for row in dims), (path, dims)
    assert len(set(dims)) == 1, (path, dims)
    return dims[0]


def run(program, path, child, sockets, mode, copy, threads, ref, version, recover, start_down=False):
    path.mkdir()
    config = path / "suricata.yaml"
    log = path / "engine.log"
    rules = path / "test.rules"
    block = 4 * os.sysconf("SC_PAGE_SIZE")
    settings = f"""
    tpacket-v3: {"yes" if version == 3 else "no"}
    ring-size: 32
    block-size: {block}
    v2-block-size: {block}
    block-timeout: 15
""" if version else ""
    config.write_text(Path("engine/suricata.yaml").read_text() + f"""
unix-command:
  enabled: no
af-packet:
  - interface: sensor1
    cluster-id: 740
    copy-iface: sensor2
  - interface: sensor2
    cluster-id: 741
    copy-iface: sensor1
  - interface: default
    threads: {threads}
    copy-mode: {copy}
    checksum-checks: no
    defrag: no
    bpf-filter: "udp and (dst port {ALLOW} or dst port {BLOCK})"
{settings}""" + ("max-pending-packets: 16\ndefault-packet-size: 1514\n" if version else ""))
    rules.write_text(f'alert udp any any -> any {ALLOW} (msg:"accepted"; dsize:>0; sid:1;)\n'
                     f'drop udp any any -> any {BLOCK} (msg:"blocked"; dsize:>0; sid:2;)\n')
    args = [program, "-c", config, "-S", rules, "-l", path, "-k", "none", "--af-packet",
            "--runmode", mode, "--set", "threading.detect-thread-ratio=0.2", "--init-errors-fatal", "-vvv"]
    if recover:
        args += ["--set", "stats.interval=1"]
    delivered = {}
    if start_down:
        ip("link", "set", "sensor2", "down")
    with log.open("w") as output:
        process = subprocess.Popen(args, stdout=output, stderr=output)
        try:
            messages = path / "suricata.log" if ref else log
            wait_for(process, messages, "Engine started")
            if start_down:
                ip("link", "set", "sensor2", "up")
                wait_for(process, messages, "interface is back up", threads)
            for port in ((BLOCK, ALLOW) if recover else (ALLOW, BLOCK)):
                if recover and port == ALLOW:
                    # Leave the first port active. After the second port
                    # reconnects, test delivery through both peer handles.
                    wait_for_sample(process, path / "eve.json")
                    ip("link", "set", "sensor2", "down")
                    try:
                        wait_for(process, messages, "failed to poll interface", threads)
                        time.sleep(0.65)
                    finally:
                        ip("link", "set", "sensor2", "up")
                    wait_for(process, messages, "interface is back up", threads)
                payload = f"left-{port}"
                sockets[ALLOW].sendto(payload.encode(), (RIGHT, port))
                received = json.loads(request(child, f"read {port} -"))
                expected = copy == "tap" or port == ALLOW
                assert received == ([LEFT, payload] if expected else None), (path, port, received)
                delivered[LEFT, port] = received
                payload = f"right-{port}"
                assert request(child, f"send {port} {payload}") == "sent"
                received = receive(sockets[port])
                assert received == ([RIGHT, payload] if expected else None), (path, port, received)
                delivered[RIGHT, port] = received
            process.send_signal(signal.SIGINT)
            assert process.wait(timeout=12) == 0, path
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            if start_down:
                ip("link", "set", "sensor2", "up")
    events = list(map(json.loads, (path / "eve.json").read_text().splitlines()))
    stats = [e["stats"] for e in events if e["event_type"] == "stats"][-1]
    alerts = [e for e in events if e["event_type"] == "alert"]
    flows = [e for e in events if e["event_type"] == "flow"]
    assert stats["capture"]["afpacket"]["send_errors"] == 0 and stats["capture"]["kernel_drops"] == 0
    assert stats["decoder"]["pkts"] == 4 and stats["detect"]["alert"] == len(alerts) == 4
    keys = {e["flow_id"]: (e["src_ip"], e["dest_ip"], e["dest_port"]) for e in flows}
    decisions = sorted((e["src_ip"], e["dest_ip"], e["dest_port"], e["in_iface"],
                        e["alert"]["signature_id"], e["alert"]["action"], keys[e["flow_id"]]) for e in alerts)
    counts = sorted((keys[e["flow_id"]], e["flow"]["pkts_toserver"], e["flow"]["pkts_toclient"],
                     e["flow"].get("action")) for e in flows)
    assert stats["capture"]["kernel_packets"] == 4
    assert stats["flow"]["total"] == len(keys) == (3 if copy == "ips" else 4)
    assert all(e["alert"]["action"] == ("blocked" if copy == "ips" and e["dest_port"] == BLOCK else "allowed")
               for e in alerts)
    ips = stats.get("ips")
    if copy == "ips":
        assert ips["accepted"] == ips["blocked"] == ips["drop_reason"]["rules"] == 2
    else:
        assert ips is None
    layout = rings(path, mode, version, threads, recover, block)
    return delivered, decisions, counts, stats["decoder"]["bytes"], stats["app_layer"], ips, layout


def check(reference=None, rust=None):
    if rust is None:
        rust = Path(os.environ.get("SURICATA_BIN_DIR", "target/debug")) / "suricata"
    isolated()
    root = Path(tempfile.mkdtemp(dir="target", prefix="packet-copy.")).resolve()
    print(root, flush=True)
    with subprocess.Popen(["unshare", "--net", sys.executable, "-B", __file__, "--endpoint"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
        try:
            sockets = setup(child)
            for mode, threads, version, recover in (
                    ("workers", 1, None, False), ("autofp", 1, None, False),
                    ("workers", 2, None, False), ("workers", 1, 2, True),
                    ("workers", 2, 2, True), ("autofp", 1, 3, True),
                    ("autofp", 2, 2, True), ("workers", 2, 3, False)):
                for copy in ("tap", "ips"):
                    name = f"{mode}-{threads}-{copy}"
                    if version:
                        name += f"-v{version}"
                    if recover:
                        name += "-recovery"
                    result = run(rust, root / f"{name}-rust", child, sockets, mode, copy, threads, False, version, recover)
                    if reference:
                        baseline = run(reference, root / f"{name}-ref", child, sockets, mode, copy, threads, True, version, recover)
                        assert result == baseline, (name, result, baseline)
                    print(f"{name} verified delivery, flow ownership, alerts, counters and rings", flush=True)
                    if version == 3 and mode == "workers":
                        # The C peer missed return traffic on V3 rejoin.
                        # Compare its steady-state result with the Rust
                        # startup and rejoin cases. Ring counts are checked
                        # in each run, including the extra rejoin sockets.
                        for label in ("startup", "recovery"):
                            again = run(rust, root / f"{name}-{label}", child, sockets, mode, copy, threads,
                                        False, version, label == "recovery", start_down=label == "startup")
                            assert again == result, (name, label, result, again)
                            print(f"{name} Rust {label} preserved delivery and counters", flush=True)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


if __name__ == "__main__":
    if sys.argv[1:] == ["--endpoint"]:
        endpoint()
    else:
        check(*sys.argv[1:])
