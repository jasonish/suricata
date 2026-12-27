"""Exercise two-ended AF_PACKET forwarding only in disposable network namespaces."""
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile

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


def run(program, path, child, sockets, mode, copy, threads, ref):
    path.mkdir()
    config = path / "suricata.yaml"
    log = path / "engine.log"
    rules = path / "test.rules"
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
""")
    rules.write_text(f'alert udp any any -> any {ALLOW} (msg:"accepted"; dsize:>0; sid:1;)\n'
                     f'drop udp any any -> any {BLOCK} (msg:"blocked"; dsize:>0; sid:2;)\n')
    args = [program, "-c", config, "-S", rules, "-l", path, "-k", "none", "--af-packet",
            "--runmode", mode, "--set", "threading.detect-thread-ratio=0.2", "--init-errors-fatal"]
    delivered = []
    with log.open("w") as output:
        process = subprocess.Popen(args, stdout=output, stderr=output)
        try:
            wait_for(process, path / "suricata.log" if ref else log, "Engine started" if ref else "Capture started")
            for port in (ALLOW, BLOCK):
                payload = f"left-{port}"
                sockets[ALLOW].sendto(payload.encode(), (RIGHT, port))
                received = json.loads(request(child, f"read {port} -"))
                expected = copy == "tap" or port == ALLOW
                assert received == ([LEFT, payload] if expected else None), (path, port, received)
                delivered.append(received)
                payload = f"right-{port}"
                assert request(child, f"send {port} {payload}") == "sent"
                received = receive(sockets[port])
                assert received == ([RIGHT, payload] if expected else None), (path, port, received)
                delivered.append(received)
            process.send_signal(signal.SIGINT)
            assert process.wait(timeout=12) == 0, path
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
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
    return delivered, decisions, counts, stats["decoder"]["bytes"], stats["app_layer"], ips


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
            for mode, threads in [("workers", 1), ("autofp", 1), ("workers", 2)]:
                for copy in ("tap", "ips"):
                    name = f"{mode}-{threads}-{copy}"
                    result = run(rust, root / f"{name}-rust", child, sockets, mode, copy, threads, False)
                    if reference:
                        baseline = run(reference, root / f"{name}-ref", child, sockets, mode, copy, threads, True)
                        assert result == baseline, (name, result, baseline)
                    print(f"{name} verified delivery, flow ownership, alerts and counters", flush=True)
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
