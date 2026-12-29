"""Exercise the reference socket filters on disposable, guest-only VLANs."""
import json
from pathlib import Path
import socket
import sys
import time

from check_xdp_filter import capture, guest_only, ip


# One untagged marker and three VLANs. The stock VLAN filter admits
# tags 2 and 4. Use independent subnets and a static neighbor for each.
NETWORKS = {0: "192.0.2", 2: "198.51.100", 3: "203.0.113", 4: "192.168.4"}
BASE = 42550


def devices():
    ip("link", "add", "sock-tx", "type", "veth", "peer", "name", "sock-rx")
    for dev in ("lo", "sock-tx", "sock-rx"):
        ip("link", "set", dev, "up")
    mac = json.loads(ip("-j", "link", "show", "sock-rx"))[0]["address"]
    for tag, prefix in NETWORKS.items():
        name = "sock-tx"
        if tag:
            name += f".{tag}"
            ip("link", "add", "link", "sock-tx", "name", name, "type", "vlan", "id", str(tag))
            ip("link", "set", name, "up")
        ip("addr", "add", f"{prefix}.1/24", "dev", name)
        ip("neigh", "add", f"{prefix}.2", "dev", name, "lladdr", mac, "nud", "permanent")


def check(binary, path, program, balance):
    path.mkdir()
    settings = f"""
af-packet:
  - interface: sock-rx
    threads: 2
    cluster-id: 23
    cluster-type: {"cluster_ebpf" if balance else "cluster_flow"}
    disable-promisc: yes
    ring-size: 1024
"""
    objects = []
    if program:
        settings += f"    ebpf-filter-file: /test/{program}.bpf\n"
        objects.append(program)
    if balance:
        settings += "    ebpf-lb-file: /test/lb.bpf\n"
        objects.append("lb")
    config = path / "suricata.yaml"
    config.write_text(Path("engine/suricata.yaml").read_text() + settings)
    rules = path / "test.rules"
    rules.write_text("alert udp any any -> any 42550:42554 (dsize:4; sid:101;)\n")
    args = [binary, "-v", "-c", config, "-S", rules, "-l", path, "-k", "none",
            "--runmode", "workers", "--af-packet=sock-rx"]
    expected = [2, 4] if program == "vlan_filter" else sorted(NETWORKS)
    eve = path / "eve.json"
    with capture(args, path):
        # The reference can warn and continue without the requested
        # filter. Require the actual successful load for each object.
        if binary == "/test/reference":
            log = (path / "log").read_text()
            for obj in objects:
                if f"Successfully loaded eBPF file '/test/{obj}.bpf'" not in log:
                    raise ValueError(f"no evidence of loading {obj} in {path}")
        for tag, prefix in NETWORKS.items():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.bind((f"{prefix}.1", 0))
                sender.sendto(b"test", (f"{prefix}.2", BASE + tag))
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline and eve.read_text().count('"signature_id"') < len(expected):
            time.sleep(0.05)
    alerts = sorted((e["dest_port"] - BASE, e["alert"]["signature_id"], e["in_iface"])
                    for e in map(json.loads, eve.read_text().splitlines()) if e["event_type"] == "alert")
    if alerts != [(tag, 101, "sock-rx") for tag in expected]:
        raise ValueError(f"{path}: expected VLANs {expected}, received {alerts}")


def main():
    guest_only(Path("/test/filter.bpf"))
    reference, native = sys.argv[1:]
    root = Path("target/socket-programs")
    root.mkdir()
    devices()
    for balance in (False, True):
        for program in (None, "filter", "vlan_filter"):
            name = ("fanout" if balance else "flow") + "-" + (program or "control")
            for binary in (reference, native):
                check(binary, root / f"{name}-{Path(binary).name}", program, balance)
            print("AF_PACKET", name, "delivery verified")


if __name__ == "__main__":
    main()
