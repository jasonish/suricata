"""Check AF_PACKET XDP program lifetime in check_guest_capture's diskless guest."""
import contextlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time


PROGRAM = Path("/test/xdp_filter.bpf")
# The reference first looks up the scalar here, then reads the list
# on the selected interface. Check the actual worker CPUs for both.
REDIRECT = {"redirect": [], "redirect-default": [0, 1], "redirect-one": [1]}


def ip(*args):
    return subprocess.check_output(["ip", *args])


def current(device):
    link, = json.loads(ip("-j", "-d", "link", "show", "dev", device))
    info = link.get("xdp", {})
    if info and not info.get("prog", {}).get("id"):
        raise ValueError(f"unexpected XDP state on {device}: {info}")
    return info.get("prog", {}).get("id")


def arguments(binary, path, device, mode, group):
    path.mkdir()
    config = path / "suricata.yaml"
    runmode = "single" if device == "lo" else "workers"
    settings = f"""
af-packet:
  - interface: {device}
    threads: {1 if device == 'lo' else 2}
    cluster-id: {group}
    cluster-type: cluster_flow
    disable-promisc: yes
    ring-size: 256
    xdp-filter-file: {PROGRAM}
"""
    if mode in REDIRECT:
        cpus = "1" if mode == "redirect-one" else "0-1"
        settings += f'    xdp-mode: driver\n    xdp-cpu-redirect: ["{cpus}"]\n'
        if mode != "redirect":
            settings += '  - interface: default\n    xdp-cpu-redirect: all\n'
    elif mode is not None:
        settings += f"    xdp-mode: {mode}\n"
    config.write_text(Path("engine/suricata.yaml").read_text() + settings)
    rules = path / "test.rules"
    rules.write_text("alert udp any any -> any 42551 (dsize:4; sid:101;)\n")
    return [binary, "-c", config, "-S", rules, "-l", path, "-k", "none",
            "--runmode", runmode, f"--af-packet={device}"]


@contextlib.contextmanager
def capture(args, path):
    log = path / "log"
    with log.open("w") as messages, subprocess.Popen(args, stdout=messages, stderr=messages) as child:
        try:
            deadline = time.monotonic() + 20
            while "Engine started" not in log.read_text():
                if child.poll() is not None or time.monotonic() > deadline:
                    raise ValueError(f"failed to start {path}")
                time.sleep(0.05)
            yield
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise
    if child.returncode:
        raise ValueError(f"failed shutdown for {path}")


@contextlib.contextmanager
def running(binary, path, device, mode, group=21):
    with capture(arguments(binary, path, device, mode, group), path):
        program = current(device)
        if not program:
            raise ValueError(f"no active program for {path}")
        yield program


def queues():
    # Kernel workers for CPUMAP queues live in the guest PID namespace.
    active = []
    for entry in Path("/proc").glob("[0-9]*/comm"):
        try:
            name = entry.read_text().strip()
        except FileNotFoundError:
            continue
        if name.startswith("cpumap/"):
            active.append(int(name.split("/")[1]))
    return sorted(active)


def replay(binary, path, device, mode):
    if current(device):
        raise ValueError(f"unexpected existing program on {device}")
    with running(binary, path, device, mode) as program, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        if mode in REDIRECT:
            active = queues()
            if active != REDIRECT[mode]:
                raise ValueError(f"expected CPU queues {REDIRECT[mode]} on {path}, found {active}")
            print(path.name, "CPU queues", active)
        address = "127.0.0.1" if device == "lo" else "192.0.2.2"
        sender.bind(("127.0.0.1" if device == "lo" else "192.0.2.1", 0))
        sender.sendto(b"test", (address, 42551))
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline and '"alert"' not in (path / "eve.json").read_text():
            time.sleep(0.05)
        if current(device) != program:
            raise ValueError(f"program changed while reading {path}")
    if current(device):
        raise ValueError(f"stale program after shutdown of {path}")
    if mode in REDIRECT:
        deadline = time.monotonic() + 4
        while queues():
            if time.monotonic() >= deadline:
                raise ValueError(f"stale CPU queues after shutdown of {path}")
            time.sleep(0.05)
    events = list(map(json.loads, (path / "eve.json").read_text().splitlines()))
    alerts = [(e["alert"]["signature_id"], e["in_iface"], e["dest_ip"], e["dest_port"])
              for e in events if e["event_type"] == "alert"]
    if not alerts or set(alerts) != {(101, device, address, 42551)}:
        raise ValueError(f"unexpected alerts for {path}: {alerts}")
    return alerts


def ownership(native, root):
    # All three processes live in the same guest-only namespace. The
    # original capture must neither overwrite nor detach a new owner.
    with contextlib.ExitStack() as monitors:
        with running(native, root / "first", "lo", "soft") as first:
            args = arguments(native, root / "conflict", "lo", "soft", 22)
            other = subprocess.run(args, timeout=20, capture_output=True, text=True)
            if other.returncode <= 0 or "attaching XDP filter" not in other.stderr + other.stdout:
                raise ValueError("second capture did not report an XDP conflict")
            if current("lo") != first:
                raise ValueError("second capture replaced the active program")
            ip("link", "set", "dev", "lo", "xdpgeneric", "off")
            second = monitors.enter_context(running(native, root / "second", "lo", "soft", 23))
            if second == first:
                raise ValueError("expected a distinct replacement program")
        if current("lo") != second:
            raise ValueError("first capture detached a different program on shutdown")
    if current("lo"):
        raise ValueError("replacement program was left attached")


def guest_only(program):
    if (not program.is_file() or "suricata.test=1" not in Path("/proc/cmdline").read_text().split()
            or not os.environ.get("ORIGINAL_NET_NS")
            or os.environ["ORIGINAL_NET_NS"] == os.readlink("/proc/self/ns/net")
            or [name for _, name in socket.if_nameindex()] != ["lo"]):
        sys.exit("requires check_guest_capture in a fresh guest network namespace")


def main():
    guest_only(PROGRAM)
    reference, native = sys.argv[1:]
    root = Path("target/filters")
    root.mkdir()
    ip("link", "add", "filter-tx", "type", "veth", "peer", "name", "filter-rx")
    for device in ("lo", "filter-tx", "filter-rx"):
        ip("link", "set", device, "up")
    ip("addr", "add", "192.0.2.1/24", "dev", "filter-tx")
    mac = json.loads(ip("-j", "link", "show", "filter-rx"))[0]["address"]
    ip("neigh", "add", "192.0.2.2", "dev", "filter-tx", "lladdr", mac, "nud", "permanent")
    modes = ["soft", "driver", *REDIRECT]
    for device, mode in [("lo", None), *(("filter-rx", m) for m in modes)]:
        results = [replay(binary, root / f"{device}-{mode}-{Path(binary).name}", device, mode)
                   for binary in (reference, native)]
        if results[0] != results[1]:
            raise ValueError(f"alert results differ for {device} {mode}: {results}")
        print("AF_PACKET XDP", device, mode or "default", "alerts and cleanup verified")
    ownership(native, root)
    print("AF_PACKET XDP ownership verified")


if __name__ == "__main__":
    main()
