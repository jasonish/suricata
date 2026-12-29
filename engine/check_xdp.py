"""Exercise AF_XDP on private loopback and veth devices. Exit 77 on a kernel restriction."""
import json
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time


def check(binary, path, mode, override):
    path.mkdir()
    config = path / "suricata.yaml"
    device = "lo" if mode == "single" else "xdp-rx"
    address = "127.0.0.1" if mode == "single" else "192.0.2.2"
    # ETHTOOL_GRXRINGS returns zero for a veth. Without a per-device
    # block the reference uses a single default reader on that interface.
    options = f"""
af-xdp:
  - interface: {device}
    threads: 1
    disable-promisc: yes
    enable-busy-poll: no
    force-xdp-mode: skb
    force-bind-mode: copy
"""
    config.write_text(Path("engine/suricata.yaml").read_text() + (options if mode == "single" else ""))
    rules = path / "test.rules"
    rules.write_text("alert udp any any -> any 42551 (dsize:4; sid:101;)\n")
    log = path / "log"
    output = path / "eve.json"
    args = [binary, "-c", config, "-S", rules, "-l", path, "-k", "none",
            "--runmode", mode, "--af-xdp" if mode == "single" else f"--af-xdp={device}"]
    if override:
        args += ["--set", "af-xdp.live-interface=" + (device if mode == "single" else "none0")]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, log.open("w") as messages:
        sender.bind(("127.0.0.1" if mode == "single" else "192.0.2.1", 0))
        process = subprocess.Popen(args, stdout=messages, stderr=messages)
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                text = log.read_text()
                if process.poll() is not None:
                    errors = "\n".join(line for line in text.lower().splitlines() if "warning:" not in line)
                    for reason in ("operation not permitted", "permission denied", "address family not supported",
                                   "protocol not available", "operation not supported", "no buffer space available"):
                        if process.returncode > 0 and reason in errors and ("af_xdp" in errors or "af-xdp" in errors):
                            print(binary, mode, "kernel denied AF_XDP setup with", reason, flush=True)
                            return reason
                    sys.exit(f"{binary} exited during startup, see {log}")
                if "Engine started" in text:
                    break
                time.sleep(0.05)
            else:
                sys.exit(f"{binary} startup timed out, see {log}")
            for _ in range(25):
                sender.sendto(b"test", (address, 42551))
                time.sleep(0.1)
                if output.exists() and '"alert"' in output.read_text():
                    break
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    sys.exit(f"{binary} did not shut down, see {log}")
    if process.returncode != 0:
        sys.exit(f"{binary} failed, see {log}")
    events = list(map(json.loads, output.read_text().splitlines()))
    alerts = [e for e in events if e["event_type"] == "alert"]
    if not alerts or any(e["alert"]["signature_id"] != 101 or e.get("in_iface") != device for e in alerts):
        sys.exit(f"missing or unexpected AF_XDP alert in {output}")
    label = mode + ("-override" if override else "")
    print(binary, label, "captured and inspected UDP on", device, flush=True)
    return None


if __name__ == "__main__":
    if [name for _, name in socket.if_nameindex()] != ["lo"]:
        sys.exit("Run inside a private network namespace with only loopback")
    def ip(*args):
        subprocess.run(["ip", *args], check=True)

    ip("link", "add", "xdp-tx", "type", "veth", "peer", "name", "xdp-rx")
    for dev in ("lo", "xdp-tx", "xdp-rx"):
        ip("link", "set", dev, "up")
    ip("addr", "add", "192.0.2.1/24", "dev", "xdp-tx")
    mac = json.loads(subprocess.check_output(["ip", "-j", "link", "show", "xdp-rx"]))[0]["address"]
    ip("neigh", "add", "192.0.2.2", "dev", "xdp-tx", "lladdr", mac, "nud", "permanent")
    root = Path(tempfile.mkdtemp(dir="target", prefix="xdp.")).resolve()
    print(root, flush=True)
    reference, rust = sys.argv[1:]
    restrictions = []
    for mode in ("single", "workers"):
        for override in (False, True):
            label = mode + ("-override" if override else "")
            result = [check(binary, root / f"{label}-{side}", mode, override)
                      for side, binary in [("reference", reference), ("rust", rust)]]
            if result[0] != result[1]:
                sys.exit(f"AF_XDP availability differs, see {root}")
            restrictions.extend(result)
    if any(restrictions):
        sys.exit(77)
