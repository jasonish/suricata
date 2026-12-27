"""Compare live NIC settings before, during and after isolated capture."""
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile

from check_live import wait_for
from check_packet_copy import ip, isolated


def features(name):
    data = subprocess.check_output(["ethtool", "-k", name], text=True, timeout=5)
    return dict(re.findall(r"^\s*([a-z0-9-]+): (on|off)\b", data, re.M))


def observe(program, path, name, backend, setting, reference, invalid=False):
    path.mkdir()
    cfg = path / "capture.yaml"
    cfg.write_text(Path("engine/suricata.yaml").read_text() + f"""
unix-command:
  enabled: no
{backend}:
  - interface: {name}
    threads: 1
    disable-promisc: yes
    promisc: no
""")
    rules = path / "test.rules"
    rules.write_text("alert udp any any -> any 42551 (sid:1;)\n")
    args = [program, "-c", cfg, "-l", path, "--runmode", "single", f"--{backend}={name}",
            "--init-errors-fatal", "-S", rules, "-vv"]
    if setting is not None:
        args.extend(["--set", f"capture.disable-offloading={setting}"])
    if invalid:
        args.extend(["--set", "bpf-filter=invalid capture filter !"])
    before = features(name)
    assert before["scatter-gather"] == "on" and before["generic-receive-offload"] == "on", before
    log = path / "log"
    during = None
    with log.open("w") as output:
        proc = subprocess.Popen(args, stdout=output, stderr=output)
        try:
            if invalid:
                assert proc.wait(timeout=12) == 1, path
            else:
                wait_for(proc, path / "suricata.log" if reference else log,
                         "Engine started" if reference else "Capture started")
                during = features(name)
                proc.send_signal(signal.SIGINT)
                assert proc.wait(timeout=12) == 0, path
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    after = features(name)
    (path / "settings.json").write_text(json.dumps([before, during, after], indent=2))
    assert before == after, (path, sorted(before.items() ^ after.items()))
    if invalid:
        assert "disabling gro offloading" in log.read_text(), path
        return
    if setting in ("no", "invalid"):
        assert during == before and "NIC offloading:" in log.read_text(), path
        assert ("using AF_PACKET with offloads enabled" in log.read_text()) == (backend == "af-packet"), path
    else:
        assert during["generic-receive-offload"] == during["scatter-gather"] == "off", path
        if backend == "af-packet":
            assert during["tx-checksumming"] == before["tx-checksumming"], path
        else:
            assert during["tx-checksumming"] == "off", path
    return before, during, after


def main(reference=None, rust="target/debug/suricata"):
    isolated()
    root = Path(tempfile.mkdtemp(prefix="offload.", dir="target")).resolve()
    print(root, flush=True)
    ip("link", "set", "lo", "up")
    for j, backend in enumerate(("af-packet", "pcap")):
        for i, setting in enumerate((None, "no", "yes", "invalid", "fail")):
            both = []
            for tag, program in (("reference", reference), ("rust", rust)):
                invalid = setting == "fail"
                if program is None or invalid and tag == "reference":
                    continue
                name = f"sensor{j}{i}{tag[1]}"
                ip("link", "add", name, "type", "veth", "peer", "name", name + "p")
                for dev in (name, name + "p"):
                    ip("link", "set", dev, "up")
                # Include a feature initially off to catch unconditional restores.
                subprocess.run(["ethtool", "-K", name, "gro", "on", "gso", "off" if setting == "yes" else "on"],
                               check=True, timeout=5, stdout=subprocess.DEVNULL)
                both.append(observe(program, root / name, name, backend,
                                    "yes" if invalid else setting, tag == "reference", invalid))
            if len(both) == 2:
                assert both[0] == both[1], (name, sorted(both[0][1].items() ^ both[1][1].items()))
    print("Matched" if reference else "Checked", "8 NIC offload configurations and verified restoration on 2 failed starts")


if __name__ == "__main__":
    main(*sys.argv[1:])
