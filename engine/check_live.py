"""Run with unshare --user --map-root-user --net python3 -B engine/check_live.py."""
import json
import os
from pathlib import Path
import signal
import sys
import socket
import subprocess
import tempfile
import time


def wait_for(proc, path, token, count=1):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"capture exited with {proc.returncode}")
        if path.exists() and path.read_text().count(token) >= count:
            return
        time.sleep(0.02)
    raise RuntimeError(f"missing {token} in {path}")


def main():
    if [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("Run inside an isolated network namespace with only loopback")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    out = Path(tempfile.mkdtemp(prefix="live.", dir="target")).resolve()
    print(out, flush=True)
    binary = Path(os.environ.get("SURICATA_BIN_DIR", "target/debug")) / "suricata"
    for i, program in enumerate([binary, *map(Path, sys.argv[1:])]):
        check_selection(program, out / f"selection-{i}")
        delayed_tenants(program, out / f"tenant-{i}")
    modes = {"pcap": ["--pcap=lo"], "packet": ["--af-packet=lo"],
             "yaml": ["--af-packet"], "auto": ["-i", "lo"], "pcap-ip": ["--pcap=127.0.0.1"]}
    ipv6 = Path("/proc/net/if_inet6")
    if ipv6.exists() and any(line.startswith("00000000000000000000000000000001 ") for line in
           ipv6.read_text().splitlines()):
        modes["pcap-ip6"] = ["--pcap=::1"]
    for runmode in ("single", "autofp", "workers"):
        for mode, flags in modes.items():
            if runmode != "single" and mode not in ("pcap", "packet"):
                continue
            label = mode if runmode == "single" else f"{mode}-{runmode}"
            notice = check(binary, out / (label + "-rust"), False, flags, runmode)
            if len(sys.argv) > 1:
                expected = check(Path(sys.argv[1]), out / (label + "-reference"), True, flags, runmode)
                assert notice == expected, (label, notice, expected)

    for backend in ("pcap", "af-packet"):
        flags = [f"--{backend}=lo"]
        for setting in ("auto", "worker"):
            mode = "autofp" if setting == "auto" and backend == "pcap" else "workers"
            label = f"{backend}-config-{setting}"
            notice = check(binary, out / (label + "-rust"), False, flags, mode, setting=setting)
            if len(sys.argv) > 1:
                expected = check(Path(sys.argv[1]), out / (label + "-reference"), True, flags, mode, setting=setting)
                assert notice == expected, (label, notice, expected)

    for mode, flags in [("single", ["--pcap=lo"]), ("autofp", ["--pcap=lo"]),
                        ("workers", ["--af-packet=lo"])]:
        notice = check(binary, out / f"delayed-{mode}-rust", False, flags, mode, delayed=True)
        if len(sys.argv) > 1:
            expected = check(Path(sys.argv[1]), out / f"delayed-{mode}-reference", True, flags, mode, delayed=True)
            assert notice == expected, (mode, notice, expected)


def check_selection(binary, out):
    """Device registration and the later live-only check are separate."""
    out.mkdir()
    config = out / "interfaces.yaml"
    config.write_text(Path("engine/suricata.yaml").read_text() + """
unix-command: {enabled: no}
pcap:
  - interface: lo
af-packet:
  - interface: lo
    threads: 1
    disable-promisc: yes
""")
    cases = [
        (["--pcap=lo", "--set", "pcap.single-pcap-dev=lo"], True),
        (["--pcap=lo", "--set", "pcap.single-pcap-dev=none0"], False),
        (["--pcap", "--set", "pcap.single-pcap-dev=none0"], False),
        (["--af-packet=lo", "--set", "af-packet.live-interface=none0"], True),
        (["--af-packet", "--set", "af-packet.live-interface=none0"], False),
        (["--pcap", "--pcap=lo"], True),
        (["--pcap=lo", "--pcap"], False),
        (["--af-packet=lo", "--af-packet"], True),
    ]
    count = 0
    for mode in ("single", "workers", "autofp"):
        for flags, expected in cases + [(["--af-packet", "--af-packet=lo"], mode != "single")]:
            folder = out / str(count)
            folder.mkdir()
            log = folder / "log"
            args = [binary, "-c", config, "-l", folder, "--runmode", mode, "--disable-detection",
                    "--set", "threading.detect-thread-ratio=0.2", *flags]
            with log.open("w") as messages:
                proc = subprocess.Popen(args, stdout=messages, stderr=messages)
                try:
                    if expected:
                        wait_for(proc, log, "Engine started")
                        proc.terminate()
                    assert proc.wait(timeout=10) == (0 if expected else 1), (mode, flags, log)
                    text = log.read_text().lower()
                    assert ("engine started" in text) == expected, (mode, flags, log)
                    if not expected and "--set" in flags:
                        assert "unable to find live device" in text, (mode, flags, log)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
            count += 1
    print(binary, "verified", count, "capture selections", flush=True)


def delayed_tenants(binary, out):
    """Activation also needs tenant loaders when the command socket is off."""
    from check_tenants import prepare

    out.mkdir()
    config = prepare(out, "vlan")
    settings = config.read_text().replace("  loaders: 1", "  loaders: 2\n  default: yes")
    config.write_text(settings + """        - stats
stats: {enabled: yes}
detect: {delayed-detect: yes}
security: {limit-noproc: yes}
unix-command: {enabled: no}
""")
    log = out / "log"
    eve = out / "eve.json"
    args = [binary, "-c", config, "-l", out, "--pcap=lo", "--runmode", "single",
            "--init-errors-fatal", "-k", "none", "udp", "dst", "port", "42551"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, log.open("w") as stderr:
        sock.bind(("127.0.0.1", 42551))
        proc = subprocess.Popen(args, stdout=stderr, stderr=stderr)
        try:
            wait_for(proc, log, "Signature(s) loaded, Detect thread(s) activated.")
            sock.sendto(b"test", sock.getsockname())
            wait_for(proc, eve, '"signature_id":10')
            proc.terminate()
            assert proc.wait(timeout=5) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    events = list(map(json.loads, eve.read_text().splitlines()))
    engines = events[-1]["stats"]["detect"]["engines"]
    assert sorted((item["id"], item["rules_loaded"]) for item in engines) == [(0, 1), (1, 1), (3, 1)], engines
    print(binary, "delayed tenants with limit-noproc and no socket verified", flush=True)


def check(binary, out, reference, flags, runmode, delayed=False, setting=None):
    out.mkdir()
    config = out / "live.yaml"
    control = out / "control"
    address = str(out / "ready")
    config.write_text(Path("engine/suricata.yaml").read_text() +
                      "\nstats:\n  enabled: yes\n  interval: 1\naf-packet:\n  - interface: lo\n    disable-promisc: yes\n")
    with config.open("a") as yaml:
        yaml.write(f"unix-command:\n  enabled: auto\n  filename: {control}\n")
        if delayed:
            yaml.write("detect:\n  delayed-detect: yes\n")
    rules = out / "test.rules"
    eve = out / "eve.json"
    log = out / "log"
    template = "alert udp any any -> any 42551 (dsize:>0; sid:{};)\n"
    rules.write_text(template.format(1))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, log.open("w") as stderr:
        sock.bind(("127.0.0.1", 42551))
        threads = 2 if runmode == "workers" else 1
        selection = ["--set", f"runmode={setting}"] if setting else ["--runmode", runmode]
        args = [binary, "-c", config, *selection, "--set", "threading.detect-thread-ratio=0.2",
                "--set", f"af-packet.0.threads={threads}", "--init-errors-fatal", *flags, "-k", "none", "-S", rules,
                "-l", out, "udp", "dst", "port", "42551"]
        notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        notify.settimeout(10)
        notify.bind(address)
        proc = subprocess.Popen(args, stdout=stderr, stderr=stderr, env=dict(os.environ, NOTIFY_SOCKET=address))
        try:
            assert notify.recv(128) == b"READY=1"
            assert control.is_socket(), control
            messages = out / "suricata.log" if reference else log
            # Both console and file consumers wait for this message.
            wait_for(proc, log, "Engine started")
            wait_for(proc, out / "suricata.log", "Engine started")
            if delayed:
                startup = out / "suricata.log"
                wait_for(proc, startup, "Signature(s) loaded, Detect thread(s) activated.")
                assert "Packets will start being processed before signatures are active." in startup.read_text()
            if runmode == "autofp" and not reference:
                assert "live flow workers" in log.read_text()
            if runmode == "workers" and not reference:
                count = 2 if flags == ["--af-packet=lo"] else 1
                assert f"Started {count} capture flow workers" in log.read_text()
            sock.sendto(b"excluded", ("127.0.0.1", 42552))
            sock.sendto(b"first", sock.getsockname())
            wait_for(proc, eve, '"signature_id":1')
            rules.write_text("invalid rule")
            proc.send_signal(signal.SIGUSR2)
            wait_for(proc, messages, "error parsing signature" if reference else "Rule reload failed")
            sock.sendto(b"retained", sock.getsockname())
            wait_for(proc, eve, '"signature_id":1', 2)
            rules.write_text(template.format(2))
            proc.send_signal(signal.SIGUSR2)
            wait_for(proc, messages, "rule reload complete" if reference else "Reloaded 1 rules",
                     2 if reference and delayed else 1)
            wait_for(proc, eve, '"event_type":"stats"')
            old = eve.rename(out / "old.json")
            text = out / "stats.log"
            previous = text.rename(out / "old.stats")
            proc.send_signal(signal.SIGHUP)
            if reference:
                # The reference reopens lazily on the next record.
                time.sleep(0.5)
            else:
                wait_for(proc, log, "Reopened")
            sock.sendto(b"new", sock.getsockname())
            wait_for(proc, eve, '"signature_id":2')
            proc.terminate()
            assert proc.wait(timeout=5) == 0
            assert not control.exists(), control
        finally:
            notify.close()
            Path(address).unlink()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        events = [json.loads(line) for p in [old, eve] for line in p.read_text().splitlines()]
        assert [e["alert"]["signature_id"] for e in events if "alert" in e] == [1, 1, 2]
        assert all(e.get("in_iface") == "lo" for e in events if "alert" in e)
        assert all("pcap_cnt" not in e for e in events)
        samples = [e["stats"] for e in events if e["event_type"] == "stats"]
        assert len(samples) >= 2
        assert events[-1]["stats"]["decoder"]["pkts"] == 3
        assert samples[-1]["detect"]["engines"][0]["rules_loaded"] == 1
        assert "Date: " in previous.read_text()
        lines = text.read_text().splitlines()
        assert int(next(line for line in reversed(lines) if line.startswith("decoder.pkts ")).split("|")[-1]) == 3
        assert len({e["flow_id"] for e in events if "flow_id" in e}) == 1
        print(binary, flags, runmode, "delayed" if delayed else "immediate", "Live filter, reload rollback, reload, reopen and shutdown passed")
        notices = (out / "suricata.log").read_text().splitlines()
        if setting:
            renamed = [line for line in notices if "'worker' mode have been renamed" in line]
            assert len(renamed) == (2 if setting == "worker" else 0), (binary, setting, renamed)
            print(binary, flags, "configured", setting, "selected", runmode)
        notice, = [line.split("Threads created -> ", 1)[1] for line in notices if "Engine started" in line]
        return notice


if __name__ == "__main__":
    main()
