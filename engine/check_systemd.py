"""Test the installed service and a rollback in an isolated Linux guest.

The guest has a private ramdisk, no drives, no shared filesystem and no
network device. The host never starts or reloads a system service.
"""
import argparse
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import struct
import subprocess
import tempfile
import time

from check_workers import fixture
from package import stage


GUEST = r'''#!/bin/bash
set -euo pipefail
# This script only belongs in the private initramfs built by check_systemd.py.
[[ -f /test/reference && -e /test/rollback ]]
[[ " $(</proc/cmdline) " == *" suricata.test=1 "* ]]
exec >/dev/console 2>&1
export PATH=/usr/bin
unit=suricata.service
socket=/run/suricata/control
pidfile=/var/run/suricata.pid
rules=/etc/suricata/replay.rules
logdir=/var/log/suricata
fail() {
    echo "FAILED at $1"
    systemctl --no-pager show "$unit" -p ActiveState -p Result -p ExecMainStatus || :
    [[ ! -e $logdir/suricata.log ]] || tail -30 "$logdir/suricata.log"
    [[ ! -e /test/service.log ]] || tail -30 /test/service.log
    echo 'GUEST FAILED'
    exit 1
}
trap 'fail $LINENO' ERR
wait_for() {
    local i
    for ((i=0;i<120;i++)); do
        if "$@"; then return 0; fi
        if ((i % 10 == 0)) && systemctl is-failed --quiet "$unit"; then return 1; fi
        sleep .25
    done
    return 1
}
consumed() {
    [[ ! -e /input/$1.pcap && -S $socket ]] && systemctl is-active --quiet "$unit"
}
reply() {
    timeout 15 suricatasc "$socket" -c "$1"
}
reloaded() {
    current=$(reply ruleset-reload-time) && [[ $start != "$current" ]]
}
echo
echo "GUEST BEGIN $(uname -r)"
systemctl --version | head -1
for engine in reference native rollback; do
    echo "RUN $engine"
    cp "/test/$engine" /usr/bin/suricata
    cp "/test/$engine.sc" /usr/bin/suricatasc
    sha256sum -c /test/inputs
    cp /test/one.rules "$rules"
    cp /test/one.pcap /input/one.pcap
    systemctl start "$unit"
    wait_for consumed one
    pid=$(systemctl show "$unit" -p MainPID --value)
    [[ $pid -gt 1 && $pid == "$(<"$pidfile")" ]]
    echo "ACTIVE $pid"
    stats=$(reply ruleset-stats)
    echo "REPLY $stats"
    start=$(reply ruleset-reload-time)
    echo "CLOCK $start"
    sleep 1
    cp /test/two.rules "$rules"
    echo "RELOAD requested"
    systemctl reload "$unit"
    # A replay worker needs a packet to acknowledge the new rule generation.
    cp /test/progress.pcap /test/pending
    mv /test/pending /input/progress.pcap
    wait_for consumed progress
    wait_for reloaded
    echo "CLOCK $current"
    [[ $pid == "$(systemctl show "$unit" -p MainPID --value)" ]]
    echo "RELOADED $pid"
    stats=$(reply ruleset-stats)
    echo "REPLY $stats"
    cp /test/two.pcap /test/pending
    mv /test/pending /input/two.pcap
    wait_for consumed two
    systemctl stop "$unit"
    [[ ! -e $socket && ! -e $pidfile ]]
    [[ "$(systemctl show "$unit" -p ActiveState --value)" == inactive ]]
    [[ "$(systemctl show "$unit" -p Result --value)" == success ]]
    [[ "$(systemctl show "$unit" -p ExecMainStatus --value)" == 0 ]]
    echo "STOPPED $pid"
    while IFS= read -r line; do
        case "$line" in
            *'"event_type":"stats"'*) ;;
            *) echo "EVE $line" ;;
        esac
    done < "$logdir/eve.json"
    while IFS= read -r line; do echo "FAST $line"; done < "$logdir/fast.log"
    grep -E '^(decoder\.pkts|decoder\.bytes|detect\.alert)[[:space:]]' "$logdir/stats.log" | tail -3
    mv "$logdir" "/test/$engine.logs"
    mkdir -p "$logdir/certs" "$logdir/files"
done
echo 'GUEST PASSED'
'''


def write(path, text, mode=0o644):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(text)
    path.chmod(mode)


def install_file(root, src, path):
    dest = root / path.relative_to("/")
    dest.parent.mkdir(exist_ok=True, parents=True)
    shutil.copyfile(src, dest)
    dest.chmod(0o755 if os.access(src, os.X_OK) else 0o644)


def dependencies(binary):
    lines = subprocess.check_output(["ldd", binary], text=True, env={"PATH": os.defpath, "LC_ALL": "C"})
    for line in lines.splitlines():
        if "not found" in line:
            raise ValueError(f"{binary}: {line}")
        resolved = line.split("=>")[-1].strip().split()[0]
        if resolved.startswith("/"):
            yield Path(resolved)


def populate(root, reference, build, reference_client, jump):
    system = Path("/usr/lib/systemd/systemd")
    tools = [Path(shutil.which(cmd)).resolve() for cmd in
             "bash cp grep head kill mkdir mount mv rm sha256sum sleep systemctl tail timeout uname".split()]
    tools.append(system.with_name("systemd-executor"))
    for name in ("libkmod.so.2", "libseccomp.so.2", "libaudit.so.1"):
        plugin = Path("/usr/lib") / name
        if plugin.exists():
            tools.append(plugin)
    for link, target in [("bin", "usr/bin"), ("sbin", "usr/bin"), ("lib", "usr/lib"),
                         ("lib64", "usr/lib"), ("usr/sbin", "bin"), ("usr/lib64", "lib")]:
        (root / link).symlink_to(target)
    for binary in tools + [system]:
        install_file(root, binary, binary)
    for path in ("dev", "proc", "sys", "run", "tmp", "input", "test", "root"):
        (root / path).mkdir(exist_ok=True)
    (root / "tmp").chmod(0o1777)
    magic = next(path for path in (Path("/usr/share/file/misc/magic.mgc"), Path("/usr/share/misc/magic.mgc"),
                                   Path("/usr/share/file/magic.mgc")) if path.is_file())
    install_file(root, magic, magic)
    write(root / "etc/os-release", 'NAME="Service test"\nID=suricata-test\n')
    write(root / "etc/passwd", "root:x:0:0:root:/root:/usr/bin/bash\n")
    write(root / "etc/group", "root:x:0:\n")
    write(root / "etc/nsswitch.conf", "passwd: files\ngroup: files\nhosts: files\n")
    write(root / "etc/machine-id", "0efe966cff0d456fa6f3c1e8c62863a8\n")
    write(root / "etc/hosts", "127.0.0.1 localhost\n::1 localhost\n")
    write(root / "init", """#!/usr/bin/bash
export PATH=/usr/bin
mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
mount -t proc proc /proc
mount -t sysfs sysfs /sys
exec /usr/lib/systemd/systemd --system
""", 0o755)
    write(root / "test/driver", GUEST, 0o755)
    etc = root / "etc/systemd"
    write(etc / "system.conf", """[Manager]
DefaultStandardOutput=null
DefaultStandardError=inherit
""")
    units = etc / "system"
    for target in ("basic", "sysinit", "network-online", "sockets"):
        write(units / (target + ".target"), "[Unit]\nDefaultDependencies=no\nDescription=Guest " + target + "\n")
    write(units / "probe.service", """[Unit]
Description=Check Suricata service
DefaultDependencies=no
[Service]
Type=oneshot
ExecStart=/test/driver
TimeoutStartSec=300
StandardOutput=tty
StandardError=inherit
TTYPath=/dev/console
""")
    options = ("-r /input -l /var/log/suricata -k none -S /etc/suricata/replay.rules --runmode single "
               "--pcap-file-continuous --pcap-file-delete --no-random "
               "--set pcap-file.delay=1 --set pcap-file.poll-interval=1 "
               "--set threshold-file=/etc/suricata/threshold.config "
               "--set unix-command.enabled=yes --set unix-command.filename=/run/suricata/control")
    dropin = units / "suricata.service.d/override.conf"
    write(dropin, f'[Service]\nEnvironment="OPTIONS={options}"\nStandardOutput=append:/test/service.log\nStandardError=inherit\n')
    test = root / "test"
    (root / "usr/bin/suricata").rename(test / "native")
    (root / "usr/bin/suricatasc").rename(test / "native.sc")
    install_file(root, reference, Path("/test/reference"))
    install_file(root, reference_client, Path("/test/reference.sc"))
    (test / "rollback.sc").symlink_to("reference.sc")
    (test / "rollback").symlink_to("reference")
    shared = set()
    for binary in [*tools, system, reference, reference_client, build / "suricata", build / "suricatasc"]:
        for path in dependencies(binary):
            # Resolve the library directory, retaining the loader's soname.
            destination = path.parent.resolve() / path.name
            if destination not in shared:
                install_file(root, path, destination)
                shared.add(destination)
    fixture(test / "one.pcap", hosts=1)
    fixture(test / "progress.pcap", hosts=1, udp_padding=1)
    fixture(test / "two.pcap", hosts=1, batches=2)
    one = (test / "one.pcap").read_bytes()
    two = (test / "two.pcap").read_bytes()
    if not two.startswith(one):
        raise ValueError("expected the same first batch")
    (test / "two.pcap").write_bytes(two[:24] + two[len(one):])
    if not jump:
        # Keep a service lifecycle check independent of flow manager
        # scheduling when replay time advances by many minutes.
        for name, offset in (("progress", 108), ("two", 116)):
            path = test / (name + ".pcap")
            data = bytearray(path.read_bytes())
            pos = 24
            for i in range(8):
                struct.pack_into(">I", data, pos, offset + i)
                pos += 16 + struct.unpack_from(">I", data, pos + 8)[0]
            if pos != len(data):
                raise ValueError("expected eight records per capture")
            path.write_bytes(data)
    for name, sid in (("one", 1), ("two", 2)):
        write(test / f"{name}.rules", f'alert udp any any -> any any (msg:"burst"; dsize:1; sid:{sid};)\n')
    inputs = [root / "usr/lib/systemd/system/suricata.service", dropin, root / "etc/suricata/suricata.yaml",
              *sorted(test.glob("*.pcap")), *sorted(test.glob("*.rules"))]
    write(test / "inputs", "".join(
        f"{sha256(p.read_bytes()).hexdigest()}  /{p.relative_to(root)}\n" for p in inputs))


def initramfs(root, image):
    entries = sorted(p.relative_to(root) for p in root.rglob("*"))
    with image.open("xb") as dest:
        subprocess.run(["cpio", "--null", "--quiet", "--create", "--format=newc", "--owner=0:0"],
                       input=b"".join(os.fsencode(path) + b"\0" for path in entries), stdout=dest,
                       cwd=root, check=True)


def boot(kernel, image, log):
    cmd = ["qemu-system-x86_64", "-nodefaults", "-no-user-config", "-display", "none", "-monitor", "none",
           "-no-reboot", "-nic", "none", "-serial", "stdio", "-accel", "tcg", "-smp", "2", "-cpu", "max",
           "-m", "2048M", "-kernel", kernel, "-initrd", image,
           "-append", "console=ttyS0 loglevel=4 panic=1 systemd.log_target=console systemd.log_color=no systemd.log_level=warning systemd.show_status=no systemd.unit=probe.service suricata.test=1"]
    deadline = time.monotonic() + 300
    with log.open("xb") as serial, selectors.DefaultSelector() as selector, subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        selector.register(child.stdout, selectors.EVENT_READ)
        tail = b""
        try:
            while selector.select(max(0, deadline - time.monotonic())):
                data = os.read(child.stdout.fileno(), 65536)
                if not data:
                    break
                serial.write(data)
                serial.flush()
                tail = tail[-64:] + data
                if b"Freezing execution" in tail or re.search(rb"GUEST (?:PASSED|FAILED)\r?\n", tail):
                    break
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
    lines = log.read_text(errors="replace").splitlines()
    for line in lines:
        if line.startswith(("RUN ", "GUEST ", "ACTIVE ", "RELOADED ", "STOPPED ", "FAILED ")):
            print(line, flush=True)
    if "GUEST PASSED" not in lines:
        raise RuntimeError(f"systemd guest did not finish successfully, see {log}")
    return lines


STAGES = ("reference", "native", "rollback")
REPLY = {"message": [{"id": 0, "rules_loaded": 1, "rules_failed": 0, "rules_skipped": 0}], "return": "OK"}
COUNTERS = {"decoder.pkts": 24, "decoder.bytes": 704, "detect.alert": 16}


def records(lines):
    # Only the interleaving of distinct flows can change. Packet numbers,
    # flow IDs (--no-random), timestamps and order on each flow must match.
    flows = {}
    for line in lines:
        if line.startswith("EVE "):
            event = json.loads(line[4:])
            flows.setdefault(event["flow_id"], []).append(event)
    if len(flows) != 2:
        raise ValueError(f"expected two flows, got {len(flows)}")
    signatures = {}
    for flow_id, events in flows.items():
        if [e["event_type"] for e in events] != ["alert"] * 8 + ["flow"]:
            raise ValueError(f"incorrect event order or count for flow {flow_id}")
        for event in events[:-1]:
            packet = event["pcap_cnt"]
            if packet in signatures:
                raise ValueError(f"duplicate alert for packet {packet}")
            signatures[packet] = event["alert"]["signature_id"]
    expected = {i: 1 for i in range(1, 9)} | {i: 2 for i in range(17, 25)}
    if signatures != expected:
        raise ValueError(f"incorrect ruleset transition: {signatures}")
    return flows


def check(lines):
    if not lines or lines[-1] != "GUEST PASSED" or "GUEST FAILED" in lines:
        raise ValueError("incomplete guest run")
    starts = [i for i, line in enumerate(lines) if line.startswith("RUN ")]
    if [lines[i] for i in starts] != [f"RUN {stage}" for stage in STAGES]:
        raise ValueError("expected reference, native and rollback stages")
    results = {}
    for stage, start, stop in zip(STAGES, starts, [*starts[1:], len(lines)]):
        part = lines[start:stop]
        steps = [line for line in part if line.startswith(("ACTIVE ", "RELOAD", "STOPPED ", "REPLY ", "CLOCK "))]
        if not steps or not re.fullmatch(r"ACTIVE [1-9]\d*", steps[0]):
            raise ValueError(f"{stage}: missing systemd MainPID")
        pid = int(steps[0].split()[1])
        expected = [f"ACTIVE {pid}", "REPLY", "CLOCK", "RELOAD requested", "CLOCK",
                    f"RELOADED {pid}", "REPLY", f"STOPPED {pid}"]
        if pid < 2 or [s.split()[0] if s.startswith(("REPLY ", "CLOCK ")) else s for s in steps] != expected:
            raise ValueError(f"{stage}: invalid service lifecycle: {steps}")
        if any(json.loads(steps[i][6:]) != REPLY for i in (1, 6)):
            raise ValueError(f"{stage}: unexpected ruleset stats")
        times = []
        for i in (2, 4):
            reply = json.loads(steps[i][6:])
            stamp = reply["message"][0]["last_reload"]
            if reply != {"return": "OK", "message": [{"id": 0, "last_reload": stamp}]}:
                raise ValueError(f"{stage}: invalid reload time response")
            times.append(datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%f%z"))
        if times[0] >= times[1]:
            raise ValueError(f"{stage}: ruleset time did not advance")
        counters = {}
        for line in part:
            if line.startswith(tuple(COUNTERS)):
                key, scope, value = (s.strip() for s in line.split("|"))
                if scope != "Total" or key in counters:
                    raise ValueError(f"{stage}: unexpected counter line {line}")
                counters[key] = int(value)
        if counters != COUNTERS:
            raise ValueError(f"{stage}: incorrect counters {counters}")
        fast = [s[5:] for s in part if s.startswith("FAST ")]
        if len(fast) != COUNTERS["detect.alert"]:
            raise ValueError(f"{stage}: expected 16 fast.log alerts, got {len(fast)}")
        results[stage] = {"pid": pid, "clocks": [t.isoformat() for t in times], "counters": counters,
                          "fast": fast, "flows": records(part)}
    return results


def compare(results):
    for key in ("fast", "flows"):
        for stage in ("rollback", "native"):
            if results[stage][key] != results["reference"][key]:
                raise ValueError(f"{stage}: {key} differ from reference, see results.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument("--reference-client", type=Path)
    parser.add_argument("--clock-jump", action="store_true")
    args = parser.parse_args()
    work = Path(tempfile.mkdtemp(prefix="systemd-guest-")).resolve()
    print(work, flush=True)
    reference = args.reference.resolve()
    client = args.reference_client or reference.parent.parent / "rust/target/release/suricatasc"
    build = args.build.resolve()
    with tempfile.TemporaryDirectory(dir=work) as temp:
        root = Path(temp) / "root"
        stage(build, root, Path("/usr"))
        populate(root, reference, build, client.resolve(), args.clock_jump)
        inputs = (root / "test/inputs").read_text()
        for path in (reference, client, build / "suricata", build / "suricatasc", args.kernel):
            inputs += f"{sha256(path.read_bytes()).hexdigest()}  {path.resolve()}\n"
        write(work / "inputs.sha256", inputs)
        image = Path(temp) / "boot.cpio"
        initramfs(root, image)
        lines = boot(args.kernel, image, work / "serial.log")
    results = check(lines)
    write(work / "results.json", json.dumps(results, indent=2) + "\n")
    compare(results)
    print("Matched systemd start, reload and stop on C, Rust and rollback")
    print("Each stage matched 24 packets, 704 bytes, 16 alerts, 2 flows and 4 control replies")


if __name__ == "__main__":
    main()
