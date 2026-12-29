"""Test the installed service and a rollback in an isolated Linux guest.

The guest has a private ramdisk, no drives, no shared filesystem and no
network device. The host never starts or reloads a system service.
"""
import argparse
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import struct
import tempfile

from check_workers import fixture
from isolated_guest import base, boot, initramfs, install_file, libraries, write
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
    # Record what the flow manager actually scanned, including runs
    # where the two C stages end a flow on different packet clocks.
    grep -E '^flow\.mgr\.' "$logdir/stats.log" | tail -8 || true
    mv "$logdir" "/test/$engine.logs"
    mkdir -p "$logdir/certs" "$logdir/files"
done
echo 'GUEST PASSED'
'''


def populate(root, reference, build, reference_client, jump):
    system = Path("/usr/lib/systemd/systemd")
    tools = [Path(shutil.which(cmd)).resolve() for cmd in
             "bash cp grep head kill mkdir mount mv rm sha256sum sleep systemctl tail timeout uname".split()]
    tools.append(system.with_name("systemd-executor"))
    for name in ("libkmod.so.2", "libseccomp.so.2", "libaudit.so.1"):
        plugin = Path("/usr/lib") / name
        if plugin.exists():
            tools.append(plugin)
    base(root, [*tools, system])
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
    libraries(root, [*tools, system, reference, reference_client, build / "suricata", build / "suricatasc"])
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
        lines = boot(args.kernel, image, work / "serial.log",
                     "systemd.log_target=console systemd.log_color=no systemd.log_level=warning "
                     "systemd.show_status=no systemd.unit=probe.service")
    results = check(lines)
    write(work / "results.json", json.dumps(results, indent=2) + "\n")
    compare(results)
    print("Matched systemd start, reload and stop on C, Rust and rollback")
    print("Each stage matched 24 packets, 704 bytes, 16 alerts, 2 flows and 4 control replies")


if __name__ == "__main__":
    main()
