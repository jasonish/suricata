"""Run the existing XDP and NFQUEUE comparisons on guest-only loopback and veth."""
import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
import tempfile

from isolated_guest import base, boot, initramfs, install_file, libraries, write


SOCKET_OBJECTS = ("filter.bpf", "vlan_filter.bpf", "lb.bpf")


INIT = r'''#!/usr/bin/bash
set -eu
[[ $$ == 1 && -f /test/reference && -f /test/native ]]
export PATH=/usr/bin
mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
mount -t proc proc /proc
[[ " $(</proc/cmdline) " == *" suricata.test=1 "* ]]
fail() {
    echo "FAILED at $1"
    for log in /target/*/*/log; do
        if [[ -f $log ]]; then echo "$log"; tail -8 "$log"; fi
    done
    echo "GUEST FAILED"
    exec sleep 60
}
trap 'fail $LINENO' ERR
echo "GUEST BEGIN $(uname -r)"
mount -t sysfs sysfs /sys
mount -t bpf bpf /sys/fs/bpf
for module in /test/modules/*; do insmod "$module"; done
ulimit -c 0
ulimit -l 131072
echo "Guest memlock $(ulimit -l) KiB"
export ORIGINAL_NET_NS=$(readlink /proc/self/ns/net)
checks="xdp nfq"
if [[ -f /test/xdp_filter.bpf ]]; then checks="xdp_filter $checks"; fi
if [[ -f /test/filter.bpf ]]; then checks="socket_programs $checks"; fi
for check in $checks; do
    echo "RUN $check"
    unshare --net --fork python3 -ESBu "engine/check_$check.py" /test/reference /test/native
    echo "DONE $check"
done
echo "GUEST PASSED"
exec sleep 60
'''


def modules(root, release, sockets=False):
    # Only resolve dependencies on the host. The guest loads these
    # modules in dependency order after verifying its kernel marker.
    paths = []
    names = ["veth", "nfnetlink_queue", "nft_queue"]
    if sockets:
        names.append("8021q")
    for name in names:
        args = ["modprobe", "--show-depends", "--set-version", release, name]
        output = subprocess.check_output(args, text=True)
        for line in output.splitlines():
            if line.startswith("builtin "):
                continue
            action, path, *_ = line.split()
            if action != "insmod":
                raise ValueError(f"unexpected module dependency: {line}")
            if path not in paths:
                paths.append(path)
                install_file(root, Path(path), Path(f"/test/modules/{len(paths):03}-{Path(path).name}"))
    return paths


def populate(root, reference, native, release, xdp_filter=None, sockets=None):
    tools = [Path(shutil.which(name)).resolve() for name in
             "bash ip nft kmod mount readlink sleep tail uname unshare".split()]
    base(root, tools)
    (root / "target").mkdir()
    (root / "usr/bin/insmod").symlink_to("kmod")
    install_file(root, Path(sys.executable), Path("/usr/bin/python3"))
    install_file(root, reference, Path("/test/reference"))
    install_file(root, native, Path("/test/native"))
    stdlib = Path(sysconfig.get_path("stdlib"))
    for folder in (stdlib, *(stdlib / pkg for pkg in
                               "collections encodings importlib json re urllib pathlib".split())):
        for src in folder.glob("*.py"):
            install_file(root, src, src)
    extensions = []
    for src in (stdlib / "lib-dynload").glob("*.so"):
        if src.name.split(".")[0] in {
                "_bisect", "_blake2", "_bz2", "_hashlib", "_heapq", "_json", "_lzma",
                "_posixsubprocess", "_random", "_sha2", "_socket", "_struct", "binascii",
                "fcntl", "math", "select", "zlib"}:
            install_file(root, src, src)
            extensions.append(src)
    libraries(root, [*tools, reference, native, sys.executable, *extensions])
    for src in Path("/usr/lib/bpf").glob("x*.o"):
        install_file(root, src, src)
    for name in ("suricata.yaml", "check_xdp.py", "check_nfq.py", "check_live.py"):
        install_file(root, Path(__file__).parent / name, Path("/engine") / name)
    if xdp_filter:
        install_file(root, xdp_filter, Path("/test/xdp_filter.bpf"))
    if sockets or xdp_filter:
        install_file(root, Path(__file__).with_name("check_xdp_filter.py"), Path("/engine/check_xdp_filter.py"))
    if sockets:
        for obj in SOCKET_OBJECTS:
            install_file(root, sockets / obj, Path("/test") / obj)
        install_file(root, Path(__file__).with_name("check_socket_programs.py"), Path("/engine/check_socket_programs.py"))
    write(root / "init", INIT, 0o755)
    return modules(root, release, sockets)


def verify(lines, xdp_filter=False, sockets=False):
    stages = ["RUN xdp", "DONE xdp", "RUN nfq", "DONE nfq"]
    if xdp_filter:
        stages[:0] = ["RUN xdp_filter", "DONE xdp_filter"]
    if sockets:
        stages[:0] = ["RUN socket_programs", "DONE socket_programs"]
    if [s for s in lines if s.startswith(("RUN ", "DONE "))] != stages:
        raise ValueError("incomplete guest comparison")
    required = ["Replacement bytes verified on loopback", "Firewall reload and rollback verified"]
    if sockets:
        for mode in ("flow", "fanout"):
            for program in ("control", "filter", "vlan_filter"):
                required.append(f"AF_PACKET {mode}-{program} delivery verified")
    if xdp_filter:
        required.append("AF_PACKET XDP ownership verified")
        for profile in ("lo default", "filter-rx soft", "filter-rx driver", "filter-rx redirect",
                        "filter-rx redirect-default", "filter-rx redirect-one"):
            required.append(f"AF_PACKET XDP {profile} alerts and cleanup verified")
    for test in ("autofp", "workers", "batch", "repeat", "route", "firewall", "dns-firewall"):
        required.append(f"{test} delivery, marks, actions and counters verified")
    for expected in required:
        if lines.count(expected) != 1:
            raise ValueError(f"missing or duplicate result: {expected}")
    for mode, device in (("single", "lo"), ("single-override", "lo"),
                         ("workers", "xdp-rx"), ("workers-override", "xdp-rx")):
        for side in ("reference", "native"):
            expected = f"/test/{side} {mode} captured and inspected UDP on {device}"
            if lines.count(expected) != 1:
                raise ValueError(f"missing or duplicate result: {expected}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("native", type=Path)
    parser.add_argument("--kernel", required=True, type=Path, help="/usr/lib/modules/RELEASE/vmlinuz")
    parser.add_argument("--xdp-filter", type=Path, help="trusted Suricata ebpf/xdp_filter.bpf for guest AF_PACKET")
    parser.add_argument("--socket-programs", type=Path, help="trusted reference ebpf directory with socket filters and fanout")
    args = parser.parse_args()
    work = Path(tempfile.mkdtemp(prefix="capture-guest-")).resolve()
    print(work, flush=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        root = Path(temp) / "root"
        paths = populate(root, args.reference, args.native, args.kernel.parent.name, args.xdp_filter, args.socket_programs)
        inputs = [args.reference, args.native, args.kernel, *map(Path, paths), *sorted((root / "engine").iterdir())]
        if args.xdp_filter:
            inputs.append(args.xdp_filter)
        if args.socket_programs:
            inputs.extend(args.socket_programs / obj for obj in SOCKET_OBJECTS)
        write(work / "inputs.sha256", "".join(f"{sha256(p.read_bytes()).hexdigest()}  {p}\n" for p in inputs))
        image = Path(temp) / "boot.cpio"
        initramfs(root, image)
        lines = boot(args.kernel, image, work / "serial.log")
    verify(lines, args.xdp_filter, args.socket_programs)
    if args.socket_programs:
        print("AF_PACKET socket filter, VLAN selection and fanout delivery verified")
    if args.xdp_filter:
        print("AF_PACKET XDP filter alerts, cleanup and ownership verified")
    print("Both builds delivered AF_XDP alerts on loopback and veth and NFQUEUE replacements on loopback")


if __name__ == "__main__":
    main()
