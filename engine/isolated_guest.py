"""Build a private initramfs and run trusted tests without drives, host mounts or NICs."""
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import time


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


def base(root, tools):
    (root / "usr").mkdir(exist_ok=True, parents=True)
    for link, target in [("bin", "usr/bin"), ("sbin", "usr/bin"), ("lib", "usr/lib"),
                         ("lib64", "usr/lib"), ("usr/sbin", "bin"), ("usr/lib64", "lib")]:
        (root / link).symlink_to(target)
    for binary in tools:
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


def libraries(root, binaries):
    shared = set()
    for binary in binaries:
        for path in dependencies(binary):
            # Resolve the library directory, retaining the loader's soname.
            destination = path.parent.resolve() / path.name
            if destination not in shared:
                install_file(root, path, destination)
                shared.add(destination)


def initramfs(root, image):
    entries = sorted(p.relative_to(root) for p in root.rglob("*"))
    with image.open("xb") as dest:
        subprocess.run(["cpio", "--null", "--quiet", "--create", "--format=newc", "--owner=0:0"],
                       input=b"".join(os.fsencode(path) + b"\0" for path in entries), stdout=dest,
                       cwd=root, check=True)


def boot(kernel, image, log, options=""):
    cmd = ["qemu-system-x86_64", "-nodefaults", "-no-user-config", "-display", "none", "-monitor", "none",
           "-no-reboot", "-nic", "none", "-serial", "stdio", "-accel", "tcg", "-smp", "2", "-cpu", "max",
           "-m", "2048M", "-kernel", kernel, "-initrd", image,
           "-append", "console=ttyS0 loglevel=4 panic=1 suricata.test=1 " + options]
    deadline = time.monotonic() + 300
    with log.open("xb") as serial, selectors.DefaultSelector() as selector, subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        selector.register(child.stdout, selectors.EVENT_READ)
        tail = b""
        try:
            while (remaining := deadline - time.monotonic()) > 0 and selector.select(remaining):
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
        raise RuntimeError(f"test guest did not finish successfully, see {log}")
    return lines
