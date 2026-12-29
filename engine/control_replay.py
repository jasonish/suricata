"""A private control socket on an active, single-worker directory replay."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
from threading import Event

from check_directory import wait_for


SEED = Path("../../verify/master/tests/detect-icmp-id-01/input.pcap")


def with_traffic(feed, command, *args, **kwargs):
    """Advance workers that need a packet to acknowledge a rule generation."""
    done = Event()

    def drive():
        while not done.wait(0.25):
            feed()

    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(drive)
        try:
            return command(*args, **kwargs)
        finally:
            done.set()
            future.result()


@contextmanager
def control_path(root):
    path = root / "control"
    # A long checkout path can exceed sockaddr_un.sun_path. The C
    # reference then listens on a truncated name and the test hangs.
    if len(os.fsencode(path)) < 104:
        yield path
        return
    with tempfile.TemporaryDirectory(prefix="sc-") as short:
        path = Path(short) / "control"
        if len(os.fsencode(path)) >= 104:
            raise ValueError("Choose a shorter TMPDIR for the Unix socket")
        yield path


def stop_replay(proc):
    """Reap this test's child without masking the original command error."""
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(20)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


@contextmanager
def active(binary, root, config, signatures, *, seed=SEED, mode="single", extra=()):
    """Run the directory owner with a copy of each input capture."""
    cfg = root / "suricata.yaml"
    cfg.write_text(config)
    rules = root / "test.rules"
    if signatures is not None:
        rules.write_text(signatures)
    folder = root / "input"
    folder.mkdir()
    index = 0

    def enqueue(source):
        nonlocal index
        ready = root / f"input-{index}.pcap"
        shutil.copyfile(source, ready)
        os.utime(ready, (time.time() - 120 + index,) * 2)
        dest = folder / ready.name
        ready.rename(dest)
        index += 1
        return dest

    first = enqueue(seed)
    args = [Path(binary).resolve(), "-c", cfg, "-l", root, "-r", folder, "-k", "none",
            "--runmode", mode, "--init-errors-fatal", "--no-random", "--pcap-file-continuous", "--pcap-file-delete",
            "--set", "pcap-file.delay=1",
            "--set", "pcap-file.poll-interval=1"]
    args.extend(extra)
    if signatures is not None:
        args.extend(["-S", rules])
    if mode == "autofp":
        args.extend(["--set", "threading.set-cpu-affinity=yes",
                     "--set", "threading.cpu-affinity.worker-cpu-set.threads=4"])
    replies = []
    with control_path(root) as path, (root / "log").open("w") as log:
        args.extend(["--set", f"unix-command.filename={path}"])
        proc = subprocess.Popen(args, cwd=root, stdout=log, stderr=log)
        try:
            wait_for(proc, lambda: path.is_socket() and not first.exists())
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(15)
                sock.connect(str(path))
                with sock.makefile("rb") as reader:
                    def send(request, ok=True):
                        sock.sendall(json.dumps(request).encode() + b"\n")
                        try:
                            line = reader.readline()
                        except TimeoutError as error:
                            operation = request.get("command", "handshake")
                            raise TimeoutError(f"{binary} timed out on {operation} in {root}") from error
                        result = json.loads(line)
                        assert result["return"] == ("OK" if ok else "NOK"), (request, result, root)
                        replies.append((request, result.get("message")))
                        return result.get("message")

                    def command(name, ok=True, **fields):
                        return send({"command": name, "arguments": fields}, ok)

                    def feed(source=SEED):
                        target = enqueue(source)
                        wait_for(proc, lambda: not target.exists())

                    send({"version": "0.2"})
                    yield command, feed, replies, proc
                    command("shutdown")
            assert proc.wait(20) == 0
        finally:
            stop_replay(proc)
