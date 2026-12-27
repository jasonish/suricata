"""Linux daemon lifecycle check with private Unix sockets and adopted children."""
import ctypes
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


def wait_for(condition):
    for _ in range(300):
        if condition():
            return
        time.sleep(0.05)
    raise TimeoutError("daemon did not reach the expected state")


def children():
    pid = os.getpid()
    return [int(p) for p in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]


def check(engine, client, root, override):
    root.mkdir()
    socket = root / "control"
    configured = root / "configured.pid"
    pidfile = root / "override.pid" if override else configured
    config = root / "service.yaml"
    config.write_text(f"""%YAML 1.1
---
default-log-dir: {root}
daemon-directory: {root}
pid-file: {configured}
rule-files: []
outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      types:
        - alert
        - stats
""")
    args = [engine, "-D", "-c", config, "-l", root, "-k", "none"]
    if override:
        args.extend(["--pidfile", pidfile])
    fixture = Path("../../verify/master/tests/detect-icmp-id-01").resolve()
    invalid = subprocess.run([*args, "-r", fixture / "input.pcap"], capture_output=True, timeout=15)
    assert invalid.returncode == 1 and b"pcap offline mode cannot run as daemon" in invalid.stderr
    assert not pidfile.exists()

    def command(text):
        response = json.loads(subprocess.check_output([client, socket, "-c", text], timeout=10))
        assert response["return"] == "OK", response
        return response["message"]

    try:
        subprocess.run([*args, f"--unix-socket={socket}", "-S", fixture / "test.rules"],
                       check=True, timeout=20)
        wait_for(lambda: pidfile.exists() and socket.is_socket())
        pid = int(pidfile.read_text())
        assert pid in children() and os.getsid(pid) == pid
        assert Path(f"/proc/{pid}/cwd").resolve() == root
        if override:
            assert not configured.exists()
        assert command("capture-mode") == "UNIX_SOCKET"
        command(f"pcap-file {fixture / 'input.pcap'} {root}")
        wait_for(lambda: (root / "eve.json").exists() and '"stats"' in (root / "eve.json").read_text())
        events = list(map(json.loads, (root / "eve.json").read_text().splitlines()))
        assert sum(e["event_type"] == "alert" for e in events) == 1
        if override:
            os.kill(pid, signal.SIGTERM)
        else:
            command("shutdown")
        wait_for(lambda: os.waitpid(pid, os.WNOHANG)[0] == pid)
        assert not pidfile.exists()
    finally:
        for pid in children():
            if not os.waitpid(pid, os.WNOHANG)[0]:
                os.kill(pid, signal.SIGTERM)
                wait_for(lambda: os.waitpid(pid, os.WNOHANG)[0] == pid)


def main():
    # PR_SET_CHILD_SUBREAPER keeps both daemon grandchildren under this check.
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):
        raise RuntimeError("could not adopt daemon children")
    out = Path(tempfile.mkdtemp(dir="target", prefix="daemon.")).resolve()
    print(out, flush=True)
    client = Path(sys.argv[1]).resolve()
    for i, binary in enumerate(sys.argv[2:]):
        for override in [False, True]:
            check(Path(binary).resolve(), client, out / f"{i}-{int(override)}", override)
            print(binary, "PID override" if override else "YAML PID", "passed", flush=True)


if __name__ == "__main__":
    main()
