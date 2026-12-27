"""Direct tenants, cleanup and interruption on a private replay queue."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from check_directory import wait_for
from check_tenants import prepare, records


def check(binary, root, continuous):
    config = prepare(root, "direct")
    path = root / "queue.sock"
    original = root / "input.pcap"
    source = root / "queue"
    source.mkdir()
    current = source / "one.pcap"
    following = root / "next.pcap"
    for dest in [current, following]:
        shutil.copyfile(original, dest)
        old = time.time() - 120
        os.utime(dest, (old, old))
    first, second = root / "first", root / "second"
    first.mkdir()
    second.mkdir()
    with (root / "log").open("w") as log:
        proc = subprocess.Popen([binary, "-c", config, f"--unix-socket={path}", "-l", root, "-k", "none"],
                                stdout=log, stderr=log)
        try:
            wait_for(proc, path.is_socket)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(10)
                sock.connect(str(path))
                with sock.makefile("rb") as reader:
                    def send(message, success=True):
                        sock.sendall(json.dumps(message).encode() + b"\n")
                        response = json.loads(reader.readline())
                        assert response["return"] == ("OK" if success else "NOK"), (message, response)
                        return response.get("message")

                    def command(name, args=None, success=True):
                        return send({"command": name, **({"arguments": args} if args else {})}, success)

                    send({"version": "0.2"})
                    args = {"filename": str(source), "output-dir": str(first), "tenant": 1,
                            "delete-when-done": True, "delay": 1, "poll-interval": 1}
                    for key, value in [("tenant", "x"), ("delay", False), ("poll-interval", [])]:
                        command("pcap-file", {**args, key: value}, False)
                    assert command("pcap-file-number") == 0
                    if continuous:
                        command("pcap-file-continuous", args)
                        wait_for(proc, lambda: not current.exists())
                        assert command("pcap-current") == str(source)
                    else:
                        command("pcap-file", {**args, "filename": str(current)})
                        wait_for(proc, lambda: not current.exists() and command("pcap-current") == "None")
                    command("pcap-file", {"filename": str(following), "output-dir": str(second), "tenant": 3})
                    if continuous:
                        assert command("pcap-file-list") == {"count": 1, "files": [str(following)]}
                        assert command("pcap-interrupt") == "Interrupted"
                    wait_for(proc, lambda: not command("pcap-file-number") and command("pcap-current") == "None")
                    assert following.is_file()
                    command("shutdown")
            assert proc.wait(timeout=15) == 0
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=15)
    rows = [records(first), records(second)]
    for events, tenant in zip(rows, [1, 3]):
        assert len(events) == 12 and {e[2] for e in events} == {tenant}, events
        assert {e[5] for e in events if e[1] == "alert"} == {10 + tenant}
    return rows


if __name__ == "__main__":
    out = Path(tempfile.mkdtemp(prefix="queue.", dir="target")).resolve()
    print(out, flush=True)
    results = []
    engines = sys.argv[1:] or ["target/debug/suricata"]
    for index, exe in enumerate(engines):
        folder = out / str(index)
        folder.mkdir()
        results.append(check(exe, folder, False))
    assert all(result == results[0] for result in results)
    print("Matched queued tenant replays and per-job deletion settings", flush=True)
    # The C baseline failed during reset after a directory interrupt.
    # Keep this additional regression on the replacement engine.
    folder = out / "continuous"
    folder.mkdir()
    assert check(engines[-1], folder, True) == results[0]
    print("Rust directory interrupt drained the first job and started the next capture")
