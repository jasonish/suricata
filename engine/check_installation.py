"""Check relocated defaults, command sockets and Linux readiness notification."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile


def check(binary):
    # Keep the full default command socket path under sockaddr_un.sun_path
    # even when the checkout and staging prefix have long names.
    with tempfile.TemporaryDirectory(prefix="sc.", dir="/tmp") as directory:
        root = Path(directory)
        config = root / "etc/suricata/suricata.yaml"
        config.parent.mkdir(parents=True)
        (root / "bin").mkdir()
        (root / "var/run").mkdir(parents=True)
        logs = root / "var/log/suricata"
        logs.mkdir(parents=True)
        for name in ("suricata", "suricatasc"):
            shutil.copy(binary / name, root / "bin")
        engine = root / "bin/suricata"
        client = root / "bin/suricatasc"
        config.write_text(f"%YAML 1.1\n---\ndefault-log-dir: {logs}\nrule-files: []\n"
                          "unix-command:\n  enabled: auto\n")
        info = subprocess.check_output([engine, "--build-info"], text=True, cwd=root)
        for key, path in [("Installation prefix:", root), ("Configuration directory:", config.parent),
                          ("Log directory:", logs)]:
            line = next(s for s in info.splitlines() if s.strip().startswith(key))
            assert Path(line.split(":", 1)[1].strip()) == path
        (config.parent / "classification.config").write_text("config classification: custom-install,Example,2\n")
        rules = root / "test.rules"
        rules.write_text("alert icmp any any -> any any (classtype:custom-install; sid:1;)\n")
        subprocess.run([engine, "-T", "-S", rules, "--strict-rule-keywords=classtype"],
                       check=True, cwd=root, timeout=15)
        implicit = subprocess.check_output([engine, "--dump-config"], cwd=root)
        explicit = subprocess.check_output([engine, "-c", config, "--dump-config"], cwd=root)
        assert implicit == explicit and os.fsencode(logs) in implicit

        for override in (False, True):
            path = root / "var/run/suricata" / ("custom" if override else "suricata-command.socket")
            args = ["--unix-socket=custom"] if override else ["--unix-socket"]
            address = str(root / "notify")
            if override:
                address = "@" + address
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as listener:
                listener.bind("\0" + address[1:] if override else address)
                listener.settimeout(10)
                env = dict(os.environ, NOTIFY_SOCKET=address)
                proc = subprocess.Popen([engine, *args], env=env, cwd=root)
                try:
                    assert listener.recv(128) == b"READY=1"
                    assert path.is_socket()
                    for command in ["conf-get default-log-dir", "shutdown"]:
                        query = [client, *([path] if override else []), "-c", command]
                        response = json.loads(subprocess.check_output(query, cwd=root, timeout=5))
                        assert response["return"] == "OK", response
                        if command.startswith("conf-get"):
                            assert response["message"] == str(logs), response
                    assert proc.wait(timeout=5) == 0
                    assert not path.exists()
                    listener.setblocking(False)
                    try:
                        raise AssertionError(listener.recv(128))
                    except BlockingIOError:
                        pass
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=5)
        # Losing the installed yaml must not activate the in-tree defaults.
        config.rename(config.with_suffix(".saved"))
        missing = subprocess.run([engine, "--dump-config"], cwd=root, capture_output=True)
        assert missing.returncode == 1 and os.fsencode(config) in missing.stderr
    print("Relocated YAML, default and relative sockets, readiness and shutdown passed")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
