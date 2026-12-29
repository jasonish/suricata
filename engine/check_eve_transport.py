"""Check legacy EVE destination selection and local syslog in isolation."""
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile

from check_alert_syslog import receive
from check_app_protocol import web
from check_eve_identity import BASE, invoke, logger


def destinations(reference, native, root, capture):
    # The common log opener uses only filetype for Unix socket selection.
    # The legacy key still selects registered EVE destinations.
    cases = []
    for value in ("regular", "file", "nullsink", "unix_dgram", "unix_stream",
                  "redis", "unknown", "FILE", "", "NullSink", "json"):
        for key in ("filetype", "type"):
            valid = value in {"regular", "file", "nullsink", "unix_dgram", "unix_stream"}
            regular = value in ("regular", "file") or key == "type" and value.startswith("unix_")
            cases.append(({key: value}, [], True, valid, regular))
            cases.append(({key: value}, [], False, True, False))
    cases.extend([
        ({"type": "unknown", "filetype": "file"}, [], True, True, True),
        ({"type": "file", "filetype": "unknown"}, [], True, False, False),
        ({"type": "file", "filetype": "nullsink"}, [], True, True, False),
        ({"type": "nullsink", "filetype": "file"}, [], True, True, True),
        ({"type": "unknown"}, ["--set", "outputs.0.eve-log.filetype=regular"], True, True, True),
        ({"type": "file"}, ["--set", "outputs.0.eve-log.type=redis"], True, False, False),
    ])
    errors = files = 0
    for i, (settings, options, enabled, valid, regular) in enumerate(cases):
        body = logger(0, "alert,flow,http", 7, "local", "EVE ", enabled)
        body += "".join(f"      {key}: '{value}'\n" for key, value in settings.items())
        (root / "test.yaml").write_text(BASE + "outputs:\n" + body + logger(1, "flow"))
        left, right = [root / f"output-{i}-{j}" for j in range(2)]
        a, b = [invoke(binary, root, out, None, options)
                for binary, out in ((reference, left), (native, right))]
        assert a == b, (settings, options, enabled, a, b)
        assert a[0] == int(not valid) and ("eve0.json" in a[2]) == regular, (i, a)
        errors += a[0]
        if not valid or not enabled or "unix_" in settings.get("filetype", ""):
            continue
        # Retain the sibling file to prove a null destination does not
        # suppress the rest of the output configuration.
        events = []
        for j, binary in enumerate((reference, native)):
            out = root / f"write-{i}-{j}"
            status, _, names = invoke(binary, root, out, capture, options)
            assert status == 0 and "eve1.json" in names and ("eve0.json" in names) == regular
            rows = []
            for name in names:
                prefix = "EVE " if name == "eve0.json" else ""
                lines = (out / name).read_text().splitlines()
                assert lines and all(line.startswith(prefix + "{") for line in lines)
                rows.append([json.loads(line[len(prefix):]) for line in lines])
            events.append(rows)
        assert events[0] == events[1], i
        files += 1
    print(f"Matched {len(cases)} destination settings ({errors} invalid) and {files} file replays")


def local(binary, root, sandbox, capture, key, options, kind, threaded=False, mode="single"):
    with tempfile.TemporaryDirectory(dir=root) as directory:
        path = Path(directory)
        log = path / "s"
        conf = logger(0, "alert,http,flow", 19, prefix="EVE ")
        conf += f"      {key}: syslog\n" + "".join(f"      {k}: '{v}'\n" for k, v in options.items())
        if threaded:
            conf += "      threaded: yes\n"
        (path / "test.yaml").write_text(BASE + "outputs:\n" + conf)
        args = sandbox + ["--bind", path, path, "--symlink", log, "/dev/log", "--chdir", os.getcwd(),
                          binary, "-c", path / "test.yaml", "-l", path, "-r", capture, "-k", "none",
                          "--runmode", mode, "--no-random", "-S", root / "test.rules"]
        if mode == "autofp":
            args += ["--set", "threading.set-cpu-affinity=yes",
                     "--set", "threading.cpu-affinity.worker-cpu-set.threads=2"]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM if kind == "stream" else socket.SOCK_DGRAM) as sock:
            if kind != "unavailable":
                sock.bind(str(log))
                if kind == "stream":
                    sock.listen()
            result = subprocess.run(args, capture_output=True, timeout=20)
            assert result.returncode == 0, (binary, key, options, kind, result.returncode)
            assert not list(path.glob("eve*.json"))
            messages = receive(sock, kind)
        notices = [re.sub(rb" \[[^]]+\]$", b"", line) for line in (result.stdout + result.stderr).splitlines()
                   if b"output-eve-syslog:" in line]
        assert any(b"Syslog: facility " in line for line in notices)
        rows = []
        for priority, identity, text in messages:
            assert text.startswith(b"EVE {") and text.endswith(b"}")
            rows.append((priority, identity, json.loads(text[4:])))
        assert [row["event_type"] for _, _, row in rows] == (
            [] if kind == "unavailable" else ["alert", "http", "flow"])
        return notices, rows


def check(reference, native):
    if sys.platform != "linux":
        print("SKIP EVE destinations require the Linux reference")
        return
    with tempfile.TemporaryDirectory(prefix="eve-log.") as folder:
        root = Path(folder).resolve()
        capture = root / "web.pcap"
        web(capture)
        (root / "test.rules").write_text('alert http any any -> any any (http.method; content:"GET"; sid:1;)\n')
        destinations(reference, native, root, capture)
        if not shutil.which("bwrap"):
            print("SKIP EVE syslog requires bubblewrap for private /dev/log")
            return
        sandbox = ["bwrap", "--die-with-parent", "--ro-bind", "/", "/", "--dev", "/dev",
                   "--proc", "/proc", "--unshare-net", "--unshare-pid"]
        if subprocess.run(sandbox + ["true"], capture_output=True, timeout=10).returncode:
            print("SKIP EVE syslog requires a private network and mount namespace")
            return
        levels = "Emergency Alert Critical Error Warning Notice Info Debug".split()
        facilities = "auth authpriv cron daemon ftp kern lpr mail news security syslog user uucp".split()
        facilities += [f"local{i}" for i in range(8)]
        profiles = [{}, {"facility": "bad", "level": "bad"}, {"identity": "my sensor"}]
        profiles += [dict(identity="edge", facility=f.upper(), level=levels[i % 8].lower())
                     for i, f in enumerate(facilities)]
        count = records = 0
        for key in ("type", "filetype"):
            for kind in ("datagram", "stream", "unavailable"):
                for options in profiles if kind == "datagram" else profiles[:3]:
                    args = root, sandbox, capture, key, options, kind
                    a, b = [local(binary, *args) for binary in (reference, native)]
                    assert a == b, (key, kind, options)
                    count += 1
                    records += len(a[1])
                # The reference exited with signal 11 with threaded EVE syslog.
                # Keep both sides of these controls on the native binary.
                args = root, sandbox, capture, key, profiles[3], kind
                for mode in ("single", "autofp"):
                    assert local(native, *args, threaded=True, mode=mode) == local(native, *args, mode=mode)
        print(f"Matched {count} EVE syslog profiles and {records} records plus 12 native threaded controls")


if __name__ == "__main__":
    check(*sys.argv[1:])
