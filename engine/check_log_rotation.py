"""Compare configured regular file names, permissions, append and rotation."""
from pathlib import Path
import json
import os
import stat
import subprocess
import sys
import tempfile
import time

from check_directory import wait_for
from check_flow_report import SETTINGS
from check_workers import fixture


def prepare(root):
    fixture(root / "full")
    chunk = (root / "full").read_bytes()[:24 + 45 * 12]
    (root / "replay.pcap").write_bytes(chunk)
    (root / "test.rules").write_text("alert udp any any -> any any (msg:\"log file\"; dsize:1; sid:7;)\n")
    return chunk


def command(binary, root, kind, settings, capture="replay.pcap"):
    config = root / "test.yaml"
    body = "".join(f"      {k}: '{v}'\n" for k, v in settings.items())
    if kind == "eve-log":
        body += "      types: [alert]\n"
    config.write_text(f"%YAML 1.1\n---\noutputs:\n  - {kind}:\n      enabled: yes\n" + body)
    return [binary, "-c", config, "-l", root, "-r", root / capture, "-S", root / "test.rules",
            "--runmode", "single", "-k", "none"]


def read(path, kind="eve-log"):
    lines = path.read_text().splitlines()
    before = bool(lines and lines[0] == "before")
    if before:
        lines.pop(0)
    if kind == "alert-debug":
        sids = [int(line.split()[-1]) for line in lines if line.startswith("ALERT SID [")]
    elif path.suffix == ".json":
        sids = [json.loads(line)["alert"]["signature_id"] for line in lines]
    else:
        sids = [7 if "[1:7:" in line else None for line in lines]
    return before, stat.S_IMODE(path.stat().st_mode), sids


def replay(binary, kind, settings):
    with tempfile.TemporaryDirectory(dir="target") as folder:
        root = Path(folder).resolve()
        prepare(root)
        ext = "json" if kind == "eve-log" else "log"
        name = f"nested/events-%%-%Y-%m-%d.{ext}"
        date = time.strftime("%Y-%m-%d", time.gmtime())
        path = root / f"nested/events-%-{date}.{ext}"
        path.parent.mkdir()
        path.write_text("before\n")
        args = command(binary, root, kind, dict(settings, filename=name))
        proc = subprocess.run(args, capture_output=True, timeout=20, env=dict(os.environ, TZ="UTC"))
        if proc.returncode:
            return proc.returncode, None
        files = sorted(path.parent.glob("*"))
        assert files == [path], (binary, files)
        return proc.returncode, read(path, kind)


def file_creation_mask(binaries):
    # Supply the inherited mask only in each child. Start with a new
    # file so an existing inode cannot hide a creation mode difference.
    masks = [
        (None, None, 0o640), ("077", None, 0o600), ("0077", None, 0o600),
        ("+77", None, 0o600), ("08", None, 0o640), ("bad", None, 0o640),
        ("077", "0640", 0o640),
    ]
    for kind in ("eve-log", "fast", "alert-debug"):
        for mask, override, wanted in masks:
            for binary in binaries:
                with tempfile.TemporaryDirectory(dir="target") as folder:
                    root = Path(folder).resolve()
                    prepare(root)
                    name = "events.json" if kind == "eve-log" else "events.log"
                    config = {"filename": name}
                    if override:
                        config["filemode"] = override
                    args = command(binary, root, kind, config)
                    if mask:
                        args.extend(["--set", f"umask={mask}"])
                    proc = subprocess.run(args, capture_output=True, timeout=20, umask=0o027, check=True)
                    assert read(root / name, kind) == (False, wanted, [7] * 12), (binary, kind, mask, override)
                    assert (b"Extra characters following numeric value" in proc.stdout + proc.stderr) == (mask == "08")
    print(f"Matched {len(masks)*3} log creation masks and explicit modes")


def timed(binary, buffered=False, threaded=False):
    # The two batches use the same capture timestamps. The wall clock
    # moves between them. With the reader blocked on a FIFO, require the
    # idle maintenance thread to rotate or flush before sending more.
    with tempfile.TemporaryDirectory(dir="target") as folder:
        root = Path(folder).resolve()
        prepare(root)
        path = root / "queue"
        os.mkfifo(path)
        options = {"filename": "eve-%s.json", "threaded": "yes" if threaded else "no"}
        if buffered:
            options["buffer-size"] = "1mb"
        else:
            options["rotate-interval"] = "1s"
        args = command(binary, root, "eve-log", options, path.name)
        if buffered:
            args.extend(["--set", "heartbeat.output-flush-interval=1"])
        with path.open("r+b", buffering=0) as writer:
            proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                batch = (root / "full").read_bytes()[:24 + 45 * 180]
                writer.write(batch)
                wait_for(proc, lambda: any(p.stat().st_size for p in root.glob("eve-*.json")))
                if not buffered:
                    wait_for(proc, lambda: len(list(root.glob("eve-*.json"))) > 1)
                writer.write(batch[24:])
                writer.close()
                output, _ = proc.communicate(timeout=20)
                assert proc.returncode == 0, (binary, proc.returncode, output)
                files = sorted(root.glob("eve-*.json"))
                assert len(files) == 1 if buffered else len(files) >= 2, (binary, files)
                rows = [read(p) for p in files]
                assert all(not previous for previous, _, _ in rows)
                return [sid for _, _, sids in rows for sid in sids]
            finally:
                writer.close()
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


def heartbeat(binary, value):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp).resolve()
        prepare(root)
        args = command(binary, root, "eve-log", {"threaded": "yes"})
        config = root / "test.yaml"
        config.write_text(SETTINGS + config.read_text().split("---", 1)[1])
        args.extend(["--set", f"heartbeat.output-flush-interval={value}"])
        proc = subprocess.run(args, text=True, capture_output=True, timeout=30)
        assert proc.returncode == 0, (args, proc.stderr[-300:])
        with (root / "engine.log").open() as stream:
            records = [(e["log_level"], e["engine"]["message"]) for e in map(json.loads, stream)
                       if e["engine"]["module"] == "log-maintenance"]
        assert len(records) >= 2, (binary, value, records)
        return records


def check(*binaries):
    if os.name == "posix":
        file_creation_mask(binaries)
    for value in ["0", "1", "5", "60", "-1", "61", "bad"]:
        a, b = [heartbeat(binary, value) for binary in binaries]
        assert a == b, (value, a, b)
    count = 0
    for kind in ["eve-log", "fast", "alert-debug"]:
        for i, interval in enumerate(["minute", "hour", "day", "2", "1s", "2m", "3h", "4d", "5w"]):
            append = i % 2 == 0
            settings = {"append": "yes" if append else "no", "filemode": "0640",
                        "rotate-interval": interval, "buffer-size": "8kb" if i % 3 else "0"}
            for binary in binaries:
                status, result = replay(binary, kind, settings)
                assert (status, result) == (0, (append, 0o640, [7] * 12)), (binary, kind, settings, status, result)
            count += 1
        for settings in [{"rotate-interval": "daily"}, {"rotate-interval": 0}, {"buffer-size": "bad"}]:
            codes = [replay(binary, kind, settings)[0] for binary in binaries]
            assert codes[0] and len(set(codes)) == 1, (kind, settings, codes)
            count += 1
    if hasattr(os, "mkfifo"):
        for binary in binaries:
            for buffered, threaded in [(False, False), (False, True), (True, False)]:
                assert timed(binary, buffered, threaded) == [7] * 360, (binary, buffered, threaded)
    print(f"Matched {count} regular log settings, 7 heartbeat intervals and idle rotation and flushing")


if __name__ == "__main__":
    check(*sys.argv[1:])
