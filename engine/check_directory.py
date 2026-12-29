"""Exercise directory replay on private copies of a small SV capture."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time


def wait_for(proc, predicate):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if predicate():
            return
        if proc.poll() is not None:
            raise RuntimeError(f"unexpected exit {proc.returncode}")
        time.sleep(0.05)
    raise RuntimeError("directory replay timed out")


def check(binary, root):
    rules = root / "test.rules"
    rules.write_text("alert icmp any any -> any any (itype:8; sid:123;)\n")
    pid = root / "suricata.pid"
    source = Path("../../verify/master/tests/detect-icmp-id-01/input.pcap")
    config = Path("engine/suricata.yaml").resolve()
    args = [binary, "-c", config, "--runmode", "single", "-S", rules,
            "--pidfile", pid, "-k", "none", "--pcap-file-buffer-size", "4KiB"]

    def command(label, *flags, success=True, errors=()):
        folder = root / label
        folder.mkdir()
        with (folder / "stderr").open("w") as log:
            result = subprocess.run([*args, "-l", folder, *flags], stdout=log, stderr=log, timeout=30)
        if result.returncode != (0 if success else 1):
            raise RuntimeError(f"{binary} {label} returned {result.returncode}, see {folder}")
        messages = [line.split(" [")[0] for line in (folder / "stderr").read_text().splitlines()
                    if line.startswith(("Error: pcap:", "Error: conf:"))]
        assert messages == list(errors), (label, messages, errors)
        if not success:
            # The reference leaves its own PID on reader initialization failure.
            if errors and pid.exists():
                assert pid.read_text().strip().isdigit()
                pid.rename(folder / "failed.pid")
            return []
        assert not pid.exists()
        return [json.loads(line) for line in (folder / "eve.json").read_text().splitlines()
                if '"event_type":"alert"' in line]

    inputs = root / "inputs"
    child = inputs / "sub"
    child.mkdir(parents=True)
    for path in [inputs / "one.pcap", child / "two.pcap", inputs / "three.pcap"]:
        shutil.copyfile(source, path)
    # 1699232e2e validates the recursive option but visits only top-level files.
    output = []
    for label, flags, count in [("flat", [], 2), ("tree", ["--pcap-file-recursive"], 2)]:
        alerts = command(label, "-r", inputs, *flags)
        assert len(alerts) == count, (label, len(alerts))
        output.append([(e["pcap_cnt"], e["alert"]["signature_id"]) for e in alerts])
    conflict = "Error: pcap: Error, --pcap-file-continuous and --pcap-file-recursive cannot be used together."
    for index, flags in enumerate([
        ["--pcap-file-continuous", "--pcap-file-recursive"],
        ["--set", "pcap-file.continuous=yes", "--set", "pcap-file.recursive=1"],
        ["--set", "pcap-file.continuous=no", "--pcap-file-continuous", "--pcap-file-recursive"],
        ["--set", "pcap-file.recursive=on", "--pcap-file-continuous"],
    ]):
        command(f"conflicting-{index}", "-r", inputs, *flags, success=False, errors=[conflict])
    for index, flags in enumerate([
        ["--pcap-file-continuous", "--set", "pcap-file.continuous=no", "--pcap-file-recursive"],
        ["--set", "pcap-file.continuous=invalid", "--pcap-file-recursive"],
        ["--set", "pcap-file.recursive=yes"],
    ]):
        assert len(command(f"tree-{index}", "-r", inputs, *flags)) == 2
    keys = ("delay", "poll-interval")
    for index, (value, error) in enumerate([
        ("1", None), ("+10", None), ("01", None), ("0x1", None), ("4294967294", None),
        ("0", "range"), ("-1", "range"), ("4294967295", "range"), ("0x100000000", "range"),
        ("08", "invalid"), ("invalid", "invalid"), ("0.5", "invalid"),
        ("9223372036854775809", "overflow"), ("-9223372036854775809", "overflow"),
    ]):
        flags = [arg for key in keys for arg in ("--set", f"pcap-file.{key}={value}")]
        errors = []
        for key in keys:
            if error == "range":
                errors.append(f"Error: pcap: {key} out of range")
            if error == "invalid":
                errors.append(f"Error: conf: malformed integer value for pcap-file.{key}: '{value}'")
            if error == "overflow":
                errors.append(f"Error: conf: integer value for pcap-file.{key} out of range: '{value}'")
        assert len(command(f"timing-{index}", "-r", inputs, *flags, errors=errors)) == 2
        assert len(command(f"file-{index}", "-r", inputs / "one.pcap", *flags)) == 1
    pid.write_text("0\n")
    command("occupied", "-r", inputs, success=False)
    assert pid.read_text() == "0\n"
    pid.unlink()
    # Only the temporary copies in this private directory may be removed.
    command("keep-alert", "-r", inputs / "one.pcap", "--set", "pcap-file.delete-when-done=non-alerts")
    assert (inputs / "one.pcap").exists()
    command("delete", "-r", inputs, "--pcap-file-delete")
    assert list(inputs.iterdir()) == [child] and (child / "two.pcap").exists()
    continuous = root / "continuous"
    continuous.mkdir()
    with (continuous / "stderr").open("w") as log:
        proc = subprocess.Popen([*args, "-r", inputs, "-l", continuous, "--pcap-file-continuous",
                                 "--pcap-file-delete", "--set", "pcap-file.delay=0x1",
                                 "--set", "pcap-file.poll-interval=01"], stdout=log, stderr=log)
        try:
            wait_for(proc, lambda: pid.exists() and pid.read_text().strip() == str(proc.pid))
            new = inputs / "new.pcap"
            shutil.copyfile(source, new)
            old = time.time() - 10
            os.utime(new, (old, old))
            wait_for(proc, lambda: not new.exists())
            proc.terminate()
            assert proc.wait(timeout=15) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    assert not pid.exists()
    assert sum(json.loads(s)["event_type"] == "alert" for s in
               (continuous / "eve.json").read_text().splitlines()) == 1
    return output


if __name__ == "__main__":
    out = Path(tempfile.mkdtemp(prefix="directory.", dir="target")).resolve()
    print(out, flush=True)
    results = []
    for i, binary in enumerate(sys.argv[1:] or ["target/debug/suricata"]):
        path = out / str(i)
        path.mkdir()
        results.append(check(binary, path))
        print(binary, results[-1], flush=True)
    assert all(result == results[0] for result in results)
