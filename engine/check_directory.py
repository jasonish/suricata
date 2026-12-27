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

    def command(label, *flags, success=True):
        folder = root / label
        folder.mkdir()
        with (folder / "stderr").open("w") as log:
            result = subprocess.run([*args, "-l", folder, *flags], stdout=log, stderr=log, timeout=30)
        if result.returncode != (0 if success else 1):
            raise RuntimeError(f"{binary} {label} returned {result.returncode}, see {folder}")
        if not success:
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
    command("conflicting", "-r", inputs, "--pcap-file-continuous", "--pcap-file-recursive", success=False)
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
                                 "--pcap-file-delete", "--set", "pcap-file.delay=1",
                                 "--set", "pcap-file.poll-interval=1"], stdout=log, stderr=log)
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
