"""Compare effective Linux CPU placements and nice values during offline replay."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from check_workers import fixture


def observe(proc, ref, expected):
    # The Rust coordinator reads the FIFO itself. The reference has a
    # dedicated RX thread. Compare their roles, independent of the TIDs.
    seen = {}
    for _ in range(250):
        if proc.poll() is not None:
            break
        seen = {}
        for task in Path(f"/proc/{proc.pid}/task").iterdir():
            try:
                role = (task / "comm").read_text().strip()
                if not ref and int(task.name) == proc.pid:
                    role = "RX#01"
                if role in expected:
                    tid = int(task.name)
                    seen[role] = (os.sched_getaffinity(tid), os.getpriority(os.PRIO_PROCESS, tid))
            except (FileNotFoundError, ProcessLookupError):
                continue
        if seen == expected:
            return seen
        time.sleep(0.02)
    raise AssertionError((seen, expected, proc.returncode))


def run(binary, root, ref, mode, cpus):
    out = root / f"{mode}-{int(ref)}"
    out.mkdir()
    worker, other, receiver = cpus
    config = out / "suricata.yaml"
    legacy = mode == "legacy"
    exclusive = mode != "balanced"
    spec = f"""%YAML 1.1
---
threading:
  stack-size: 4 MiB
  set-cpu-affinity: yes
  cpu-affinity:
    receive-cpu-set:
      cpu: [{receiver}]
    worker-cpu-set:
      threads: 3
      cpu: [{worker}, {other}]
      mode: {"exclusive" if exclusive else "balanced"}
      prio:
        low: [{worker}]
        default: medium
outputs:
  - eve-log:
      enabled: yes
      types: [stats]
"""
    if legacy:
        # Indent children under each sequence item.
        spec = "\n".join("  " + line if line.startswith("      ") else
                          "    - " + line.strip() if line.endswith("-cpu-set:") else line
                          for line in spec.splitlines()) + "\n"
    config.write_text(spec)
    pipe = out / "fifo"
    os.mkfifo(pipe)
    args = [binary, "-c", config, "-l", out, "-r", pipe, "-S", root / "test.rules",
            "-k", "none", "--runmode", "autofp"]
    base = os.getpriority(os.PRIO_PROCESS, 0)
    expected = {"RX#01": ({receiver}, base)}
    for i, cpu in enumerate([worker, other, worker], 1):
        low = exclusive and cpu == worker
        expected[f"W#{i:02}"] = ({cpu} if exclusive else {worker, other}, min(19, base + 2) if low else base)
    with (out / "log").open("w") as log:
        with pipe.open("r+b", buffering=0) as writer:
            proc = subprocess.Popen(args, stdout=log, stderr=log)
            try:
                # Keep the pipe open until each thread reaches its read loop.
                writer.write((root / "input.pcap").read_bytes()[:24 + 45 * 20])
                seen = observe(proc, ref, expected)
                writer.close()
                assert proc.wait(timeout=15) == 0, out
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
    stats = json.loads((out / "eve.json").read_text())["stats"]
    assert stats["decoder"]["pkts"] == stats["detect"]["alert"] == 20, out
    return seen


def stacks(binaries, root):
    path = root / "stack.yaml"
    for size, statuses in [("1 KiB", [0, 1]), ("0", [0, 0]), ("bad", [1, 1]), ("2 MiB", [0, 0])]:
        path.write_text(f"%YAML 1.1\n---\nthreading:\n  stack-size: {size}\n")
        for binary in binaries:
            args = [binary, "-c", path, "-l", root, "-S", root / "test.rules"]
            results = []
            for flags in (["-T"], ["-r", root / "input.pcap", "-k", "none", "--runmode", "single"]):
                result = subprocess.run([*args, *flags], capture_output=True, timeout=20)
                results.append(result.returncode)
            assert results == statuses, (size, binary, results, statuses)


def main(reference, native):
    if not sys.platform.startswith("linux"):
        print("Linux CPU placement check skipped on", sys.platform)
        return
    root = Path(tempfile.mkdtemp(prefix="affinity.", dir="target")).resolve()
    print(root, flush=True)
    fixture(root / "input.pcap")
    (root / "test.rules").write_text("alert udp any any -> any any (sid:1;)\n")
    allowed = sorted(os.sched_getaffinity(0))
    cpus = (allowed[0], allowed[min(1, len(allowed)-1)], allowed[-1])
    for mode in ("exclusive", "balanced", "legacy"):
        results = [run(binary, root, ref, mode, cpus) for binary, ref in [(reference, True), (native, False)]]
        assert results[0] == results[1], (mode, results)
    stacks([reference, native], root)
    print("Matched CPU masks, priorities, capture counts and 8 stack configuration checks")


if __name__ == "__main__":
    main(*sys.argv[1:3])
