"""Compare effective Linux CPU placements and nice values during offline replay."""
import json
import os
import re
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
    if mode == "empty":
        spec = spec.replace(f"cpu: [{worker}, {other}]", "cpu: []")
    elif mode == "prefix":
        spec = spec.replace(f"cpu: [{worker}, {other}]", f"cpu: [{worker}, invalid]")
    config.write_text(spec)
    pipe = out / "fifo"
    os.mkfifo(pipe)
    args = [binary, "-c", config, "-l", out, "-r", pipe, "-S", root / "test.rules",
            "-k", "none", "--runmode", "autofp"]
    base = os.getpriority(os.PRIO_PROCESS, 0)
    expected = {"RX#01": ({receiver}, base)}
    if mode in ("empty", "prefix"):
        other = worker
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


def diagnostics(programs, root):
    # Setup reports parsing errors even under -T. Empty masks only
    # warn when a thread of the affected kind actually starts.
    def cases():
        for fields in (
            "threads: 1", "threads: 2", "cpu: [], threads: 1",
            "cpu: [], mode: balanced, threads: 1",
            "cpu: [all], mode: invalid", "cpu: [all], threads: invalid",
            "cpu: [all], threads: 1x", "cpu: [all], threads: 0",
            "cpu: [all], prio: {default: invalid}",
            "cpu: [all], prio: {medium: [word]}",
            "cpu: [all], interface-specific-cpu-set: [{interface: test, cpu: [all], mode: invalid}]",
            "cpu: [all], interface-specific-cpu-set: [{interface: test, cpu: [all], threads: 0}]",
            "cpu: [3-1]", "cpu: [word]", "cpu: [a-3]", "cpu: [0-x]",
            "cpu: [0-9999]", "cpu: [all, word]", "cpu: [0, word]",
        ):
            yield "worker-cpu-set", fields, "0.05", "no"
        for role in ("detect-cpu-set", "receive-cpu-set", "verdict-cpu-set"):
            yield role, "threads: 1", "0.05", "no"
        for ratio in ("bad", "' 1'", "'1 '", "0", "1e999"):
            yield "worker-cpu-set", "cpu: [all], threads: 1", ratio, "no"
        for mode in ("balanced", "exclusive"):
            yield "worker-cpu-set", f"cpu: [all], threads: 1, mode: {mode}", "0.05", "yes"

    def run(binary, out, mode):
        out.mkdir()
        args = [binary, "-c", config, "-l", out, "-S", root / "test.rules"]
        if mode == "test":
            args.append("-T")
        else:
            args += ["--runmode", mode, "-r", root / "input.pcap", "-k", "none"]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=30)
        # Keep channel, severity, module, order and count. C embeds
        # compiler locations in some builds.
        def messages(stream):
            return [re.sub(r" \[[^\]]+:\d+\]$", "", line) for line in stream.splitlines()
                    if line.startswith(("Warning: ", "Error: "))]
        assert proc.returncode == 0, (binary, out, proc.returncode, proc.stderr[-400:])
        counts = None
        if mode != "test":
            stats = json.loads((out / "eve.json").read_text().splitlines()[-1])["stats"]
            counts = stats["decoder"]["pkts"], stats["detect"]["alert"]
            assert counts[0] and counts[1], out
        return messages(proc.stdout), messages(proc.stderr), counts

    config = root / "affinity.yaml"
    pairs = 0
    for role, fields, ratio, autopin in cases():
        config.write_text(f"""%YAML 1.1
---
unix-command: {{enabled: no}}
threading:
  set-cpu-affinity: yes
  autopin: {autopin}
  detect-thread-ratio: {ratio}
  cpu-affinity:
    {role}: {{{fields}}}
outputs:
  - eve-log:
      enabled: yes
      types: [stats]
""")
        for mode in ("test", "single", "autofp"):
            expected, actual = [run(binary, root / f"config-{pairs}-{i}", mode)
                                for i, binary in enumerate(programs)]
            assert expected == actual, (role, fields, ratio, mode, expected, actual)
            pairs += 1
    print(f"Matched {pairs} affinity diagnostic pairs including capture and alert counts")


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
    modes = ["exclusive", "balanced", "legacy", "prefix"]
    # The empty exclusive set falls back to CPU 0. It may be outside
    # this process's allowed cpuset in a container.
    if 0 in allowed:
        modes.append("empty")
    for mode in modes:
        results = [run(binary, root, ref, mode, cpus) for binary, ref in [(reference, True), (native, False)]]
        assert results[0] == results[1], (mode, results)
    stacks([reference, native], root)
    diagnostics([reference, native], root)
    print("Matched CPU masks, priorities, capture counts and 8 stack configuration checks")


if __name__ == "__main__":
    main(*sys.argv[1:3])
