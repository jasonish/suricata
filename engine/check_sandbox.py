"""Compare standalone Linux process limits and Landlock rule file access."""
from pathlib import Path
import resource
import subprocess
import sys
import tempfile

from check_coredump import limit
from check_dataset_limits import fixture, rule


def check(reference, rust):
    if sys.platform != "linux":
        print("SKIP Linux startup restrictions")
        return
    if hasattr(resource, "prlimit"):
        original = resource.getrlimit(resource.RLIMIT_NPROC)
        for value in ("no", "true", "0", "on"):
            expected = (0, 0) if value in {"true", "on"} else original
            for binary in (reference, rust):
                observed = limit(binary, f"security:\n  limit-noproc: {value}\n", resource.RLIMIT_NPROC, expected)
                assert observed == expected, (value, binary, observed)
                assert resource.getrlimit(resource.RLIMIT_NPROC) == original
        print("Matched child process limits after startup in four configurations", flush=True)
    else:
        print("SKIP prlimit unavailable")

    with tempfile.TemporaryDirectory(dir="target") as folder:
        root = Path(folder).resolve()
        rules = root / "rules"
        rules.mkdir()
        file = rules / "test.rules"
        file.write_text("alert icmp any any -> any any (itype:8; sid:11;)\n")
        logs = root / "logs"
        logs.mkdir()
        data = root / "data"
        data.mkdir()
        for name in ("classification", "reference", "threshold"):
            (data / name).touch()
        yaml = root / "test.yaml"
        for mode in ("off", "read", "default", "exclusive", "write", "missing"):
            paths = f"default-rule-path: {rules}\n" if mode == "default" else ""
            read = rules if mode == "read" else data
            write = rules if mode == "write" else logs
            yaml.write_text(f"""%YAML 1.1
---
{paths}default-data-dir: {data}
classification-file: {data}/classification
reference-config-file: {data}/reference
threshold-file: {data}/threshold
rule-files:
  - {file}
security:
  landlock:
    enabled: {"no" if mode == "off" else "yes"}
    directories:
      read: [{read}]
      write: [{write}]
    network:
      connect:
        tcp: [6379]
      bind:
        tcp: [8080]
""")
            args = ["-c", yaml, "-l", logs, "-T", "-v", "--init-errors-fatal"]
            if mode == "exclusive":
                args.extend(["-S", file])
            for binary in (reference, rust):
                result = subprocess.run([binary, *args], text=True, stderr=subprocess.STDOUT,
                                        stdout=subprocess.PIPE, timeout=15)
                if "Kernel does not support Landlock" in result.stdout:
                    print("SKIP Landlock unavailable on this kernel")
                    return
                denied = mode in {"write", "missing"}
                assert result.returncode == int(denied), (mode, binary, result.returncode, result.stdout[-800:])
                if denied:
                    assert "Permission denied" in result.stdout, (mode, binary, result.stdout[-800:])
                else:
                    assert "1 rules successfully loaded" in result.stdout, (mode, binary, result.stdout[-800:])
        print("Landlock matched disabled, explicit, default, exclusive, write-only and unlisted rule paths")
        # A configured state file can live outside the data directory.
        # Grant it individually. Its parent receives no directory grant.
        other = root / "other"
        other.mkdir()
        state = other / "names.txt"
        file.write_text(rule("set,names"))
        fixture(data / "query.pcap", [b"example.test"])
        with yaml.open("a") as config:
            config.write(f"datasets:\n  names:\n    type: string\n    state: {state}\n")
        for binary in (reference, rust):
            state.write_text("b2xk\n")
            args = ["-c", yaml, "-l", logs, "--data-dir", data, "-r", data / "query.pcap", "-S", file,
                    "-k", "none", "--runmode", "single", "--init-errors-fatal", "--no-random"]
            result = subprocess.run([Path(binary).resolve(), *args], text=True, stderr=subprocess.STDOUT,
                                    stdout=subprocess.PIPE, timeout=15, cwd=root)
            assert result.returncode == 0, (binary, result.stdout[-850:])
            assert sorted(state.read_text().splitlines()) == ["ZXhhbXBsZS50ZXN0", "b2xk"], (binary, state.read_text())
        print("Landlock allowed updates to an individually configured dataset state file")


if __name__ == "__main__":
    check(*sys.argv[1:])
