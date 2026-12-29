"""Check process-local core size limits after standalone startup."""
from pathlib import Path
import os
import resource
import subprocess
import sys
import tempfile

from check_directory import wait_for
from check_logging_environment import probe


def limit(binary, config, resource_id=resource.RLIMIT_CORE, expected=None):
    import array
    import fcntl
    import termios
    from check_workers import fixture

    with tempfile.TemporaryDirectory(dir="target") as folder:
        root = Path(folder).resolve()
        path = root / "input"
        os.mkfifo(path)
        yaml = root / "test.yaml"
        yaml.write_text("%YAML 1.1\n---\n" + config)
        fixture(root / "input.pcap")
        with path.open("r+b", buffering=0) as writer:
            proc = subprocess.Popen([binary, "-c", yaml, "-l", root, "-r", path,
                                     "--disable-detection", "--runmode", "single"],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                # Keep the reader active until it has consumed 20 UDP
                # packets. Only processes with prlimit support run this check.
                writer.write((root / "input.pcap").read_bytes()[:24 + 45 * 20])
                remaining = array.array("i", [0])

                def consumed():
                    fcntl.ioctl(writer, termios.FIONREAD, remaining)
                    return remaining[0] == 0

                wait_for(proc, consumed)
                if expected is not None:
                    wait_for(proc, lambda: resource.prlimit(proc.pid, resource_id) == expected)
                sizes = resource.prlimit(proc.pid, resource_id)
                writer.close()
                output, _ = proc.communicate(timeout=15)
                assert proc.returncode == 0, (binary, proc.returncode, output)
                return sizes
            finally:
                writer.close()
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


def check(reference, native, *, bounded=False):
    original = resource.getrlimit(resource.RLIMIT_CORE)
    count = 0
    values = [None, "unlimited", "0", "1000000", "-1000000", "a", "2MB",
              "0x14", "+200", "1.2", "", "18446744073709551616"]
    if bounded:
        values = ["unlimited", "0", "2048", "8192"]
    for value in values:
        config = "" if value is None else f"coredump:\n  max-dump: '{value}'\n"
        results = []
        for binary in (reference, native):
            status, lines, _, _ = probe(binary, config, LEVEL="Info", FORMAT="%d %S %M")
            assert status == 0, (value, binary, lines)
            sizes = limit(binary, config) if hasattr(resource, "prlimit") else None
            results.append((sizes, [s for s in lines if " coredump-config " in s]))
        assert results[0] == results[1], (value, results)
        assert resource.getrlimit(resource.RLIMIT_CORE) == original
        count += 1
    print(f"Matched {count} coredump settings and startup diagnostics")


if __name__ == "__main__":
    reference, native, *limits = sys.argv[1:]
    if limits:
        # Only lower hard limits in this child. The probes inherit the
        # same limits without changing the caller or its test runner.
        resource.setrlimit(resource.RLIMIT_CORE, tuple(map(int, limits)))
        check(reference, native, bounded=True)
    else:
        original = resource.getrlimit(resource.RLIMIT_CORE)
        check(reference, native)
        for soft, hard in [(0, 0), (0, 4096), (4096, 4096)]:
            if original == (soft, hard) or (original[1] != resource.RLIM_INFINITY and hard > original[1]):
                continue
            subprocess.run([sys.executable, "-B", __file__, reference, native, str(soft), str(hard)],
                           check=True, timeout=120)
            assert resource.getrlimit(resource.RLIMIT_CORE) == original
