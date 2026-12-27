"""Compare host policy table loading from unmodified YAML on both engines."""
from pathlib import Path
import subprocess
import sys
import tempfile


def scenarios():
    for name in ("first", "last", "bsd", "bsd_right", "none", "linux", "LiNuX", "bamboo", "vista", "windows2k3", "hpux11", "old_solaris",
                 "windows", "macos", "irix", "old-linux", "hpux10", "solaris"):
        yield f"  {name}: [192.0.2.1]"
    for x in ("default", "bad", "192.0.2.44/24", "192.0.2.1, 192.0.2.1",
              "'192.0.2.1,192.0.2.2'", "'192.0.2.1,bad'",
              "'192.0.2.1, 192.0.2.2'", "'2001:db8::1'", "'2001:db8::1/0'", "192.0.2.11/33", "''"):
        yield f"  linux: [{x}]"
    yield "  linux: [192.0.2.1]\n  windows: [192.0.2.1]"
    yield "  bamboo: bad"

    yield "  linux: [192.0.2.0/24]\n  old-linux: [192.0.2.5/32]"
    yield "  linux: ['2001:db8::/32']\n  windows: ['2001:db8::4/128']"


def check(reference, native):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        path = Path(tmp) / "test.yaml"
        base = Path("engine/suricata.yaml").read_text()
        total = 0
        for data in scenarios():
            path.write_text(base + "\nhost-os-policy:\n" + data + "\n")
            runs = [subprocess.run([binary, "-T", "-l", tmp, "-c", path, "--init-errors-fatal"],
                                   capture_output=True, text=True, timeout=30)
                    for binary in (reference, native)]
            a, b = runs
            assert a.returncode in (0, 1) and a.returncode == b.returncode, (
                data, a.returncode, b.returncode, a.stderr[-300:], b.stderr[-300:])
            total += 1
        print(f"Matched {total} host policy configurations")


if __name__ == "__main__":
    check(*sys.argv[1:])
