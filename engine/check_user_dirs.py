"""Check offline log and data paths with unchanged YAML and CLI overrides."""
from pathlib import Path
import subprocess
import sys
import tempfile

from check_dataset_limits import fixture, rule


def run(binary, cmd):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp).resolve()
        for path in ["yaml", "setting", "log", "data"]:
            (root / path).mkdir()
        cfg = Path("engine/suricata.yaml").read_text()
        cfg += "\ndefault-log-dir: yaml\ndefault-data-dir: yaml\n"
        (root / "config.yaml").write_text(cfg)
        (root / "test.rules").write_text(rule("set,dirs,type string,save list.csv"))
        fixture(root / "input.pcap", [b"example.com", b"example.org"])
        args = [Path(binary).resolve(), "-c", "config.yaml", "-k", "none", "-S", "test.rules",
                "--no-random", "--init-errors-fatal", *cmd]
        p = subprocess.run(args, cwd=root, capture_output=True, text=True, timeout=30)
        assert p.returncode in (0, 1), (args, p.returncode, p.stderr[-256:])
        files = tuple(sorted(str(f.relative_to(root)) for f in root.rglob("*")
                             if f.name in ("eve.json", "list.csv", "rules_analysis.txt")))
        dump = tuple(x for x in p.stdout.splitlines() if x.startswith(("default-data-dir =", "default-log-dir =")))
        return p.returncode, files, dump


def cases():
    log = ["-l", "log/"]
    data = ["--data-dir", "data/"]
    setting = ["--set", "default-log-dir=setting", "--set", "default-data-dir=setting"]
    for args in [[], setting, log, data, log + data, log + data + setting,
                 setting + log + data, log + ["-l", "setting"], data + log,
                 log + data + ["--data-dir", "setting"]]:
        yield [*args, "-r", "input.pcap", "--runmode", "single"]
        yield [*args, "--dump-config"]
        yield [*args, "-T"]
        yield [*args, "--engine-analysis", "--set", "engine-analysis.rules=yes"]


def check(reference, native):
    for i, cmd in enumerate(cases(), 1):
        a, b = [run(binary, cmd) for binary in (reference, native)]
        assert a == b and a[0] == 0, (cmd, a, b)
    for flag in ("-l", "--data-dir"):
        a, b = [run(binary, [flag, "missing", "--dump-config"]) for binary in (reference, native)]
        assert a == b and a[0] == 1, (flag, a, b)
    print(f"Matched {i + 2} offline, analysis, test and dump directory configurations")


if __name__ == "__main__":
    check(*sys.argv[1:])
