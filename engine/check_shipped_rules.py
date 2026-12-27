"""Exercise unmodified distribution rules, CLI patterns and YAML lists."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "../../verify/master/tests"
BASE = ROOT / "engine/suricata.yaml"
SUMMARY = re.compile(r"(\d+) rule files processed\. (\d+) rules successfully loaded, "
                     r"(\d+) rules failed, (\d+) rules skipped")
OPTIONAL = ("dnp3", "enip", "modbus", "pgsql")


def run(program, root, config, args, expected=0):
    with tempfile.TemporaryDirectory(dir=root) as work:
        proc = subprocess.run([program, "-v", "-c", config, "-l", work, *args], cwd=work,
                              text=True, capture_output=True, timeout=60)
        text = proc.stdout + proc.stderr
        assert proc.returncode == expected, (program, args, proc.returncode, text[-1500:])
        found = SUMMARY.search(text)
        summary = tuple(map(int, found.groups())) if found else None
        return (summary, "No rule files match the pattern" in text,
                "No signatures supplied" in text, "Invalid rule-files configuration section" in text)


def bundle(program, root, config, folder, individual=False):
    files = sorted(folder.glob("*.rules"))
    assert files
    options = ["-T"]
    for proto in OPTIONAL:
        options.extend(["--set", f"app-layer.protocols.{proto}.enabled=yes"])
    total = 0
    for path in files:
        count = len(re.findall(r"^(?:alert|drop|reject|pass)\s", path.read_text(), re.M))
        if individual:
            report = run(program, root, config, [*options, "-S", path])
            assert report[0] == ((1, count, 0, 0) if count else None), (program, path, report)
        total += count
    result = run(program, root, config, [*options, "-S", folder / "*.rules"])
    assert result == ((len(files), total, 0, 0), False, False, False), (program, result)
    return len(files), total


def installed(prefix, root):
    program = prefix / "bin/suricata"
    config = prefix / "etc/suricata/suricata.yaml"
    folder = prefix / "share/suricata/rules"
    for path in (ROOT / "rules").glob("*.rules"):
        assert (folder / path.name).read_bytes() == path.read_bytes(), path
    run(program, root, config, ["-T", "-S", folder / "decoder-events.rules"])
    files, count = bundle(program, root, config, folder)
    print(f"Installed {files} rule files with {count} active rules")


def patterns(programs, root):
    folder = root / "inputs"
    folder.mkdir()
    for sid, name in enumerate(["a1.rules", "a2.rules", ".hidden.rules", "A3.rules", "b.rules"], 1):
        (folder / name).write_text(f"alert ip any any -> any any (sid:{sid};)\n")
    cases = [
        (["-S", folder / "*.rules"], "", False),
        (["-s", folder / "a?.rules"], "[b.rules]", False),
        (["-S", folder / "[aA]*.rules"], "", False),
        (["-S", folder / "absent*"], "", True),
        (["-s", folder / "missing.rules"], "[b.rules]", True),
        ([], '["*.rules"]', False),
        ([], "[missing.rules, b.rules]", True),
        ([], '["none*"]', True),
        ([], "b.rules", False),
        (["-S", "/dev/null"], "[missing.rules]", False),
        (["-S", "a1.rules"], "", True),  # CLI paths use the working directory
        (["-S", folder / "?.rules"], "", False),
    ]
    config = root / "test.yaml"
    replay = ["-r", TESTS / "detect-icmp-id-01/input.pcap", "--runmode", "single"]
    for options, configured, missing in cases:
        text = BASE.read_text() + f"\ndefault-rule-path: {folder}\n"
        if configured:
            text += f"rule-files: {configured}\n"
        config.write_text(text)
        for mode in (["-T"], replay, [*replay, "--init-errors-fatal"]):
            status = int(missing and mode != replay)
            a, b = [run(p, root, config, [*options, *mode], status) for p in programs]
            assert a == b and a[1] == missing, (options, configured, mode, a, b)
    print(f"Matched {len(cases) * 3} CLI and YAML rule-loading checks")


if __name__ == "__main__":
    binaries = [Path(p).resolve() for p in sys.argv[1:]]
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        work = Path(tmp)
        ref, native = [bundle(p, work, BASE, ROOT / "rules", True) for p in binaries]
        assert ref == native
        print(f"Matched {ref[1]} active rules in {ref[0]} distribution files")
        patterns(binaries, work)
