"""Compare engine logging environment precedence, message formatting and output filters."""
import re
from pathlib import Path
import tempfile
import os
import subprocess
import json
import sys

FILE = """
logging:
  outputs:
    - file:
        filename: engine.log
        format: "%D %S <%d> %M"
"""
CONSOLE = """
logging:
  outputs:
    - console:
        format: "%D %S <%d> %M"
"""


def probe(binary, config, verbosity=0, **settings):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp).resolve()
        env = {k: v for k, v in os.environ.items() if not k.startswith("SC_LOG_")}
        env.update({"SC_LOG_" + k: v for k, v in settings.items()})
        (root / "test.yaml").write_text("%YAML 1.1\n---\ndefault-log-dir: .\n" + config)
        (root / "test.rules").write_text("alert tcp any any -> any any (sid:1;)\n")
        p = subprocess.run([Path(binary).resolve(), "-T", "-c", "test.yaml", "-S", "test.rules", "-l", ".", *(["-v"] * verbosity)],
                           env=env, cwd=root, text=True, capture_output=True, timeout=20)
        return p.returncode, p.stdout.splitlines(), p.stderr.splitlines(), {
            f.name: f.read_text().splitlines() for f in root.glob("*.log")}

def normalize(lines):
    selected = []
    for line in lines:
        if line.startswith("{"):
            obj = json.loads(line)
            assert obj["event_type"] == "engine" and obj["timestamp"]
            body = obj["engine"]
            line = "|".join([obj["log_level"], body["thread_name"], body["module"], body["message"]])
        # Build stamps, function names and source locations differ across
        # implementations. Compare startup messages and rule/threshold totals,
        # excluding the implementation-specific initialization trace at Info.
        line = re.sub(r" \([0-9a-f]+ [0-9-]+\) running in ", " running in ", line)
        line = re.sub(r" \[[^ ]+:[^ ]+:\d+\]$", "", line)
        if any(part in line for part in ["This is Suricata version", "stats are enabled",
                "Configuration provided", "rule files processed", "Threshold config parsed",
                "signatures processed", "Running with verbose level", "Output_interface not supplied",
                "extraneous verbose option(s) ignored",
                "TCP toserver: 0 port groups", "defined via 'built-in default' for IDS-mode"]):
            selected.append(line)
    return selected


def result(binary, config, settings, verbosity=0):
    status, stdout, stderr, files = probe(binary, config, verbosity, **settings)
    assert status == 0, (binary, config, settings, status, stderr)
    return normalize(stdout), normalize(stderr), {name: normalize(lines) for name, lines in files.items()}


def check(reference, native):
    count = 0
    for config in ["", CONSOLE, FILE, FILE + "        level: Info\n",
                   FILE.replace("filename", "type: json\n        filename")]:
        for settings in [{}, dict(LEVEL="Warning"), dict(LEVEL="Error"), dict(LEVEL="Info"),
                         dict(FORMAT="X %d %S %M"), dict(FORMAT="[%d] "),
                         dict(OP_FILTER="counters"), dict(OP_FILTER=r"(?i)stats.*active$"),
                         dict(OP_IFACE="File", FILE="test.log", FORMAT="%T|%D|%S|%M"),
                         dict(OP_IFACE="Console", LEVEL="Info", FORMAT="%S|%d|%M")]:
            a, b = [result(x, config, settings) for x in (reference, native)]
            assert a == b, (config, settings, a, b)
            count += 1
    for base in [CONSOLE, FILE]:
        config = base.replace("  outputs:", "  default-output-filter: counters\n  outputs:")
        for settings in [{}, dict(OP_FILTER="suricata")]:
            a, b = [result(x, config, settings) for x in (reference, native)]
            assert a == b, (config, settings, a, b)
            count += 1
    # With no output node, C keeps the bootstrap logger. With no
    # enabled destination it configures a fallback from the YAML.
    for config in ["", "logging: {default-log-level: Error}\n",
                   'logging: {default-log-format: "Z %d %M"}\n',
                   "logging: {default-output-filter: counters}\n",
                   'logging: {default-log-format: "Z %d %M", outputs: []}\n',
                   "logging: {outputs: []}\n",
                   "logging: {outputs: [{console: {enabled: no}}]}\n", CONSOLE, FILE]:
        for verbosity in range(6):
            for settings in [{}, dict(LEVEL="Warning"), dict(OP_IFACE="Console", FORMAT="X %d %M")]:
                a, b = [result(x, config, settings, verbosity) for x in (reference, native)]
                assert a == b, (config, verbosity, settings, a, b)
                count += 1
    for args, notices in [(["-vvvv", "-V"], 0), (["-V", "-vvvvv"], 0),
                        (["-vvvvvV"], 1), (["-v"] * 6 + ["--build-info"], 1)]:
        for binary in (reference, native):
            env = {k: v for k, v in os.environ.items() if not k.startswith("SC_LOG_")}
            p = subprocess.run([binary, *args], env=env, text=True, capture_output=True, timeout=20, check=True)
            lines = p.stdout.splitlines()
            assert not p.stderr and lines[notices].startswith("This is Suricata version "), (binary, args)
            assert normalize(lines[:notices]) == ["Notice: suricata: extraneous verbose option(s) ignored"] * notices
    status, _, stderr, _ = probe(native, FILE, OP_FILTER="(")
    assert status == 1 and any("Invalid log output filter" in line for line in stderr), (status, stderr)
    print(f"Matched {count} logging environment combinations and checked invalid Rust filter handling")


if __name__ == "__main__":
    check(*sys.argv[1:])
