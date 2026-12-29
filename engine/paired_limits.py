"""Compare parser registration diagnostics and the effect of limits on offline traffic."""
from pathlib import Path
import subprocess

from audit_events import events, read_log
from audit_records import compare
from check_shipped_rules import TESTS


def check_limits(programs, root, protocol, outputs, startup, replays, *, extra="", inline=False,
                 tcp_counters=(), rules_text="", messages=None):
    """Run (options, diagnostic count) startup checks and (capture, options) replays."""
    config = root / "limits.yaml"
    config.write_text(f"""%YAML 1.1
---
unix-command: {{enabled: no}}
outputs:
  - eve-log:
      enabled: yes
      types: [{outputs},anomaly,flow,stats]
""" + extra)
    rules = root / "limits.rules"
    rules.write_text(rules_text)
    programs = [Path(p).resolve() for p in programs]

    def run(name, options, fatal, capture=None):
        results = []
        paths = []
        for side, binary in enumerate(programs):
            dest = root / f"{name}-{side}"
            dest.mkdir()
            args = [binary, "-c", config, "-l", dest, "--runmode=single", "-k", "none", "-S", rules]
            if inline:
                args.append("--simulate-ips")
            if fatal:
                args.append("--init-errors-fatal")
            for option in options:
                key = option if option.startswith(("stream.", "app-layer.")) else (
                    f"app-layer.protocols.{protocol}.{option}")
                args.extend(["--set", key])
            args += ["-r", TESTS / capture] if capture else ["-T"]
            task = subprocess.run(args, cwd=dest, capture_output=True, text=True, timeout=30, check=True)
            # Preserve order and output channel, ignoring source locations.
            streams = (task.stdout, task.stderr)
            if messages:
                results.append([messages(text) for text in streams])
            else:
                results.append([[line.split(" [")[0] for line in text.splitlines()
                                 if "Invalid " in line] for text in streams])
            paths.append(dest / "eve.json")
        assert results[0] == results[1], (name, options, results)
        if not capture:
            return sum(map(len, results[0]))
        diff, total, _ = compare(*paths)
        assert not diff and total, (name, capture, options, diff)
        assert read_log(paths[0])[1] == read_log(paths[1])[1], (name, capture, options)
        if tcp_counters:
            counters = []
            for path in paths:
                stats = [e["stats"]["tcp"] for e in events(path) if e["event_type"] == "stats"]
                counters.append(tuple(stats[-1][k] for k in tcp_counters))
            assert counters[0] == counters[1], (name, capture, options, tcp_counters, counters)
        return total

    for index, (options, expected) in enumerate(startup):
        for fatal in (True, False):
            count = run(f"mode-{index}-{fatal}", options, fatal)
            assert count == expected, (protocol, options, fatal, count, expected)
    total = sum(run(f"limits-{index}", opts, True, capture)
                for index, (capture, opts) in enumerate(replays))
    mode = "inline" if inline else "passive"
    label = f"{len(startup) * 2} startup checks and " if startup else ""
    print(f"Matched {protocol.upper()} {mode} {label}{len(replays)} limit replays with "
          f"{total} records", flush=True)
