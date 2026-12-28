"""Check SMTP frame, raw stream and transaction delivery on the same TCP windows."""
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path
import sys
import tempfile

from audit_counters import final
from audit_records import compare
from check_frames import capture_path
from replay_corpus import replay, SETTINGS


COUNTERS = ("tcp.", "app_layer.", "ips.", "exception_policy.", "flow.end.", "flow.total",
            "decoder.", "detect.alert")


def captures():
    # Some SMTP cases share the same capture with different rule files.
    seen = set()
    for name in Path(__file__).with_name("smtp-cases.txt").read_text().splitlines():
        path = capture_path(name.lstrip("/")).resolve()
        if path not in seen:
            seen.add(path)
            yield path


def config(frames, trace=False):
    types = "flow, stats, alert"
    if trace:
        # Keep the trace independent of the transaction and frame loggers.
        # Enabling either can change the number of final inspections.
        types += ", {stream: {all: yes}}"
    else:
        types += ", anomaly, smtp, files" + (", frame" if frames else "")
    settings = SETTINGS.replace("threaded: yes", "threaded: no").replace("[flow, stats]", f"[{types}]")
    # smtp-errors crosses a day boundary. Keep flow ownership, EOF
    # order and segment accounting independent of the expiry worker.
    timeout = 40 * 365 * 86400
    clocks = ", ".join(f"{state}: {timeout}" for state in ("new", "established", "closed"))
    return settings + "\nflow-timeouts:\n" + "".join(
        f"  {proto}: {{{clocks}}}\n" for proto in ("tcp", "udp", "icmp", "default"))


def check(reference, rust):
    inputs = list(captures())
    with tempfile.TemporaryDirectory(prefix="smtp-windows.", dir="target") as tmp:
        root = Path(tmp)
        groups = {"off": None, "empty": "", "raw": 'content:"test marker"; sid:1;',
                  "packet": "dsize:>0; sid:3;"}
        for frame in ("data", "stream", "command_line", "response_line"):
            groups[frame] = f'frame:smtp.{frame}; content:"a"; sid:2;'
        profiles = []
        for enabled, trace in ((False, False), (True, False), (False, True)):
            cfg = root / ("trace.yaml" if trace else f"frame-{enabled}.yaml")
            cfg.write_text(config(enabled, trace))
            for name, body in groups.items():
                if enabled and name not in ("off", "empty", "data", "stream"):
                    continue
                rules = None
                if body is not None:
                    rules = root / f"{name}.rules"
                    rules.write_text(f"alert tcp any any -> any any ({body})\n" if body else "")
                profiles.append((name, cfg, rules))

        def pair(item):
            idx, (capture, ips, (group, cfg, rules)) = item
            label = (str(capture), ips, group, cfg.name)
            paths = []
            for name, program in (("c", reference), ("rust", rust)):
                out = root / f"{idx}-{name}"
                assert replay(program, cfg, capture, out, simulate_ips=ips, rules=rules) == 0, label
                paths.append(out / "eve.json")
            changes, count, _ = compare(*paths)
            assert not changes and count, (label, changes)
            left, right = map(final, paths)
            assert left and right, label
            diffs = {k: (left.get(k), right.get(k)) for k in left.keys() | right.keys()
                     if k.startswith(COUNTERS) and left.get(k) != right.get(k)}
            assert not diffs, (label, diffs)
            return count

        with ThreadPoolExecutor(max_workers=4) as workers:
            results = list(workers.map(pair, enumerate(product(inputs, (False, True), profiles))))
        assert inputs and results
        print(f"Matched {len(results)} SMTP windows, {sum(results)} EVE records and counters "
              f"on {len(inputs)} captures")


if __name__ == "__main__":
    check(*sys.argv[1:])
