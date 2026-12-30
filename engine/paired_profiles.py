"""Run paired offline profiles and compare ordered events and final counters."""
from concurrent.futures import ThreadPoolExecutor
import subprocess

from audit_counters import final
from audit_records import compare
from check_frames import capture_path
from replay_corpus import SETTINGS


CONFIG = SETTINGS.replace("threaded: yes", "threaded: no").replace(
    "[flow, stats]", "[flow, stats, alert, anomaly, ssh, tls]")
COUNTERS = ("tcp.", "app_layer.", "ips.", "exception_policy.", "decoder.", "flow.end.",
            "flow.total", "flow_bypassed.", "detect.alert")
STREAM = 'alert tcp any any -> any any (content:"test marker"; sid:1;)\n'
SIZE = 'alert tcp any any -> any any (dsize:>0; sid:2;)\n'


def configuration(*, validate=False, frames=False, http=False, trace=False, timeout=86400):
    settings = CONFIG.replace("ssh, tls]", "ssh, tls, frame]") if frames else CONFIG
    if http:
        settings = settings.replace("ssh, tls", "http, tls")
    if trace and frames:
        # Check the packet loggers together in configuration order.
        settings = settings.replace("tls, frame]", "tls, frame, {stream: {all: yes}}]")
    elif trace:
        # Leave application loggers off so they cannot extend the life
        # of an unfinished transaction or alter the TCP timeout trace.
        settings = settings.replace("anomaly, ssh, tls", "{stream: {all: yes}}")
    if validate or http or trace:
        # Keep all flows through shutdown so the clocks, retirement
        # reasons and flow identities can be compared without projection.
        settings += "\nflow-timeouts:\n"
        for proto in ("tcp", "udp", "icmp", "default"):
            settings += f"  {proto}: {{new: {timeout}, established: {timeout}, closed: {timeout}}}\n"
    return settings


def batch(programs, root, cases, *, validate=False, frames=False, http=False, trace=False, timeout=86400):
    root.mkdir()
    config = root / "config.yaml"
    settings = configuration(validate=validate, frames=frames, http=http, trace=trace, timeout=timeout)
    config.write_text(settings)

    def pair(item):
        index, profile = item
        protocol, case, mode, ips, signatures, options = profile
        directory = root / str(index)
        directory.mkdir()
        args = ["-c", config, "--no-random", "--runmode=single", "--init-errors-fatal",
                "-r", capture_path(case)]
        if not validate:
            args.extend(("-k", "none"))
        if mode:
            args.extend(("--set", f"app-layer.protocols.{protocol}.encryption-handling={mode}"))
        if ips:
            args.append("--simulate-ips")
        for option in options:
            args.extend(("--set", option))
        if signatures is None:
            args.append("--disable-detection")
        else:
            rules = directory / "test.rules"
            rules.write_text(signatures)
            args.extend(("-S", rules))
        logs = []
        for binary, label in zip(programs, ("reference", "rust")):
            out = directory / label
            out.mkdir()
            with (out / "console").open("wb") as console:
                subprocess.run([binary, "-l", out, *args], stdout=console, stderr=subprocess.STDOUT,
                               check=True, timeout=60)
            logs.append(out / "eve.json")
        changes, records, _ = compare(*logs)
        assert not changes, (index, profile, changes)
        left, right = map(final, logs)
        assert left and right and records, (index, profile, "missing EVE output")
        fields = {k: (left.get(k), right.get(k)) for k in left.keys() | right.keys()
                  if k.startswith(COUNTERS) and left.get(k) != right.get(k)}
        assert not fields, (index, profile, fields)
        return records

    with ThreadPoolExecutor(max_workers=4) as workers:
        results = list(workers.map(pair, enumerate(cases)))
    print(f"Matched {len(results)} {root.name} profiles, {sum(results)} EVE records and counters", flush=True)
