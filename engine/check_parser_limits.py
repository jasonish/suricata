"""Compare parser limits in disabled, detection-only and parsing modes."""
from itertools import product
from pathlib import Path
import subprocess
import sys
import tempfile

from check_frames import capture_path
from paired_limits import check_limits


LIMITS = {
    "dcerpc": "max-tx max-stub-size",
    "dnp3": "max-tx max-points max-objects",
    "enip": "max-tx",
    "ftp": "memcap max-line-length max-tx max-preliminary-responses",
    "http2": ("max-streams max-frames max-table-size max-reassembly-size max-header-count "
              "compression-bomb-limit brotli-memcap"),
    "imap": "stream-depth max-tx max-responses",
    "mqtt": ("max-tx max-messages max-msg-length subscribe-topic-match-limit "
             "unsubscribe-topic-match-limit"),
    "pgsql": "max-tx max-responses stream-depth",
    "pop3": "max-tx stream-depth",
    "rfb": "max-string-length",
    "smb": ("dcerpc.max-stub-size max-dcerpc-frag-cache-size max-guid-cache-size "
            "max-read-offset-cache-size max-read-queue-cnt max-read-queue-size max-read-size "
            "max-session-cache-size max-tree-cache-size max-tx max-write-queue-cnt "
            "max-write-queue-size max-write-size stream-depth"),
    "template": "max-tx",
    "websocket": "max-payload-size max-ratio",
}

REPLAYS = {
    "dnp3": "dnp3/dnp3-eve",
    "enip": "enip-alert",
    "ftp": "ftp-quit",
    "http2": "http2-basic",
    "imap": "imap",
    "mqtt": "mqtt-connect-rules",
    "pgsql": "pgsql/pgsql-query-keyword-01",
    "pop3": "pop3",
    "rfb": "rfb-frames",
    "template": "app-layer-template",
    "websocket": "websocket",
}

PORTS = {
    "dnp3": "20000", "enip": "44818", "pgsql": "5432",
    "pop3": "110", "rfb": "5900", "template": "7000",
}

MODES = ("no", "detection-only", "yes")


def cases():
    for proto, settings in LIMITS.items():
        for key in settings.split():
            for mode, value in product(MODES, ("bad", "0", "12kb")):
                options = [f"{proto}.enabled={mode}", f"{proto}.{key}={value}"]
                yield options
                if proto == "dnp3":
                    # No port means registration returns before reading limits.
                    yield options + ["dnp3.detection-ports.dp=20000"]
            for value in ("bad", "1 KiB", "5GiB", "1", "0x10", "-1"):
                yield [f"{proto}.{key}={value}"]
            if proto == "dnp3":
                for value in ("1", "0x10", "-1"):
                    yield ["dnp3.enabled=yes", "dnp3.detection-ports.dp=20000",
                           f"dnp3.{key}={value}"]
    for mode, dns in product(MODES, repeat=2):
        yield [f"http2.enabled={mode}", f"doh2.enabled={dns}", "http2.max-frames=bad"]


def diagnostics(text):
    # Keep message order and channel. Omit build banners, the successful
    # config test banner and source locations, which differ between builds.
    return [s.split(" [")[0] for s in text.splitlines()
            if s.startswith(("Warning:", "Error:", "Notice:"))
            and "Suricata version" not in s and "Configuration provided" not in s]


def registration(programs, root):
    config = root / "config.yaml"
    config.write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [flow,stats]
""")
    rules = root / "empty.rules"
    rules.touch()
    count = 0
    for options, fatal in product(cases(), (False, True)):
        pair = []
        for side, program in enumerate(programs):
            out = root / f"{count}-{side}"
            out.mkdir()
            args = [program, "-T", "-c", config, "-S", rules, "-l", out, "--runmode=single"]
            if fatal:
                args.append("--init-errors-fatal")
            for option in options:
                args += ["--set", "app-layer.protocols." + option]
            task = subprocess.run(args, cwd=out, capture_output=True, text=True, timeout=30)
            pair.append((task.returncode, diagnostics(task.stdout), diagnostics(task.stderr)))
        assert pair[0] == pair[1] and pair[0][0] == 0, (options, fatal, pair)
        count += 1
    print(f"Matched {count} parser limit startup comparisons", flush=True)


def runtime_messages(text):
    # The workers can process a short input before the main thread
    # announces startup. Check that announcement separately.
    messages = diagnostics(text)
    start = "Notice: threads: Threads created"
    return ([m for m in messages if m.startswith(start)],
            [m for m in messages if not m.startswith(start)])


def runtime(programs):
    # Compare normal processing, invalid values and the low end of
    # each limit with the same input and the same parser registration.
    for proto, inline in product(REPLAYS, (False, True)):
        capture = capture_path(REPLAYS[proto])
        base = ["enabled=yes"]
        if proto in PORTS:
            base.append("detection-ports.dp=" + PORTS[proto])
        profiles = [(capture, base)]
        for key, value in product(LIMITS[proto].split(), ("bad", "1")):
            profiles.append((capture, [*base, f"{key}={value}"]))
        outputs = "http2,http" if proto == "http2" else proto
        with tempfile.TemporaryDirectory(dir="target", prefix=f"{proto}-limits.") as work:
            check_limits(programs, Path(work).resolve(), proto, outputs, [], profiles,
                         extra="stream:\n  reassembly:\n    randomize-chunk-size: no\n",
                         inline=inline, messages=runtime_messages)


def template(programs):
    trace = capture_path("app-layer-template")
    policies = ("auto", "ignore", "pass-packet", "pass-flow", "drop-packet", "drop-flow")
    cases = [(trace, ["enabled=yes", "detection-ports.dp=7000", "max-tx=" + value,
                      "app-layer.error-policy=" + policy])
             for value, policy in product(("0", "1", "2", "10", "bad"), policies)]
    for inline in (False, True):
        with tempfile.TemporaryDirectory(dir="target", prefix="template-limits.") as work:
            check_limits(programs, Path(work).resolve(), "template", "template", [], cases,
                         inline=inline, messages=runtime_messages)


if __name__ == "__main__":
    reference, rust = sys.argv[1:]
    programs = [Path(p).resolve() for p in (reference, rust)]
    with tempfile.TemporaryDirectory(dir="target", prefix="parser-limits.") as work:
        registration(programs, Path(work).resolve())
    template(programs)
    runtime(programs)
