"""Check startup policy resolution, configuration logs, and --set precedence."""
from pathlib import Path
import json
import re
import subprocess
import sys
import tempfile

from check_stream_settings import sequential

SETTINGS = """%YAML 1.1
---
logging:
  default-log-level: config
  outputs:
    - file:
        type: json
        filename: engine.log
"""
MODULES = {"app-layer-htp", "app-layer-ssl", "app-layer-dnp3", "smb", "dcerpc",
           "stream-tcp", "stream-tcp-reassemble", "defrag-hash", "defrag-config", "flow", "exception-policy"}


def run(binary, root, tag, args, fatal, console, random):
    d = root / tag
    d.mkdir()
    if console:
        cfg = Path("engine/suricata.yaml").resolve()
    else:
        cfg = root / "test.yaml"
    mode = ["-T"] if fatal else ["--runmode", "single", "-r", root / "input.pcap"]
    command = [binary, *mode, "-c", cfg, "-S", root / "empty.rules", "-l", d,
               *([] if random else ["--no-random"]), *(["-vvv"] if console else []), *args]
    p = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert p.returncode in (0, 1), (tag, p.returncode, p.stderr[-500:])
    messages = []
    if console:
        for line in (p.stdout + "\n" + p.stderr).splitlines():
            m = re.search(r"\b(Config|Info|Warning|Error): ([a-z0-9-]+): (.*)", line)
            if m and m[2] in MODULES:
                messages.append((m[1], m[2], m[3].split(" [", 1)[0]))
    else:
        with (d / "engine.log").open() as f:
            for e in map(json.loads, f):
                info = e["engine"]
                if info["module"] in MODULES:
                    messages.append((e["log_level"], info["module"], info["message"]))
    if p.returncode:
        messages = [m for m in messages if m[0] == "Error"]
    assert messages, (tag, command, p.stderr[:300])
    return p.returncode, messages


def check(reference, rust):
    with tempfile.TemporaryDirectory(prefix="flow-report-", dir="target") as tmp:
        root = Path(tmp).resolve()
        (root / "test.yaml").write_text(SETTINGS)
        (root / "empty.rules").touch()
        sequential(root / "input.pcap")
        checks = 0

        def pair(values, options=(), *, fatal=True, console=False, fails=False, random=False):
            nonlocal checks
            args = [*options, *(a for v in values for a in ("--set", v))]
            a, b = [run(binary, root, f"{checks}-{i}", args, fatal, console, random)
                    for i, binary in enumerate((reference, rust))]
            assert a[0] == b[0] == int(fails), (args, a[0], b[0])
            if a[1] != b[1]:
                from difflib import unified_diff
                diff = list(unified_diff(list(map(str, a[1])), list(map(str, b[1])), n=1))
                raise AssertionError((args, diff[:10]))
            checks += 1

        for opts in ([], ["--simulate-ips"]):
            for case in [
                [], ["stream.midstream=on"], ["stream.async-oneside=YES", "stream.inline=no"],
                ["stream.inline=on", "stream.bypass=1", "stream.liberal-timestamps=ON"],
                ["stream.reassembly.urgent.policy=gap"], ["stream.reassembly.urgent.policy=inline"],
                ["stream.reassembly.urgent.policy=drop"], ["stream.reassembly.urgent.oob-limit-policy=inline"],
                ["stream.max-sessions=0x40"], ["stream.max-sessions=none"],
                ["app-layer.protocols.tls.encryption-handling=default"],
                ["app-layer.protocols.tls.enabled=detection-only", "app-layer.protocols.tls.encryption-handling=default"],
                ["defrag.host-config.0.network.timeout=invalid", "defrag.host-config.0.network.address.0=invalid"],
                ["stream.max-syn-queued=0x2a", "stream.max-synack-queued=025"],
                ["stream.max-syn-queued=256", "stream.max-synack-queued=-1"],
                ["stream.memcap=0", "stream.reassembly.memcap=0", "stream.reassembly.depth=0"],
                ["stream.memcap=24mb", "stream.prealloc-sessions=17", "stream.reassembly.segment-prealloc=3"],
                ["stream.reassembly.max-regions=0"], ["stream.reassembly.max-regions=512"],
                ["stream.reassembly.max-region-size=2048"], ["stream.reassembly.max-region-size=0"],
                ["stream.reassembly.toserver-chunk-size=1kb", "stream.reassembly.toclient-chunk-size=8kb"],
                ["stream.reassembly.randomize-chunk-size=no", "stream.reassembly.raw=off"],
                ["flow.hash-size=64", "flow.memcap=8mb", "defrag.hash-size=1024", "defrag.memcap=4mb"],
                ["flow.rate-tracking.bytes=100", "flow.rate-tracking.interval=2", "flow.memcap=8mb"],
                ["defrag.prealloc=yes", "defrag.trackers=127"],
                ["exception-policy=auto"], ["exception-policy=bypass"], ["exception-policy=ignore"],
                ["exception-policy=pass-flow"], ["exception-policy=drop-flow"], ["exception-policy=rejectboth"],
                ["exception-policy=pass-packet", "stream.midstream-policy=ignore"],
                ["stream.reassembly.memcap-policy=auto", "stream.memcap-policy=pass-flow"],
                ["app-layer.error-policy=drop-packet", "stream.midstream-policy=auto"],
                ["defrag.memcap-policy=pass-flow", "flow.memcap-policy=drop-flow"],
            ]:
                pair(case, opts)
            pair([], opts, console=True)
            pair(["exception-policy=auto", "stream.midstream-policy=ignore"], opts, console=True)

        for check in ("none", "all"):
            for values in ([], ["stream.checksum-validation=yes"], ["stream.checksum-validation=no"]):
                pair(values, ["-k", check])
                pair([*values, f"capture.checksum-validation={check}"])
        for key in ("exception-policy", "app-layer.error-policy", "defrag.memcap-policy",
                    "flow.memcap-policy", "stream.memcap-policy", "stream.reassembly.memcap-policy",
                    "stream.midstream-policy"):
            pair([key + "=invalid"], fails=True)
            pair([key + "=invalid"], fatal=False)
        for opts in ([], ["--simulate-ips"]):
            for value in ("drop-packet", "pass-packet", "drop-flow", "bypass"):
                pair(["stream.midstream=on", "stream.midstream-policy=" + value], opts, fatal=False)
                pair(["stream.midstream=on", "exception-policy=" + value], opts, fatal=False)
        prefix = "app-layer.protocols."
        for app in ("http", "tls", "smb", "dnp3"):
            for mode in ("yes", "detection-only", "no"):
                pair([prefix + app + ".enabled=" + mode])
        for mode in ("yes", "detection-only", "no"):
            pair([prefix + "dnp3.enabled=" + mode, prefix + "dnp3.detection-ports.dp=20000"])
        for port in ("dp=443", "sp=8443", "toserver=10443", "toclient=9443"):
            pair([prefix + "tls.detection-ports." + port])
        pair([prefix + "smb.max-" + key + "=" + value for key, value in (
            ("guid-cache-size", "2"), ("read-size", "50kb"), ("write-size", "128kb"),
            ("read-queue-size", "2mb"), ("write-queue-cnt", "5"))])
        pair([prefix + "smb.enabled=no", prefix + "smb.max-tx=invalid"])
        for key in ("dcerpc.max-tx=invalid", "dcerpc.max-stub-size=0", "smb.dcerpc.max-stub-size=0"):
            pair([prefix + key])
            pair([prefix + key.split(".")[0] + ".enabled=no", prefix + key])
        invalid = ("stream-depth=bad", "max-read-size=5gb", "max-write-size=bad",
                   "max-write-queue-size=bad", "max-write-queue-cnt=5gb",
                   "max-read-queue-size=5gb", "max-read-queue-cnt=bad", "max-tx=0",
                   "max-guid-cache-size=0", "max-read-offset-cache-size=0", "max-tree-cache-size=0",
                   "max-dcerpc-frag-cache-size=bad", "dcerpc.max-stub-size=0", "max-session-cache-size=0")
        pair([prefix + "smb." + setting for setting in reversed(invalid)])
        pair([prefix + "dcerpc.max-tx=0", prefix + "dcerpc.max-stub-size=2 KiB",
              prefix + "smb.max-tx=1", prefix + "smb.dcerpc.max-stub-size=128"])
        limits = ["max-tx=123", "headers-limit=501", "compression-bomb-limit=3mb",
                  "compression-bomb-count=2", "decompression-time-limit=1234",
                  "lzma-enabled=2", "lzma-memlimit=3mb", "randomize-inspection-range=0",
                  "request-body-minimal-inspect-size=8333", "response-body-inspect-window=123"]
        for base in ("libhtp.default-config.", prefix + "http.libhtp.default-config."):
            pair([base + key for key in limits])
            pair(["stream.reassembly.randomize-chunk-size=no", *[base + key for key in reversed(limits)]], random=True)
            pair([prefix + "http.enabled=no", base + "max-tx=invalid"])
        for parent in ("", "app-layer:\n  protocols:\n    http:\n      "):
            from textwrap import indent
            profiles = """libhtp:
  default-config:
    randomize-inspection-range: 0
    headers-limit: 4
  server-config:
    - subnet:
        address: [198.51.100.0/24]
        request-body-minimal-inspect-size: 65535
        compression-bomb-limit: 8mb
        randomize-inspection-range: 0
    - host:
        address: [198.51.100.2]
        lzma-enabled: yes
        randomize-inspection-sizes: no
        max-tx: 256
"""
            (root / "test.yaml").write_text(SETTINGS + parent.rstrip(" ") +
                indent(profiles, "      " if parent else ""))
            pair(["stream.reassembly.randomize-chunk-size=no"], random=True)
            pair([])
        print(f"Matched {checks} flow, stream, fragment, application and exception-policy startup reports")


if __name__ == "__main__":
    check(*sys.argv[1:])
