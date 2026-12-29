"""Check TCP chunk and HTTP inspection sizes, including randomized startup."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from check_flow_report import SETTINGS

TCP = "stream.reassembly."
HTTP = "app-layer.protocols.http.libhtp.default-config."
CHUNKS = ("randomize-chunk-range", "toserver-chunk-size", "toclient-chunk-size")
LIMITS = (
    "randomize-inspection-range", "request-body-limit", "response-body-limit",
    "request-body-minimal-inspect-size", "response-body-minimal-inspect-size",
    "request-body-inspect-window", "response-body-inspect-window",
    "response-body-decompress-layer-limit", "meta-field-limit", "max-tx",
    "headers-limit", "lzma-enabled", "lzma-memlimit", "compression-bomb-limit",
    "compression-bomb-count", "decompression-time-limit",
)
SERVERS = """app-layer:
  protocols:
    http:
      libhtp:
        default-config:
          randomize-inspection-range: 0
          request-body-inspect-window: 128
        server-config:
          - office:
              address: [192.0.2.0/24]
              response-body-inspect-window: 1kb
"""
CHUNK = re.compile(r'stream.reassembly "(to(?:client|server))-chunk-size": (\d+)')
WINDOW = re.compile(
    r"'(\w+)' server has '(request|response)-body-minimal-inspect-size' set to "
    r"(\d+) and '\2-body-inspect-window' set to (\d+) after randomization\.")


def run(binary, root, tag, settings, random=False):
    out = root / tag
    out.mkdir()
    cmd = [binary, "-c", root / "test.yaml", "-l", out, "-T", "-S", root / "empty.rules"]
    if not random:
        cmd.append("--no-random")
    for option in settings:
        cmd.extend(("--set", option))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    assert proc.returncode in (0, 1), (cmd, proc.returncode, proc.stderr[-300:])
    errors, configs = [], []
    with (out / "engine.log").open() as log:
        for event in map(json.loads, log):
            info = event["engine"]
            module, msg = info["module"], info["message"]
            if event["log_level"] == "Error":
                errors.append((module, msg))
            elif event["log_level"] == "Config" and (
                    "Setting HTTP " in msg or "chunk-size" in msg or "after randomization" in msg):
                configs.append((module, msg))
    if proc.returncode:
        assert errors, cmd
        return 1, errors
    assert configs and not errors, (cmd, errors)
    return 0, configs


def fixed(pair, root):
    cases = [(k, v) for k in LIMITS + CHUNKS
             for v in ("0", "bad", "16", "1kb", "-1", "256", "4294967296")]
    cases.extend((k, v) for k in ("randomize-inspection-range", "randomize-chunk-range",
                                   "decompression-time-limit", "lzma-enabled")
                 for v in ("100", "101", "0x10", "+2", "1.5", " 9", "on", "off", "1e2"))
    cases.extend([("compression-bomb-count", "255.01"), ("toserver-chunk-size", "0X10kb"),
                  ("decompression-time-limit", "1000000"), ("decompression-time-limit", "1000001"),
                  ("lzma-enabled", "127"), ("lzma-enabled", "-128"), ("lzma-enabled", "128")])
    options = [[(TCP if key in CHUNKS else HTTP) + key + "=" + value] for key, value in cases]
    options.extend([
        [TCP + "randomize-chunk-size=no", TCP + "randomize-chunk-range=bad"],
        [HTTP + "randomize-inspection-sizes=no", HTTP + "randomize-inspection-range=bad"],
        [HTTP + "headers-limit=11", HTTP + "max-tx=27", HTTP + "lzma-enabled=3"],
        [HTTP + "decompression-time-limit=2kb", HTTP + "request-body-limit=bad"],
    ])
    failed = 0
    for i, args in enumerate(options):
        a, b = [run(binary, root, f"fixed-{i}-{j}", args) for j, binary in enumerate(pair)]
        assert a == b, (args, a, b)
        failed += a[0]
    print(f"Matched {len(options)} HTTP and TCP startup settings including {failed} failures")


def samples(pair, root):
    # Compare each size with its own base value and integer delta.
    # A zero HTTP range still reports both windows. Disabling the
    # setting suppresses the reports entirely.
    defaults = (32768, 4096, 32768, 4096)
    custom = (4000, 2048, 1024, 512)
    args = [TCP + "toserver-chunk-size=1kb", TCP + "toclient-chunk-size=4kb",
            HTTP + "request-body-minimal-inspect-size=4000", HTTP + "request-body-inspect-window=2kb",
            HTTP + "response-body-minimal-inspect-size=1kb", HTTP + "response-body-inspect-window=512"]
    profiles = [
        ([], [("default", defaults, 10)], (2560, 2560), 10),
        ([TCP + "randomize-chunk-size=no", HTTP + "randomize-inspection-sizes=no"], [], (2560, 2560), 0),
    ]
    for tcp, http in ((0, 0), (20, 30), (99, 100)):
        opts = [*args, TCP + f"randomize-chunk-range={tcp}", HTTP + f"randomize-inspection-range={http}"]
        profiles.append((opts, [("default", custom, http)], (1024, 4096), tcp))
    profiles.append(([], [("default", (32768, 128, 32768, 4096), 0),
                          ("office", (32768, 4096, 32768, 1024), 10)], (2560, 2560), 10))
    draws = 8
    for index, (args, servers, chunks, spread) in enumerate(profiles):
        if len(servers) > 1:
            (root / "test.yaml").write_text(SETTINGS + SERVERS)
        expected = {}
        for name, sizes, width in servers:
            for direction, offset in (("request", 0), ("response", 2)):
                for i in range(2):
                    expected[name, direction, i] = sizes[offset + i], width
        for direction, size in zip(("toserver", "toclient"), chunks):
            expected[direction] = size, spread
        for j, binary in enumerate(pair):
            seen = {key: set() for key in expected}
            for n in range(draws):
                code, messages = run(binary, root, f"random-{index}-{j}-{n}", args, True)
                assert code == 0, messages
                actual = []
                for module, msg in messages:
                    if m := CHUNK.fullmatch(msg):
                        assert module == "stream-tcp", module
                        actual.append((m[1], int(m[2])))
                    else:
                        m = WINDOW.fullmatch(msg)
                        assert m and module == "app-layer-htp", (module, msg)
                        actual.extend(((m[1], m[2], i), int(m[3 + i])) for i in range(2))
                assert [key for key, _ in actual] == list(expected), (args, messages)
                for key, value in actual:
                    base, width = expected[key]
                    assert abs(value - base) <= base * width // 200, (key, value, base, width)
                    seen[key].add(value)
            for key, values in seen.items():
                assert (len(values) > 1) == (expected[key][1] > 0), (key, values)
    print(f"Checked {len(profiles) * draws} randomized startup pairs against per-server size bounds")


def check(reference, rust):
    with tempfile.TemporaryDirectory(prefix="inspection-sizes-", dir="target") as tmp:
        root = Path(tmp).resolve()
        (root / "test.yaml").write_text(SETTINGS)
        (root / "empty.rules").touch()
        fixed((reference, rust), root)
        samples((reference, rust), root)


if __name__ == "__main__":
    check(*sys.argv[1:])
