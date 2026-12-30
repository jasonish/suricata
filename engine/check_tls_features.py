"""Compare compiled TLS fingerprint support, configuration and rule registration."""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from check_regressions import record_difference, replay
from check_shipped_rules import SUMMARY, TESTS


FEATURES = ("ja3", "ja4")
CONFIG = """%YAML 1.1
---
rule-files: []
outputs:
  - eve-log:
      enabled: yes
      types: [alert, {tls: {extended: yes}}, quic, flow, stats]
"""
KEYWORDS = ("ja3.hash", "ja3.string", "ja3s.hash", "ja3s.string", "ja4.hash")


def invoke(binary, root, *args):
    result = subprocess.run([binary, "-l", root, "-c", "test.yaml", "--no-random", *args],
                            cwd=root, capture_output=True, text=True, timeout=30)
    if result.returncode not in (0, 1):
        raise AssertionError((binary, args, result.returncode))
    return result


def built(binary):
    text = subprocess.check_output([binary, "--build-info"], text=True, timeout=30)
    tokens = re.search(r"^Features: (.*)$", text, re.MULTILINE).group(1).split()
    provided = []
    for feature in FEATURES:
        name = feature.upper()
        status = re.search(rf"^ +{name} support:\s+(yes|no)$", text, re.MULTILINE).group(1)
        assert (f"HAVE_{name}" in tokens) == (status == "yes"), (binary, name)
        if status == "yes":
            provided.append(feature)
    return provided


def options(*settings):
    return [arg for value in settings for arg in ("--set", "app-layer.protocols.tls." + value)]


def profiles():
    yield []
    yield ["--disable-hashing"]
    for field in ("enabled", "tcp.enabled"):
        for value in ("yes", "no", "detection-only"):
            yield options(f"{field}={value}")
    for name in FEATURES:
        for value in ("yes", "auto", "no", "Off", "FALSE", "0", "1"):
            yield options(f"{name}-fingerprints={value}")
        yield options(f"{name}-fingerprints=no", f"{name}-fingerprints=auto")
    yield options("ja3-fingerprints=no", "ja4-fingerprints=no")


def advertised(binary, root, args):
    proc = invoke(binary, root, "--dump-features", *args)
    assert proc.returncode == 0, (binary, args)
    # Match the inventory check's handling of startup diagnostics.
    return [line for line in proc.stdout.splitlines()
            if not line.startswith(("Notice:", "Info:", "Warning:"))]


def load(binary, root, args, fatal):
    result = invoke(binary, root, "-T", "-v", "-S", "test.rules", *args,
                    *(["--init-errors-fatal"] if fatal else []))
    logs = result.stdout + result.stderr
    match = SUMMARY.search(logs)
    counts = tuple(map(int, match.groups())) if match else None
    missing = tuple(re.findall(r"no (JA[34]) support built in", logs))
    return result.returncode, counts, missing


def declarations(root):
    for name in KEYWORDS:
        feature = name[:3]
        for proto in ("tls", "quic", "ip"):
            for guard in ("", f"requires:feature {feature}; ", f"requires:keyword {name}; "):
                body = f"{guard}{name}; bsize:>0;"
                (root / "test.rules").write_text(
                    f"alert {proto} any any -> any any ({body} sid:1;)" + "\n"
                    "alert tcp any any -> any any (dsize:>0; sid:2;)\n")
                for args in ([], options(f"{feature}-fingerprints=Off"), ["--disable-hashing"]):
                    for fatal in (False, True):
                        yield proto, body, args, fatal


def traffic(root):
    for protocol, source in (("tls", "tls/tls-fingerprint-alert"), ("quic", "quic-ietf-ja3")):
        shutil.copyfile(TESTS / source / "input.pcap", root / "test.pcap")
        for guarded in (False, True):
            rules = "".join(
                f"alert {protocol} any any -> any any (requires:feature {key[:3]}; "
                f"{key}; bsize:>0; sid:{sid};)\n" for sid, key in enumerate(KEYWORDS, 1))
            (root / "test.rules").write_text(rules if guarded else "")
            base = ["-k", "none", "--no-random", "--init-errors-fatal"]
            for value in ("yes", "auto", "off", "1"):
                args = options(*(f"{name}-fingerprints={value}" for name in FEATURES))
                yield protocol, guarded, value, base + args
            yield protocol, guarded, "disable", [*base, "--disable-hashing"]


def check(reference, rust, root):
    binaries = reference, rust
    features = built(reference)
    assert features == built(rust), (features, built(rust))
    (root / "test.yaml").write_text(CONFIG)
    for i, args in enumerate(profiles(), 1):
        a, b = (advertised(binary, root, args) for binary in binaries)
        assert a == b, (args, a, b)
        if not args:
            assert a == [f"provided feature name: {feature}" for feature in features], a
    print(f"Matched {i} feature profiles with {features}")
    for i, (proto, body, args, fatal) in enumerate(declarations(root), 1):
        a, b = (load(binary, root, args, fatal) for binary in binaries)
        assert a == b, (proto, body, args, fatal, a, b)
    print(f"Matched {i} direct, guarded and disabled keyword declarations")
    for i, (protocol, guarded, value, args) in enumerate(traffic(root), 1):
        a, b = (replay(binary, root, args, f"{i}-{side}") for side, binary in enumerate(binaries))
        assert a["counts"].get(protocol), (protocol, guarded, value, a["counts"])
        if a != b:
            diff = record_difference(root / f"{i}-0/eve.json", root / f"{i}-1/eve.json")
            raise AssertionError((protocol, guarded, value, diff))
    print(f"Matched {i} TLS and QUIC replays")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="tls-features-") as work:
        check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(work).resolve())
