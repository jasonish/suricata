"""Compare DNS version precedence and per-process registration notices."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


INPUT = Path("../../verify/master/tests/dns-udp-z-flag-fp/suricatafpdnsdecoder.pcap")
CONFIG = """%YAML 1.1
---
logging:
  default-log-level: info
  outputs:
    - file:
        type: json
        filename: engine.log
outputs:
  - eve-log:
      enabled: yes
      types:
        - {entry}
"""


def cases():
    # An omitted options block differs from an empty one.
    for entry in ("dns", "dns:", "dns: {}", "dns: {enabled: yes}"):
        for env in (None, "2"):
            yield entry, env, None
    for version in ("2", "3", "02", "+2", " 2", "2 ", "0", "1", "4", "256", "bad", ""):
        yield "dns: {version: '" + version + "'}", "3" if version == "2" else "2", None
    yield "dns: {version: 3}", "3", "2"
    yield "dns: {version: 2}", "2", "3"
    yield "dns: {version: 2}\n        - doh2: {version: 2}", None, None
    yield "dns: {enabled: no, version: 2}\n        - dns: {version: 3}", "2", None


def run(binary, root, entry, env, override):
    root.mkdir()
    cfg = root / "input.yaml"
    cfg.write_text(CONFIG.format(entry=entry))
    environment = {k: v for k, v in os.environ.items()
                   if k != "SURICATA_EVE_DNS_VERSION" and not k.startswith("SC_LOG_")}
    if env is not None:
        environment["SURICATA_EVE_DNS_VERSION"] = env
    args = [binary, "-c", cfg, "-l", root, "--runmode", "single", "--no-random",
            "-r", INPUT, "-k", "none", "--disable-detection"]
    if override:
        args.extend(["--set", "outputs.0.eve-log.types.0.dns.version=" + override])
    subprocess.run(args, env=environment, capture_output=True, check=True, timeout=20)
    notices = []
    for line in (root / "engine.log").read_text().splitlines():
        event = json.loads(line)
        if event["engine"]["module"] == "output-json-dns":
            notices.append((event["log_level"], event["engine"]["message"]))
    dns = []
    for line in (root / "eve.json").read_text().splitlines():
        event = json.loads(line)
        if event["event_type"] == "dns":
            dns.append((event.get("pcap_cnt"), event["dns"]))
    assert dns, root
    return notices, dns


def check(reference, rust):
    root = Path(tempfile.mkdtemp(prefix="dns-logging.", dir="target")).resolve()
    print(root, flush=True)
    count = records = 0
    for i, case in enumerate(cases()):
        expected = run(reference, root / f"{i}-reference", *case)
        actual = run(rust, root / f"{i}-rust", *case)
        assert actual == expected, (i, case, actual[0], expected[0])
        count += 1
        records += len(expected[1])
    print(f"Matched {count} DNS version and startup checks, {records} ordered DNS records")


if __name__ == "__main__":
    check(*sys.argv[1:])
