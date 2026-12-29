"""Compare DNS version precedence, record filters, formats and registration notices."""
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from audit_records import compare
from check_record_lists import dns_requests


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


def filters():
    # Two A and two AAAA messages. The A response also contains aliases.
    for version, request, response in [(2, "query", "answer"), (3, "request", "response")]:
        for settings, queries, replies in [
                ("requests: yes, responses: no", 2, 0),
                ("requests: no, responses: on", 0, 2),
                ("requests: OFF, responses: 0", 0, 0),
                ("requests: 1, responses: invalid", 2, 0),
                ("requests: invalid, responses: TRUE", 0, 2),
                ("requests: no", 0, 2), ("responses: no", 2, 0),
                ("formats: [grouped]", 2, 2), ("formats: [detailed]", 2, 2),
                ("formats: []", 2, 2), ("formats: wrong", 2, 2),
                ("formats: [wrong]", 2, 2), ("formats: [wrong, grouped]", 2, 2),
                ("formats: [wrong], responses: no", 2, 0),
                ("types: []", 0, 0), ("types: A", 0, 0),
                ("types: [a]", 1, 1), ("types: [AAAA]", 1, 1),
                ("types: [unassigned]", 0, 0), ("types: [a, AAAA]", 2, 2),
                ("types: [A], formats: [wrong]", 1, 1)]:
            entry = f"dns: {{version: {version}, {settings}}}"
            yield (entry, None, None), Counter({request: queries, response: replies})


def doh2():
    for capture, transactions, direction in [
            ("dns-over-http2/dns_over_https.pcap", 4, "response"),
            ("bug-9117-doh2-split-data/input.pcap", 1, "request"),
            ("http2-h2c-doh2-force-proto-change/input.pcap", 1, "request")]:
        for option in ("", "requests: no", "responses: no", "types: [a]", "types: []",
                       "formats: [wrong]", "version: 2", "formats: [grouped]"):
            entry = "http2\n        - doh2" + (": {" + option + "}" if option else "")
            yield (entry, None, None, INPUT.parents[1] / capture), transactions, direction, option


def run(binary, root, entry, env, override, capture=INPUT):
    root.mkdir()
    cfg = root / "input.yaml"
    cfg.write_text(CONFIG.format(entry=entry))
    environment = {k: v for k, v in os.environ.items()
                   if k != "SURICATA_EVE_DNS_VERSION" and not k.startswith("SC_LOG_")}
    if env is not None:
        environment["SURICATA_EVE_DNS_VERSION"] = env
    args = [binary, "-c", cfg, "-l", root, "--runmode", "single", "--no-random",
            "-r", capture, "-k", "none", "--disable-detection"]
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
            dns.append((event.get("pcap_cnt"), event.get("dns")))
    return notices, dns


def check(reference, rust):
    root = Path(tempfile.mkdtemp(prefix="dns-logging.", dir="target")).resolve()
    print(root, flush=True)
    count = records = 0

    def pair(case):
        nonlocal count, records
        left, right = root / f"{count}-reference", root / f"{count}-rust"
        expected = run(reference, left, *case)
        actual = run(rust, right, *case)
        assert actual == expected, (count, case, actual[0], expected[0])
        diff, _, _ = compare(left / "eve.json", right / "eve.json")
        assert not diff, (count, case, diff)
        count += 1
        records += len(expected[1])
        return [dns for _, dns in expected[1]]

    for case in cases():
        assert pair(case), case
    for case, totals in filters():
        assert Counter(row["type"] for row in pair(case)) == totals, case

    mixed = root / "questions.pcap"
    dns_requests(mixed, second_type=28)
    for version in (2, 3):
        for rrtype in ("A", "AAAA"):
            entry = f"dns: {{version: {version}, types: [{rrtype}]}}"
            rows = pair((entry, None, None, mixed))
            # v2 stops when its first question is excluded. v3 checks all.
            if version == 2:
                assert [r["rrtype"] for r in rows] == (["A"] if rrtype == "A" else [])
            else:
                assert len(rows) == 1 and [q["rrtype"] for q in rows[0]["queries"]] == [rrtype]

    for case, total, direction, option in doh2():
        rows = pair(case)
        assert len(rows) == total, case
        if option in ("types: []", direction + "s: no"):
            assert not any(rows), case
        elif option != "types: [a]":
            assert all(row["type"] == direction for row in rows), case
    print(f"Matched {count} DNS and DoH2 filter and startup checks, {records} ordered DNS records")


if __name__ == "__main__":
    check(*sys.argv[1:])
