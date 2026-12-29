"""Compare FTP transaction budgets, parser failure policies and EVE delivery."""
from itertools import product
from pathlib import Path
import sys
import tempfile

from audit_records import compare
from check_exceptions import POLICIES, SETTINGS, TESTS, decisions, replay


def scenarios():
    for number, ips in product((1, 3), (False, True)):
        name = f"bug-8489-{number:02d}"
        capture = Path("bug-8489") / name / (name + ".pcap")
        # Either a TCP packet group or an FTP response group can keep
        # the last completed exchange until the peer inspects it.
        rules = (TESTS / capture).with_name("ftp-events.rules").read_text().splitlines()
        response, request = [line for line in rules if line.startswith("alert")]
        groups = {"none": "", "request": request, "response": response,
                  "both": response + "\n" + request, "tcp": "alert tcp any any -> any any (ack:0; sid:99;)",
                  "command": 'alert ftp any any -> any any (ftp.command; content:"NOOP"; sid:111;)'}
        for group, content in groups.items():
            for limit in range(4):
                yield capture, ips, group, content, limit, "ignore", True
            if group in ("tcp", "command"):
                continue
            # Hit the boundary and retain a pending alert. Disable the
            # FTP logger separately to check the inspection lifetime.
            limit = int(number == 3) + int(not ips and group in ("both", "response"))
            for policy, logging in product(POLICIES, (False, True)):
                if policy == "reject-both" or policy == "ignore" and logging:
                    continue
                yield capture, ips, group, content, limit, policy, logging


def check(reference, rust):
    cases = records = 0
    with tempfile.TemporaryDirectory(prefix="ftp-limits.", dir="target") as temp:
        root = Path(temp).resolve()
        for capture, ips, group, content, limit, policy, logging in scenarios():
            config = SETTINGS
            if logging:
                config = config.replace("        - flow", "        - ftp\n        - anomaly\n        - flow")
            (root / "config.yaml").write_text(config)
            (root / "test.rules").write_text(content + "\n")
            options = [f"app-layer.protocols.ftp.max-tx={limit}", "app-layer.error-policy=" + policy,
                       "stats.exception-policy.per-app-proto-errors=yes"]
            label = (capture, ips, group, limit, policy, logging)
            paths = [root / f"{cases}-{n}" for n in range(2)]
            a, b = [replay(binary, root, dest, capture, ips, options, rules="test.rules")
                    for binary, dest in zip((reference, rust), paths)]
            assert a and b, label
            left, right = decisions(a), decisions(b)
            for key in left:
                assert left[key] == right[key], (label, key)
            delta, count, _ = compare(*(dest / "eve.json" for dest in paths))
            assert not delta and count, (label, delta)
            cases += 1
            records += count
    print(f"Matched {cases} FTP transaction limits and error policies, {records} records and counters")


if __name__ == "__main__":
    check(*[Path(arg).resolve() for arg in sys.argv[1:]])
