"""Compare FTP transaction budgets, parser failure policies and EVE delivery."""
from itertools import product
from pathlib import Path
import sys
import tempfile

from audit_records import compare
from check_exceptions import POLICIES, SETTINGS, TESTS, decisions, replay
from check_frames import capture_path
from check_ftp_channels import fixture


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


def memory_cases(root):
    # Check state, transaction, command copy, reply and active port
    # storage, including retirement of a reply before the next request.
    controls = ("ftp-quit", "ftp-port-memcap", "bug-8489/bug-8489-01", "bug-8489/bug-8489-03",
                "ftp-epsv", "detect-ftp/ftp-reply-01")
    sizes = (0, 1, 71, 72, 199, 200, 204, 205, 208, 215, 223, 224, 225, 228, 240, 256, 300,
             340, 351, 352, 360, 380, 396, 400, 424, 448, 456, 480, 500, 512, 600, 720, 800,
             1024, 2000, 4096, 10000)
    for case in controls:
        capture = capture_path(case)
        for size in sizes:
            yield capture, f"memcap={size}", "auto"
        if case == "ftp-quit":
            for n in (*range(11), 16, 32, 64, 128):
                yield capture, f"max-line-length={n}", "auto"

    # LIST has no file buffer. The other two commands open a file
    # after the data state is admitted. Exercise both exact boundaries.
    for cmd, empty in product(("RETR", "STOR", "LIST"), (False, True)):
        side = int(cmd != "STOR")
        packets = [(side, 24, b"hi"), (1 - side, 16, b""),
                   (side, 17, b""), (1 - side, 17, b""), (side, 16, b"")]
        capture = root / f"{cmd}-{empty}.pcap"
        fixture(capture, cmd.encode(), [] if empty else packets)
        for size in (0, 1, 72, 199, 200, 201, 207, 208, 209, 220, 224, 239, 246, 248, 260, 264,
                     265, 287, 288, 300, 340, 350, 380, 409, 410, 439, 440, 512, 600, 4096,
                     4348, 4363, 4364, 4365, 4379, 4380, 5000):
            yield capture, f"memcap={size}", "auto"
        if not empty:
            for size, policy in product((1, 72, 200, 280, 512, 4363, 4364),
                                        ("ignore", "pass-packet", "pass-flow", "bypass",
                                         "drop-packet", "drop-flow")):
                yield capture, f"memcap={size}", policy

    # A failed first allocation leaves no file. A failed append logs
    # an ERROR file with the attempted length. The denial counter also
    # records a failed speculative growth followed by a smaller success.
    for cmd, size in product(("STOR", "RETR"), (4096, 4097, 12288, 17408, 67100)):
        capture = root / f"{cmd}-{size}.pcap"
        side = int(cmd == "RETR")
        packets = []
        for off in range(0, size, 1024):
            packets.extend([(side, 24, b"x" * min(1024, size - off)), (1 - side, 16, b"")])
        packets.extend([(side, 17, b""), (1 - side, 17, b""), (side, 16, b"")])
        fixture(capture, cmd.encode(), packets)
        for limit in (4363, 4364, 5000, 8192, 8427, 8428, 8460, 9000, 13000, 16700, 21000, 66000, 100000):
            yield capture, f"memcap={limit}", "auto"


def memory(reference, rust):
    with tempfile.TemporaryDirectory(prefix="ftp-memory.", dir="target") as temp:
        root = Path(temp).resolve()
        config = SETTINGS.replace("        - flow", "        - ftp\n        - files\n        - anomaly\n        - flow")
        (root / "config.yaml").write_text(config)
        (root / "empty.rules").touch()
        cases = records = 0
        for (capture, setting, policy), ips in product(memory_cases(root), (False, True)):
            label = (capture.name, setting, policy, ips)
            options = ["app-layer.protocols.ftp." + setting, "app-layer.error-policy=" + policy,
                       "stats.exception-policy.per-app-proto-errors=yes"]
            paths = [root / f"{cases}-{n}" for n in range(2)]
            # Keep the flow hash fixed. Shutdown may otherwise retire
            # the control flow before its empty data stream claims it.
            results = [replay(binary, root, path, capture, ips, options, no_random=True)
                       for binary, path in zip((reference, rust), paths)]
            assert all(results), label
            diff, count, _ = compare(*(path / "eve.json" for path in paths))
            assert not diff and count, (label, diff)
            left, right = map(decisions, results)
            for key in left:
                assert left[key] == right[key], (label, key)
            pool = [next(e["stats"]["ftp"] for e in reversed(log) if e["event_type"] == "stats")
                    for log in results]
            assert pool[0] == pool[1], (label, pool)
            cases += 1
            records += count
        print(f"Matched {cases} FTP memory and line limits, {records} records and counters", flush=True)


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
    programs = [Path(arg).resolve() for arg in sys.argv[1:]]
    check(*programs)
    memory(*programs)
