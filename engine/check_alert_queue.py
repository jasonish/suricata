"""Compare packet and application matches sharing a bounded alert queue."""
from concurrent.futures import ThreadPoolExecutor
from collections import defaultdict
from itertools import chain, permutations, product
from pathlib import Path
import sys
import tempfile

import check_application_actions as actions
from check_protocol_packets import capture_paths, compare_order, ordered, run_capture


def groups(proto, label, predicate):
    app = proto.partition(":")[0]
    udp = app in ("ntp", "snmp", "dhcp", "quic", "tftp", "ike", "bittorrent-dht")
    transport = "udp" if udp or label in ("sip-options-method", "dns-frames") else "tcp"

    def packet(sid, action="alert"):
        return f"{action} {transport} any any -> any any (dsize:>0; sid:{sid};)\n"

    def transaction(sid, action="alert"):
        return f"{action} {proto} any any -> any any ({predicate} sid:{sid};)\n"

    # A packet match can precede, follow or split the transaction matches.
    # Exercise a queue smaller than the result set and a non-truncating one.
    for limit in (1, 3, 6):
        yield limit, False, packet(1) + transaction(2) + transaction(3) + transaction(4)
        yield limit, False, transaction(1) + packet(2) + transaction(3) + packet(4)
        yield limit, False, transaction(1) + transaction(2) + transaction(3) + packet(4)
    for action in ("pass:packet", "drop:packet"):
        yield 2, True, packet(1, action) + transaction(2) + transaction(3) + packet(4)
        yield 2, True, transaction(1, action) + packet(2) + transaction(3) + packet(4)


def comparisons():
    fields = defaultdict(list)
    for proto, label, tests in chain(actions.HTTP, actions.APPLICATIONS, actions.HOOKS, actions.FRAMES):
        for group, inline in product(groups(proto, label, tests[0]), (False, True)):
            yield proto, label, *group, inline
        for test in tests:
            if (proto, test) not in fields[label]:
                fields[label].append((proto, test))

    # A frame and a transaction may reach the same logger in either
    # order. Interleave their signature ranks across the queue cutoff.
    for label, pairs in fields.items():
        for (first, one), (second, two) in permutations(pairs, 2):
            for action in ("alert", "pass:packet", "drop:packet"):
                text = (
                    f"{action} {first} any any -> any any ({one} sid:1;)\n"
                    f"alert {second} any any -> any any ({two} sid:2;)\n"
                    f"alert {first} any any -> any any ({one} sid:3;)\n"
                    f"alert {second} any any -> any any ({two} sid:4;)\n"
                )
                limits = (1, 2, 3, 4) if action == "alert" else (1, 4)
                for limit, inline in product(limits, (False, True)):
                    yield first, label, limit, True, text, inline


def replay(binary, out, capture, rules, inline):
    rows = run_capture(binary, out, capture, rules, inline)
    stats = next(row["stats"] for row in reversed(rows) if "stats" in row)
    detect = stats["detect"]
    engine, = detect["engines"]
    assert (engine["rules_loaded"], engine["rules_failed"], engine["rules_skipped"]) == (4, 0, 0)
    del engine["last_reload"]
    return (ordered([row for row in rows if "stats" not in row]), detect, stats.get("ips"),
            (out / "alerts-fast.log").read_bytes())


def check(reference, rust):
    with tempfile.TemporaryDirectory(prefix="alert-queue.") as temp:
        root = Path(temp).resolve()
        captures = capture_paths(root)
        for label in ("smb2-named-pipe-unicode", "smb3-01"):
            captures[label] = Path("../../verify/master/tests") / label / "input.pcap"
        jobs = list(comparisons())

        def compare(job):
            proto, label, limit, verdict, text, inline = job
            name = f"{proto} {label} limit={limit} inline={inline} {text.strip()}"
            config = actions.CONFIG.replace("VERDICT", "yes" if verdict else "no")
            config = config.replace("packet-alert-max: 250", f"packet-alert-max: {limit}")
            if proto == "enip":
                config = config.replace("new: 500, closed: 500",
                                        "new: 410000000, established: 410000000, closed: 410000000")
            config += "  - fast:\n      enabled: yes\n      filename: alerts-fast.log\n"
            with tempfile.TemporaryDirectory(dir=root) as tmp:
                path = Path(tmp)
                (path / "test.yaml").write_text(config)
                rules = path / f"{proto.partition(':')[0]}.rules"
                rules.write_text(text)
                a, b = (replay(exe, path / side, captures[label], rules, inline)
                        for side, exe in (("reference", reference), ("rust", rust)))
            compare_order(name, a[0], b[0])
            assert a[1:3] == b[1:3], (name, a[1:3], b[1:3])
            assert a[3] == b[3], f"{name} fast output differs"
            return a[1]["alert_queue_overflow"], a[3].count(b"\n")

        with ThreadPoolExecutor(max_workers=4) as workers:
            overflow, alerts = map(sum, zip(*workers.map(compare, jobs)))
        assert overflow and alerts
        print(f"Matched {len(jobs)} alert queue comparisons, {overflow} overflows, "
              f"{alerts} fast log lines, ordered EVE records and detection and IPS counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
