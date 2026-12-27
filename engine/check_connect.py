"""Compare HTTP CONNECT handoff and protocol packet alerts on both TCP paths."""
from collections import Counter
from pathlib import Path
import sys
import tempfile

from check_protocol_packets import configuration, pair


RULES = """alert tcp any any -> any any (sid:1;)
alert http any any -> any any (sid:2;)
alert tls any any -> any any (sid:3;)
alert tcp any any -> any any (app-layer-protocol:http; sid:4;)
alert tcp any any -> any any (app-layer-protocol:tls; sid:5;)
alert tcp any any -> any any (dsize:>0; sid:6;)
"""


def check(reference, native):
    capture = Path("../../verify/master/tests/bug-2482-01/proxyCONNECT_443.pcap")
    root = Path(tempfile.mkdtemp(prefix="connect.", dir="target")).resolve()
    print(root, flush=True)
    configuration(root)
    rules = root / "connect.rules"
    rules.write_text(RULES)
    pairs = alerts = flows = guesses = 0
    for inline in (False, True):
        # Include late protocol changes, guessed transactions during the
        # switch, and TLS alerts emitted on ACKs, resets and at timeout.
        expected = (522, 1138, 12119, 407, 675, 1144) if inline else (524, 1008, 11945, 141, 334, 1157)
        for limit in (None, 0, 1, 4, 16, 255):
            label = f"{'inline' if inline else 'passive'}-{limit}"
            wire, grouped, count, total, guessed = pair(
                reference, native, root, label, capture, rules, inline, limit, limit is not None)
            rules_seen = Counter(r["alert"]["signature_id"] for rows in grouped.values()
                                 for r in rows if r["event_type"] == "alert")
            assert tuple(rules_seen[i] for i in range(1, 7)) == expected, (label, rules_seen)
            assert (len(wire), total) == (15731 if inline else 14833, 265), label
            assert bool(guessed) == bool(limit), (label, guessed)
            pairs += 1
            alerts += count
            flows += total
            guesses += guessed
    print(f"Matched {pairs} proxy replays with {alerts} alerts, {guesses} guessed transactions and {flows} flows")


if __name__ == "__main__":
    check(*sys.argv[1:])
