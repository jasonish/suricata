"""Compare rule order, alert cutoffs, packet verdicts and persistent flow actions."""
from itertools import permutations, product
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from check_application_actions import CONFIG, replay
from check_directions import fixture as http
from check_protocol_packets import compare_order
from check_workers import fixture as datagrams


# The four entries in the configuration are mandatory. No reject
# signature or live input is involved in these comparisons.
ACTIONS = ("pass", "drop", "reject", "alert")
UDP = "udp", "dsize:>0;"
TCP = "tcp", "dsize:>0;"
HTTP = "http", 'http.uri; content:"upload";'
FRAME = "http", 'flow:to_server; frame:http1.request; content:"POST";'
DNS = "dns", 'dns.query; content:".";'

# Predicates in signature order (alert, drop, pass). Identical predicates
# isolate the cutoff within a single group. Mixed groups deliver matches
# at different stages of the same packet.
FIELDS = {
    "udp": (UDP,) * 3,
    "udp-flow": (("udp", ""),) * 3,
    "tcp": (TCP,) * 3,
    "http": (HTTP,) * 3,
    "http-drop": (TCP, HTTP, TCP),
    "http-pass": (TCP, TCP, HTTP),
    "http-alert": (HTTP, TCP, HTTP),
    "frame-alert": (FRAME, HTTP, TCP),
    "frame-drop": (HTTP, FRAME, HTTP),
    "dns-drop": (UDP, DNS, UDP),
    "dns-pass": (DNS, UDP, DNS),
}


def prepare(root, tests, case, order, explicit, drop="drop", stop="pass"):
    pcap = root / "test.pcap"
    if case.startswith("dns"):
        shutil.copyfile(tests / "dns/dns-udp-double-request-response/dns-udp-double-request-response.pcap", pcap)
    elif case.startswith("udp"):
        datagrams(pcap, hosts=2)
    else:
        http(pcap)
    (root / "test.yaml").write_text(CONFIG.replace("VERDICT", "yes") + "action-order: [" + ", ".join(order) + "]\n")
    options = [("alert", ""), (drop, ""), (stop, "alert;" if explicit else "")]
    (root / "test.rules").write_text("".join(
        f"{action} {proto} any any -> any any ({predicate} {extra} priority:{sid}; sid:{sid};)\n"
        for sid, ((action, extra), (proto, predicate)) in enumerate(zip(options, FIELDS[case]), 1)))


def profiles():
    for case, order, explicit in product(FIELDS, permutations(ACTIONS), (True, False)):
        if case == "udp" or order[-1] == "reject":
            yield case, order, explicit
    orders = [("pass", "drop", "alert", "reject"), ("drop", "pass", "alert", "reject"),
              ("alert", "drop", "pass", "reject")]
    for case, order, drop, stop in product(("http-drop", "http-pass", "frame-drop", "dns-drop", "dns-pass"),
                                          orders, ("drop:packet", "drop:flow"), ("pass:packet", "pass:flow")):
        yield case, order, True, drop, stop


def check(reference, native):
    tests = Path("../../verify/master/tests")
    pairs = records = 0
    with tempfile.TemporaryDirectory(prefix="action-order.") as folder:
        root = Path(folder)
        rules = root / "test.rules"
        for profile in profiles():
            prepare(root, tests, *profile)
            for inline in (False, True):
                a, b = (replay(binary, root / f"{pairs}-{side}", root / "test.pcap", rules, inline, loaded=3)
                        for side, binary in enumerate((reference, native)))
                compare_order((profile, inline), a[0], b[0])
                assert a[1:] == b[1:], (profile, inline, a[1:], b[1:])
                pairs += 1
                records += a[3]
        bad = ["[]", "[drop, pass]", "[pass, pass, reject, alert]", "[PASS, drop, reject, alert]",
               "[drop, pass, reject, alert, unknown]"]
        for order in bad:
            cfg = root / "test.yaml"
            cfg.write_text(CONFIG.replace("VERDICT", "yes") + f"action-order: {order}\n")
            for binary in (reference, native):
                result = subprocess.run([binary, "-T", "-c", cfg, "-S", rules, "-l", root],
                                        capture_output=True, timeout=30)
                assert result.returncode == 1, (binary, order, result.returncode)
    print(f"Matched {pairs} action order replays, {records} records, detection and IPS counters "
          f"and {len(bad)} invalid configurations")


if __name__ == "__main__":
    check(*sys.argv[1:])
