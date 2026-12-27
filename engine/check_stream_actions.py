"""Compare TCP stream decisions and companion packet rules in both inspection modes."""
from pathlib import Path
import sys
import tempfile

from check_application_thresholds import compare_rules
from check_protocol_packets import capture_paths


INPUTS = (
    ("web", "GET"), ("web", "200"), ("http2-keywords", "|00|"),
    ("tls-random-6989", "|03|"), ("ssh-hassh", "SSH"), ("ftp-quit", "|0d|"),
    ("smtp-no-helo-quit", "|0d|"), ("pgsql-simple-query-rollback", "|00|"),
    ("dns-frames", "|00|"), ("llmnr-tcp-reassembly", "|00|"),
    ("websocket-ping", "|0d|"), ("smb-named-pipe-ascii", "|00|"),
)


def signatures(content):
    # A decision can suppress the other match, change its packet
    # verdict, or affect later packets in this flow.
    for kind, header, option in (("stream", "tcp-stream", ""), ("only", "tcp", "flow:only_stream; "),
                                  ("ordinary", "tcp", "")):
        prefix = f'{header} any any -> any any ({option}content:"{content}";'
        companion = f"alert {prefix} sid:2;)\n"
        for action, modifier in (("pass", ""), ("pass", "alert;"), ("drop", ""),
                                 ("drop:packet", ""), ("drop", "noalert;")):
            name = f"{kind}-{action.replace(':', '-')}{modifier.rstrip(';')}"
            yield name, f"{action} {prefix} {modifier} sid:1;)\n" + companion, ""
        for action in ("pass", "drop"):
            directives = ("rate_filter gen_id 1, sig_id 1, track by_src, count 1, seconds 60, "
                          f"new_action {action}, timeout 30\n")
            yield f"{kind}-rate-{action}", f"alert {prefix} sid:1;)\n" + companion, directives
    for action in ("pass", "pass:packet", "drop", "drop:packet", "alert"):
        rule = f'{action} tcp-stream any any -> any any (content:"{content}"; sid:1;)\n'
        for proto, option in (("tcp", "dsize:>0; "), ("ip", "")):
            name = f"mixed-{action.replace(':', '-')}-{proto}"
            yield name, rule + f"alert {proto} any any -> any any ({option}sid:2;)\n", ""


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="stream-actions.", dir="target")).resolve()
    print(root, flush=True)
    captures = capture_paths(root)
    count = records = suppressed = 0
    for index, (label, content) in enumerate(INPUTS):
        for mode, rules, directives in signatures(content):
            folder = root / f"{index}-{label}-{mode}"
            for emitted, silent in compare_rules(reference, native, folder, captures[label], "tcp", rules, directives):
                count += 1
                records += emitted
                suppressed += silent
    assert (count, records, suppressed) == (744, 8818, 72), (count, records, suppressed)
    print(f"Matched {count} stream action comparisons, {records} records and {suppressed} suppressed alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
