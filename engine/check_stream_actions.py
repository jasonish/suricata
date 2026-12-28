"""Compare TCP stream decisions and companion packet rules in both inspection modes."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import tempfile

from check_application_thresholds import application_captures, compare_rules


INPUTS = (
    ("web", "GET"), ("web", "200"), ("http2-keywords", "|00|"),
    ("tls-random-6989", "|03|"), ("ssh-hassh", "SSH"), ("ftp-quit", "|0d|"),
    ("smtp-no-helo-quit", "|0d|"), ("pgsql-simple-query-rollback", "|00|"),
    ("dns-frames", "|00|"), ("llmnr-tcp-reassembly", "|00|"),
    ("websocket-ping", "|0d|"), ("smb-named-pipe-ascii", "|00|"),
)


PAYLOADS = (
    ("ftp", "ftp-quit", "QUIT"), ("smtp", "smtp-no-helo-quit", "QUIT"),
    ("smb", "smb-named-pipe-ascii", "SMB"), ("tls", "tls-random-6989", "|03|"),
    ("ssh", "ssh-banner-only", "SSH"), ("ssh", "ssh-hassh", "SSH"),
    ("ssh", "ssh-hassh-reassembled", "SSH"),
    *((proto, "web", text) for proto in ("http", "http1") for text in ("GET", "200")),
    *((proto, "http2-keywords", "|00|") for proto in ("http", "http2")),
    *(("ftp-data", f"ftp-{operation}-{mode}", "root") for operation in ("upload", "download")
      for mode in ("active", "passive")),
)


def signatures(kind, header, content, option, application=False):
    # A decision can suppress the other match, change its packet
    # verdict, or affect later packets in this flow.
    prefix = f'{header} any any -> any any ({option}content:"{content}";'
    companion = f"alert {prefix} sid:2;)\n"
    actions = (("pass", ""), ("pass", "alert;"), ("drop", ""),
               ("drop:packet", ""), ("drop", "noalert;"))
    if application:
        actions += (("alert", ""), ("pass:packet", ""))
    for action, modifier in actions:
        name = f"{kind}-{action.replace(':', '-')}{modifier.rstrip(';')}"
        yield name, f"{action} {prefix} {modifier} sid:1;)\n" + companion, ""
    for action in ("pass", "drop"):
        directives = ("rate_filter gen_id 1, sig_id 1, track by_src, count 1, seconds 60, "
                      f"new_action {action}, timeout 30\n")
        yield f"{kind}-rate-{action}", f"alert {prefix} sid:1;)\n" + companion, directives
    if not application and header != "tcp-stream":
        return
    for action in ("pass", "pass:packet", "drop", "drop:packet", "alert"):
        rule = f"{action} {prefix} sid:1;)\n"
        for proto, modifier in (("tcp", "dsize:>0; "), ("ip", "")):
            name = f"{kind}-mixed-{action.replace(':', '-')}-{proto}"
            yield name, rule + f"alert {proto} any any -> any any ({modifier}sid:2;)\n", ""


def cases():
    for label, content in INPUTS:
        for kind, header, option in (("stream", "tcp-stream", ""), ("only", "tcp", "flow:only_stream; "),
                                     ("ordinary", "tcp", "")):
            yield label, "tcp", signatures(kind, header, content, option)
    for header, label, content in PAYLOADS:
        yield label, header, signatures("raw", header, content, "", True)
        yield label, header, signatures("dsize", header, content, "dsize:>0; ", True)


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="stream-actions.", dir="target")).resolve()
    print(root, flush=True)
    captures = application_captures(root)

    def run(entry):
        index, (label, proto, tests) = entry
        limits = (None, 1, 4) if proto in ("http", "http1", "http2") else (None,)
        result = []
        for mode, rules, directives in tests:
            for limit in limits:
                folder = root / f"{index}-{label}-{mode}-{limit}"
                result.extend(compare_rules(reference, native, folder, captures[label], proto,
                                            rules, directives, limit=limit))
        return result

    with ThreadPoolExecutor(max_workers=4) as workers:
        pairs = [pair for group in workers.map(run, enumerate(cases())) for pair in group]
    records, suppressed = map(sum, zip(*pairs))
    count = len(pairs)
    totals = count, records, suppressed
    assert totals == (2948, 41559, 690), totals
    print(f"Matched {count} stream action comparisons, {records} records and {suppressed} suppressed alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
