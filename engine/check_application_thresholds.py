"""Compare signature, group and global filters and rate changes in IDS and IPS."""
from pathlib import Path
import sys
import tempfile

from check_application_actions import APPLICATIONS, CONFIG, FRAMES, HOOKS, HTTP, replay
from check_protocol_packets import capture_paths, compare_order


CASES = HTTP + APPLICATIONS + HOOKS + FRAMES + (
    ("tls", "tls-random-6989", ("tls.version:1.2;",)),
    ("ssh", "ssh-banner-only", ('ssh.software; bsize:>0;',)),
    ("tcp-stream", "web", ('content:"GET";',)),
    ("tcp", "http2-keywords", ('dsize:>0;',)),
    ("ftp-data", "ftp-download-active", ("flow:established,to_client; ftpdata_command:retr;",)),
    ("ftp-data", "ftp-download-passive", ("flow:established,to_client; ftpdata_command:retr;",)),
    ("ftp-data", "ftp-upload-active", ("flow:established,to_server; ftpdata_command:stor;",)),
    ("ftp-data", "ftp-upload-passive", ("flow:established,to_server; ftpdata_command:stor;",)),
    ("tftp", "output-eve-tftp-01", ("",)),
    ("dns", "dns-frames", ("dns.query; bsize:>0;",)),
)
GLOBAL = "event_filter gen_id 0, sig_id 0, type limit, track by_src, count 1, seconds 60\n"
GROUP = "threshold gen_id 1, sig_id 0, type both, track by_dst, count 2, seconds 60\n"
SPECIFIC = "event_filter gen_id 1, sig_id 1, type threshold, track by_src, count 2, seconds 60\n"
LIMIT = "threshold:type limit, track by_src, count 1, seconds 60;"
DETECTION = "detection_filter:track by_src, count 1, seconds 60;"
FILTERS = {
    "signature": (LIMIT, DETECTION, ""),
    "global": ("", "", GLOBAL),
    "group": (LIMIT, "", GROUP),
    "override": (DETECTION, "", GLOBAL + SPECIFIC),
    "suppress": ("", "", "suppress gen_id 1, sig_id 1\n"),
    **{action: ("", "", "rate_filter gen_id 1, sig_id 1, track by_src, count 1, seconds 60, "
                       f"new_action {action}, timeout 30\n") for action in ("alert", "drop", "pass")},
}


def compare_rules(reference, native, folder, capture, proto, text, directives, *, limit=None, loaded=2):
    name = folder.name
    folder.mkdir()
    settings = CONFIG.replace("VERDICT", "yes")
    if limit is not None:
        settings += f"detect: {{guess-applayer-tx: yes, stream-tx-log-limit: {limit}}}\n"
    if proto == "enip":
        settings = settings.replace("new: 500, closed: 500",
            "new: 410000000, established: 410000000, closed: 410000000")
    if directives:
        path = folder / "threshold.config"
        path.write_text(directives)
        settings += f"threshold-file: {path}\n"
    (folder / "test.yaml").write_text(settings)
    rules = folder / f"{proto.partition(':')[0]}.rules"
    rules.write_text(text)
    for inline in (False, True):
        a, b = (replay(binary, folder / f"{int(inline)}-{side}", capture, rules, inline, loaded=loaded)
                for side, binary in (("reference", reference), ("rust", native)))
        log = (folder / f"{int(inline)}-rust" / "log").read_text()
        assert "Error loading threshold configuration" not in log, name
        compare_order(f"{name}-{int(inline)}", a[0], b[0])
        assert a[1:] == b[1:], (name, a[1:], b[1:])
        yield a[3], a[1].get("alerts_suppressed", 0)


def application_captures(root):
    captures = capture_paths(root)
    tests = Path("../../verify/master/tests")
    for proto, label, _ in CASES:
        if label not in captures:
            captures[label] = (tests / "ftp" if proto == "ftp-data" else tests) / label / "input.pcap"
    return captures


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="application-thresholds.", dir="target")).resolve()
    print(root, flush=True)
    captures = application_captures(root)
    count = records = suppressed = 0
    for index, (proto, label, predicates) in enumerate(CASES):
        for mode, (first, second, directives) in FILTERS.items():
            name = f"{index}-{proto}-{label}-{mode}".replace(":", "-")
            folder = root / name
            text = "".join(
                f"alert {proto} any any -> any any ({predicates[0]} {condition} sid:{sid};)\n"
                for sid, condition in enumerate((first, second), 1))
            for emitted, silent in compare_rules(reference, native, folder, captures[label], proto, text, directives):
                records += emitted
                suppressed += silent
                count += 1
    assert (count, records, suppressed) == (1184, 19293, 9327), (count, records, suppressed)
    print(f"Matched {count} threshold comparisons, {records} records and {suppressed} suppressed alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
