"""Compare missing, present and nonmatching inspection buffers on real transactions."""
from collections import Counter
from pathlib import Path
import shutil
import sys
import tempfile

from check_frames import capture_path
from check_analysis_buffers import BUFFERS
from check_inspection_reports import FIELDS, HTTP_FIELDS
from check_transaction_buffers import CONFIG, options, CASES, VALUE_CASES, ruleset
from transaction_replay import compare_replay


EXTRA = [
    ("tls", "ja4-tls"),
    ("dns", "dns/dns-udp-double-request-response"),
    ("dns", "dns/dns-tcp-www-google-com"),
    ("mdns", "mdns"),
    ("llmnr", "llmnr/llmnr-sticky-buffers"),
    ("http", "http-all-headers"),
    ("http", "http2-range"),
    ("doh2", "http2-h2c-doh2-force-proto-change"),
]


def fields(proto):
    if proto == "http":
        return ["http." + s for s in HTTP_FIELDS if s != "header.raw"]
    if proto in FIELDS:
        return FIELDS[proto]
    return [field for p, field in BUFFERS if p == proto]


def predicates(proto, transformed):
    for field in fields(proto):
        if transformed:
            for test in ('absent;', 'absent:or_else; content:"nomatchtoken";',
                         'absent:or_else; content:!"nomatchtoken";', 'absent:or_else; pcre:"/./s";'):
                yield f"{field}; to_lowercase; {test}"
        else:
            for test in ('absent;', 'absent:or_else; bsize:>0;', 'absent:or_else; bsize:>20000;'):
                yield f"{field}; {test}"


def samples():
    return list(dict.fromkeys([(p, c) for p, c, _ in CASES + VALUE_CASES] + EXTRA))


def fixtures(root, tests):
    (root / "test.yaml").write_text(CONFIG)
    for i, (proto, case) in enumerate(samples()):
        # Only the paired comparator handles the reference password field.
        if case == "pgsql/pgsql-query-keyword-01":
            continue
        shutil.copyfile(capture_path((tests / case).resolve()), root / "test.pcap")
        for transformed in (False, True):
            (root / "test.rules").write_text(ruleset(proto, predicates(proto, transformed)))
            for limit in ((15, 128) if proto in ("smb", "mqtt") else (15,)):
                args = ["-k", "none", *options(), "--set", f"packet-alert-max={limit}"]
                name = f"missing-{proto}-{i}-{int(transformed)}-{limit}"
                yield name, args
                yield name + "-inline", [*args, "--simulate-ips"]


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="absent-buffers.")).resolve()
    print(root, flush=True)
    totals = Counter()
    alerts = Counter()
    extra = Counter()
    cases = samples()
    for i, (proto, case) in enumerate(cases):
        for transformed in (False, True):
            folder = root / f"{i}-{proto}-{int(transformed)}"
            folder.mkdir()
            (folder / "check.yaml").write_text(CONFIG)
            (folder / "test.rules").write_text(ruleset(proto, predicates(proto, transformed)))
            for mode in ("passive", "inline"):
                args = options() + ["--set", "packet-alert-max=15"]
                if mode == "inline":
                    args.append("--simulate-ips")
                try:
                    counts, _ = compare_replay(reference, native, folder, mode, args, case,
                                               redacted_pgsql=case == "pgsql/pgsql-query-keyword-01")
                except AssertionError as error:
                    raise AssertionError((case, transformed, mode, str(error))) from error
                totals.update(counts)
                alerts[transformed, mode] += counts["alert"]
                if proto in ("smb", "mqtt"):
                    # Also compare alerts hidden by the stock queue limit.
                    wide = options() + ["--set", "packet-alert-max=128"]
                    if mode == "inline":
                        wide.append("--simulate-ips")
                    counts, _ = compare_replay(reference, native, folder, mode + "-wide", wide, case)
                    totals.update(counts)
                    extra[transformed, mode] += counts["alert"]
    assert alerts == {(False, "passive"): 2854, (False, "inline"): 2868,
                      (True, "passive"): 3716, (True, "inline"): 3735}, alerts
    assert extra == {(False, "passive"): 2143, (False, "inline"): 2143,
                     (True, "passive"): 2861, (True, "inline"): 2861}, extra
    print(f"Matched {4 * len(cases) + 8} absent rule replays, {totals.total()} records and {totals['alert']} alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
