"""Check transaction, hook and frame state in passive and simulated inline modes."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import tempfile

from check_application_thresholds import CASES, application_captures, compare_rules


# Keep exactly two signatures per replay. A silent writer must still
# affect the reader. Test absent state independently from changed state.
STATE = {
    "source": ("xbits:set,seen,track ip_src; noalert;", "xbits:isset,seen,track ip_src;"),
    "destination": ("xbits:set,seen,track ip_dst; noalert;", "xbits:isset,seen,track ip_dst;"),
    "pair": ("xbits:set,seen,track ip_pair; noalert;", "xbits:isset,seen,track ip_pair;"),
    "absent": ("xbits:isset,missing,track ip_src;", "xbits:isnotset,unused,track ip_src;"),
    "negative": ("xbits:set,seen,track ip_src; noalert;", "xbits:isnotset,seen,track ip_src;"),
    "host": ("hostbits:set,seen; noalert;", "hostbits:isset,seen;"),
    "alternate": ("xbits:toggle,seen,track ip_pair; noalert;", "xbits:isset,seen,track ip_pair;"),
    "clear": ("xbits:unset,seen,track ip_pair; noalert;", "xbits:isnotset,seen,track ip_pair;"),
    "expire": ("xbits:set,seen,track ip_src,expire 2; noalert;", "xbits:isset,seen,track ip_src;"),
    "toggle": ("xbits:toggle,seen,track ip_src; noalert;", "xbits:isnotset,seen,track ip_src;"),
    "host-toggle": ("hostbits:toggle,seen; noalert;", "hostbits:isset,seen;"),
    "first": ("flowint:sequence,+,1; noalert;", "flowint:sequence,==,1;"),
    "later": ("flowint:sequence,+,1; noalert;", "flowint:sequence,>,2;"),
    "unrelated": ("flowbits:set,seen; noalert;", "flowbits:isset,other;"),
    "flow": ("flowbits:set,mark; noalert;", "flowbits:isset,mark;"),
    "count": ("flowint:sequence,+,1; noalert;", "flowint:sequence,>=,1;"),
    "unset": ("flowbits:unset,mark; noalert;", "flowbits:isnotset,mark;"),
    "missing": ("flowbits:isset,unassigned;", "flowint:sequence,>,4;"),
}


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="application-state.", dir="target")).resolve()
    print(root, flush=True)
    captures = application_captures(root)

    def compare(case):
        index, (proto, label, predicates) = case
        count = records = 0
        for name, operations in STATE.items():
            folder = root / f"{index}-{proto}-{label}-{name}".replace(":", "-")
            text = "".join(
                f"alert {proto} any any -> any any ({predicates[0]} {op} sid:{sid};)\n"
                for sid, op in enumerate(operations, 1))
            for emitted, _ in compare_rules(reference, native, folder, captures[label], proto, text, ""):
                count += 1
                records += emitted
        return count, records

    with ThreadPoolExecutor(max_workers=3) as workers:
        count, records = map(sum, zip(*workers.map(compare, enumerate(CASES))))
    assert (count, records) == (2664, 38267), (count, records)
    print(f"Matched {count} state comparisons, {records} ordered records and detection and IPS counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
