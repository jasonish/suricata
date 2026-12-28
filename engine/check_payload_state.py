"""Compare packet passes, state seen by later signatures and inferred transaction IDs."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import tempfile

from check_application_thresholds import application_captures, compare_rules
from check_stream_actions import PAYLOADS


STREAMS = PAYLOADS + (
    ("dns", "dns-tcp-www-google-com", "|00|"),
    ("pgsql", "pgsql-simple-query-rollback", "|00|"),
    ("mqtt", "mqtt-connect-rules", "MQTT"),
    ("nfs", "nfs3-create-segmented", "|00|"),
)

DATAGRAMS = (
    ("dns", "dns-single-request", "|00|"), ("llmnr", "llmnr-udp", "|00|"),
    ("ntp", "ntp-keywords", "|00|"), ("snmp", "snmp-v2c-get", "|00|"),
    ("ldap", "ldap-udp", "|00|"), ("tftp", "output-eve-tftp-01", "|00|"),
    ("bittorrent-dht", "bittorrent-dht", "|3a|"), ("sip", "sip-options-method", "SIP"),
    ("dhcp", "dhcp-pad-leasetime", "|00|"),
)


def signatures(proto, content, transport):
    # The pass can hide the writer. A later packet can still see its
    # flowbit. The reader of a host bit runs in the IP-only pass.
    for kind, write, read in (
        ("flow", "flowbits:set,seen;", "flowbits:isset,seen;"),
        ("host", "hostbits:set,seen,src;", "hostbits:isset,seen,src;"),
        ("ip", "xbits:set,seen,track ip_src;", "xbits:isset,seen,track ip_src;"),
    ):
        for check in (("", "dsize:>0; ") if transport == "tcp" else ("dsize:>0; ",)):
            prefix = f'{proto} any any -> any any ({check}content:"{content}";'
            for action in ("pass:packet", "alert"):
                rules = (f"{action} {prefix} sid:1;)\n"
                         f"alert {prefix} {write} sid:2;)\n"
                         f"alert {transport} any any -> any any ({read} sid:3;)\n")
                for limit in (None, 1, 4):
                    name = f"{kind}-{bool(check)}-{action.split(':')[0]}-{limit}"
                    yield name, rules, limit, 3
    if transport == "udp":
        # A generic payload or size test can name the datagram when
        # guessing is enabled. An IP-only header cannot consume a slot.
        for header in ("udp", "ip", proto):
            for kind, test in (("bare", ""), ("size", "dsize:>0; "), ("content", f'content:"{content}"; ')):
                for other in ("udp", proto):
                    rules = (f"alert {header} any any -> any any ({test}sid:1;)\n"
                             f"alert {other} any any -> any any (dsize:>0; sid:2;)\n")
                    yield f"{header}-{kind}-{other}", rules, 4, 2


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="payload-state.", dir="target")).resolve()
    print(root, flush=True)
    captures = application_captures(root)

    def run(entry):
        index, (proto, label, content) = entry
        transport = "tcp" if index < len(STREAMS) else "udp"
        result = []
        for mode, rules, limit, loaded in signatures(proto, content, transport):
            folder = root / f"{index}-{label}-{mode}"
            result.extend(compare_rules(reference, native, folder, captures[label], proto, rules, "",
                                        limit=limit, loaded=loaded))
        return result

    with ThreadPoolExecutor(max_workers=4) as workers:
        pairs = [pair for group in workers.map(run, enumerate(STREAMS + DATAGRAMS)) for pair in group]
    records, suppressed = map(sum, zip(*pairs))
    totals = len(pairs), records, suppressed
    assert totals == (2160, 31802, 0), totals
    print(f"Matched {len(pairs)} payload state comparisons, {records} records and {suppressed} suppressed alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
