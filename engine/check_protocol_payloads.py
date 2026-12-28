"""Compare raw protocol content, policy actions and transaction associations."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import tempfile

from check_application_thresholds import compare_rules
from check_protocol_packets import capture_paths


# Public SV fixtures. Match a protocol marker on both the raw stream
# and a nonempty packet. Includes DNS and LDAP on both TCP and UDP.
CASES = (
    ("dns", "dns-frames", "|00|"), ("dns", "dns-single-request", "|00|"),
    ("dns", "dns-tcp-www-google-com", "|00|"), ("llmnr", "llmnr-tcp-reassembly", "|00|"),
    ("llmnr", "llmnr-udp", "|00|"), ("sip", "sip-options-method", "SIP"),
    ("sip", "sip-tcp-method", "SIP"), ("pgsql", "pgsql-simple-query-rollback", "|00|"),
    ("mqtt", "mqtt-connect-rules", "MQTT"), ("dcerpc", "dcerpc-dce-stub-data-05", "|00|"),
    ("nfs", "nfs3-create-segmented", "|00|"), ("enip", "enip-keywords", "|00|"),
    ("dhcp", "dhcp-pad-leasetime", "|00|"), ("imap", "imap-max-responses", "|0d|"),
    ("modbus", "modbus-read-registers-length", "|00|"), ("rfb", "rfb-parser", "RFB"),
    ("template", "app-layer-template", "|20|"), ("websocket", "websocket-ping", "|00|"),
    ("tftp", "output-eve-tftp-01", "|00|"), ("ntp", "ntp-keywords", "|00|"),
    ("snmp", "snmp-v2c-get", "|00|"), ("bittorrent-dht", "bittorrent-dht", "|3a|"),
    ("rdp", "rdp-protocol", "|00|"), ("dnp3", "dnp3-eve", "|00|"),
    ("ldap", "ldap-unbind", "|00|"), ("ldap", "ldap-udp", "|00|"),
)


def signatures(proto, content):
    for kind, size in (("stream", ""), ("packet", "dsize:>0; ")):
        prefix = f'{proto} any any -> any any ({size}content:"{content}";'
        companion = f"alert {prefix} sid:2;)\n"
        for action, modifier in (("alert", ""), ("pass", ""), ("pass", "alert;"), ("drop", ""),
                                 ("pass:packet", ""), ("drop:packet", ""), ("drop", "noalert;")):
            rules = f"{action} {prefix} {modifier} sid:1;)\n" + companion
            name = f"{kind}-{action.replace(':', '-')}{modifier.rstrip(';')}"
            yield name, rules, "", None
            # A silent match can consume the last metadata slot. The
            # drop must retain the ID from the first signature, even
            # when the second exceeds the limit on this transaction.
            if action in ("alert", "drop:packet") or modifier == "noalert;":
                for limit in (0, 1, 4):
                    yield f"{name}-{limit}", rules, "", limit
        for action in ("pass", "drop"):
            directives = ("rate_filter gen_id 1, sig_id 1, track by_src, count 1, seconds 60, "
                          f"new_action {action}, timeout 30\n")
            yield f"{kind}-rate-{action}", f"alert {prefix} sid:1;)\n" + companion, directives, None


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="protocol-payloads.", dir="target")).resolve()
    print(root, flush=True)
    captures = capture_paths(root)

    def run(entry):
        index, (proto, label, content) = entry
        result = []
        for name, rules, directives, limit in signatures(proto, content):
            folder = root / f"{index}-{label}-{name}"
            result.extend(compare_rules(reference, native, folder, captures[label], proto,
                                        rules, directives, limit=limit))
        return result

    with ThreadPoolExecutor(max_workers=4) as workers:
        pairs = [pair for group in workers.map(run, enumerate(CASES)) for pair in group]
    records, suppressed = map(sum, zip(*pairs))
    totals = len(pairs), records, suppressed
    assert totals == (1872, 54886, 3076), totals
    print(f"Matched {len(pairs)} protocol payload comparisons, {records} records and {suppressed} suppressed alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
