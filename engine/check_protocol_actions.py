"""Exercise protocol actions with and without packet header predicates."""
from pathlib import Path
import sys
import tempfile

from check_protocol_packets import capture_paths, configuration, protocol_pair


# Keep an independent IP alert behind each action. Its presence and
# position check whether a pass or drop suppressed later inspection.
INPUTS = {
    "http": ("web", "http2-range", "http-event-chunk"),
    "http1": ("http-request-line",),
    "http2": ("http2-keywords",),
    "tls": ("tls-random-6989", "tls13-draft28", "smtp-tls-protodetect"),
    "ssh": ("ssh-banner-only", "ssh-hassh", "ssh-hassh-reassembled", "bug-8333-geoip"),
    "ftp": ("ftp-quit",),
    "smtp": ("smtp-quit", "smtp-no-helo-quit"),
    "imap": ("imap-starttls",),
    "pgsql": ("pgsql-simple-query-rollback",),
    "smb": ("smb-named-pipe-ascii",),
    "dcerpc": ("dcerpc-dce-stub-data-05",),
    "mqtt": ("mqtt-connect-rules",),
    "dns": ("dns-frames", "dns-tcp-www-google-com"),
    "llmnr": ("llmnr-udp",),
    "sip": ("sip-options-method", "sip-tcp-method"),
    "nfs": ("nfs3-create-segmented",),
    "krb5": ("krb5-krb5_msg_type",),
    "dhcp": ("dhcp-pad-leasetime",),
    "ike": ("ikev1-duplicate-proposals",),
    "quic": ("quic-v2-ja3",),
    "snmp": ("snmp-v2c-get",),
    "websocket": ("websocket-control-frag",),
    "ldap": ("ldap-udp",),
    "rdp": ("rdp-inner-incomplete",),
    "modbus": ("modbus-read-registers-length",),
    "enip": ("enip-keywords",),
    "pop3": ("pop3-auth-01",),
}
SCOPES = (
    ("", ""), ("", "flow:to_server;"), ("", "flow:to_client;"),
    ("", "flow:established;"), (":flow", "flow:established;"), (":packet", ""),
)


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="protocol-actions.", dir="target")).resolve()
    print(root, flush=True)
    configuration(root)
    captures = capture_paths(root)
    total = flows = pairs = 0
    for proto, labels in INPUTS.items():
        for action in ("drop", "pass"):
            for i, (scope, test) in enumerate(SCOPES):
                case = root / f"{proto}-{action}-{i}"
                case.mkdir()
                rules = case / f"{proto}.rules"
                rules.write_text("alert ip any any -> any any (sid:1000;)\n"
                                 f"{action}{scope} {proto} any any -> any any ({test} sid:1;)\n")
                for label in labels:
                    for inline in (False, True):
                        name = f"{label}-{action}-{i}-{'ips' if inline else 'ids'}"
                        result = protocol_pair(reference, native, root, name, captures[label], rules, inline)
                        total += result[2]
                        flows += result[3]
                        pairs += 1
    assert (total, flows, pairs) == (5979, 1704, 888), (total, flows, pairs)
    print(f"Matched {total} ordered alerts and {flows} flows in {pairs} protocol action replays")


if __name__ == "__main__":
    check(*sys.argv[1:])
