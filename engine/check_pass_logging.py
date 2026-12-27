"""Check continued parser delivery and log ownership after a flow pass."""
from collections import Counter
import json
from pathlib import Path
import sys
import tempfile

from check_frames import records


CASES = {
    "bug-8619": "ldap",
    "ldap-udp": "ldap",
    "mqtt-connect-rules": "mqtt",
    "mqtt31-pub-qos1": "mqtt",
    "smtp": "smtp",
    "http2-host": "http2",
    "snmp-v2c-get": "snmp",
    "sip-body-frames": "sip",
    "tftp-tx-handling-rrq": "tftp",
    "dhcp-eve-extended": "dhcp",
    "smb2-ntlmssp-order": "smb",
    "ftp-epsv": "ftp",
    "ssh-hassh": "ssh",
    "dns/dns-udp-double-request-response": "dns",
    "ntp-keywords": "ntp",
}
CONFIG = """%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      types: [alert, flow, {logger}, stats]
"""


def replay(binary, root, case, out, passed):
    rows = list(records(binary, root, case, out, ["--set", "app-layer.protocols.ldap.max-tx=4"]))
    # Flow expiry order may differ. Retain the order of every record on
    # each connection, and require each reference to resolve to a flow.
    flows = {}
    for row in rows:
        if row["event_type"] != "flow":
            continue
        assert row["flow_id"] not in flows, out
        if passed:
            assert row["flow"].get("action") == "pass", (out, row)
        key = [row.get(k) for k in ("proto", "src_ip", "src_port", "dest_ip", "dest_port", "app_proto")]
        fields = [row["flow"].get(k) for k in ("action", "tx_cnt", "pkts_toserver", "pkts_toclient")]
        flows[row["flow_id"]] = [key, fields, []]
    for row in rows:
        if row["event_type"] in ("stats", "flow"):
            continue
        if passed:
            assert row["event_type"] != "alert", (out, row)
        flows[row.pop("flow_id")][2].append(row)
    assert flows and any(f[2] for f in flows.values()), out
    if case == "bug-8619":
        flow, = flows.values()
        assert flow[1][1] == 7 and [e["pcap_cnt"] for e in flow[2]] == [2, 4, 6, 8], out
    return Counter(json.dumps(flow, sort_keys=True) for flow in flows.values())


def check(reference, native):
    root = Path(tempfile.mkdtemp(dir="target", prefix="pass-logs."))
    print(root, flush=True)
    count = 0
    for case, logger in CASES.items():
        (root / "check.yaml").write_text(CONFIG.format(logger=logger))
        rules = [
            "pass ip any any -> any any (sid:10;)\n",
            "pass tcp any any -> any any (sid:10;)\npass udp any any -> any any (sid:11;)\n",
        ]
        if logger == "ftp":
            # Reply lines split across deliveries. Only an active
            # to-client inspection group holds the earlier transaction.
            rules += [f"alert tcp any any -> any any ({option} noalert; sid:20;)\n" for option in
                      ("", 'content:"absent";', 'flow:to_server; content:"absent";',
                       'flow:to_client; content:"absent";')]
        for i, rule in enumerate(rules):
            if i < 2:
                rule += "alert ip any any -> any any (sid:12;)\n"
            (root / "test.rules").write_text(rule)
            base = root / f"{Path(case).name}-{i}"
            expected = replay(reference, root, case, base / "reference", i < 2)
            actual = replay(native, root, case, base / "native", i < 2)
            assert actual == expected, (base, next(iter(expected - actual), "")[:220],
                                        next(iter(actual - expected), "")[:220])
            count += 1
    print(f"Matched {count} pass and response logging comparisons on {len(CASES)} captures")


if __name__ == "__main__":
    check(*sys.argv[1:])
