"""Compare DNS and SSH decisions, including every verdict on the target flow."""
from pathlib import Path
import sys
import tempfile

from check_frames import records


CONFIG = """%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      types:
        - alert:
            verdict: yes
        - drop:
            alerts: yes
            verdict: yes
        - flow
        - ssh
        - dns
        - stats
"""

CASES = {
    "ssh": "ssh-hassh",
    "udp": "dns/dns-udp-double-request-response",
    "tcp": "dns/dns-tcp-www-google-com",
}


def signatures(name):
    protocol = "ssh" if name == "ssh" else "dns"
    condition = ('flow:established,to_server; ssh.software; content:"OpenSSH";'
                 if name == "ssh" else 'dns.query; content:"google";')

    def rule(action, options, sid):
        return f"{action} {protocol} any any -> any any ({options} sid:{sid};)\n"

    for action in ("drop", "pass", "reject"):
        yield action, rule(action, condition, 1) + rule("alert", condition, 2)
    yield "packet", rule("drop:packet", condition, 7)
    yield "silent", rule("drop", condition + " noalert;", 5)
    yield "explicit", rule("pass", condition + " alert;", 6)
    write = rule("alert", condition + " xbits:set, example, track ip_src; noalert;", 3)
    read = "xbits:isset, example, track ip_src;"
    yield "bit-buffer", write + rule("drop", condition + " " + read, 4)
    yield "bit-packet", write + rule("drop", read, 4)


def replay(binary, root, out, name, inline):
    options = ["--init-errors-fatal"]
    if inline:
        options.append("--simulate-ips")
    rows = list(records(binary, root, CASES[name], out, options))
    stats = [e["stats"] for e in rows if e["event_type"] == "stats"][-1]
    # The SSH trace also contains independent traffic. Compare global
    # accounting, then the complete ordered EVE sequence for port 22.
    events = [e for e in rows if e["event_type"] != "stats" and
              (name != "ssh" or 22 in (e.get("src_port"), e.get("dest_port")))]
    flow, = [e for e in events if e["event_type"] == "flow"]
    identifier = flow["flow_id"]
    for event in events:
        assert event.pop("flow_id") == identifier, (out, event)
    return events, stats["detect"]["alert"], stats.get("ips")


def check(reference, native):
    root = Path(tempfile.mkdtemp(dir="target", prefix="transaction-actions."))
    print(root, flush=True)
    (root / "check.yaml").write_text(CONFIG)
    total = count = 0
    for name in CASES:
        for action, rules in signatures(name):
            (root / "test.rules").write_text(rules)
            for inline in (False, True):
                label = f"{name}-{action}-{'ips' if inline else 'ids'}"
                expected = replay(reference, root, root / label / "reference", name, inline)
                actual = replay(native, root, root / label / "native", name, inline)
                assert actual == expected, label
                if action == "silent":
                    assert expected[1] == 0 and any(e.get("flow", {}).get("action") == "drop"
                                                    for e in expected[0]), label
                elif action == "bit-buffer" and name == "tcp":
                    # This connection has just one query. The write must not
                    # satisfy the read on that same query.
                    assert expected[1] == 0, label
                else:
                    assert expected[1] > 0, label
                count += 1
                total += len(expected[0])
    print(f"Matched {count} DNS and SSH action comparisons, {total} ordered records and IPS counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
