"""Check inferred application protocols on IP and transport rule headers."""
from collections import Counter
from pathlib import Path
import sys
import tempfile

from check_analysis_files import compare
from check_buffer_registration import selectors
from check_transaction_buffers import CONFIG, options, CASES, VALUE_CASES
from transaction_replay import compare_replay


def declarations(reference, native, root):
    fields = list(dict.fromkeys(field for _, field in selectors() if not field.startswith("file.")))
    profiles = ('content:"abc";', 'to_lowercase; bsize:>0;', 'absent;')
    headers = ("ip", "tcp", "udp", "tcp-stream", "tcp-pkt")
    entries = [(p, f, m) for m in profiles for p in headers for f in fields]
    rules = root / "inferred.rules"
    rules.write_text("".join(f"alert {p} any any -> any any ({f}; {m} sid:{j};)\n"
                             for j, (p, f, m) in enumerate(entries, 1)))
    base = dict.fromkeys(("dnp3", "pgsql", "modbus"), "yes")
    apps = list(base) + ("dns doh2 dcerpc smb tls quic http http2 ftp smtp ldap mqtt ntp snmp "
                         "enip rfb websocket ssh sip ike krb5 mdns llmnr imap").split()
    accepted = 0
    for i, cfg in enumerate((base, dict.fromkeys(apps, "no"), dict.fromkeys(apps, "detection-only"))):
        path = root / f"analysis-{i}"
        path.mkdir()
        protocols = "".join(f"    {k}: {{enabled: {v}}}\n" for k, v in cfg.items())
        (path / "config.yaml").write_text(
            "%YAML 1.1\n---\nunix-command: {enabled: no}\napp-layer:\n  protocols:\n" + protocols)
        accepted += compare(reference, native, path, rules, "yes", "yes")["rules.json"]
    print(f"Matched {accepted} of {3 * len(entries)} inferred buffer declarations", flush=True)


def cases():
    for proto, name, field in dict.fromkeys(CASES + VALUE_CASES):
        if name.startswith("pgsql/pgsql-query-keyword"):
            continue
        yield proto, name, field


def rules(proto, field):
    headers = ("ip", "ip4", "ipv6", "tcp", "tcp-stream", "udp", proto)
    checks = ('bsize:>0;', 'to_lowercase; pcre:"/./s";', 'absent;')
    return "".join(f"alert {p} any any -> any any ({field}; {opt} sid:{100*i+j};)\n"
                   for i, p in enumerate(headers, 1) for j, opt in enumerate(checks, 1))


def check(reference, native):
    totals = Counter()
    count = 0
    with tempfile.TemporaryDirectory(prefix="inferred-buffers.") as work:
        root = Path(work)
        declarations(reference, native, root)
        for i, (proto, case, field) in enumerate(cases()):
            path = root / f"replay-{i}"
            path.mkdir()
            (path / "check.yaml").write_text(CONFIG)
            (path / "test.rules").write_text(rules(proto, field))
            for mode in ("passive", "inline"):
                args = options() + ["--set", "packet-alert-max=64"]
                if mode == "inline":
                    args.append("--simulate-ips")
                counts, _ = compare_replay(reference, native, path, f"{i}-{mode}", args, case)
                totals.update(counts)
                count += 1
    assert (count, totals["alert"]) == (78, 5385), totals
    print(f"Matched {count} transport replays, {sum(totals.values())} records and {totals['alert']} alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
