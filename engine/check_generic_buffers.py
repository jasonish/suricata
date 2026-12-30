"""Check inferred application protocols on IP and transport rule headers."""
from collections import Counter
from pathlib import Path
import shutil
import sys
import tempfile

from check_frames import capture_path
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


EXTRA = [
    ("dcerpc", "dcerpc/dcerpc-dce-stub-data-05", "dce_stub_data"),
    ("dcerpc", "dcerpc/dcerpc-udp-scapy", "dce_stub_data"),
    ("tls", "ja4-tls", "ja4.hash"),
    ("quic", "quic-v2", "ja4.hash"),
    ("tls", "ja4-tls", "tls.sni"),
    ("dns", "dns/dns-udp-double-request-response", "dns.query"),
    ("dns", "dns/dns-tcp-www-google-com", "dns.query"),
    ("mdns", "mdns", "mdns.queries.rrname"),
    ("llmnr", "llmnr/llmnr-sticky-buffers", "llmnr.queries.rrname"),
    ("http", "http-all-headers", "http.method"),
    ("http", "http2-range", "http.method"),
]


def cases():
    for proto, name, field in dict.fromkeys(CASES + VALUE_CASES):
        if name.startswith("pgsql/pgsql-query-keyword"):
            continue
        yield proto, name, field


def rules(proto, field, literals=False):
    headers = ("ip", "ip4", "ipv6", "tcp", "tcp-stream", "udp", proto)
    checks = ('bsize:>0;', 'to_lowercase; pcre:"/./s";', 'absent;')
    if literals:
        checks = ('bsize:>0;', 'content:"|00|";', 'content:"a";', 'content:"e";',
                  'content:"|01|";', 'to_lowercase; content:"a";')
        if proto == "dcerpc":
            checks = checks[1:]
    return "".join(f"alert {p} any any -> any any ({field}; {opt} sid:{100*i+j};)\n"
                   for i, p in enumerate(headers, 1) for j, opt in enumerate(checks, 1))


def shared():
    # A rule in a different transport group needs a search of the same
    # list, direction, transform and server port to nominate it.
    for proto, field, case, peer, port, needle, other, name in (
        ("imap", "imap.request", "imap", "tcp", 143, "e", "imap.response", "imap.request"),
        ("dns", "dns.query", "dns/dns-udp-double-request-response", "udp", 53, "e",
         "dns.queries.rrname", "dns_query"),
        ("dcerpc", "dce_stub_data", "dcerpc/dcerpc-dce-stub-data-05", "tcp", 135, "|00|",
         "dcerpc.stub_data", "dce_stub_data"),
    ):
        transport = "tcp" if peer == "udp" else "udp"
        first = f'alert {transport} any any -> any any ({field}; content:"{needle}"; sid:1;)\n'
        for i, (p, dest, condition) in enumerate((
            (None, None, None),
            (proto, "any", f'{field}; content:"{needle}";'),
            (peer, "any", f'{field}; content:"testabc";'),
            (peer, port, f'{field}; content:"testabc";'),
            (peer, 12345, f'{field}; content:"testabc";'),
            (peer, "any", f'{other}; content:"testabc";'),
            (peer, "any", f'{field}; bsize:>1;'),
            (peer, "any", 'content:"testabc";'),
            (transport, "any", f'{field}; content:"testabc";'),
            (peer, "any", f'{field}; to_lowercase; content:"testabc";'),
        )):
            text = first
            if p:
                text += f"alert {p} any any -> any {dest} ({condition} sid:2;)\n"
            for mode in ("auto", "single", "full"):
                args = options() + ["--set", f"detect.sgh-mpm-context={mode}"]
                yield f"shared-{proto}-{i}-{mode}", case, text, args
            if i == 2:
                for mode, setting in (("single", "no"), ("full", "yes")):
                    args = options() + ["--set", f"detect.sgh-mpm-context={mode}",
                                        "--set", f"detect.mpm.{name}.shared={setting}"]
                    yield f"shared-{proto}-{i}-{mode}-{setting}", case, text, args


def samples():
    for literals in (False, True):
        corpus = list(cases()) + (EXTRA if literals else [])
        for i, (proto, case, field) in enumerate(corpus):
            text = rules(proto, field, literals)
            for mode in ("passive", "inline"):
                args = options() + ["--set", "packet-alert-max=64"]
                if mode == "inline":
                    args.append("--simulate-ips")
                yield f"inferred-{proto}-{i}-{int(literals)}-{mode}", case, text, args
    yield from shared()


def fixtures(root, tests):
    (root / "test.yaml").write_text(CONFIG)
    for label, case, text, args in samples():
        shutil.copyfile(capture_path((tests / case).resolve()), root / "test.pcap")
        (root / "test.rules").write_text(text)
        yield label, ["-k", "none", *args]


def check(reference, native):
    totals = Counter()
    count = 0
    with tempfile.TemporaryDirectory(prefix="inferred-buffers.") as work:
        root = Path(work)
        declarations(reference, native, root)
        for label, case, text, args in samples():
            path = root / label
            path.mkdir()
            (path / "check.yaml").write_text(CONFIG)
            (path / "test.rules").write_text(text)
            counts, _ = compare_replay(reference, native, path, label, args, case)
            totals.update(counts)
            count += 1
    assert (count, totals["alert"]) == (274, 10138), totals
    print(f"Matched {count} transport replays, {sum(totals.values())} records and {totals['alert']} alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
