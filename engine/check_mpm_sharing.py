"""Compare per-buffer pattern sharing across transport groups."""
from collections import Counter
from itertools import product
from pathlib import Path
import sys
import tempfile

from check_directions import fixture
from check_ftp_upgrade import CONFIG as BASE
from check_protocol_packets import compare_order, ordered
from transaction_replay import compare_replay, replay


CONFIG = BASE.replace("        - ftp\n", "        - http\n        - quic\n")
OPTIONS = ["--init-errors-fatal", "--no-random", "--set", "stream.midstream=true",
           "--set", "packet-alert-max=255", "--set", "app-layer.protocols.tls.ja3-fingerprints=true"]

# Each row gives the rule option, a literal on this capture and the
# registered buffer name used in detect.mpm.<buffer>.shared.
HTTP = (
    ("http.uri", "upload", "http_uri"),
    ("http.method", "POST", "http_method"),
    ("http.host", "test.example", "http_host"),
    ("http.header", "Content", "http_header"),
    ("http.request_body", "HE", "http_client_body"),
    ("http.uri.raw", "upload", "http_raw_uri"),
    ("http.host.raw", "test.example", "http_raw_host"),
    ("http.protocol", "HTTP", "http_protocol"),
    ("http.connection", "keep-alive", "http_connection"),
    ("http.request_line", "POST", "http_request_line"),
    ("http.request_header", "Content", "http_request_header"),
    ("flow:to_server; http.header.raw", "Content", "http_raw_header"),
    ("http.header_names", "Host", "http_header_names"),
    ("http.stat_code", "200", "http_stat_code"),
    ("http.stat_msg", "OK", "http_stat_msg"),
    ("http.response_line", "OK", "http_response_line"),
    ("http.response_body", "ANS", "file_data"),
    ("http.response_header", "Content", "http_response_header"),
    ("http.start", "POST", "http_start"),
    ("http.content_len", "5", "http_content_len"),
    ("http.content_type", "plain", "http_content_type"),
    ("file.name", "upload", "file.name"),
)
H2 = (
    ("http.uri", "/", "http_uri"),
    ("http.method", "G", "http_method"),
    ("http.header", ":", "http_header"),
    ("http2.header_name", ":", "http2:header_name"),
)
MIXED = (
    ("ja3.string", ",", "ja3.string"),
    ("tls.sni", ".", "tls.sni"),
    ("quic.version", "|00|", "quic_version"),
)


def signatures(fields):
    return "".join(
        f'alert {header} any any -> any any ({field}; content:"{value}"; sid:{100 * i + j};)\n'
        for i, header in enumerate(("tcp", "udp"))
        for j, (field, value, _) in enumerate(fields, 1))


def profiles(fields, shared):
    yield {}, set()
    for _, _, name in fields:
        yield {name: "off" if shared else "on"}, {name}
    # One assignment of each polarity under the same global setting.
    yield {name: str(i % 2) for i, (_, _, name) in enumerate(fields)}, {
        name for i, (_, _, name) in enumerate(fields) if bool(i % 2) != shared}
    first = fields[0][2]
    for value in ("TRUE", "bad", ""):
        yield {first: value}, {first} if (value == "TRUE") != shared else set()
    # A rule keyword or alias can differ from the registered name.
    yield {"http.uri": "no" if shared else "yes", "ja3_string": "no" if shared else "yes",
           "quic.version": "no" if shared else "yes", "http2.header_name": "no" if shared else "yes"}, set()


def yaml_profiles(fields, shared):
    name = fields[3 if fields == H2 else 0][2]
    value = "no" if shared else "yes"
    # The YAML reader replaces underscores in a bare parent key but
    # keeps them in a dotted key. Use the real loader for both forms.
    yield f"{name}.shared: {value}", {}, {name}
    yield f"{name}:\n      shared: {value}", {}, set() if "_" in name else {name}
    yield f"{name}.shared: {value}", {name: "1" if shared else "0"}, set()
    if name == "ja3.string":
        yield f"ja3:\n      string:\n        shared: {value}", {}, {name}


def expected(fields, shared, changes):
    for j, (_, _, name) in enumerate(fields, 1):
        enabled = shared != (name in changes)
        if fields != MIXED or name != "quic_version":
            yield "TCP", j
            if enabled:
                yield "TCP", 100 + j
        if fields == MIXED and name != "tls.sni":
            yield "UDP", 100 + j
            if enabled:
                yield "UDP", j


# Build an index even when each destination port gets its own context.
# Two identical patterns on distinct transports must keep their headers.
DNS_FRAMES = (
    ("dns/dns-frames", "dns", 53, "|00|"),
    ("llmnr/llmnr-tcp-reassembly", "llmnr", 5355, "|00|"),
    ("llmnr/llmnr-udp", "llmnr", 5355, "|00|"),
)


def frame_rules(app, port, needle):
    rows = []
    for transport, kind in [("tcp", "stream"), ("tcp", "pdu"), ("udp", "pdu")]:
        for i, target in enumerate(("any", str(port), "60001")):
            for j in range(10):
                pattern = needle if j in (0, 9) else f"absent-{i}-{j}"
                modifier = " nocase;" if j % 2 else ""
                rows.append(f'alert {transport} any any -> any {target} (frame:{app}.{kind}; '
                            f'content:"{pattern}";{modifier} sid:{len(rows)+1};)\n')
    return "".join(rows)


TYPED_FRAMES = (
    ("ldap-bind", "tcp", "ldap.pdu", "|00|"),
    ("dcerpc/dce-logging", "dcerpc", "dcerpc.pdu", "|00|"),
    ("mqtt-frames", "mqtt", "mqtt.pdu", "|00|"),
    ("issue-9190-nfs-partial-reply-error", "nfs", "nfs.rpc.pdu", "|00|"),
    ("smb2-07-frames", "smb", "smb2.pdu", "|fe|SMB"),
    ("imap", "tcp", "imap.pdu", "|20|"),
    ("telnet/telnet-01", "telnet", "telnet.pdu", "|20|"),
    ("enip-frames", "enip", "enip.pdu", "|00|"),
    ("rfb-frames", "rfb", "rfb.pdu", "|00|"),
    ("sip-tcp-body-frames", "sip", "sip.pdu", "SIP"),
    ("sip-body-frames", "sip", "sip.pdu", "SIP"),
    ("tls-alpn-log-detect-02", "tls", "tls.pdu", "|03|"),
    ("ssh-frames", "ssh", "ssh.record.pdu", "|00|"),
    ("smtp-frames-offset-01", "smtp", "smtp.command_line", "MAIL"),
    ("websocket", "websocket", "websocket.pdu", "|81|"),
    ("alert-testmyids-frames", "http", "http1.request", "|20|"),
    ("http2-frames", "tcp", "http2.pdu", "|00|"),
    ("dns-over-http2", "tcp", "doh2.pdu", "|00|"),
)


def typed_frame_rules(header, field, needle):
    rows = []
    prefix = 'flow:to_server; ' if field == 'http1.request' else ''
    for sid in range(1, 13):
        pattern = needle if sid in (1, 12) else f"unmatched-{sid}"
        modifier = " nocase;" if sid % 2 == 0 else ""
        rows.append(f'alert {header} any any -> any any ({prefix}frame:{field}; '
                    f'content:"{pattern}";{modifier} sid:{sid};)\n')
    return "".join(rows)


# This fixture combines 2008, 2015 and 2020 captures. Hold the flows
# through those jumps to keep manager scheduling out of the frame test.
KEEP_FLOWS = [arg for state in ("tcp.new", "tcp.established", "tcp.closed", "udp.new", "udp.established")
              for arg in ("--set", f"flow-timeouts.{state}=500000000")]


def cip_profile(inline, transactions, frames, field="enip.cip"):
    config = CONFIG.replace("        - quic\n", "        - enip\n" if transactions else "")
    if not frames:
        config = config.replace("        - frame\n", "")
    rules = typed_frame_rules("enip", field, "|00|").splitlines()[0] + "\n"
    args = [*OPTIONS, *KEEP_FLOWS]
    if inline:
        args.append("--simulate-ips")
    return config, rules, args


def cip_checks(reference, rust, root):
    count = 0
    for inline, transactions, frames, field in product((False, True), (False, True),
                                                        (False, True), ("enip.pdu", "enip.cip")):
        config, rules, args = cip_profile(inline, transactions, frames, field)
        (root / "check.yaml").write_text(config)
        (root / "test.rules").write_text(rules)
        count += 1
        totals, events = compare_replay(reference, rust, root, f"cip-{count}", args, "enip-frames")
        assert bool(totals["frame"]) == frames and bool(totals["enip"]) == transactions
        if field == "enip.cip":
            assert totals["alert"] == (1425 if inline else 1145), (inline, totals)
        if frames:
            n = sum(e.get("frame", {}).get("type") == "cip" for e in events if e["event_type"] == "frame")
            assert n == (1158 if inline else 1146), (inline, n)
    print(f"Matched {count} connected CIP and ENIP frame checks")


def typed_checks(reference, rust, root):
    # The exhaustive Rust matcher is an independent check on the search.
    # A C comparison also exercises the parser and the frame logger.
    (root / "check.yaml").write_text(CONFIG)
    count = alerts = 0
    for case, header, field, needle in TYPED_FRAMES:
        (root / "test.rules").write_text(typed_frame_rules(header, field, needle))
        for mode, inline in product(("single", "full"), (False, True)):
            args = [*OPTIONS, "--set", f"detect.sgh-mpm-context={mode}"]
            if inline:
                args.append("--simulate-ips")
            count += 1
            fast, stats = replay(rust, root, case, root / f"indexed-{count}", args)
            slow, original = replay(rust, root, case, root / f"scalar-{count}",
                                    [*args, "--qa-skip-prefilter"])
            compare_order(case, ordered(slow), ordered(fast))
            assert stats == original, (case, mode, inline, stats, original)
            hits = Counter(e["alert"]["signature_id"] for e in fast if "alert" in e)
            assert hits[1] and hits == {1: hits[1], 12: hits[1]}, (case, mode, inline, hits)
            alerts += sum(hits.values())
            # Retain the original exhaustive comparison at ordinary
            # timeouts. Hold short-lived sessions through EOF for the
            # additional reference runs on long captures.
            if case in ("smb2-07-frames", "enip-frames", "issue-9190-nfs-partial-reply-error"):
                compare_replay(reference, rust, root, f"held-{count}", [*args, *KEEP_FLOWS], case)
            else:
                expected, counters = replay(reference, root, case, root / f"reference-{count}", args)
                compare_order(case, ordered(expected), ordered(fast))
                assert stats == counters, (case, mode, inline, stats, counters)
    print(f"Matched {count} indexed and exhaustive frame checks with {alerts} ordered alerts")
    print(f"Matched {count} typed frame comparisons against the reference")


def frame_checks(reference, rust, root):
    (root / "check.yaml").write_text(CONFIG)
    profiles = [("single", None), ("full", None), ("single", "no"), ("full", "yes")]
    count = alerts = 0
    for (case, app, port, needle), inline in product(DNS_FRAMES, (False, True)):
        (root / "test.rules").write_text(frame_rules(app, port, needle))
        first = None
        for mode, override in profiles:
            args = [*OPTIONS, "--set", f"detect.sgh-mpm-context={mode}"]
            if override:
                args.extend(["--set", f"detect.mpm.frame.shared={override}"])
            if inline:
                args.append("--simulate-ips")
            count += 1
            _, events = compare_replay(reference, rust, root, f"frames-{count}", args, case)
            hits = [(e["proto"], e["alert"]["signature_id"]) for e in events if "alert" in e]
            assert hits and all((proto == "UDP") == (sid > 60) for proto, sid in hits), (case, hits)
            assert all((sid - 1) % 30 in (0, 9, 10, 19) for _, sid in hits), (case, hits)
            assert first is None or hits == first, (case, inline, mode, override, hits, first)
            first = hits
            alerts += len(hits)
    print(f"Matched {count} frame sharing profiles with {alerts} ordered alerts and shutdown counters")


def check(reference, rust):
    with tempfile.TemporaryDirectory(prefix="mpm-sharing.", dir="target") as tmp:
        root = Path(tmp).resolve()
        (root / "test.yaml").write_text("pcap: input.pcap\n")
        fixture(root / "input.pcap")
        frame_checks(reference, rust, root)
        typed_checks(reference, rust, root)
        cip_checks(reference, rust, root)
        total = Counter()
        number = 0
        for fields, case in ((HTTP, root), (H2, "http2-basic"), (MIXED, "ja4-rules")):
            (root / "test.rules").write_text(signatures(fields))
            for mode, inline in product(("single", "full"), (False, True)):
                shared = mode == "single"
                cases = [("", opts, changed) for opts, changed in profiles(fields, shared)]
                cases.extend(yaml_profiles(fields, shared))
                for yaml, options, changes in cases:
                    config, args = CONFIG, list(OPTIONS)
                    if yaml:
                        config += f"detect:\n  sgh-mpm-context: {mode}\n  mpm:\n    {yaml}\n"
                    else:
                        args.extend(["--set", f"detect.sgh-mpm-context={mode}"])
                    (root / "check.yaml").write_text(config)
                    for key, value in options.items():
                        args.extend(["--set", f"detect.mpm.{key}.shared={value}"])
                    if inline:
                        args.append("--simulate-ips")
                    number += 1
                    counts, events = compare_replay(reference, rust, root, str(number), args, case)
                    hits = {(e["proto"], e["alert"]["signature_id"]) for e in events if "alert" in e}
                    want = set(expected(fields, shared, changes))
                    assert hits == want, (number, case, yaml, args, hits ^ want)
                    total.update(counts)
        print(f"Matched {number} sharing profiles with {total['alert']} ordered alerts, "
              f"{total['flow']} flows and shutdown counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
