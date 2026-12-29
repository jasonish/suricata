"""Compare application buffer selectors, relative cursors and transaction alerts."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from check_packet_rules import check_declarations, signature
from check_protocol import mqtt_fixture
from check_protocol_packets import compare_order, ordered


SV = Path("../../verify/master/tests")
CASES = [
    ("mqtt", "mqtt.subscribe.topic", None),
    ("mqtt", "mqtt.connect.protocol_string", None),
    ("mqtt", "mqtt.unsubscribe.topic", None),
    ("rfb", "rfb.name", "rfb-rules/00-vnc-openwall-3.7.pcap"),
    ("ntp", "ntp.reference_id", "ntp-keywords/input.pcap"),
    ("sip", "sip.method", "sip-method/sip.pcap"),
    ("sip", "sip.response_line", "sip-tcp-method/sip-tcp.pcap"),
    ("imap", "imap.request", "imap/imap.pcap"),
    ("imap", "imap.response", "imap/imap.pcap"),
    ("ftp", "ftp.command", "ftp/ftp-download-active/input.pcap"),
    ("ftp", "ftp.completion_code", "ftp/ftp-download-active/input.pcap"),
    ("ftp", "ftp.reply", "ftp/ftp-download-active/input.pcap"),
    ("pgsql", "pgsql.query", "pgsql/pgsql-query-keyword-01/input.pcap"),
    ("ssh", "ssh.software", "ssh-banner-only/input.pcap"),
    ("websocket", "websocket.payload", "websocket/basic_websockets.pcap"),
    ("ldap", "ldap.request.attribute_type", "ldap-search/ldap.pcap"),
    ("enip", "enip.product_name", "enip-keywords/enip_cip_example.pcap"),
    ("dnp3", "dnp3.data", "dnp3/dnp3-eve/input.pcap"),
    ("smtp", "email.subject", "smtp-bdat-multichunk-inspection/input.pcap"),
    ("smb", "smb.share", "smb2-03-rule/smb2.pcap"),
]

CONTEXT_CASES = CASES + [
    ("dns", "dns.query", "dns/dns-frames/input.pcap"),
    ("dns", "dns.query", "dns/dns-tcp-www-google-com/dns.pcap"),
    ("http", "http.uri", "websocket/basic_websockets.pcap"),
    ("http2", "http.uri", "http2-keywords/input.pcap"),
    ("tls", "tls.sni", "tls/tls-random/input.pcap"),
    ("ssh", "ssh.proto", "ssh-banner-only/input.pcap"),
    ("quic", "quic.sni", "quic-v2-ja3/input.pcap"),
    ("tls", "tls.sni", "bug-7264-tcp-3whs-ack-data-tls-01/input.pcap"),
    ("quic", "quic.sni", "quic-alerts/input.pcap"),
    ("quic", "quic.sni", "quic-ietf/input.pcap"),
]
CONTEXT = [
    "", "flow:established;", "flow:not_established;", "flow:only_stream;",
    "flow:only_stream,established;", "flow:only_stream,not_established;",
    "stream_size:client,>,0;", "stream_size:server,>,0;", "stream_size:client,=,0;",
    "flow:only_stream; stream_size:client,>,0;",
]

PAYLOAD = [
    "", 'pcre:"/./s";', 'content:"|00|";', 'content:!"unknown-rule-marker";',
    'content:"unknown-rule-marker";', 'content:"|00|"; startswith;',
    'pcre:"/./s"; flow:only_stream;', 'content:"|00|"; endswith;',
    "isdataat:1;", "byte_test:1,>=,0,0;",
]
PATTERNS = [
    "", 'pcre:"/./s";', 'content:"|00|";', 'content:!"|00|";', 'content:"a";',
    'content:!"a";', 'content:"|ff|";', 'content:!"|ff|";', 'pcre:!"/./s";',
    "isdataat:!1;", r'pcre:"/\x00/";', 'content:"|00|"; fast_pattern;',
    'content:"|00|"; depth:1;', 'content:"|00|"; isdataat:1,relative;',
    'content:"|00|"; pcre:"/./Rs";', 'content:"|00|"; content:!"ZZPROBEZZ";',
]
MAIL = [
    "", 'content:"|0d 0a|";', 'content:!"|0d 0a|";', 'content:"|0d|";',
    'content:"|0a|";', 'content:"|20|";', 'content:!"|20|";', 'content:"|09|";',
    'content:!"|09|";', 'content:"|0d 0a|"; startswith;', 'content:"|0d 0a|"; endswith;',
    'content:".";', 'content:!".";', 'pcre:"/./s";', 'pcre:!"/ZZPROBE/";', "isdataat:1;",
]
HTTP_FIELDS = (
    "http.uri", "http.method", "http.host", "http.stat_code",
    "http.request_header", "http.response_header",
)
HTTP2_CASES = (
    "http2-keywords", "http2-multi-headers",
    "detect-bidir-http2-filedata-directions", "http2-long-frame",
)
HTTP1_CASES = (
    "websocket/basic_websockets.pcap",
    "http-connect/http-connect-simple/input.pcap",
    "http-connect/http-connect-fragmented/input.pcap",
    "http-connect/http-connect-tls/input.pcap",
    "alert-distance-within-1/input.pcap",
    "http1-connect-second-9201/input.pcap",
    "http-close-headers/input.pcap",
)
HTTP_TARGET = [
    "", "flow:established;", "flow:only_stream;", 'content:"CONNECT";',
    'content:"GET";', 'content:"HTTP/1";', 'content:!"ZZPROBE";',
]
MIDSTREAM = ("--set", "stream.midstream=true")
MAIL_CASES = [
    "smtp-bdat-multichunk-inspection", "smtp-bdat-multichunk-next-mail",
    "smtp-bdat-last-next-mail", "smtp-file-data-01",
    "mime/smtp-mime-encap-8649-baseline", "mime/smtp-mime-encap-8649-combined",
    "firewall/ruletype-firewall-152-smtp-filedata",
    "firewall/ruletype-firewall-155-smtp-filedata-multi-file",
]

CURSORS = [
    'pcre:"/./s";',
    'pcre:"/./s"; pcre:"/./Rs";',
    'pcre:"/^.+$/s"; pcre:"/./Rs";',
    'pcre:!"/./s";',
    'content:!"IDSBufferTestMissing";',
    'pcre:"/./s"; content:!"IDSBufferTestMissing"; distance:0;',
    'pcre:"/./s"; content:!"IDSBufferTestMissing"; within:20; pcre:"/./Rs";',
    'to_lowercase; pcre:"/./s";',
    'isdataat:0;',
    'pcre:"/./AEOis";',
]
SIZES = [
    "bsize:>0;", "bsize:0;", 'bsize:>1; pcre:"/./s";', 'pcre:"/./s"; bsize:>2;',
    "to_lowercase; bsize:>0;", "subslice:0,1; bsize:1;", "subslice:0,1; bsize:>1;",
]
BYTES = [
    "byte_test:1,>=,0,0;", "byte_test:1,>,255,0;",
    "byte_extract:1,0,n; byte_test:1,=,n,0;",
    'pcre:"/./s"; isdataat:1,relative;', 'pcre:"/^.+$/s"; isdataat:!1,relative;',
    'pcre:"/./s"; byte_extract:1,0,n,relative; byte_test:1,=,n,1;',
    "byte_extract:1,0,n; byte_test:1,!=,n,0;",
]
TRANSFORMED = [
    'pcre:"/^./Rs";', 'bsize:>0; pcre:"/^./Rs";',
    "subslice:0,1; isdataat:1;", "subslice:0,1; isdataat:0;",
    "subslice:0,1; byte_test:1,>=,0,0;", "subslice:0,1; byte_test:1,>=,0,1;",
    'subslice:0,2; pcre:"/./s"; byte_test:1,>=,0,0,relative;',
    "to_lowercase; byte_extract:1,0,n; byte_test:1,=,n,0;",
]
# The protocol string is MQTT. A leading byte_extract sees the original M.
# A preceding test activates to_lowercase, so later extractions see m.
EXTRACTION = [
    "to_lowercase; byte_extract:1,0,n; byte_test:1,=,n,0;",
    "to_lowercase; byte_extract:1,0,n; byte_test:1,=,77,0;",
    "to_lowercase; byte_extract:1,0,n; byte_test:1,=,109,0;",
    'to_lowercase; byte_extract:1,0,n; content:"m"; startswith;',
    'to_lowercase; content:"m"; byte_extract:1,0,n; byte_test:1,=,n,0;',
    'to_lowercase; byte_extract:1,0,n; content:"m"; distance:0; within:1;',
    'to_lowercase; byte_extract:1,0,n; content:"q"; distance:0; within:1;',
    "subslice:1,1; byte_extract:1,2,n; byte_test:1,=,81,0;",
    "subslice:1,1; byte_extract:1,0,n; byte_test:1,=,n,0;",
    "to_lowercase; byte_test:1,=,109,0; byte_extract:1,0,n; byte_test:1,=,n,0;",
    "subslice:1,1; byte_extract:1,2,n;",
    "to_lowercase; byte_extract:1,0,n; byte_extract:1,0,m; byte_test:1,=,m,0;",
]
LENGTHS = [
    "subslice:0,1; byte_extract:1,1,n; bsize:1;",
    "subslice:0,1; byte_extract:1,1,n; bsize:2;",
    'subslice:0,1; byte_extract:1,1,n; bsize:1; pcre:"/./s";',
    'subslice:0,1; byte_extract:1,1,n; bsize:2; pcre:"/./s";',
    "subslice:0,1; bsize:1; byte_extract:1,1,n;",
    "subslice:0,1; bsize:2; byte_extract:1,0,n;",
    "subslice:1,1; byte_extract:1,0,n; byte_extract:1,0,m,relative; byte_test:1,=,m,0;",
]
TOPICS = [
    'content:"topicX"; content:"topicY";',
    'content:"topicX"; mqtt.subscribe.topic; content:"topicY";',
    'content:"topicX"; content:!"topicY";', 'content:!"topicY";',
    'content:"topic"; content:"X"; within:1;',
    'content:"X"; content:"topic"; distance:0;',
    'content:"topic"; isdataat:0,relative;', 'content:"topic"; isdataat:1,relative;',
    'content:"topic"; isdataat:!1,relative;', 'content:"X"; pcre:"/topic/R";',
    'to_lowercase; content:"topicx"; mqtt.subscribe.topic; content:"topicY";',
]


def settings(proto):
    if proto in ("dnp3", "enip", "sip", "imap", "pgsql", "rfb", "mqtt"):
        return ["--set", f"app-layer.protocols.{proto}.enabled=yes"]
    return []


def declarations():
    selectors = [(proto, field) for proto, field, _ in CASES] + [
        ("http", "http.uri"), ("http", "http.host"), ("dns", "dns.query"),
        ("dns", "dns.answers.rrname"), ("tls", "tls.sni"), ("tcp", "tcp.hdr"),
        ("tcp", "ipv4.hdr"), ("tcp", "pkt_data"), ("dcerpc", "dcerpc.stub_data"),
        ("smtp", "file.data"), ("mqtt", "frame:pdu"), ("sctp", "sctp.data"),
        ("ftp", "ftp.command_data"),
    ]
    for proto, field in selectors:
        for body in [
            'pcre:"/x/R";', 'content:"ab"; distance:0;', 'bsize:1; content:"xyz";',
            "bsize:>0; bsize:<9;", 'bsize:1; content:!"abcd";',
            f'pcre:"/A/"; {field}; pcre:"/x/R";',
            f'content:"A"; {field}; content:"x"; distance:0;',
            'bsize:>0; pcre:"/x/R";', 'content:!"none"; startswith;',
            'content:"test"; to_lowercase; content:"x";',
            'content:"test"; endswith; content:!"a"; distance:0;',
            "subslice:0,1; isdataat:1;", "subslice:0,2; byte_test:1,>,0,0;",
        ]:
            yield signature(proto, f"{field}; {body}"), settings(proto)

    for proto, field in dict.fromkeys((p, f) for p, f, _ in CONTEXT_CASES):
        for prefix in [
            'content:"a";', "flow:no_stream;", "ttl:>0;", "dsize:>0;", "flow.pkts:toserver,>0;",
            "flow.age:>0;", "tcp.flags:+A;", "tos:0;", "flow:only_stream;",
            "stream_size:client,>,0;", "flow:only_stream; stream_size:both,>,0;",
        ]:
            yield signature(proto, f"{prefix} {field}; bsize:>0;"), settings(proto)
    for proto in ("ip", "tcp", "udp", "icmp"):
        yield signature(proto, "stream_size:client,>,0;")
    for proto in ("tcp-pkt", "tcp-stream"):
        yield signature(proto, "http.uri; bsize:>0;")
    for prefix in ("flow:no_stream;", "flow:only_stream;", "ttl:>0;"):
        yield signature("mqtt", f'{prefix} frame:pdu; content:"x";'), settings("mqtt")


def replay(binary, root, proto, pcap, inline, extra=(), *, tagged=False):
    with tempfile.TemporaryDirectory(dir=root) as out:
        args = [binary, "-c", "engine/suricata.yaml", "-k", "none", "--runmode", "single",
                "-l", out, "-S", root / "test.rules", "-r", pcap, "--init-errors-fatal",
                "--no-random", "--set", "packet-alert-max=100"]
        args += settings(proto)
        args.extend(extra)
        if proto == "enip":
            args += ["--set", "stream.midstream=true"]
        if inline:
            args.append("--simulate-ips")
        result = subprocess.run(args, capture_output=True, text=True, timeout=45)
        assert result.returncode == 0, (binary, proto, pcap, result.stderr)
        with (Path(out) / "eve.json").open() as source:
            types = ("alert", "packet", "flow") if tagged else ("alert", "flow")
            events = [e for e in map(json.loads, source) if e["event_type"] in types]

    # Label all owners before comparing the ordered alerts. Flow retirement
    # reasons and manager times are compared in the independent record audit.
    wire, groups, _ = ordered(events)
    if tagged:
        wire = [e for e in events if e["event_type"] != "flow" and e.get("pkt_src") != "stream (flow timeout)"]
    owners, alerts = {}, {}
    for key, group in groups.items():
        if tagged and key is None:
            assert all("flow_id" not in row and row["event_type"] != "flow" for row in group)
            alerts[key] = group
            continue
        flow, = (row for row in group if row["event_type"] == "flow")
        owners[key] = tuple(flow.get(k) for k in ("proto", "src_ip", "src_port", "dest_ip", "dest_port"))
        alerts[key] = [e for e in group if e["event_type"] != "flow"]
    return wire, alerts, owners


def combinations():
    for proto, field, case in CONTEXT_CASES:
        yield proto, field, case, "context", CONTEXT, ()
        if proto == "http" and case.startswith("websocket/"):
            yield proto, field, case, "context", CONTEXT, ("--set", "app-layer.protocols.websocket.enabled=no")
        yield proto, field, case, "payload", PAYLOAD, ()
        yield proto, field, case, "pkt_data", PAYLOAD[1:], ()
        yield proto, field, case, "oversized", PATTERNS, ()
        if proto in ("smtp", "tls", "http2", "http", "smb", "dns"):
            yield proto, field, case, "patterns", PATTERNS, ()
    # A generic HTTP rule uses the same raw stream on both HTTP versions.
    # Include connection frames, concurrent streams, DATA and the final ACK.
    for directory in HTTP2_CASES:
        case = f"{directory}/input.pcap"
        for proto in ("http", "http2"):
            for field in HTTP_FIELDS:
                yield proto, field, case, "payload", PAYLOAD, ()
        for field in ("http.uri", "http.stat_code"):
            yield "http", field, case, "patterns", PATTERNS, ()
    for proto in ("http", "http2"):
        case = "http2-keywords2/input.pcap"
        for field in HTTP_FIELDS:
            yield proto, field, case, "payload", PAYLOAD, MIDSTREAM
        for field in ("http.uri", "http.stat_code"):
            yield proto, field, case, "patterns", PATTERNS, MIDSTREAM
    for field in ("http.uri", "http.method", "http.request_header"):
        yield "http", field, "http-request-line/input.pcap", "payload", PAYLOAD, MIDSTREAM
    for case in HTTP1_CASES:
        for field in HTTP_FIELDS:
            yield "http", field, case, "payload", PAYLOAD, ()
        if case.startswith("http-connect/"):
            for field in ("http.uri", "http.uri.raw"):
                yield "http", field, case, "target", HTTP_TARGET, ()
        if case.startswith(("http-close-", "http1-connect-", "alert-distance-")):
            for field in ("http.uri", "http.stat_code", "http.response_header"):
                yield "http", field, case, "patterns", PATTERNS, ()
    for directory in MAIL_CASES:
        yield "smtp", "email.subject", f"{directory}/input.pcap", "mail", MAIL, ()


def check(reference, native):
    pairs = total = 0
    with tempfile.TemporaryDirectory(dir="target") as directory:
        root = Path(directory)
        validated = check_declarations(reference, native, root, declarations)
        mqtt_fixture(root / "mqtt.pcap")
        for proto, field, case in CASES:
            pcap = SV / case if case else root / "mqtt.pcap"
            batches = {"cursors": CURSORS, "sizes": SIZES, "bytes": BYTES, "transforms": TRANSFORMED}
            if field == "mqtt.connect.protocol_string":
                batches.update(extraction=EXTRACTION, lengths=LENGTHS)
            if field == "mqtt.subscribe.topic":
                batches["topics"] = TOPICS
            if field == "dnp3.data":
                # One response spans multiple transport fragments. The two
                # lengths become available on different packets.
                batches["fragments"] = ["isdataat:240;", "isdataat:250;"]
            for name, options in batches.items():
                (root / "test.rules").write_text("".join(
                    signature(proto, f"{field}; {body}", sid) for sid, body in enumerate(options, 1)))
                for inline in (False, True):
                    label = field, name, inline
                    a, b = (replay(binary, root, proto, pcap, inline) for binary in (reference, native))
                    assert a[2] == b[2], label
                    compare_order(label, a, b)
                    rows = [e for group in a[1].values() for e in group]
                    assert rows, label
                    if name == "topics":
                        assert [e["alert"]["signature_id"] for e in rows] == [2, 3, 4, 5, 7, 8, 11], label
                    if name == "fragments":
                        assert len(rows) == 2 and rows[0]["pcap_cnt"] < rows[1]["pcap_cnt"], label
                        assert rows[0]["tx_id"] == rows[1]["tx_id"], label
                    pairs += 1
                    total += len(rows)
        # Keep the transaction context when combining a selector with
        # stream and flow restrictions, including during protocol changes.
        for proto, field, case, kind, options, extra in combinations():
            pcap = SV / case if case else root / "mqtt.pcap"
            test = f"{field}; bsize:>99999;" if kind == "oversized" else f"{field}; bsize:>0;"
            (root / "test.rules").write_text("".join(
                signature(proto, f"{test} pkt_data; {opt}" if kind == "pkt_data" else f"{opt} {test}", sid)
                for sid, opt in enumerate(options, 1)))
            for inline in (False, True):
                label = proto, field, case, kind, extra, inline
                a, b = (replay(binary, root, proto, pcap, inline, extra) for binary in (reference, native))
                assert a[2] == b[2], label
                compare_order(label, a, b)
                rows = sum(map(len, a[1].values()))
                # On HTTP/2 stream zero the raw prefilter has no URI
                # inspector. Keep those alerts in the negative control.
                empty = ((kind == "oversized" and proto != "http2") or
                         case in ("tls/tls-random/input.pcap", "quic-v2-ja3/input.pcap") or
                         # A CONNECT target is available only as a raw URI.
                         (case == "http-connect/http-connect-tls/input.pcap" and field == "http.uri") or
                         (kind == "pkt_data" and proto == "smb" and not inline))
                assert (rows == 0) == empty, label
                pairs += 1
                total += rows
    print(f"Matched {validated} application buffer declarations")
    print(f"Matched {total} ordered application buffer alerts across {pairs} passive and simulated IPS pairs")


if __name__ == "__main__":
    check(*sys.argv[1:])
