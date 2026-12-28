"""Compare ordered packet and transaction alerts on unmodified SV captures."""
from pathlib import Path
import sys
import tempfile

from check_frames import CONFIG, replay


def rules(tests):
    return "".join(f"alert {proto} any any -> any any ({test}; sid:{sid};)\n"
                   for sid, (proto, test) in enumerate(tests, 1))


ENGINE = """alert tcp any any -> any any (engine-event:decoder.tcp.opt_wscale_over_max; sid:1;)
alert tcp any any -> any any (engine-event:stream.pkt_invalid_timestamp; sid:2;)
alert ip any any -> any any (engine-event:decoder.ipv6.dstopts_unknown_opt; sid:3;)
alert ip any any -> any any (template:>0; sid:4;)
"""
VARIABLES = r"""alert udp any any -> any 9999 (flowvar:query,"|65 71|"; sid:11;)
alert udp any any -> any 9999 (pktvar:q,"eq"; sid:12;)
alert udp any any -> any 9999 (flowvar:query,0; pktvar:q,0; sid:13;)
alert udp any any -> any 9999 (pcre:"/q=([a-z0-9]+)/, flow:query"; sid:21;)
alert udp any any -> any 9999 (pcre:"/q=([a-z0-9]+)/, pkt:q"; sid:22;)
alert udp any any -> any 9999 (content:"q="; sid:31;)
alert udp any any -> any 9999 (flowvar:query,"req00"; sid:14;)
alert udp any any -> any 9999 (pktvar:q,"req01"; sid:15;)
"""

VALIDITY = rules([("tls", test) for test in (
    "tls_cert_valid", "tls_cert_expired", "tls_cert_notbefore:<2023-01-01T00:00",
    "tls_cert_notafter:2000<>2030", "tls_cert_notafter:>1500000000",
)])
CONNACK = rules([("mqtt", test) for test in (
    "mqtt.connack.session_present:0", "mqtt.connack.session_present:1", "mqtt.type:connack",
)])
HTTP2 = rules([("http2", test) for test in (
    "http2.size_update:>0", "http2.size_update:0", "http2.size_update:0<>4097",
    "http2.frametype:HEADERS",
)])
RPC = rules([(proto, f"rpc:{test}") for proto in ("tcp", "udp") for test in (
    "100003", "100003,3", "100003,*,1", "100003,4,1", "100003,*,*", "100003,3,6",
)])

FRAGMENTS = rules([("ip", test) for test in (
    "fragbits:M", "fragoffset:>0", "fragoffset:0", "id:>0", "ipv4-csum:valid",
    "ipv4-csum:invalid", "ttl:>0", "ip_proto:6", "l3_proto:ipv6", "l3_proto:ip4",
    "ip_proto:44", "fragbits:!M", "dsize:0", "fragbits:+M", "tos:x00", "sameip",
)])
HEADERS = rules([
    ("tcp", "ttl:>0"), ("tcp", "fragbits:M"), ("ip", 'ipv4.hdr; content:"|45|"; startswith'),
    ("ip", 'ipv6.hdr; content:"|60|"; startswith'), ("ip", "sameip"),
    ("ip", "fragoffset:1"), ("ip", "fragoffset:>50"),
])
CHECKSUMS = rules([("ip", f"{family}-csum:{value}")
                   for family in ("ipv4", "tcpv4", "udpv4", "icmpv4", "tcpv6", "udpv6", "icmpv6", "igmp")
                   for value in ("valid", "invalid")])
ICMP6 = rules([
    ("ipv6", "icmpv6.mtu:<1280"), ("icmpv6", 'icmpv6.hdr; content:"|00 00|"; offset:6; depth:2'),
    ("icmpv6", "icmpv6.hdr; bsize:8"), ("icmpv6", "dsize:44"), ("icmpv6", "dsize:48"),
])

RECORDS = rules([
    ("dns", "dns.query; bsize:>1"),
    ("dns", 'dns.query; content:"."; bsize:>1; fast_pattern; threshold:type limit, track by_rule, count 1, seconds 900'),
    ("dns", 'dns.query; dotprefix; bsize:>1; content:"."; startswith; detection_filter:track by_src, count 1, seconds 900'),
    ("tls", 'tls.sni; dotprefix; content:"."; startswith; bsize:>1'),
    ("tls", "tls.sni; bsize:>1; threshold:type limit, track by_rule, count 1, seconds 900"),
    ("tls", 'tls.certs; content:"|30|"; startswith; content:"|30|"; distance:0; within:10'),
    ("ssh", 'ssh.proto; content:"2"; threshold:type limit, track by_rule, count 1, seconds 900'),
])
RECORD_CASES = ("tls-dual-match-sni-cert", "tls-alpn-log-detect-02", "dns/bug-1158",
                "dns/task-7018-ids-dns-keywords", "dns/dns-frames", "dns/dns-eve", "ssh-hassh", "ssh-banner-only")

APP_PAYLOAD = rules([
    ("ftp", 'content:"USER "'),
    ("ftp", 'flow:established,to_server; content:"RE"; content:"TR "; distance:0; within:3'),
    ("smb", 'flow:to_server; content:"SMB"; depth:8'),
    ("smb", 'content:"SMB"; threshold:type limit,track by_rule,count 1,seconds 60'),
    ("smtp", 'content:"MAIL"; threshold:type limit,track by_rule,count 1,seconds 60'),
    ("tls", 'flow:to_server; content:"|16 03|"; startswith'),
    ("ftp", 'content:"SMB"'),
    ("tls", 'flow:to_server; content:"|16 03|"; startswith; byte_test:1,=,1,5'),
    ("tls", 'flow:to_server; content:"|16 03|"; startswith; byte_test:1,!=,1,5'),
    ("tls", 'flow:to_server; content:"|16 03|"'),
])

THRESHOLDS = rules([
    ("dns", 'dns.query; bsize:>0; threshold:type threshold,track by_src,count 1,seconds 60; threshold:type limit,track by_src,count 1,seconds 600'),
    ("dns", 'dns.query; bsize:>0; threshold:type limit,track by_rule,count 2,seconds 60; threshold:type limit,track by_rule,count 3,seconds 60'),
    ("dns", 'dns.query; bsize:>0; threshold:type threshold,track by_rule,count 3,seconds 60; threshold:type limit,track by_rule,count 4,seconds 60'),
])

TLS_HOST = rules([
    ("tls", 'flow:to_server; tls.sni; bsize:>1; xbits:set,watched,track ip_src'),
    ("tls", 'flow:to_client; tls.certs; content:"|30|"; startswith; xbits:isset,watched,track ip_dst; tag:session,5,packets'),
])

STREAM_TAG = rules([
    ("tcp", 'flow:established,to_server; content:"|16 03|"; tag:session,5,packets'),
])

WINDOWS = rules([
    ("tcp", f"flow:established,to_server{mode}; {test}")
    for test in ('content:"|16 03|"; startswith', 'content:"|16 03|"; depth:2',
                 'content:"|16 03|"; offset:0; depth:2', 'content:"|03|"; offset:1; depth:1',
                 'content:"|16 03|"; startswith; byte_test:1,=,1,5',
                 'content:"|16 03|"; startswith; byte_test:1,!=,1,5', 'content:"|16 03|"')
    for mode in ("", ",only_stream", ",no_stream")
])

APP_CASES = ("ftp-epsv", "ftp/ftp-download-passive", "smb-version-keyword",
             "smtp-file-data-01", "smtp-raw-extraction", *RECORD_CASES[:2])

FRAGMENT_CASES = ("defrag/bug-6887-defrag-ipv4-tcp-syn", "defrag/bug-6887-defrag-ipv6-tcp")
ICMP6_CASES = ("ipv6-evasion/ipv6-atomic-fragments-toobig", "ipv6-evasion/ipv6-kill-router-gateway",
               "ipv6-evasion/ipv6-malformed-fragments-9")
CHECKSUM_CASES = ("detect-chksum-01", "bug-5437-01", "hashaf-flow-v4-v6-collision",
                  "detect-icmp-id-01", "igmp/igmp-v1-v2-rgmp-01", *ICMP6_CASES)


def check(reference, rust):
    groups = [
        ("variables", VARIABLES, ("alert-drop-pcre-capture",), ()),
        ("engine", ENGINE, ("tcp-wscale-9144", "tcp-timestamp-8991", "ipv6-evasion/ipv6-covert-dstopts"), ()),
        ("certificate", VALIDITY, ("tls-dual-match-sni-cert", "tls-alpn-log-detect-02"), ()),
        ("connack", CONNACK, ("mqtt-connect-rules", "mqtt-connect-rules-2"), ()),
        ("http2", HTTP2, ("dns-over-http2", "dns-over-http2-post", "http2-authority-mismatch",
                          "http2-keywords", "http2-compression-bug"), ()),
        ("rpc", RPC, ("nfs3-01", "nfs4-01", "nfs3-read-attr-follows-0"), ()),
        ("records", RECORDS, RECORD_CASES, ()),
        ("windows", WINDOWS, RECORD_CASES[:2], ()),
        ("payload", APP_PAYLOAD, APP_CASES, ()),
        ("threshold", THRESHOLDS, ("dns/bug-1158",), ()),
        ("tls-tag", TLS_HOST, RECORD_CASES[:2], ()),
        ("stream-tag", STREAM_TAG, RECORD_CASES[:2], ()),
        ("fragments", FRAGMENTS, FRAGMENT_CASES, ()),
        ("headers", HEADERS, FRAGMENT_CASES, ()),
        ("checksums", CHECKSUMS, CHECKSUM_CASES, ()),
        ("capture", CHECKSUMS, CHECKSUM_CASES[:3], ("--set", "pcap-file.checksum-checks=no")),
        ("icmp6", ICMP6, ICMP6_CASES, ()),
    ]
    with tempfile.TemporaryDirectory(prefix="headers.", dir="target") as name:
        root = Path(name)
        for group, signatures, cases, extra in groups:
            tagged = group.endswith("-tag")
            config = CONFIG.replace("- alert\n", "- alert:\n            tagged-packets: true\n") if tagged else CONFIG
            (root / "check.yaml").write_text(config)
            (root / "test.rules").write_text(signatures)
            for case in cases:
                events = []
                for side, binary in (("reference", reference), ("rust", rust)):
                    out = root / f"{group}-{Path(case).name}-{side}"
                    events.append([e for e in replay(binary, root, case, out, extra) if e["event_type"] in {"alert", "packet"}])
                left, right = events
                if not left or len(left) != len(right):
                    sys.exit(f"{group} {case} reference {len(left)}, Rust {len(right)} alerts")
                for i, (a, b) in enumerate(zip(left, right), 1):
                    if a != b:
                        diff = sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))
                        sys.exit(f"{group} {case} alert {i} differs in {diff}")
                if tagged and not any(e["event_type"] == "packet" for e in left):
                    sys.exit(f"{group} {case} did not exercise packet tagging")
                kind = "events" if tagged else "alerts"
                print(f"{group} {case} matched {len(left)} {kind}")


if __name__ == "__main__":
    check(*sys.argv[1:])
