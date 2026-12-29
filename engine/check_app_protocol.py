"""Compare application protocol selection, mode qualifiers and matching."""
from itertools import product
from pathlib import Path
import struct
import sys
import tempfile

from check_packet_rules import check_declarations, replay, signature
from check_protocol import write_stream

SV = Path("../../verify/master/tests")
PROTOCOLS = ("http http2 dns doh2 tls ssh dcerpc smb smtp imap pgsql rdp rfb nfs ldap enip modbus dnp3 "
             "template krb5 websocket telnet pop3 ike quic ntp snmp bittorrent-dht sip dhcp mqtt tftp ftp llmnr mdns")
FIELDS = ("http", "smtp", "!smtp", "tls|dns", "!tls", "unknown", "failed")


def declarations():
    other = ("failed unknown http1 ikev2 ftp-data ftp_data smb2 tcp dns_udp ssh2 ssl http.request HTTP HTTP1 "
             "httP1 DNS TLS IMAP Unknown FAILED unknown|dns dns|unknown dns|dns dns|failed tls|http http|http1 "
             "!http dns|!tls |tls dns| dns||tls http|ftp|ssh|ldap")
    names = (PROTOCOLS + " " + other).split() + ["", "dns | tls", "! http", '"http"', "dns |", "! dns|tls ", "foo", "dns,"]
    for name, suffix, negate in product(names, ("", ",exact", ";prefilter"), ("", "!")):
        yield signature("tcp", f"app-layer-protocol:{negate}{name}{suffix};")
    for name, mode in product(["dns", "!tls", "http", "unknown", "failed", "!unknown"], [
            "exact,final", "direction", "to_server", "to_client", "original", "final", "either", "direction,exact",
            "both", "exact,exact", "final,original", "exact,final,to_client", "final,exact,,", "exact, final",
            "EXACT", "FINAL", "to_client, to_client"]):
        yield signature("tcp", f"app-layer-protocol:{name},{mode};")
    headers = "ip tcp udp icmp tcp-stream tcp-pkt ftp-data http http1 tls ftp ssh dns ipv4 ipv6 arp pkthdr ether sctp"
    for proto, field in product(headers.split(), FIELDS):
        yield signature(proto, f"app-layer-protocol:{field};")
    for a, b in product(("http", "tls", "!http", "unknown", "!smtp", "!tls", "!dns,exact"),
                        ("http", "tls", "smtp", "!http", "!smtp")):
        yield signature("tcp", f"app-layer-protocol:{a};app-layer-protocol:{b};")
    for first, second in (("dcerpc", "smb"), ("doh2", "dns"), ("doh2", "http2"), ("doh2", "http")):
        for left, right in product(("", ",exact"), repeat=2):
            yield signature("tcp", f"app-layer-protocol:!{first}{left};app-layer-protocol:!{second}{right};")
    for buf in ("tls.sni;", "http.uri;", "http.host;", "dns.query;", "file.data;", ""):
        for field in FIELDS + ("dns", "tls"):
            content = buf + 'content:"example.com";'
            yield signature("tcp", content + f"app-layer-protocol:{field};")
            yield signature("tcp", f"app-layer-protocol:{field};" + content)
    aliases = {"http": ["http", "http1"], "http2": ["http2", "http", "doh2"], "ftp": ["ftp", "ftp-data"],
               "ike": ["ike", "ikev2"], "dns": ["dns", "doh2"]}
    for name, mode in product(PROTOCOLS.split(), ("yes", "no", "detection-only")):
        for app in aliases.get(name, [name]):
            yield signature("tcp", f"app-layer-protocol:{app};"), ["--set", f"app-layer.protocols.{name}.enabled={mode}"]


def web(path, packets=None):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        request = b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n"
        response = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello HTTP"
        write_stream(out, 0, 80, [(0, 2, b""), (1, 18, b""), (0, 16, b""), (0, 24, request), (1, 16, b""),
                                  (1, 24, response), (0, 16, b""), (1, 17, b""), (0, 17, b""), (1, 16, b"")][:packets])


def batches(root):
    http = root / "web.pcap"
    web(http)
    # A family can match more than one protocol, but the equivalence
    # is directional and exact disables expansion. Cover the prefilter
    # as well as the normally scheduled notification.
    for proto, capture, names in [
            ("tcp", "smb-named-pipe-ascii/input.pcap", ("dcerpc", "smb")),
            ("tcp", "dcerpc/dcerpc-dce-iface-02/input.pcap", ("dcerpc", "smb")),
            ("udp", "dns/dns-udp-double-request-response/dns-udp-double-request-response.pcap",
             ("dns", "doh2", "http2")),
            ("tcp", "http2-authority-mismatch/authority_and_host_2.pcap", ("dns", "doh2", "http2"))]:
        fields = [neg + name + suffix for name, neg, suffix in
                  product(names, ("", "!"), ("", ",exact", ",final", ",either"))]
        rules = "".join(signature(proto, f"app-layer-protocol:{field};", i)
                        for i, field in enumerate(fields, 1))
        rules += "".join(signature(proto, f"app-layer-protocol:{name}; prefilter;", i)
                         for i, name in enumerate(names, 101))
        yield SV / capture, names, rules
    for proto, capture, buffers in [
            ("tcp", http, ['http.host;content:"example";', 'http.uri;content:"hello";', 'file.data;content:"hello";',
                           'content:"GET";', '']),
            ("tcp", SV / "bug-7264-tcp-3whs-ack-data-tls-01/input.pcap", ['tls.sni;content:".";', '']),
            ("udp", SV / "dns/dns-udp-double-request-response/dns-udp-double-request-response.pcap",
             ['dns.query;content:".";', '']),
            ("tcp", SV / "ftp/ftp-download-active/input.pcap", ['']),
            ("tcp-stream", http, [''])]:
        for buf in buffers:
            fields = ["http", "http1", "http2", "tls", "dns", "!tls", "!http", "unknown", "failed", "dns|tls",
                      "http,final", "!smtp,either", "http,to_server", "!tls,original", "!dns,final", "!dns,to_client",
                      "ftp", "ftp-data", "ftp-data,final"]
            rules = "".join(signature(proto, f"app-layer-protocol:{f};" + buf, i) for i, f in enumerate(fields, 1))
            if buf.startswith("file.data;"):
                rules += "".join(signature(proto, buf + f"app-layer-protocol:{f};", i) for i, f in enumerate(fields, 101))
            yield capture, buf, rules


def main(reference, native):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp)
        alerts = 0
        for path, buf, rules in batches(root):
            (root / "test.rules").write_text(rules)
            before, after = [replay(binary, root, "single", capture=path) for binary in (reference, native)]
            assert before and before == after, (path, buf, (before - after).most_common(3), (after - before).most_common(3))
            alerts += before.total()
        total = check_declarations(reference, native, root, declarations)
        print(f"Matched {total} application protocol declarations and {alerts} alerts")


if __name__ == "__main__":
    main(*sys.argv[1:])
