"""Compare application protocol labels and detection notifications on the wire."""
from itertools import zip_longest
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from check_packet_rules import signature
from check_transport_modes import CASES, SV, prepare


# Additional paired protocol/transport checks on the same offline
# captures used for packet rules. Include both the old and new
# selectors for upgrades and the negative cases on mixed traffic.
ADDITIONAL = """\
dcerpc tcp dcerpc/dcerpc-dce-stub-data-05/input.pcap
dcerpc tcp smb-named-pipe-ascii/input.pcap
dhcp udp dhcp-eve-extended/input.pcap
dnp3 tcp dnp3/dnp3-en-spon/input.pcap
dnp3 tcp dnp3/dnp3-file-read/input.pcap
dnp3 tcp dnp3/dnp3-select-operate/input.pcap
dnp3 tcp dnp3/dnp3-toclient-start/dnp3_toclient_start.pcap
dns tcp dns/dns-frames/input.pcap
dns tcp dns/dns-tcp-multirequest-buffer/dns-tcp-multirequest-buffer.pcap
dns udp dns/dns-frames/input.pcap
dns udp dns/dns-single-request/input.pcap
enip tcp enip-alert/enip_test1.pcap
enip udp enip-keywords/enip_cip_example.pcap
ftp tcp ftp-epsv/input.pcap
ftp tcp ftp-quit/input.pcap
ftp tcp ftp/ftp-reply-code-no-message/input.pcap
http tcp http-event-chunk/input.pcap
http tcp http-pipeline-files-with-gap/input.pcap
http tcp http-request-line/input.pcap
http tcp http2-continuation/input.pcap
http tcp http2-keywords/input.pcap
http tcp http2-keywords2/input.pcap
http tcp http2-range/http2-range.pcap
http tcp websocket-compressed/example_websocket.pcap
http tcp websocket-control-frag/input.pcap
http tcp websocket-ping/input.pcap
http tcp websocket/basic_websockets.pcap
http2 tcp http-event-chunk/input.pcap
http2 tcp http-pipeline-files-with-gap/input.pcap
http2 tcp http-request-line/input.pcap
http2 tcp http2-continuation/input.pcap
http2 tcp http2-keywords/input.pcap
http2 tcp http2-keywords2/input.pcap
http2 tcp http2-range/http2-range.pcap
imap tcp imap-client-protocol-detection/input.pcap
imap tcp imap-command-grammar/input.pcap
imap tcp imap-compress/input.pcap
imap tcp imap-literals/input.pcap
imap tcp imap-pipelined-responses/input.pcap
imap tcp imap-starttls/input.pcap
imap tcp imap/imap.pcap
krb5 tcp krb5-probing/krb.pcap
krb5 tcp krb5-request-frag-log/krb5-frag.pcap
ldap tcp ldap-abandon/ldap.pcap
ldap tcp ldap-extended/ldap.pcap
ldap tcp ldap-search/ldap.pcap
ldap tcp ldap-starttls/input.pcap
ldap tcp ldap-unbind/ldap.pcap
llmnr tcp llmnr/llmnr-tcp-reassembly/input.pcap
modbus tcp modbus-keywords-write/input.pcap
mqtt tcp mqtt-connect-rules/mqtt5_pub_jpeg.pcap
nfs tcp nfs3-create-segmented/input.pcap
nfs tcp nfs3-lookup-segmented/input.pcap
nfs tcp nfs3-ooo-file-sync-terminal/input.pcap
nfs tcp nfs3-ooo-read-queue-recovery/input.pcap
nfs tcp nfs3-readdirplus-segmented/input.pcap
nfs tcp nfs3-readdirplus/input.pcap
nfs udp nfs3-01/input.pcap
nfs udp nfs3-read-attr-follows-1-control/input.pcap
pgsql tcp pgsql/pgsql-pwd-output-disabled/input.pcap
pgsql tcp pgsql/pgsql-simple-query-rollback/input.pcap
pgsql tcp pgsql/pgsql-upgrade-tls/input.pcap
pop3 tcp pop3-02-bug-7709/input.pcap
pop3 tcp pop3-03-bug-7709/input.pcap
pop3 tcp pop3/input.pcap
rdp tcp rdp-protocol/RDP-003.pcap
rfb tcp rfb-parser/input.pcap
rfb tcp rfb-rules/00-vnc-openwall-3.7.pcap
sip tcp sip-tcp-options-update/input.pcap
sip tcp sip-tcp-pattern-matching/sip.pcap
sip tcp sip-tcp-request-target/input.pcap
sip tcp sip-tcp-utf8-quoted-pair/input.pcap
sip udp sip-body-frames/public-cloudshark-sip-s0.pcap
smb tcp dcerpc/dcerpc-dce-stub-data-05/input.pcap
smb tcp smb-named-pipe-ascii/input.pcap
smtp tcp smtp-attachment-md5/input.pcap
smtp tcp smtp-bdat-last-next-mail/input.pcap
smtp tcp smtp-no-helo-quit/input.pcap
smtp tcp smtp-no-helo-rset/input.pcap
smtp tcp smtp-rset-starttls/input.pcap
smtp tcp smtp-startssl/input.pcap
smtp tcp smtp-url-base64/smtp-url-b64.pcap
ssh tcp issues/bug-8333-geoip/input.pcap
ssh tcp ssh-banner-only/input.pcap
ssh tcp ssh-hassh-reassembled/input.pcap
ssh tcp ssh-hassh/input.pcap
ssh udp ssh-banner-only/input.pcap
ssh udp ssh-hassh/input.pcap
tls tcp ldap-abandon/ldap.pcap
tls tcp ldap-extended/ldap.pcap
tls tcp ldap-search/ldap.pcap
tls tcp ldap-starttls/input.pcap
tls tcp ldap-unbind/ldap.pcap
tls tcp pgsql/pgsql-pwd-output-disabled/input.pcap
tls tcp pgsql/pgsql-query-keyword-01/input.pcap
tls tcp pgsql/pgsql-simple-query-rollback/input.pcap
tls tcp pgsql/pgsql-upgrade-tls/input.pcap
tls tcp smtp-attachment-md5/input.pcap
tls tcp smtp-bdat-last-next-mail/input.pcap
tls tcp smtp-no-helo-quit/input.pcap
tls tcp smtp-no-helo-rset/input.pcap
tls tcp smtp-quit/input.pcap
tls tcp smtp-rset-starttls/input.pcap
tls tcp smtp-startssl/input.pcap
tls tcp smtp-url-base64/smtp-url-b64.pcap
tls tcp sslv2-tls-upgrade-01/ssl-v2-s1.pcap
tls tcp tls-extra-alert/input.pcap
tls tcp tls-fragmented-9167/input.pcap
tls tcp tls/tls-fin-close-data-01/debug-s13.pcap
tls tcp tls/tls-random-6989/input.pcap
tls tcp tls/tls-version-malformed-hello/input.pcap
tls tcp tls/tls13-draft14/tls13_draft14.pcap
tls tcp tls/tls13-draft28/tls13_draft28.pcap
websocket tcp websocket-compressed/example_websocket.pcap
websocket tcp websocket-ping/input.pcap
websocket tcp websocket/basic_websockets.pcap
"""


def declarations(app, transport):
    # Every packet should see the protocol known at that point.
    # A detection rule can run on a different packet in either direction.
    fields = [app + suffix for suffix in ("", ",either", ",to_server", ",to_client", ",final", ",original")]
    fields += ["unknown", "failed", "!" + app, "!" + app + ",either"]
    packet = signature(transport, "dsize:0;", 1) + signature(transport, "dsize:>0;", 2)
    return packet + "".join(signature(transport, f"app-layer-protocol:{value};", sid)
                            for sid, value in enumerate(fields, 3))


def upgrade_rules():
    rules = declarations("http2", "tcp")
    for sid, prefilter in enumerate(("", "prefilter; "), 13):
        rules += signature("tcp", f"app-layer-protocol:http1,original; {prefilter}"
                          "app-layer-protocol:http2,final;", sid)
    # Unlike detection-only rules, packet rules observe the directional
    # labels on every payload, even between two probe notifications.
    fields = ("http2,to_server", "http2,to_client", "http2,final", "http1,original",
              "http1,final", "http1,to_server", "http1,to_client", "unknown")
    return rules + "".join(signature("tcp", f"app-layer-protocol:{field}; dsize:>0;", sid)
                           for sid, field in enumerate(fields, 15))


def replay(binary, root, spec, mode, inline):
    app, transport, path = spec
    capture = root / path
    if not capture.is_file():
        capture = SV / path
    config = root / ("template.yaml" if app == "template" else "config.yaml")
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        rules = Path(tmp) / "test.rules"
        rules.write_text(declarations(app, transport))
        cmd = [binary, "-c", config, "-r", capture, "-l", tmp, "-k", "none",
               "--init-errors-fatal", "--no-random", "--runmode", "single", "-S", rules,
               "--set", f"app-layer.protocols.{app}.enabled={mode}"]
        if inline:
            cmd.append("--simulate-ips")
        p = subprocess.run(cmd, capture_output=True, timeout=45)
        assert p.returncode == 0, (spec, mode, inline, binary, p.stderr[-300:])
        with (Path(tmp) / "eve.json").open() as log:
            return [(e.get("pcap_cnt"), e["alert"]["signature_id"], e["direction"],
                     *(e.get("app_proto" + suffix) for suffix in ("", "_ts", "_tc", "_orig", "_expected")))
                    for e in map(json.loads, log) if e["event_type"] == "alert"]


def check(reference, native):
    count = alerts = 0
    with tempfile.TemporaryDirectory(prefix="probes.") as folder:
        root = Path(folder)
        prepare(root)
        for line in (CASES + ADDITIONAL).splitlines():
            spec = line.split()
            for mode in ("yes", "detection-only"):
                for inline in (False, True):
                    a, b = (replay(binary, root, spec, mode, inline) for binary in (reference, native))
                    if a != b:
                        x, y = next((x, y) for x, y in zip_longest(a, b) if x != y)
                        raise AssertionError((spec, mode, inline, len(a), len(b), x, y))
                    count += 1
                    alerts += len(a)
    print(f"Matched {count} application protocol notification pairs with {alerts} alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
