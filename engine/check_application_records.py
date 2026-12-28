"""Compare application EVE records and their flow associations on both TCP paths."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile

from audit_counters import final
from audit_records import compare
from replay_corpus import APPLICATIONS, replay


ZERO_TAIL = "smb1-write-queue-cnt-write-and-close/input.pcap"

HTTP_GAPS = [
    "http-sticky-location/http-sticky-location.pcap",
    "http-sticky-server/http-sticky-server.pcap",
]

CAPTURES = [
    *HTTP_GAPS,
    "smb-filename/input.pcap",
    "smb2-09-trunc-file-logging/input.pcap",
    "smb2-ntlmssp-negotiateflags/input.pcap",
    ZERO_TAIL,
    "dnp3/dnp3-flood/input.pcap",
    "dnp3/dnp3-tcp-gap-fragment-wrap/input.pcap",
    "dnp3/dnp3-tcp-gap-request-head/input.pcap",
    "dnp3/dnp3-tcp-gap-request-tail/input.pcap",
    "dnp3/dnp3-tcp-gap-response-head/input.pcap",
    "dnp3/issue-3555-gap-recovery/input.pcap",
    "dnp3/issue-8980-dnp3-framing-recovery/input.pcap",
    "issue-9192-nfs-read-closed-file/input.pcap",
    "issue-9192-nfs-read-requestmap-eviction/input.pcap",
    "issue-9194-nfs-record-tail/input.pcap",
    "nfs2-ooo-read-queue/input.pcap",
    "nfs3-first-chunk-queue-limit/input.pcap",
    "nfs3-ooo-gap-queue-cnt/input.pcap",
    "nfs3-ooo-gap-queue-interleave/input.pcap",
    "nfs3-ooo-read-queue/input.pcap",
    "nfs3-read-toolarge/input.pcap",
    "nfs3-toolarge-tx-accumulation/input.pcap",
    "nfs3-udp-only-write-toolarge/input.pcap",
    "smb-eicar-andx/smbandx.pcap",
    "smb-length-5770/input.pcap",
    "smb1-ooo-gap-queue-interleave/input.pcap",
    "smb1-ooo-read-queue/input.pcap",
    "smb1-write-queue-reject-accumulate/input.pcap",
    "smb2-async-read/input.pcap",
    "smb2-file-hash-vbs-attachment/input.pcap",
    "smb2-frames-gap-payload-logging/smb2-peter-minus-p191.pcap",
    "smb2-frames-gap-payload-logging-02/smb2-peter-minus-p191-p192.pcap",
    "bug-2430/backwards.pcap",
    "bug-2482-01/proxyCONNECT_443.pcap",
    "bug-2769/issue_no_icmp.pcap",
    "bug-4953/file76.pcap",
    "bug-5392/TPWhite-carved-out-7787-s1.pcap",
    "bug-7842-01/base64_0x27_detptr_bug.pcap",
    "detect-bidir-toclient-filedata-refetch/input.pcap",
    "detect-email-received/input.pcap",
    "dns-over-http2-limit/input.pcap",
    "dns-over-http2-post/dns_over_https_POST.pcap",
    "enip-cip-multiple-service-dos/input.pcap",
    "firewall/lte-matrix-data/smtp.pcap",
    "firewall/ruletype-firewall-133-smtp-out-of-order-commands/smtp-out-of-order.pcap",
    "firewall/ruletype-firewall-153-http2-request-body-filedata/input.pcap",
    "firewall/ruletype-firewall-202-bypass-keyword-app-filter-pipelined-td-earlier-tx/input.pcap",
    "firewall/ruletype-firewall-imap-fetch-streaming/input.pcap",
    "firewall/ruletype-firewall-imap-progress/input.pcap",
    "http-connect/http-connect-fragmented/input.pcap",
    "http-connect/http-connect-simple/input.pcap",
    "http-protocol-nodup/input.pcap",
    "http2-auth-continuation/input.pcap",
    "http2-continuation-priority/input.pcap",
    "http2-deflate/http2_deflate.pcap",
    "http2-deflate-case/input.pcap",
    "http2-diff-host-auth/input.pcap",
    "http2-errorcode/input.pcap",
    "http2-h2c-doh2-force-proto-change/input.pcap",
    "http2-keywords/input.pcap",
    "http2-long-frame/input.pcap",
    "http2-multi-headers/input.pcap",
    "http2-push-promise-padding/input.pcap",
    "http2-range/http2-range.pcap",
    "imap-starttls/input.pcap",
    "issue-8843-lua-dns/input.pcap",
    "issue-9104-http2-max-streams-default/input.pcap",
    "ldap-starttls/input.pcap",
    "lua/lua-file-logger-eof-direction/input.pcap",
    "modbus/modbus.pcap",
    "modbus-read-registers-length/input.pcap",
    "output-eve-fileinfo/input.pcap",
    "pgsql/pgsql-8822-gap-traffic-01/input.pcap",
    "pgsql/pgsql-events/UnknownMessage.pcap",
    "pgsql/pgsql-upgrade-tls/input.pcap",
    "pop3/input.pcap",
    "pop3-02-bug-7709/input.pcap",
    "pop3-03-bug-7709/input.pcap",
    "pop3-auth-01/input.pcap",
    "smtp-bug-6053/input.pcap",
    "smtp-errors/smtperr.pcap",
    "smtp-long-command/input.pcap",
    "smtp-no-helo-rset-helo-mail/input.pcap",
    "smtp-startssl/input.pcap",
    "stream-depth-ack-tracking/upload.pcap",
    "streamsize-rst-invalid-ack/input.pcap",
    "tcp-rst-unacked-stream-09/TLPW1-tcp-110.37.219.134-10.12.14.101-tcp-990-49230.pcap",
    "tcp-rst-unacked-stream-11/TLPW1-tcp-47.32.209.86-10.11.23.101-tcp-80-49470.pcap",
    "bug-8489/bug-8489-01/bug-8489-01.pcap",
    "bug-8489/bug-8489-03/bug-8489-03.pcap",
    "bug-8848/input.pcap",
    "bug-8884/bug-8884-01/bug-8884-01.pcap",
    "bug-8884/bug-8884-04/bug-8884-04.pcap",
    "bug-8884/bug-8884-08/bug-8884-08.pcap",
    "dcerpc/dcerpc-frag-cnt-overflow/input.pcap",
    "dcerpc-issue-7187-01/test.pcap",
    "dcerpc-request-http-response/input.pcap",
    "firewall/ruletype-firewall-151-tls-fragmented-hello-sni/input.pcap",
    "firewall/ruletype-firewall-157-tls-future-state-default-policy/input.pcap",
    "firewall/ruletype-firewall-163-tls-ssl-v2-states/input.pcap",
    "firewall/ruletype-firewall-547-lte-sslv2-tls-version/input.pcap",
    "ftp/ftp-command-data-memcap/input.pcap",
    "ftp/ftp-too-long-command-mid-slice/ftp-too-long-command-mid-slice.pcap",
    "ftp-port-memcap/input.pcap",
    "ftp-quit/input.pcap",
    "http-mime-truncated/input.pcap",
    "http-multiple100/input.pcap",
    "imap-ftp/imapftp.pcap",
    "imap-protocol-detection-collisions/input.pcap",
    "mime/mime-quoted-printable/input.pcap",
    "mqtt-events-invalid-qos/input.pcap",
    "mqtt-events-unintroduced/input.pcap",
    "mqtt5-too-many-properties/input.pcap",
    "mqtt5-unbounded-properties/input.pcap",
    "protocol-change-failed-event/input.pcap",
    "ssh-eve-invalid-record/input.pcap",
    "ssh-eve-invalid-record-ack/input.pcap",
    "ssh-long-banner-event/input.pcap",
    "ssh-lua-state-invalid-record/input.pcap",
    "tcp-rst-unacked-stream-10/TLPW1-tcp-174.56.47.59-10.3.11.101-tcp-80-49309.pcap",
    "bug-5633-gre-02/gre-sample.pcap",
    "lua/lua-output-log-error-stack/dns-flood.pcap",
    "rfb-max-8731/input.pcap",
]


def counters(path):
    stats = final(path)
    if not stats:
        raise AssertionError(f"{path}: missing final stats")
    return {name: value for name, value in stats.items() if name.startswith((
        "app_layer.", "decoder.", "stream.", "ips.", "tcp.reassembly_gap",
        "flow.wrk.flows_evicted_pkt_inject", "flow.wrk.flows_evicted_needs_work"))}


def flow_end(_, event):
    # The flow manager can retire a flow before the shutdown drain.
    # Leave packet timestamps, start, end, state and counters intact.
    if event["event_type"] == "flow" and event["flow"]["reason"] in ("timeout", "shutdown"):
        event["flow"]["reason"] = None
        event["timestamp"] = None


def sampled_clock(_, event):
    # Only ZERO_TAIL has this clock. The first 19 frames are at
    # 200 microsecond intervals, followed by eight unset timestamps.
    # C keeps the last sampled minimum, which varies between runs.
    if event["event_type"] == "flow" or event.get("pkt_src") == "stream (flow timeout)":
        stamp = datetime.fromisoformat(event["timestamp"])
        origin = datetime(1970, 1, 1, tzinfo=timezone.utc)
        if stamp - origin not in {timedelta(microseconds=i * 200) for i in range(1, 20)}:
            raise AssertionError(f"invalid remembered packet time {stamp}")
        event["timestamp"] = stamp.strftime("%z")


def check(reference, rust):
    root = Path(tempfile.mkdtemp(prefix="applications.", dir="target")).resolve()
    print(root, flush=True)
    config = root / "suricata.yaml"
    # Keep idle flows until shutdown. A background expiration during
    # replay otherwise changes the synthetic packet number and clock.
    # The full replay corpus still exercises the default timeouts.
    config.write_text(APPLICATIONS + """
flow-timeouts:
  tcp: {new: 86400, established: 86400, closed: 86400}
  udp: {new: 86400, established: 86400}
""")
    total = variable = 0
    variants = [(name, [config, config]) for name in CAPTURES]
    # Complete and truncated requests behave differently at the last
    # ACK. Also decouple stream.inline from the engine's verdict mode.
    for override in (False, True):
        paths = []
        for ips in (False, True):
            inline = ("no" if ips else "yes") if override else "auto"
            path = root / f"unlimited-{inline}.yaml"
            path.write_text(config.read_text() + f"stream:\n  inline: {inline}\n  reassembly:\n    depth: 0\n")
            paths.append(path)
        variants.extend((name, paths) for name in CAPTURES if name.startswith("dcerpc"))
    for i, (name, configs) in enumerate(variants):
        source = Path("../../verify/master/tests") / name
        for ips in (False, True):
            logs = []
            for side, binary in (("reference", reference), ("rust", rust)):
                out = root / f"{i}-{ips}-{side}"
                rc = replay(binary, configs[ips], source, out, simulate_ips=ips)
                if rc != 0:
                    raise AssertionError((name, ips, rc, out))
                logs.append(out / "eve.json")
            left, right = map(counters, logs)
            if left != right:
                fields = [k for k in left.keys() | right.keys() if left.get(k) != right.get(k)]
                raise AssertionError((name, ips, sorted(fields), out))
            diff, count, _ = compare(*logs, transform=sampled_clock if name == ZERO_TAIL else None)
            if name != ZERO_TAIL and diff and set(diff.get("records", {})) == {"flow"}:
                diff, _, _ = compare(*logs, transform=flow_end)
                variable += 1
            if diff or not count:
                raise AssertionError((name, ips, diff, out))
            total += count
    print(f"Matched {total} EVE records across {len(CAPTURES)} captures in both modes "
          f"({2 * len(variants)} pairs, {variable} with variable flow retirement)")


if __name__ == "__main__":
    check(*sys.argv[1:])
