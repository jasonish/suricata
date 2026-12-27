"""Compare TCP insertion, protocol switch and sequence statistics."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from itertools import product
import json
from pathlib import Path
import sys
import tempfile

from check_frames import capture_path, nfs_cases
from check_host import flow_labels
from compare import check_stream_regions
from replay_corpus import SETTINGS, replay


CAPTURES = [
    "bug-4663-03/icmp_and_ssh.pcap",
    "bug-5881-01/input.pcap",
    "bug-7851-01/connect.pcap",
    "filestore-filecontainer-smb/filecontainer-smb.pcap",
    "firewall/ruletype-firewall-imap-fetch-streaming/input.pcap",
    "http-connect/http-connect-fail/input.pcap",
    "http-connect/http-connect-fragmented/input.pcap",
    "http-connect/http-connect-simple/input.pcap",
    "http-connect/http-connect-tls/input.pcap",
    "http2-deflate/http2_deflate.pcap",
    "imap-line-budget/input.pcap",
    "nfs3-ooo-backward-chunk/input.pcap",
    "pgsql-bug-6080-probe-test-01/input.pcap",
    "smb1-ooo-gap-queue/input.pcap",
    "smb2-03-rule/smb2.pcap",
    "ssh-lua-state-basic/input.pcap",
    "tcp-empty-sack/tcp-opt.pcap",
    "websocket/basic_websockets.pcap",
]


# Close paths with an idle, partially read or still active parser.
# Check transaction counts as well as the number of timeout packets.
SHUTDOWN = [
    "bug-2512/sample_10.62.112.41_62227.pcap",
    "bug-2646-02/input.pcap",
    "bug-4702-02/tsecr.pcap",
    "bug-4903/bug-4903-01/input.pcap",
    "bug-6244-tcp-rst-with-data/tcp-rst-with-data.pcap",
    "bug-6244-tcp-rst-with-data-02/tcp-rst-with-data.pcap",
    "bug-7842-01/base64_0x27_detptr_bug.pcap",
    "bug-9117-doh2-split-data/input.pcap",
    "byte-extract-01/input.pcap",
    "dcerpc/dce-gap-handling/input.pcap",
    "dns-over-http2-post/dns_over_https_POST.pcap",
    "filestore-filecontainer-smb/filecontainer-smb.pcap",
    "firewall/ruletype-firewall-31-retrans-of-drop/input.pcap",
    "firewall/ruletype-firewall-imap-fetch-streaming/input.pcap",
    "firewall/ruletype-firewall-imap-progress/input.pcap",
    "http-connect/http-connect-fail/input.pcap",
    "http-connect/http-connect-simple/input.pcap",
    "http-gap-beyond-body/input.pcap",
    "http-mime-truncated/input.pcap",
    "http-sha256-drop-02/input.pcap",
    "http1-connect-second-9201/input.pcap",
    "http2-keywords/input.pcap",
    "ips-state-1/input.pcap",
    "issue-9190-nfs-partial-reply-error/input.pcap",
    "issue-9192-nfs-read-closed-file/input.pcap",
    "mqtt-events-invalid-qos/input.pcap",
    "pop3-03-bug-7709/input.pcap",
    "rdp-invalid-utf16/RDP-invalid-utf16.pcap",
    "smb1-ooo-read-queue/input.pcap",
    "tcp-empty-sack/tcp-opt.pcap",
    "tcp-fastopen-10-syn-data-ignore/input.pcap",
    "tcp-split-handshake-01-4whs/split-handshake-4whs.pcap",
    "tls/tls-cert-noissuer/tls.pcap",
    "tls/tls-fin-close-data-01/debug-s13.pcap",
]


# The same input can complete different transactions depending on
# whether the parser sees a packet immediately or waits for its ACK.
DELIVERY = [
    "bug-8278-krb5-03/baseline.2.flows.pcap",
    "dns-tcp-ts-gap/input.pcap",
    "issue-8842-dns-tcp-gap-resync/input.pcap",
    "ldap-extended/ldap.pcap",
    "protocol-change-failed-event/input.pcap",
    "smtp-tls-protodetect/input.pcap",
    "bug-8629/input.pcap",
    "detect-bidir-response-first/input.pcap",
    "imap-parser-events/input.pcap",
    "issue-9192-nfs-read-closed-file/input.pcap",
    "mqtt-events-missing-connect/input.pcap",
    "mqtt5-excessiveproplen/input.pcap",
    "pgsql/pgsql-upgrade-tls/input.pcap",
    "sip-method/sip.pcap",
    "sip-udp-midstream-request/input.pcap",
    "smb-dce_iface/input.pcap",
    "smb-length-5786/input.pcap",
    "smtp-bug-5989/input.pcap",
    "tcp-rst-unacked-stream-05-http-nogap/input.pcap",
    "tcp-rst-unacked-stream-07-http/input.pcap",
]


def delivery(reference, rust, root):
    cfg = root / "delivery.yaml"
    cfg.write_text(SETTINGS.replace("[flow, stats]", "[flow, stats, anomaly, imap, mqtt, smb, smtp]"))
    protocols = root / "protocols.yaml"
    protocols.write_text(SETTINGS.replace("[flow, stats]", "[flow, stats, anomaly, ftp, krb5, nfs, tls]"))
    enabled = [name for name in DELIVERY if name.startswith((
        "bug-8278-krb5-", "issue-9192-nfs-", "sip-method/", "smtp-tls-"))]
    checks = [(cfg, name) for name in DELIVERY] + [(protocols, name) for name in enabled]
    for i, (config, name) in enumerate(checks):
        capture = Path("../../verify/master/tests") / name
        for ips in (False, True):
            results = []
            for side, binary in (("reference", reference), ("rust", rust)):
                out = root / f"delivery-{i}-{ips}-{side}"
                assert replay(binary, config, capture, out, simulate_ips=ips) == 0, (name, out)
                events = [e for path in sorted(out.glob("eve.*.json"))
                          for e in map(json.loads, path.read_bytes().splitlines())]
                app = [e["stats"]["app_layer"] for e in events if e["event_type"] == "stats"][-1]
                anomalies = [(e.get("pcap_cnt"), e.get("pkt_src"), e.get("src_port"), e.get("dest_port"),
                              e.get("tx_id"), e["anomaly"].get("app_proto"), e["anomaly"].get("event"))
                             for e in events if e["event_type"] == "anomaly" and "app_proto" in e["anomaly"]]
                transactions = [(e["event_type"], e.get("pcap_cnt"), e.get("pkt_src"),
                                 e.get("src_port"), e.get("dest_port"))
                                for e in events if e["event_type"] in {"ftp", "krb5", "nfs", "tls"}]
                pipes = [(e["pcap_cnt"], e["pkt_src"], e["tx_id"], e["smb"]) for e in events
                         if e["event_type"] == "smb" and "dcerpc" in e["smb"]]
                results.append((app, anomalies, transactions, pipes))
            for group in results[0][0].keys() | results[1][0].keys():
                a, b = (r[0].get(group, {}) for r in results)
                if a == b:
                    continue
                assert isinstance(a, dict) and isinstance(b, dict), (name, ips, group, a, b)
                diff = {k: (a.get(k), b.get(k)) for k in a.keys() | b.keys() if a.get(k) != b.get(k)}
                assert not diff, (name, ips, group, diff)
            assert results[0][1:] == results[1][1:], (name, config, ips, results[0][1:], results[1][1:])
    print(f"Matched passive and simulated IPS application counters and anomalies across {len(DELIVERY)} captures")


# Compare every wire decision, including the TCP header which identifies
# the dropped segment. Keep packet order and duplicate observations.
DECISIONS = [
    "bug-2576-02/temp1.pcap",
    "bug-5437-01/input.pcap",
    "bug-5437-02/input.pcap",
    "defrag/bug-6887-defrag-eth-vlan-ipv6-tcp/frag-eth-vlan-ipv6-tcp.pcap",
    "defrag/bug-6887-defrag-ipv6-tcp/frag-ip-tcp.pcap",
    "defrag/bug-6887-defrag-ppp-ipv6-tcp/frag-ppp-ipv6-tcp.pcap",
    "eve-overlap-payload-01/tcp-overlap.pcap",
    "eve-overlap-payload-04-partial-overlap/tcp-overlap2.pcap",
    "mac-eve-multiple-disabled/multi_mac.pcap",
    "mqtt-events-missing-connect/input.pcap",
    "smtp-bug-5981/input.pcap",
    "smtp-bug-5989/input.pcap",
    "smtp-long-DATA-line/input.pcap",
    "stream-tcp-straddle-ips/stream-tcp-straddle-ips.pcap",
    "tcp-reassembly-overlap-shield-segment/input.pcap",
    "tls/tls-bypass-missing-event/tor_bl.pcap",
    "util-action-tests/util-action-03/input.pcap",
    "bug-4903/bug-4903-03/input.pcap",
    "bug-5392/TPWhite-carved-out-7787-s1.pcap",
    "bug-76/input.pcap",
    "bug-8828-stream-flag/stream-flag-wipe-repro.pcap",
    "http-range-multiflows/input.pcap",
    "issue-3341-tcphdr-01/urgent11_cve_2019_12260.pcap",
    "issue-4220-01-ids/1flowB.pcap",
    "offline-replay-determinism/test.pcap",
    "tcp-fastopen-07/tcp_fastopen_segmentation.pcap",
    "tcp-fastopen-10-syn-data-ignore/input.pcap",
    "tcp-split-handshake-01-4whs/split-handshake-4whs.pcap",
    "tcp-split-handshake-02-5whs/split-handshake-5whs.pcap",
    "tcp-timestamp-8991/input.pcap",
    "transform-base64-7296/input.pcap",
]


def decisions(reference, rust, root):
    for drop in ("yes", "no"):
        cfg = root / f"decisions-{drop}.yaml"
        cfg.write_text(SETTINGS.replace("[flow, stats]", "[stats, {drop: {flows: all, verdict: yes}}]")
                       + f"stream:\n  drop-invalid: {drop}\n")
        for i, name in enumerate(DECISIONS):
            capture = Path("../../verify/master/tests") / name
            results = []
            for side, binary in (("reference", reference), ("rust", rust)):
                out = root / f"decisions-{i}-{drop}-{side}"
                assert replay(binary, cfg, capture, out, simulate_ips=True) == 0, (name, out)
                events = [e for path in sorted(out.glob("eve.*.json"))
                          for e in map(json.loads, path.read_bytes().splitlines())]
                stats = [e["stats"]["ips"] for e in events if e["event_type"] == "stats"][-1]
                drops = [(e.get("pcap_cnt"), e["pkt_src"], e.get("proto"), e.get("direction"),
                          e.get("vlan"), e.get("src_port"), e.get("dest_port"), e["drop"], e["verdict"])
                         for e in events if e["event_type"] == "drop"]
                results.append((stats, drops))
            (a, left), (b, right) = results
            assert a == b, (name, drop, a, b)
            assert len(left) == len(right), (name, drop, len(left), len(right))
            for expected, actual in zip(left, right):
                assert expected == actual, (name, drop, expected, actual)
    print(f"Matched simulated IPS counters and drop records with drop-invalid on and off across {len(DECISIONS)} captures")


# Confirmed gaps can change both the protocol chosen for one direction
# and the number of transactions, even when the verdict is unchanged.
PROBES = [
    "bug-76/input.pcap",
    "byte-extract-01/input.pcap",
    "http-sticky-location/http-sticky-location.pcap",
    "http1-connect-second-9201/input.pcap",
    "tcp-rst-unacked-stream-09/TLPW1-tcp-110.37.219.134-10.12.14.101-tcp-990-49230.pcap",
    "tcp-rst-unacked-stream-10/TLPW1-tcp-174.56.47.59-10.3.11.101-tcp-80-49309.pcap",
    "tcp-rst-unacked-stream-11/TLPW1-tcp-47.32.209.86-10.11.23.101-tcp-80-49470.pcap",
    "tcp-rst-unacked-stream-12/TLPW1-tcp-110.37.219.134-10.12.14.101-tcp-990-49254.pcap",
]


def probes(reference, rust, cfg, root):
    for i, name in enumerate(PROBES):
        capture = Path("../../verify/master/tests") / name
        for inline in (False, True):
            results = []
            for side, binary in (("reference", reference), ("rust", rust)):
                out = root / f"probes-{i}-{inline}-{side}"
                assert replay(binary, cfg, capture, out, simulate_ips=inline) == 0, (name, out)
                flows = Counter()
                stats = None
                for path in sorted(out.glob("eve.*.json")):
                    with path.open() as log:
                        for e in map(json.loads, log):
                            if e["event_type"] == "stats":
                                stats = e["stats"]
                            elif e["event_type"] == "flow" and e.get("proto") == "TCP":
                                tcp = e["tcp"]
                                flows[(e["src_ip"], e["src_port"], e["dest_ip"], e["dest_port"],
                                       e["flow"]["start"], e["flow"].get("tx_cnt"), e.get("app_proto"),
                                       e.get("app_proto_ts"), e.get("app_proto_tc"), tcp.get("ts_gap"),
                                       tcp.get("tc_gap"))] += 1
                assert stats is not None and flows, (name, out)
                results.append((stats["app_layer"], stats["tcp"]["reassembly_gap"], flows))
            (a, gaps, left), (b, other, right) = results
            assert gaps == other, (name, inline, gaps, other)
            assert a == b, (name, inline, a, b)
            assert left == right, (name, inline, left - right, right - left)
    print(f"Matched directional probes, transaction ownership and gaps in both modes on {len(PROBES)} captures")


# Large and short reads, retransmissions, urgent data, resets and holes
# through teardown. The allocator sizes and cache hits are implementation
# details. All other TCP fields and the full stream event tree must agree.
STREAMS = [
    "bug-2491-01/simple_http_download.onesided.pcap",
    "bug-2576-02/temp1.pcap",
    "bug-2646-01/input.pcap",
    "bug-4376/syn_retransmit_with_ts.pcap",
    "bug-5392/TPWhite-carved-out-7787-s1.pcap",
    "bug-5867-fp-drop-01/input.pcap",
    "bug-7264-tcp-3whs-ack-data-tls-01/input.pcap",
    "bug-76/input.pcap",
    "bug-8629-async-oneside/input.pcap",
    "eve-overlap-payload-01/tcp-overlap.pcap",
    "eve-overlap-payload-04-partial-overlap/tcp-overlap2.pcap",
    "http-async-cli/input.pcap",
    "http-protocol-nodup/input.pcap",
    "http-sticky-location/http-sticky-location.pcap",
    "issue-3341-tcphdr-01/urgent11_cve_2019_12260.pcap",
    "issue-4220-01-ids/1flowB.pcap",
    "mac-eve-multiple-disabled/multi_mac.pcap",
    "smb1-write-queue-reject-accumulate/input.pcap",
    "smb2-01/smb2-peter.pcap",
    "smb2-frames-gap-payload-logging/smb2-peter-minus-p191.pcap",
    "smtp-bug-5981/input.pcap",
    "smtp-bug-5989/input.pcap",
    "smtp-long-DATA-line/input.pcap",
    "stream-tcp-straddle-ips/stream-tcp-straddle-ips.pcap",
    "streamsize-rst-invalid-ack/input.pcap",
    "tcp-reassembly-overlap-shield-segment/input.pcap",
    "tcp-rst-unacked-stream-10/TLPW1-tcp-174.56.47.59-10.3.11.101-tcp-80-49309.pcap",
    "tcp-urgp-07-oob-exceed-limit/tcp-urgent-1byte-66k.pcap",
    "tls/tls-subjectaltname/input.pcap",
]

# These inputs exercise SSH, CONNECT, h2c, WebSocket, StartTLS and
# protocol changes first recognized while delivering EOF to the parser.
FLUSHES = [
    "bug-2430/backwards.pcap",
    "bug-2482-01/proxyCONNECT_443.pcap",
    "bug-2769/issue_no_icmp.pcap",
    "bug-4663-03/icmp_and_ssh.pcap",
    "bug-7851-01/connect.pcap",
    "bypass-ssh-enabled/input.pcap",
    "http-connect/http-connect-fail/input.pcap",
    "http-connect/http-connect-fragmented/input.pcap",
    "http-connect/http-connect-simple/input.pcap",
    "http-connect/http-connect-tls/input.pcap",
    "http1-connect-second-9201/input.pcap",
    "http2-deflate/http2_deflate.pcap",
    "http2-deflate-case/input.pcap",
    "http2-errorcode/input.pcap",
    "http2-h2c-doh2-force-proto-change/input.pcap",
    "http2-range/http2-range.pcap",
    "imap-compress/input.pcap",
    "imap-starttls/input.pcap",
    "issue-5466-alert-then-pass-02/icmp_and_ssh-s0.pcap",
    "issues/bug-8333-geoip/input.pcap",
    "ldap-extended/ldap.pcap",
    "ldap-starttls/input.pcap",
    "protocol-change-failed-event/input.pcap",
    "smtp-rset-starttls/input.pcap",
    "smtp-startssl/input.pcap",
    "ssh-hassh/input.pcap",
    "ssh-hassh-long-kexinit/input.pcap",
    "ssh-hassh-reassembled/input.pcap",
    "ssh-lua-state-basic/input.pcap",
    "ssh-newkeys/input.pcap",
    "vxlan-decoder-03/vxlan.pcap",
    "websocket/basic_websockets.pcap",
    "websocket-compressed/example_websocket.pcap",
    "websocket-control-frag/input.pcap",
    "websocket-ping/input.pcap",
]


def transport_records(out, trace, *, midstream=False):
    packets = []
    wire = set()
    pending = set()
    stats = None
    for path in sorted(out.glob("eve.*.json")):
        with path.open("rb") as events:
            for line in events:
                event = json.loads(line)
                if event["event_type"] == "stats":
                    stats = event["stats"]
                elif event["event_type"] == "stream_tcp":
                    if event["pkt_src"] != "stream (detect/log)":
                        if event["pkt_src"] != "stream (flow timeout)":
                            if midstream and "flow_id" not in event:
                                assert event["stream_tcp"]["session"] == {} and "direction" not in event, event
                            else:
                                wire.add(event["flow_id"])
                        continue
                    assert "pcap_cnt" not in event, (path, event)
                    if midstream:
                        # A protocol change on the very first inline packet
                        # can flush before the initiating packet is logged.
                        pending.add(event["flow_id"])
                    else:
                        assert event["flow_id"] in wire, (path, event)
                    stream = event["stream_tcp"]
                    packets.append((event["timestamp"], event["direction"], event["src_port"],
                                    event["dest_port"], stream["session"]["state"], stream["packet"]))
    assert pending <= wire, (out, pending - wire)
    excluded = {"ssn_from_cache", "ssn_from_pool", "segment_from_cache", "segment_from_pool",
                "memuse", "reassembly_memuse"}
    tcp = {key: value for key, value in stats["tcp"].items() if key not in excluded}
    if trace:
        assert len(packets) == tcp["pseudo"], (out, len(packets), tcp["pseudo"])
    return tcp, stats.get("stream"), packets


def upgrades_and_urgent(reference, rust, root):
    base = SETTINGS.replace("[flow, stats]", "[flow, stats, {stream: {all: yes}}]")
    sv = Path("../../verify/master/tests")
    examples = ["http-upgrade-h2c-case-insensitve", "http2-keywords2",
                "drop-protocol-change", "http2-h2c-doh2-force-proto-change"]
    cfg = root / "upgrade.yaml"
    cfg.write_text(base + """  - pcap-log:
      enabled: yes
      filename: upgrade.pcap
      mode: normal
stream:
  midstream: yes
""")
    for name in examples:
        rules = sv / name / "suricata.rules"
        for ips in (False, True):
            results = []
            for side, binary in (("reference", reference), ("rust", rust)):
                out = root / f"{name}-{ips}-{side}"
                assert replay(binary, cfg, sv / name / "input.pcap", out, simulate_ips=ips,
                              rules=rules if rules.exists() else Path("/dev/null")) == 0, out
                tcp, stream, flushes = transport_records(out, True, midstream=True)
                partial = [event for path in sorted(out.glob("eve.*.json"))
                           for event in map(json.loads, path.read_bytes().splitlines())
                           if event["event_type"] == "stream_tcp" and "flow_id" not in event]
                assert flushes and len(partial) == int(name == "drop-protocol-change"), out
                # The logged PCAP includes the generated IP and TCP
                # headers. A server-first pickup can reverse the parser
                # direction without reversing the original flow tuple.
                files = list(out.glob("upgrade.pcap*"))
                assert len(files) == 1 and files[0].stat().st_size > 24, out
                results.append((tcp, stream, flushes, partial, files[0].read_bytes()))
            for field, a, b in zip(("tcp", "stream", "flush", "partial", "pcap"), *results):
                assert a == b, (name, ips, field, root)

    capture = sv / "tcp-urgp-02-drop-ips/tcp-urgent1.pcap"
    total = 0
    for inline in ("auto", "yes", "no"):
        cfg = root / f"urgent-{inline}.yaml"
        cfg.write_text(base + f"\nstream:\n  inline: {inline}\n  reassembly:\n    urgent:\n      policy: drop\n")
        for ips in (False, True):
            results = []
            for side, binary in (("reference", reference), ("rust", rust)):
                out = root / f"urgent-{inline}-{ips}-{side}"
                assert replay(binary, cfg, capture, out, simulate_ips=ips) == 0, out
                labels = {}
                trace = []
                blocked = None
                for path in sorted(out.glob("eve.*.json")):
                    for row in map(json.loads, path.read_bytes().splitlines()):
                        if row["event_type"] == "stats":
                            blocked = row["stats"].get("ips", {}).get("blocked")
                        elif row["event_type"] == "stream_tcp":
                            row.update(flow_labels(row, labels))
                            check_stream_regions(row["stream_tcp"])
                            trace.append(row)
                assert len(trace) == 16 and len(labels) == 1, out
                results.append((transport_records(out, True), blocked, trace))
            assert results[0][:2] == results[1][:2], (inline, ips, [r[:2] for r in results])
            for a, b in zip(results[0][2], results[1][2]):
                assert a == b, (inline, ips, a, b)
                total += 1
    print(f"Matched {len(examples) * 2} protocol upgrades and {total} detailed urgent TCP traces")


def transport(reference, rust, cfg, root):
    trace = root / "stream.yaml"
    trace.write_text(SETTINGS.replace("[flow, stats]", "[flow, stats, {stream: {all: yes}}]"))
    total = 0
    for i, name in enumerate(STREAMS + FLUSHES):
        capture = Path("../../verify/master/tests") / name
        for ips in (False, True):
            results = []
            for side, binary in (("reference", reference), ("rust", rust)):
                out = root / f"stream-{i}-{ips}-{side}"
                config = trace if name in FLUSHES else cfg
                assert replay(binary, config, capture, out, simulate_ips=ips) == 0, (name, out)
                results.append(transport_records(out, config == trace))
            (tcp, stream, packets), (other, events, records) = results
            assert tcp == other, (name, ips, tcp, other)
            assert stream == events, (name, ips, stream, events)
            assert len(packets) == len(records), (name, ips, len(packets), len(records))
            for n, (a, b) in enumerate(zip(packets, records)):
                assert a == b, (name, ips, n, a, b)
            total += len(packets)
    assert total, "missing detect/log packets"
    print(f"Matched TCP counters and stream events on {len(STREAMS + FLUSHES)} captures in both modes"
          f" and {total} ordered detect/log packets")


# A flow can reach the worker without needing a packet in either
# direction. Include completed and outstanding transactions, a reset,
# the last inline ACK and exception policies that preclude further work.
FINAL_DELIVERY = [
    "bug-2512/sample_10.62.112.41_62227.pcap",
    "bug-2646-02/input.pcap",
    "bug-2769/issue_no_icmp.pcap",
    "bug-4702-02/tsecr.pcap",
    "bug-8224-01/example-s0.pcap",
    "firewall/ruletype-firewall-560-http1-filedata-trailer-response-8.0x/input.pcap",
    "ftp-quit/input.pcap",
    "http-connect/http-connect-tls/input.pcap",
    "http-data-after-09/input.pcap",
    "http-evader/http-evader-026/input.pcap",
    "imap-parser-events/input.pcap",
    "sip-body-large/sip-body-large.pcap",
    "smb-length-5786/input.pcap",
    "smtp-tls-protodetect/input.pcap",
    "ssh-eve-invalid-banner/input.pcap",
    "tcp-rst-unacked-stream-07-http/input.pcap",
    "tls-extra-alert/input.pcap",
]


def final_records(out):
    timeouts = Counter()
    transactions = []
    stats = None
    for path in sorted(out.glob("eve.*.json")):
        with path.open("rb") as events:
            for line in events:
                event = json.loads(line)
                kind = event["event_type"]
                if kind == "stats":
                    stats = event["stats"]["flow"]["wrk"]
                elif kind == "stream_tcp" and event["pkt_src"] == "stream (flow timeout)":
                    timeouts[event["src_port"], event["dest_port"], event["direction"]] += 1
                elif kind in ("sip", "ftp", "imap", "http"):
                    transactions.append((kind, event.get("pcap_cnt"), event.get("pkt_src"),
                                         event.get("tx_id"), event[kind]))
    assert timeouts.total() == stats["flows_evicted_pkt_inject"], (out, timeouts, stats)
    return timeouts, stats["flows_evicted_needs_work"], transactions


def grouped_shutdown(reference, rust, root):
    """Compare timeout packet directions with the same captures and different rule groups."""
    signatures = {
        "both": "tcp any any -> any any (flow:established",
        "request": "tcp any any -> any any (flow:to_server,established",
        "response": "tcp any any -> any any (flow:to_client,established",
        "file": 'http any any -> any any (file.data; content:"example"',
        "body": 'http any any -> any any (http.response_body; content:"example"',
        "sni": 'tls any any -> any any (tls.sni; content:"example"',
        "expires": "tls any any -> any any (tls_cert_notafter:>2015",
        "raw": 'tcp any any -> any any (content:"example"',
        "reverse": 'tcp any any -> any any (flow:to_client; content:"example"',
    }
    groups = ("both", "request", "response", "file", "body", "sni", "expires", "raw", "reverse")
    captures = {
        # Responses delimited by EOF and by message length, respectively.
        "http-evader/http-evader-026/input.pcap": groups,
        "http-evader/http-evader-025/input.pcap": groups,
        "tls/tls-client-hello-frag-01/dump_mtu300.pcap": groups,
        "tls/tls-cert-issuer/tls.pcap": groups,
        "alert-testmyids-midstream/input.pcap": ("both", "raw", "reverse"),
        "tcp-5379/input.pcap": ("both", "raw", "reverse"),
        "bug-6733-syn-packet-flow-output/input.pcap": ("both", "raw", "reverse"),
        "tcp-rst-unacked-stream-01-raw/input.pcap": ("both", "raw", "reverse"),
        "tcp-split-handshake-01-4whs/split-handshake-4whs.pcap": ("both", "raw", "reverse"),
        "bug-6244-tcp-rst-with-data/tcp-rst-with-data.pcap": ("both", "raw", "reverse"),
        # A subsequent server ACK can retire the last response.
        "output-eve-ftp-data/input.pcap": ("response",),
    }
    config = root / "grouped.yaml"
    rules = root / "grouped.rules"
    total = 0
    directions = Counter()
    for name, cases in captures.items():
        capture = Path("../../verify/master/tests") / name
        config.write_text(SETTINGS.replace("[flow, stats]", "[flow, stats, http, tls, files, {stream: {all: yes}}]") +
                          ("stream:\n  midstream: true\n" if "midstream" in name else ""))
        for group in cases:
            rules.write_text(f"alert {signatures[group]}; sid:1;)\n")
            results = []
            for side, binary in (("reference", reference), ("rust", rust)):
                out = root / f"grouped-{total}-{side}"
                assert replay(binary, config, capture, out, rules=rules) == 0, (name, group, out)
                packets, work, _ = final_records(out)
                results.append((packets, work))
            assert results[0] == results[1], (name, group, results, out)
            for (_, _, direction), count in packets.items():
                directions[direction] += count
            total += 1
    assert set(directions) == {"to_server", "to_client"}, directions
    print(f"Matched {total} directional TCP shutdown comparisons and {directions.total()} timeout packets")


def final_delivery(reference, rust, root):
    config = root / "final.yaml"
    config.write_text(SETTINGS.replace("[flow, stats]",
        "[flow, stats, sip, imap, ftp, http, anomaly, {stream: {all: yes}}, {drop: {flows: all, verdict: yes}}]"))
    totals = [0, 0]
    for i, name in enumerate(FINAL_DELIVERY):
        capture = Path("../../verify/master/tests") / name
        for ips in (False, True):
            results = []
            for side, binary in (("reference", reference), ("rust", rust)):
                out = root / f"final-{i}-{ips}-{side}"
                assert replay(binary, config, capture, out, simulate_ips=ips) == 0, (name, out)
                results.append(final_records(out))
            (packets, work, txs), (other, workers, records) = results
            assert (packets, work) == (other, workers), (name, ips, packets, other, work, workers)
            assert len(txs) == len(records), (name, ips, len(txs), len(records))
            for n, (a, b) in enumerate(zip(txs, records)):
                assert a == b, (name, ips, n, a[:4], b[:4], out)
            totals[0] += packets.total()
            totals[1] += len(txs)
    assert all(totals), totals
    print(f"Matched {totals[0]} timeout packets and {totals[1]} transactions on "
          f"{len(FINAL_DELIVERY)} captures in both modes")


def tls_delivery(reference, rust, root):
    # The TLS logger and each side of detection advance independently.
    # With the detector off, cleanup can still require both EOF packets.
    config = root / "tls-delivery.yaml"
    config.write_text(SETTINGS.replace("[flow, stats]", "[flow, stats, tls, {stream: {all: yes}}]"))
    rules = root / "tls-delivery.rules"
    rules.write_text('alert tcp any any -> any any (msg:"TFO"; stream-event:3whs_synack_tfo_data_ignored; sid:1;)\n')
    names = [
        "app-layer-protocol-prefilter/input.pcap",
        "bug-2430/backwards.pcap",
        "bug-2646-02/input.pcap",
        "bug-4702-02/tsecr.pcap",
        "community-id-ipv4/input.pcap",
        "community-id-ipv6/input.pcap",
        "ethernet-eve/test.pcap",
        "pgsql/pgsql-upgrade-tls/input.pcap",
        "smtp-startssl/input.pcap",
        "ssl_version_negated/input.pcap",
        "sslv2-tls-upgrade-01/ssl-v2-s1.pcap",
        "tcp-fastopen-10-syn-data-ignore/input.pcap",
        "tls/tls-bypass-missing-event/tor_bl.pcap",
        "tls/tls-fin-close-data-01/debug-s13.pcap",
        "tls/tls-sni-renegotiation-terminality/input.pcap",
        "tls/tls-store-02/tls-client-auth.pcap",
        "tls-extra-alert/input.pcap",
        "tls-fragmented-9167/input.pcap",
    ]
    totals = Counter()
    for i, name in enumerate(names):
        capture = Path("../../verify/master/tests") / name
        for ips in (False, True):
            for detect in (False, True):
                results = []
                for side, binary in (("reference", reference), ("rust", rust)):
                    out = root / f"tls-{i}-{ips}-{detect}-{side}"
                    assert replay(binary, config, capture, out, simulate_ips=ips,
                                  rules=rules if detect else None) == 0, (name, out)
                    results.append(final_records(out)[:2])
                assert results[0] == results[1], (name, ips, detect, results, out)
                totals[detect] += results[0][0].total()
    assert totals[True] and totals[False] and totals[True] != totals[False], totals
    print(f"Matched TLS timeout packets on {len(names)} captures in both modes "
          f"({totals[True]} with detection, {totals[False]} without)")


def nfs_shutdown(reference, rust, root):
    # Logging can advance independently of either inspection cursor.
    # A completed file can still be visible to a later reply in a burst.
    rules = root / "nfs.rules"
    rules.write_text("alert nfs any any -> any any (sid:1;)\n")
    flags = (False, True)
    for log in flags:
        cfg = root / f"nfs-{int(log)}.yaml"
        types = "stats, alert, nfs, files" if log else "stats, alert"
        cfg.write_text(SETTINGS.replace("flow, stats", types))

    def compare(item):
        index, (name, log, detect, inline) = item
        capture = capture_path(name)
        cfg = root / f"nfs-{int(log)}.yaml"
        results = []
        for side, binary in (("reference", reference), ("rust", rust)):
            out = root / f"nfs-{index}-{side}"
            assert replay(binary, cfg, capture, out, simulate_ips=inline,
                          rules=rules if detect else None) == 0, out
            timeouts = Counter()
            alerts = 0
            stats = None
            for path in out.glob("eve.*.json"):
                with path.open("rb") as events:
                    for line in events:
                        row = json.loads(line)
                        if row["event_type"] == "stats":
                            stats = row["stats"]
                        elif row["event_type"] == "alert":
                            alerts += 1
                            if row["pkt_src"] == "stream (flow timeout)":
                                timeouts[row["src_port"], row["dest_port"], row["direction"]] += 1
            worker = stats["flow"]["wrk"]
            tx = stats["app_layer"]["tx"]
            results.append((worker["flows_evicted_pkt_inject"], worker["flows_evicted_needs_work"],
                            tx["nfs_tcp"], tx.get("nfs_udp", 0), alerts, timeouts))
        assert results[0] == results[1], (name, log, detect, inline, results, out)
        return 1

    with ThreadPoolExecutor(max_workers=4) as pool:
        total = sum(pool.map(compare, enumerate(product(nfs_cases(), flags, flags, flags))))
    print(f"Matched NFS inspection, logging and shutdown in {total} replays")


def check(reference, rust):
    root = Path(tempfile.mkdtemp(prefix="tcp-stats.", dir="target")).resolve()
    print(root, flush=True)
    delivery(reference, rust, root)
    decisions(reference, rust, root)
    cfg = root / "config.yaml"
    cfg.write_text(SETTINGS)
    probes(reference, rust, cfg, root)
    transport(reference, rust, cfg, root)
    upgrades_and_urgent(reference, rust, root)
    final_delivery(reference, rust, root)
    grouped_shutdown(reference, rust, root)
    tls_delivery(reference, rust, root)
    nfs_shutdown(reference, rust, root)
    names = ["ack_unseen_data", "overlap", "overlap_diff_data", "pseudo", "insert_data_normal_fail",
             "insert_data_overlap_fail", "stream_depth_reached", "reassembly_gap"]
    totals = dict.fromkeys(names, 0)
    for i, name in enumerate(dict.fromkeys(CAPTURES + SHUTDOWN)):
        capture = Path("../../verify/master/tests") / name
        results = []
        for side, binary in (("reference", reference), ("rust", rust)):
            out = root / f"{i}-{side}"
            assert replay(binary, cfg, capture, out) == 0, (name, out)
            stats = [e["stats"] for e in map(json.loads, (out / "eve.1.json").read_bytes().splitlines())
                     if e["event_type"] == "stats"][-1]
            result = {}
            if name in CAPTURES:
                result["tcp"] = {k: stats["tcp"][k] for k in names}
            if name in SHUTDOWN:
                workers = stats["flow"]["wrk"]
                result.update(packets=workers["flows_evicted_pkt_inject"],
                              active=workers["flows_evicted_needs_work"],
                              recycled=stats["flow"]["recycler"]["recycled"],
                              transactions=stats["app_layer"]["tx"])
            results.append(result)
        assert results[0] == results[1], (name, results)
        for k, count in results[0].get("tcp", {}).items():
            totals[k] += count
    assert all(totals[k] for k in ("ack_unseen_data", "overlap", "pseudo")), totals
    print(f"Matched {len(names)} TCP counters across {len(CAPTURES)} captures")
    print(f"Matched transaction and shutdown counters across {len(SHUTDOWN)} captures")


if __name__ == "__main__":
    check(*sys.argv[1:])
