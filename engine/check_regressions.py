"""Check a fixed set of offline outcomes, optionally against a previous Rust binary."""
import argparse
from hashlib import sha256
import json
import os
import re
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from audit_counters import final
from audit_records import compare as compare_records, fingerprint, summarize
from audit_variation import project
from check_action_order import prepare as action_order
from check_app_protocol import web
from check_application_actions import CONFIG as VERDICT_CONFIG
from check_detection_sessions import udp_capture, udp_profiles, udp_rules
from check_exceptions import SETTINGS as ERROR_CONFIG
from check_flow_memory import pool_capture
from check_flow_rate import traffic as rate_capture
from check_fragment_limits import spaced as spaced_fragments
from check_frames import CONFIG as FRAME_CONFIG, http_frame_rules
from check_ftp_channels import handoff as ftp_handoff
from check_http_config import unfinished_capture
import check_http_depth as http_depth
from check_http_gaps import CONFIG as HTTP_GAP_CONFIG
from check_http_ranges import FILE_RULES, capture_prefixes
from check_http2_limits import CONFIG as HTTP2_CONFIG, FRAME as FRAME_LIMIT_RULE
import check_iponly as iponly
import check_mpm_sharing as mpm
import check_overlays as overlays
from check_message_hooks import STATES, debug_config, policy as hook_policy
from check_protocol_notifications import declarations as notifications, upgrade_rules
from check_protocol import write_stream
from check_protocol_packets import PREDICATES, configuration as packet_config
import check_raw_links as raw_links
from check_reassembly import setup
from check_smtp_windows import config as smtp_config
from check_tcp_pickup import protocol_rules
from check_transaction_hooks import smtp_decisions, tls_streams
from check_workers import fixture as worker_capture


BASELINE = Path(__file__).with_name("regressions.json")
INPUTS = ("test.pcap", "test.rules", "test.yaml")


def fixtures(root, sv):
    # Preserve the original single-worker tunnel test, including its
    # configuration and checksum handling. It has no stats output.
    tests = sv / "tests"
    tunnel = tests / "bug-5464-verdict-03"
    for src, dst in zip((tests / "decode-teredo-01/input.pcap", tunnel / "input.rules",
                         tunnel / "suricata.yaml"), INPUTS):
        shutil.copyfile(src, root / dst)
    yield "teredo-verdict", ["--simulate-ips", "--init-errors-fatal"]
    # The first valid reply triggers a frame alert before the ordinary
    # packet pass. Its protocol metadata includes the failed request.
    shutil.copyfile(tests / "dns-udp-junkrequest-first/input.pcap", root / "test.pcap")
    (root / "test.rules").write_text('alert dns any any -> any any (frame:dns.pdu; content:"|00|"; sid:1;)\n')
    (root / "test.yaml").write_text(FRAME_CONFIG.replace("        - dcerpc\n", "        - dns\n"))
    yield "dns-frame-direction", ["-k", "none", "--init-errors-fatal", "--no-random"]
    # The DNS transaction ID also matches a DCE/RPC prefix. A port
    # registration must still run when the DCE/RPC probe fails.
    shutil.copyfile(tests / "dns/dns-dcerpc-reversed/input.pcap", root / "test.pcap")
    (root / "test.rules").write_text("")
    (root / "test.yaml").write_text(VERDICT_CONFIG.replace("VERDICT", "yes").replace(
        "        - flow", "        - dns\n        - flow"))
    yield "dns-dcerpc-reversed", ["-k", "none", "--set", "stream.midstream=true"]
    # A hook can stop TCP before it accounts the current packet. An
    # ordinary passive rule still allows delivery to the application.
    web(root / "test.pcap")
    (root / "test.yaml").write_text(VERDICT_CONFIG.replace("VERDICT", "yes"))
    for name, proto in (("passive-flow-drop", "tcp"), ("pre-stream-drop", "tcp:pre_stream")):
        (root / "test.rules").write_text(
            f"drop:flow {proto} any any -> any any (flow:to_server; dsize:>0; sid:1;)\n"
            "alert tcp any any -> any any (dsize:>0; sid:2;)\n")
        yield name, ["-k", "none", "--init-errors-fatal", "--no-random"]
    # A zero frame limit can leave the stream identifier as the only
    # HTTP/2 metadata on the inner DNS message.
    shutil.copyfile(tests / "bug-9117-doh2-split-data/input.pcap", root / "test.pcap")
    (root / "test.rules").write_text(FRAME_LIMIT_RULE)
    (root / "test.yaml").write_text(HTTP2_CONFIG.replace("        - http2", "        - http2\n        - doh2"))
    yield "doh2-stream-id", ["-k", "none", "--init-errors-fatal", "--set",
                             "app-layer.protocols.http2.max-frames=0"]
    # Standalone fragments have no tracked flow. Their packet rules
    # still produce drop records before the datagram is reassembled.
    shutil.copyfile(tests / "exception-policy-defrag-01/ipv4frags.pcap", root / "test.pcap")
    (root / "test.rules").write_text('drop icmp any any -> any any (msg:"Drop ICMP"; sid:1; rev:1;)\n')
    (root / "test.yaml").write_text(VERDICT_CONFIG.replace("VERDICT", "yes"))
    yield "icmp-fragment-drops", ["-k", "none", "--init-errors-fatal", "--simulate-ips", "--no-random"]
    setup(root)
    yield "reassembly", ["-k", "none", "--simulate-ips"]

    # These cases are fixed independently of additions to the general
    # detection survey. A changed fixture must be reviewed explicitly.
    profiles = {app: (port, request, reply) for app, port, request, reply, _ in udp_profiles()}
    config = (root / "test.yaml").read_text()
    for name, app, sessions in (
        ("dns-direction", "dns", ["qRqR", "aqR", "aRqR", "aBqR", "aaaa"]),
        ("ntp-late-reply", "ntp", ["aR", "aRqR", "aqR"]),
        ("sip-parser", "sip", ["qRqR", "qRuR"]),
        ("enip-logging", "enip", ["qBqR", "qBBqRR", "qRaRR"]),
        ("ldap-logging", "ldap", ["qBqR", "qBRqR", "qRaRR"]),
        ("ldap-repeated-id", "ldap", ["qRRq", "qqRR", "qqRqRR"]),
        ("ldap-direction", "ldap", ["aQ", "aQrQ", "rQrQ"]),
    ):
        udp_capture(root, *profiles[app], sessions)
        (root / "test.rules").write_text(udp_rules(app, "dsize:>0; "))
        (root / "test.yaml").write_text(config.replace("        - alert", f"        - alert\n        - {app}"))
        yield name, ["-k", "none"]
        # A registration on the same UDP port cannot consume a
        # datagram that belongs to a different protocol.
        if name == "ntp-late-reply":
            yield "ntp-shared-port", ["-k", "none", "--set", "app-layer.protocols.dns.detection-ports.dp=123"]
        if name == "sip-parser":
            yield "sip-shared-port", ["-k", "none", "--set", "app-layer.protocols.ntp.detection-ports.dp=5060"]

    # The data port belongs to the command until application delivery.
    # An empty handshake must not steal a later transfer. The two idle
    # examples reverse the control and data drain order with a fixed seed.
    (root / "test.rules").write_text("")
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert,anomaly,ftp,files,flow,stats]
""")
    ftp_handoff(root / "test.pcap", b"RETR", opening=2, retry=False)
    yield "ftp-incomplete-open", ["-k", "none", "--no-random"]
    ftp_handoff(root / "test.pcap", b"RETR")
    yield "ftp-data-retry", ["-k", "none", "--no-random"]
    close = [(1, 17, b""), (0, 17, b""), (1, 16, b"")]
    ftp_handoff(root / "test.pcap", b"STOR", close)
    yield "ftp-inline-close", ["-k", "none", "--no-random", "--simulate-ips"]
    for index, label in ((10, "data"), (12, "control")):
        ftp_handoff(root / "test.pcap", b"RETR", index=index, retry=False)
        yield f"ftp-{label}-first", ["-k", "none", "--no-random"]

    # Until a peer ACK arrives only inline inspection sees these
    # bytes. Passive inspection takes the next channel's file.
    for inline in (False, True):
        ftp_handoff(root / "test.pcap", b"RETR", [(1, 24, b"part")])
        mode = "inline" if inline else "passive"
        yield f"ftp-{mode}-ack", ["-k", "none", "--no-random"] + (["--simulate-ips"] if inline else [])
    ftp_handoff(root / "test.pcap", b"STOR", [(1, 24, b"part"), (0, 16, b"")])
    yield "ftp-upload-direction", ["-k", "none", "--no-random"]

    for command, side in ((b"RETR", 1), (b"STOR", 0)):
        ftp_handoff(root / "test.pcap", command, [
            (side, 24, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"), (1 - side, 16, b""),
            (side, 17, b""), (1 - side, 17, b""), (side, 16, b"")], retry=False)
        yield ("ftp-http-download" if side else "ftp-http-upload"), ["-k", "none", "--no-random"]

    # The FTP response group holds the previous reply for inspection.
    # The error belongs to the packet which exceeds the transaction limit.
    ftp = tests / "bug-8489/bug-8489-01"
    shutil.copyfile(ftp / "bug-8489-01.pcap", root / "test.pcap")
    shutil.copyfile(ftp / "ftp-events.rules", root / "test.rules")
    (root / "test.yaml").write_text(ERROR_CONFIG.replace(
        "        - flow", "        - ftp\n        - anomaly\n        - flow"))
    error = ["-k", "none", "--init-errors-fatal", "--set", "stats.exception-policy.per-app-proto-errors=yes"]
    yield "ftp-tx-limit", [*error, "--set", "app-layer.protocols.ftp.max-tx=1",
                           "--set", "app-layer.error-policy=ignore"]

    # Without response inspection the same reply is retired. A zero
    # limit still permits the first command.
    request = next(line for line in (root / "test.rules").read_text().splitlines()
                   if line.startswith("alert") and "flow:to_server;" in line)
    (root / "test.rules").write_text(request + "\n")
    for limit in (0, 1):
        yield f"ftp-request-limit-{limit}", [*error, "--set", f"app-layer.protocols.ftp.max-tx={limit}",
                                              "--set", "app-layer.error-policy=ignore"]

    # A passive reject continues inspection after reporting one
    # mismatch. The other reply arrives only at synthetic EOF.
    (root / "test.rules").write_text("")
    (root / "test.yaml").write_text(ERROR_CONFIG.replace(
        "        - flow", "        - anomaly\n        - dcerpc\n        - flow"))
    shutil.copyfile(tests / "dcerpc-request-http-response/input.pcap", root / "test.pcap")
    yield "dcerpc-reject", [*error, "--set", "app-layer.error-policy=reject"]
    shutil.copyfile(tests / "smtp-tls-protodetect/input.pcap", root / "test.pcap")
    yield "tls-bypass-eof", [*error, "--set", "app-layer.error-policy=bypass"]
    yield "tls-reject-eof", [*error, "--simulate-ips", "--set", "stream.inline=no",
                             "--set", "app-layer.error-policy=rejectboth"]

    # Pass-flow ends parsing. TCP should still close on later ACKs.
    (root / "test.yaml").write_text(ERROR_CONFIG)
    shutil.copyfile(tests / "http-sticky-location/http-sticky-location.pcap", root / "test.pcap")
    keep = [arg for proto in ("tcp", "udp", "icmp", "default")
            for state in ("new", "established", "closed", "bypassed")
            for arg in ("--set", f"flow-timeouts.{proto}.{state}=315360000")]
    yield "tls-close-after-pass", [*error, "--set", "app-layer.error-policy=pass-flow", *keep]

    # A response completed on the second timeout packet still has
    # frame alerts. Keep both the alerts and the transaction in EVE.
    shutil.copyfile(tests / "smb2-07/20171220_smb_psexec_add_user.pcap", root / "test.pcap")
    shutil.copyfile(tests / "smb2-07-frames/test.rules", root / "test.rules")
    config = FRAME_CONFIG.replace("        - frame\n        - dcerpc", "        - smb")
    (root / "test.yaml").write_text(config)
    yield "smb-frame-eof", [
        "-k", "none", "--no-random", "--set", "stream.reassembly.depth=0",
        "--set", "stream.midstream=true",
    ]

    # Exercise real file metadata as well as the application counters.
    # A missing handle, an interrupted reply and a rejected first read
    # all affect transactions beyond the initial request.
    (root / "test.rules").write_text("")
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [nfs,files,anomaly,flow,stats]
""")
    for name, capture, setting in (
            ("name-eviction", "nfs3-01/input.pcap", "max-names=2"),
            ("create-boundary", "nfs3-create-segmented/input.pcap", "max-metadata-size=7"),
            ("v2-rejected-read", "issue-3277-nfsv2-filestore/nfsv2.pcap", "max-read-size=1")):
        shutil.copyfile(tests / capture, root / "test.pcap")
        yield "nfs-" + name, ["-k", "none", "--no-random", "--set", "app-layer.protocols.nfs." + setting]
    shutil.copyfile(tests / "nfs3-ooo-read-queue/input.pcap", root / "test.pcap")
    for name, options in (("passive", []), ("inline", ["--simulate-ips"])):
        yield f"nfs-{name}-depth", [
            "-k", "none", "--no-random", "--set", "stream.reassembly.depth=4kb", *options,
        ]

    # A parser raises TCP depth after identification. A later protocol
    # change can select a new depth or fail before TLS receives a byte.
    for name, proto, capture, tcp, parser, inline in (
            ("imap-greeting", "imap", "imap/imap.pcap", "16", "1", False),
            ("imap-starttls", "imap", "imap-starttls/input.pcap", "128", "1", False),
            ("imap-inline-eof", "imap", "imap/imap.pcap", "512", "64", True),
            ("pgsql-last-byte", "pgsql", "pgsql/pgsql-query-keyword-01/input.pcap", "0", "1", False),
            ("pop3-multiline", "pop3", "pop3/input.pcap", "4kb", "1kb", True)):
        shutil.copyfile(tests / capture, root / "test.pcap")
        (root / "test.yaml").write_text(f"""%YAML 1.1
---
unix-command: {{enabled: no}}
outputs:
  - eve-log:
      enabled: yes
      types: [{proto},anomaly,flow,stats]
stream:
  reassembly:
    randomize-chunk-size: no
""")
        options = ["-k", "none", "--no-random", "--set", f"stream.reassembly.depth={tcp}",
                   "--set", f"app-layer.protocols.{proto}.enabled=yes",
                   "--set", f"app-layer.protocols.{proto}.stream-depth={parser}"]
        if proto in ("pop3", "pgsql"):
            port = 110 if proto == "pop3" else 5432
            options += ["--set", f"app-layer.protocols.{proto}.detection-ports.dp={port}"]
        if inline:
            options.append("--simulate-ips")
        yield name + "-depth", options

    # Parser budgets affect which records and error counters survive.
    # Keep both initial file allocation failure and later growth failure.
    (root / "test.rules").write_text("")
    for name, proto, capture, setting, inline in (
            ("mqtt-first-message", "mqtt", "mqtt-connect-rules/mqtt5_pub_jpeg.pcap", "max-messages=1", False),
            ("mqtt-pubrel", "mqtt", "mqtt31-pub-qos2/input.pcap", "max-messages=2", True),
            ("template-admission", "template", "app-layer-template/input.pcap", "max-tx=0", True),
            ("http2-header-table", "http2", "http2-keywords/input.pcap", "max-table-size=1", False),
            ("http2-continuation", "http2", "http2-continuation/input.pcap", "max-reassembly-size=1", True),
            ("ftp-control-state", "ftp", "ftp-quit/input.pcap", "memcap=71", True),
            ("ftp-port-state", "ftp", "ftp-port-memcap/input.pcap", "memcap=512", False)):
        shutil.copyfile(tests / capture, root / "test.pcap")
        outputs = {"http2": "http2,http", "ftp": "ftp,files"}.get(proto, proto)
        (root / "test.yaml").write_text(f"""%YAML 1.1
---
unix-command: {{enabled: no}}
outputs:
  - eve-log:
      enabled: yes
      types: [{outputs},anomaly,flow,stats]
stream:
  reassembly:
    randomize-chunk-size: no
""")
        options = ["-k", "none", "--no-random", "--set", f"app-layer.protocols.{proto}.{setting}"]
        if proto == "template":
            options += ["--set", "app-layer.protocols.template.enabled=yes",
                        "--set", "app-layer.protocols.template.detection-ports.dp=7000"]
        if inline:
            options.append("--simulate-ips")
        yield name, options

    (root / "test.yaml").write_text(ERROR_CONFIG.replace(
        "        - flow", "        - ftp\n        - files\n        - anomaly\n        - flow"))
    for name, command, limit, blocks in (
            ("listing", b"LIST", 200, [b"hi"]),
            ("file-open", b"RETR", 4363, [b"hi"]),
            ("file-append", b"STOR", 8427, [b"x" * 1024] * 5)):
        side = int(command != b"STOR")
        data = []
        for block in blocks:
            data.extend([(side, 24, block), (1 - side, 16, b"")])
        data.extend([(side, 17, b""), (1 - side, 17, b""), (side, 16, b"")])
        ftp_handoff(root / "test.pcap", command, data, retry=False)
        options = ["-k", "none", "--no-random", "--set", f"app-layer.protocols.ftp.memcap={limit}"]
        if command == b"LIST":
            options.append("--simulate-ips")
        yield "ftp-" + name, options

    # A single old fragment occupies one of two slots. Clock progress
    # during unrelated traffic must free the slot before the next pair.
    (root / "test.rules").write_text('alert udp any any -> any 9901 (content:"abcdefgh"; sid:34;)\n')
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert,flow,stats]
""")
    pool = ["-k", "none", "--no-random", "--set", "defrag.hash-size=4096",
            "--set", "defrag.timeout=2", "--set", "defrag.max-frags=2"]
    spaced_fragments(root / "test.pcap", 32768, shift=3)
    yield "fragment-clock-single", pool
    spaced_fragments(root / "test.pcap", 32768, ipv6=True, shift=6)
    yield "fragment-clock-inline", [*pool, "--simulate-ips"]
    # AutoFP reassembly can inherit a varying pcap_cnt from an earlier
    # buffer. Freeze the receiver delay here and compare the eventual
    # alert and tracker counters separately in check_fragment_limits.
    spaced_fragments(root / "test.pcap", 32768, ipv6=True, shift=3)
    yield "fragment-clock-autofp", [
        *pool, "--simulate-ips", "--runmode", "autofp",
        "--set", "threading.set-cpu-affinity=yes",
        "--set", "threading.cpu-affinity.worker-cpu-set.threads=1",
    ]

    # Both synthetic packets must see the AUTH TLS transaction. The
    # request flush can log it before the response policy runs.
    (root / "test.yaml").write_text(debug_config() + """
firewall:
  policies:
    app:
      default-policy: ["accept:hook"]
""")
    (root / "test.rules").write_text("accept:hook ip:all any any -> any any (sid:100;)\n" + "".join(
        f"accept:hook ftp:{state} any any -> any any (alert; sid:{101 + i};)\n"
        for i, state in enumerate(STATES)))
    for app, capture in tls_streams(root):
        if app == "ftp":
            shutil.copyfile(capture, root / "test.pcap")
            yield capture.stem + "-firewall", [
                "--no-random", "--init-errors-fatal", "-k", "none", "--simulate-ips",
                "--firewall-rules-exclusive", "test.rules", "--set", "stream.midstream=yes",
                "--set", "app-layer.protocols.ftp.enabled=yes",
            ]

    # The fifth tuple forces immediate reuse across a three-second
    # capture gap. The timestamp on the victim belongs to packet four.
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [flow,stats]
""")
    (root / "test.rules").write_text("")
    for rows, count in ((2, 5), (4, 7)):
        pool_capture(root / "test.pcap", [(i, 0 if i <= 4 else 3) for i in range(1, count + 1)])
        yield f"flow-eviction-clock-{rows}", [
            "--no-random", "--disable-detection", "-k", "none",
            "--set", f"flow.hash-size={rows}", "--set", "flow.prealloc=0",
            "--set", f"flow.memcap={64 * rows + 296 * 4}",
        ]

    # PUBACK dirties the client transaction. The next packet from
    # that client must still run its policy, even with no IDS rules.
    shutil.copyfile(tests / "mqtt311-pub-qos1/input.pcap", root / "test.pcap")
    defaults = """
firewall:
  policies:
    app:
      mqtt:
        request-started: ["accept:hook"]
        request-complete: ["accept:tx", "alert"]
        response-started: ["accept:flow", "alert"]
"""
    for name, phases, extra in (("hooks", range(4), ""), ("defaults", (), defaults)):
        (root / "test.yaml").write_text(debug_config() + extra)
        (root / "test.rules").write_text(hook_policy("mqtt", phases=phases))
        yield "mqtt-firewall-" + name, [
            "--no-random", "--init-errors-fatal", "-k", "none", "--simulate-ips",
            "--firewall-rules-exclusive", "test.rules", "--set", "app-layer.protocols.mqtt.enabled=yes",
        ]

    # An epoch timestamp reopens the first bucket. Rewind immediately
    # after the last bucket to exercise unsigned capture-clock arithmetic.
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
flow-timeouts:
  udp: {new: 60, established: 60}
outputs:
  - eve-log:
      enabled: yes
      types: [alert, flow, stats]
""")
    (root / "test.rules").write_text("alert udp any any -> any any (flow.elephant:either; sid:1;)\n")
    for name, times, start, interval, threshold in (
            ("epoch", range(12), 0, 2, 129),
            ("rewind", list(range(1, 8)) + [0] * 12, 1000, 7, 344)):
        rate_capture(root / "test.pcap", times, start)
        yield "flow-rate-" + name, [
            "--no-random", "--init-errors-fatal", "-k", "none",
            "--set", f"flow.rate-tracking.interval={interval}",
            "--set", f"flow.rate-tracking.bytes={threshold}",
        ]

    # Sharing a single application buffer can add or remove a candidate
    # in a different transport group. Keep all other buffers unchanged.
    (root / "test.yaml").write_text(mpm.CONFIG)
    for label, fields, source, setting, mode in (
            ("uri-private", mpm.HTTP, None, "http_uri.shared=no", "single"),
            ("method-shared", mpm.HTTP, None, "http_method.shared=yes", "full"),
            ("h2-shared", mpm.H2, "http2-keywords", "http2:header_name.shared=yes", "full"),
            ("ja3-private", mpm.MIXED, "ja4-rules", "ja3.string.shared=no", "single"),
            ("quic-shared", mpm.MIXED, "ja4-rules", "quic_version.shared=yes", "full")):
        if source is None:
            mpm.fixture(root / "test.pcap")
        else:
            shutil.copyfile(tests / source / "input.pcap", root / "test.pcap")
        (root / "test.rules").write_text(mpm.signatures(fields))
        yield "mpm-" + label, [
            "-k", "none", *mpm.OPTIONS, "--set", f"detect.sgh-mpm-context={mode}",
            "--set", f"detect.mpm.{setting}",
        ]

    # A packet header uses the final enabled EVE sensor ID even when
    # the later output only logs stats. Flow headers omit the ID.
    web(root / "test.pcap")
    (root / "test.rules").write_text("alert ip any any -> any any (sid:1;)\n")
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      sensor-id: 0
      types: [alert,flow,netflow,http,files]
  - eve-log:
      enabled: yes
      filename: stats.json
      types: [stats]
  - eve-log:
      enabled: no
      sensor-id: 7
      types: [alert]
""")
    yield "eve-sensor-zero", ["-k", "none", "--no-random"]
    for label, value in (("wide", 4294967297), ("unset", -1)):
        yield "eve-sensor-" + label, [
            "-k", "none", "--no-random", "--simulate-ips",
            "--set", "sensor-name=central", "--set", "outputs.0.eve-log.sensor-name=edge",
            "--set", f"outputs.1.eve-log.sensor-id={value}",
        ]

    web(root / "test.pcap")
    (root / "test.rules").write_text("alert tcp any any -> any any (flowbits:set,seen; metadata:service sample; sid:1;)\n")
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert,flow,netflow,http,stats]
""")
    yield "eve-common-metadata", ["-k", "none", "--no-random", "--set", "outputs.0.eve-log.metadata=no"]
    yield "eve-community-seed", [
        "-k", "none", "--no-random", "--set", "outputs.0.eve-log.community-id=yes",
        "--set", "outputs.0.eve-log.community-id-seed= 42",
    ]
    shutil.copyfile(tests / "alert-drop-pcre-capture/input.pcap", root / "test.pcap")
    (root / "test.rules").write_text('alert udp any any -> any 9999 (pcre:"/q=([a-z0-9]+)/, pkt:q"; sid:1;)\n')
    for order in ("alert,metadata", "metadata,alert"):
        (root / "test.yaml").write_text(f"""%YAML 1.1
---
unix-command: {{enabled: no}}
outputs:
  - eve-log:
      enabled: yes
      types: [{order},flow,stats]
""")
        yield "eve-udp-" + order.replace(",", "-"), ["-k", "none", "--no-random"]

    # A packet reader sees preceding packet and stream writes, while
    # transaction captures join them only when the events are published.
    web(root / "test.pcap")
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert,metadata,http,flow,stats]
""")
    packet_rule = 'alert tcp any any -> any any (flow:no_stream; pcre:"/(GET)/, pkt:word"; sid:2;)\n'
    stream_rule = 'alert tcp any any -> any any (pcre:"/(GET)/, pkt:method"; sid:1;)\n'
    uri_rule = 'alert http any any -> any any (http.uri; pcre:"/(hello)/, pkt:path"; sid:3;)\n'
    (root / "test.rules").write_text(stream_rule + packet_rule + uri_rule)
    yield "eve-http-stream-captures", ["-k", "none", "--no-random"]
    yield "eve-http-inline-captures", ["-k", "none", "--no-random", "--simulate-ips"]
    (root / "test.rules").write_text(
        packet_rule + packet_rule.replace("GET", "hello").replace("sid:2", "sid:3") +
        "alert tcp any any -> any any (pktvar:word,GET; sid:4;)\n"
        "alert tcp any any -> any any (pktvar:word,hello; sid:5;)\n")
    yield "eve-pktvar-first", ["-k", "none", "--no-random"]
    (root / "test.rules").write_text(
        uri_rule + "alert tcp any any -> any any (pktvar:path,hello; sid:4;)\n")
    yield "eve-pktvar-before-http", ["-k", "none", "--no-random", "--simulate-ips"]

    # The ACK can carry no payload. Reconstructing context from that
    # packet would lose the match and leak fields between signatures.
    web(root / "test.pcap")
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert,metadata,http,flow,stats]
""")
    (root / "test.rules").write_text(
        'alert tcp any any -> any any (pcre:"/(GET)/, alert:verb"; sid:1;)\n'
        'alert tcp any any -> any any (pcre:"/(hello)/, alert:word"; sid:2;)\n')
    yield "eve-stream-alert-context", ["-k", "none", "--no-random"]
    (root / "test.rules").write_text(
        'alert http any any -> any any (flow:to_server; pcre:"/(GET) (.*) HTTP/, alert:verb,pkt:path"; sid:1;)\n'
        'alert http any any -> any any (flow:to_client; pcre:"/(OK)/, pkt:status"; sid:2;)\n')
    yield "eve-http-payload", ["-k", "none", "--no-random"]
    yield "eve-http-inline-payload", ["-k", "none", "--no-random", "--simulate-ips"]

    # End before a request or response is acknowledged. HTTP and raw
    # inspection share a final packet in each direction.
    request = 'alert tcp any any -> any any (pcre:"/(GET)/, pkt:method"; sid:1;)\n'
    uri = 'alert http any any -> any any (http.uri; pcre:"/(hello)/, pkt:path"; sid:2;)\n'
    response = 'alert http any any -> any any (pcre:"/(OK)/, pkt:reason"; sid:3;)\n'
    status = 'alert http any any -> any any (http.stat_code; pcre:"/(200)/, pkt:code"; sid:4;)\n'
    web(root / "test.pcap", packets=4)
    (root / "test.rules").write_text(request + uri)
    yield "eve-eof-request", ["-k", "none", "--no-random"]
    (root / "test.rules").write_text(request.replace("alert ", "pass ") + uri)
    yield "eve-eof-pass", ["-k", "none", "--no-random"]
    web(root / "test.pcap", packets=6)
    (root / "test.rules").write_text(response + status)
    yield "eve-eof-response", ["-k", "none", "--no-random"]
    (root / "test.rules").write_text(uri + response)
    yield "eve-eof-two-directions", ["-k", "none", "--no-random"]
    method = 'alert http any any -> any any (http.method; content:"GET"; sid:2;)\n'
    (root / "test.rules").write_text(method)
    yield "eve-eof-method", ["-k", "none", "--no-random"]
    (root / "test.rules").write_text(method + request.replace("tcp ", "udp "))
    yield "eve-eof-unrelated-udp", ["-k", "none", "--no-random"]

    # A response-only midstream pickup can first identify HTTP on
    # the last delivery. Its stream alert must see the same protocol
    # whether raw captures are requested or not.
    shutil.copyfile(tests / "alert-testmyids-async/input.pcap", root / "test.pcap")
    server = (tests / "eve-ip-version-4/test.rules").read_text()
    for enabled in ("no", "yes"):
        options = ["--set", "stream.midstream=yes", "--set", f"stream.async-oneside={enabled}",
                   "-k", "none", "--no-random"]
        (root / "test.rules").write_text(server)
        yield f"eve-eof-server-{enabled}", options
        (root / "test.rules").write_text(server + '\n'
            'alert tcp any any -> any any (flow:to_client; pcre:"/(HTTP)/, pkt:protocol"; sid:1;)\n')
        yield f"eve-eof-server-vars-{enabled}", options

    # On a one-sided TCP stream the direction that supplied data
    # can identify a protocol before another packet triggers the
    # directional app-layer-protocol rules.
    (root / "test.rules").write_text(protocol_rules())
    for name, path in (("imap", "tcp-async-01"), ("smb", "bug-8629-async-oneside"),
                       ("http-client", "http-async-cli"), ("http-server", "http-async-srv"),
                       ("http-midstream", "alert-testmyids-midstream3")):
        shutil.copyfile(tests / path / "input.pcap", root / "test.pcap")
        yield "async-detect-" + name, ["--set", "stream.midstream=yes",
            "--set", "stream.async-oneside=yes", "-k", "none", "--no-random"]

    # A matched probe can have no transaction. Keep notification
    # timing and ordinary packet labels together on the same flow.
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert,flow,stats]
""")
    probes = (
        ("dns", "udp", "dns/dns-udp-double-request-response/dns-udp-double-request-response.pcap"),
        ("dns", "tcp", "dns/dns-tcp-www-google-com/dns.pcap"),
        ("llmnr", "udp", "llmnr/llmnr-udp/input.pcap"),
        ("llmnr", "tcp", "llmnr/llmnr-tcp/input.pcap"),
        ("sip", "udp", "sip-options-method/input.pcap"),
        ("dcerpc", "udp", "dcerpc/dcerpc-udp-scapy/input.pcap"),
        ("smtp", "tcp", "smtp-quit/input.pcap"),
        ("tls", "tcp", "smtp-tls-protodetect/input.pcap"),
        ("websocket", "tcp", "websocket-control-frag/input.pcap"),
    )
    for app, transport, path in probes:
        shutil.copyfile(tests / path, root / "test.pcap")
        (root / "test.rules").write_text(notifications(app, transport))
        mode = "yes" if app in ("websocket", "tls") else "detection-only"
        options = ["--set", f"app-layer.protocols.{app}.enabled={mode}",
                   "--init-errors-fatal", "-k", "none", "--no-random"]
        yield f"notify-{app}-{transport}", options
        if app == "websocket":
            yield "notify-websocket-inline", [*options, "--simulate-ips"]

    for name, path, rules in (
        ("llmnr-tcp", "llmnr/llmnr-tcp-reassembly/input.pcap", notifications("llmnr", "tcp")),
        ("smb", "smb-named-pipe-ascii/input.pcap", notifications("dcerpc", "tcp") +
         'alert tcp any any -> any any (app-layer-protocol:dcerpc,exact; sid:21;)\n'),
        ("dns", "dns/dns-udp-double-request-response/dns-udp-double-request-response.pcap",
         'alert udp any any -> any any (app-layer-protocol:doh2; sid:22;)\n'
         'alert udp any any -> any any (app-layer-protocol:doh2,exact; sid:23;)\n'),
    ):
        shutil.copyfile(tests / path, root / "test.pcap")
        (root / "test.rules").write_text(rules)
        options = ["-k", "none", "--no-random", "--init-errors-fatal"]
        yield f"notify-family-{name}", options
        yield f"notify-family-{name}-inline", [*options, "--simulate-ips"]

    # A one-sided SMB sender can complete identification with no
    # response, detection pass or outstanding work for the EOF packet.
    shutil.copyfile(tests / "bug-8629-async-oneside/input.pcap", root / "test.pcap")
    (root / "test.rules").write_text("alert tcp any any -> any any (app-layer-protocol:smb; sid:1;)\n")
    for name, detection in (("inspect", []), ("disabled", ["--disable-detection"])):
        options = ["-k", "none", "--no-random", "--set", "stream.async-oneside=true",
                   "--set", "app-layer.protocols.smb.max-tx=3", *detection]
        yield "smb-async-" + name, options
        yield "smb-async-" + name + "-inline", [*options, "--simulate-ips"]

    http_probes = (
        ("websocket", "http", "websocket-ping/input.pcap", "yes"),
        ("h2c", "http2", "http2-range/http2-range.pcap", "yes"),
        ("h2c-probe", "http2", "http2-range/http2-range.pcap", "detection-only"),
        ("server-settings", "http2", "http2-keywords/input.pcap", "yes"),
        ("server-probe", "http2", "http2-keywords/input.pcap", "detection-only"),
    )
    starttls_probes = (
        ("pgsql", "pgsql", "pgsql/pgsql-upgrade-tls/input.pcap", "yes"),
        ("imap", "imap", "imap-starttls/input.pcap", "yes"),
        ("ldap", "ldap", "ldap-starttls/input.pcap", "yes"),
        ("ldap-probe", "tls", "ldap-starttls/input.pcap", "detection-only"),
        ("smtp-probe", "tls", "smtp-startssl/input.pcap", "detection-only"),
        ("ldap-eof", "ldap", "ldap-extended/ldap.pcap", "yes"),
        ("ldap-probe-eof", "tls", "ldap-extended/ldap.pcap", "detection-only"),
    )
    mail_probes = (
        ("ftp-reset", "ftp", "ftp-quit/input.pcap", "detection-only"),
        ("smtp-reset", "smtp", "smtp-quit/input.pcap", "yes"),
        ("greeting", "smtp", "smtp-attachment-md5/input.pcap", "yes"),
        ("greeting-probe", "smtp", "smtp-attachment-md5/input.pcap", "detection-only"),
        ("port", "smtp", "smtp-url-base64/smtp-url-b64.pcap", "yes"),
        ("port-probe", "smtp", "smtp-url-base64/smtp-url-b64.pcap", "detection-only"),
        ("rset", "smtp", "smtp-no-helo-rset/input.pcap", "yes"),
        ("switch", "smtp", "smtp-rset-starttls/input.pcap", "yes"),
    )
    for suite, cases in (("http", http_probes), ("starttls", starttls_probes), ("mail", mail_probes)):
        for name, app, path, mode in cases:
            shutil.copyfile(tests / path, root / "test.pcap")
            (root / "test.rules").write_text(notifications(app, "tcp"))
            options = ["-k", "none", "--no-random", "--init-errors-fatal",
                       "--set", f"app-layer.protocols.{app}.enabled={mode}"]
            yield f"notify-{suite}-{name}", options
            yield f"notify-{suite}-{name}-inline", [*options, "--simulate-ips"]

    # Compare the same original/final combination with and without
    # prefilter. The 101 response ACK itself can carry the preface.
    shutil.copyfile(tests / "http2-keywords2/input.pcap", root / "test.pcap")
    shutil.copyfile(tests / "detect-app-layer-protocol-04/test.rules", root / "test.rules")
    pickup = ["-k", "none", "--no-random", "--set", "stream.midstream=true"]
    yield "h2c-prefilter", pickup
    for name, path in (("ack", "http2-keywords2/input.pcap"), ("later", "http2-range/http2-range.pcap")):
        shutil.copyfile(tests / path, root / "test.pcap")
        (root / "test.rules").write_text(upgrade_rules())
        for mode in ("yes", "detection-only"):
            options = [*pickup, "--set", "app-layer.protocols.http2.enabled=" + mode]
            yield f"h2c-{name}-{mode}", options
            yield f"h2c-{name}-{mode}-inline", [*options, "--simulate-ips"]

    # The first post-upgrade delivery can already force the protocol
    # to DoH2. Preserve HTTP as its origin, including the flow record.
    doh = tests / "http2-h2c-doh2-force-proto-change"
    shutil.copyfile(doh / "input.pcap", root / "test.pcap")
    shutil.copyfile(doh / "suricata.yaml", root / "test.yaml")
    (root / "test.rules").write_text("")
    yield "h2c-doh2-flow", ["-k", "none", "--no-random", "--disable-detection"]
    config = (doh / "suricata.yaml").read_text().replace("        - flow", "        - alert\n        - flow")
    (root / "test.yaml").write_text(config)
    (root / "test.rules").write_text(upgrade_rules())
    yield "h2c-doh2-alerts", ["-k", "none", "--no-random", "--init-errors-fatal"]
    yield "h2c-doh2-alerts-inline", ["-k", "none", "--no-random", "--init-errors-fatal", "--simulate-ips"]

    # A short command can stay in the probe until a clean close.
    # Include both the last wire packet and the timeout trace.
    shutil.copyfile(tests / "smtp-no-helo-rset/input.pcap", root / "test.pcap")
    (root / "test.yaml").write_text(smtp_config(False, True))
    (root / "test.rules").write_text("")
    options = ["-k", "none", "--no-random", "--init-errors-fatal", "--disable-detection"]
    yield "smtp-rset-trace", options
    yield "smtp-rset-trace-inline", [*options, "--simulate-ips"]

    # Exercise parser-backed packet rules alongside the probe-only
    # checks above. An accepted reset can end a deferred command.
    packet_config(root)
    for app in ("smtp", "ftp"):
        shutil.copyfile(tests / f"{app}-quit/input.pcap", root / "test.pcap")
        (root / "test.rules").write_text("".join(
            f"alert {app} any any -> any any ({test} sid:{n};)\n"
            for n, test in enumerate(PREDICATES, 1)))
        options = ["-k", "none", "--no-random", "--init-errors-fatal"]
        yield f"{app}-quit-packets", options
        yield f"{app}-quit-packets-inline", [*options, "--simulate-ips"]

    # A failed server probe is terminal, even if the first client
    # command subsequently replays the saved greeting.
    shutil.copyfile(tests / "smtp-bug-6053/input.pcap", root / "test.pcap")
    (root / "test.yaml").write_text(smtp_config(False))
    (root / "test.rules").write_text("")
    options = ["-k", "none", "--no-random", "--init-errors-fatal", "--disable-detection"]
    yield "smtp-failed-reply", options
    yield "smtp-failed-reply-inline", [*options, "--simulate-ips"]

    # A packet-only decision can outrank a transaction or frame.
    # Keep the rest of each connection to test the resulting flow action.
    first = ("pass", "drop", "alert", "reject")
    dropped = ("drop", "pass", "alert", "reject")
    alerted = ("alert", "pass", "drop", "reject")
    for label, case, order, explicit, scope in (
        ("udp", "udp", dropped, True, ()),
        ("silent", "tcp", alerted, False, ()),
        ("http", "http", dropped, False, ()),
        ("transaction", "http-drop", first, True, ()),
        ("packet", "http-pass", dropped, True, ()),
        ("frame", "frame-drop", first, True, ()),
        ("dns", "dns-drop", first, False, ()),
        ("dns-pass", "dns-pass", dropped, True, ()),
        ("scope", "dns-drop", dropped, True, ("drop:packet", "pass:flow")),
        ("reverse", "frame-drop", dropped, True, ("drop:flow", "pass:packet")),
    ):
        action_order(root, tests, case, order, explicit, *scope)
        options = ["-k", "none", "--no-random", "--init-errors-fatal"]
        yield f"action-order-{label}", options
        yield f"action-order-{label}-inline", [*options, "--simulate-ips"]

    # A protocol transaction has implicit flow scope even when its
    # rule would have packet scope on a raw payload.
    for app, path, predicate in (
        ("mqtt", "mqtt-connect-rules/mqtt5_pub_jpeg.pcap", "mqtt.type:CONNECT;"),
        ("modbus", "modbus-read-registers-length/input.pcap", "modbus: function 3;"),
    ):
        shutil.copyfile(tests / path, root / "test.pcap")
        (root / "test.yaml").write_text(VERDICT_CONFIG.replace("VERDICT", "yes"))
        (root / "test.rules").write_text(
            f"pass {app} any any -> any any ({predicate} sid:1;)\nalert ip any any -> any any (sid:1000;)\n")
        options = ["-k", "none", "--no-random", "--init-errors-fatal"]
        if app == "modbus":
            options.extend(["--set", "app-layer.protocols.modbus.enabled=true"])
        yield f"action-order-{app}", options
        yield f"action-order-{app}-inline", [*options, "--simulate-ips"]

    # Keep controls for both active and disabled tunnel ports. The
    # four-port cap applies after sorting and removing duplicate entries.
    # PCAP paths depend on the per-run output directory. The paired overlay
    # checks compare the actual files and their alert references.
    (root / "test.yaml").write_text(overlays.CONFIG.split("  - pcap-log:", 1)[0])
    (root / "test.rules").write_text(overlays.RULES.format(action="alert"))
    for name, port in (("vxlan", 4789), ("geneve", 6081)):
        overlays.capture(root / "test.pcap", [name], False, False)
        for case, setting in (("off", "enabled=OFF"), ("limit", f"ports=[{port},1,2,3,4]"),
                              ("duplicate", f"ports=[1,1,2,3,{port}]")):
            yield f"{name}-{case}", [
                "-k", "none", "--no-random", "--set", f"decoder.{name}.{setting}"]
    overlays.capture(root / "test.pcap", ["teredo"], True, False)
    for value in ("true", "off"):
        yield f"teredo-{value}", ["-k", "none", "--no-random", "--set", f"decoder.teredo.enabled={value}"]
    shutil.copyfile(tests / "vxlan-non-zero-reserved-fields/input.pcap", root / "test.pcap")
    for value in ("strict", "permissive"):
        yield f"vxlan-{value}", [
            "-k", "none", "--no-random", "--set", f"decoder.vxlan.reserved-bits-check={value}"]

    # IP-only decisions follow flow direction across all tracked
    # protocols. Compare explicit packet predicates on the same traffic.
    (root / "test.yaml").write_text("""%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      types: [alert,flow,netflow,stats]
""")
    for label, case in (("icmp", "decode-erspan-typeI-02"), ("icmp-error", "icmp-hdr-02"),
                        ("quoted", "icmpv4-error-embedded-addr"), ("sctp", "sctp-keywords"),
                        ("esp", "eve-flow-esp")):
        shutil.copyfile(tests / case / "input.pcap", root / "test.pcap")
        for name, rules in (("headers", iponly.HEADERS), ("direction", iponly.DIRECTIONS)):
            (root / "test.rules").write_text(rules)
            yield f"iponly-{label}-{name}", ["-k", "none", "--no-random", "--init-errors-fatal"]

    # Compare parent and child alerts, encapsulated bytes, observed
    # Ethernet headers, flow address sets and protocol counts.
    (root / "test.yaml").write_text(overlays.CONFIG.split("  - pcap-log:", 1)[0])
    (root / "test.rules").write_text(overlays.CARRIER_RULES.format(action="alert"))
    for name, path in overlays.CARRIERS:
        shutil.copyfile(tests / path, root / "test.pcap")
        yield f"carrier-{name}", ["-k", "none", "--no-random", "--init-errors-fatal"]

    # Default drop logging on an inline TCP pickup emits once per
    # direction, with the reply retaining its wire MAC addresses.
    shutil.copyfile(tests / "decode-teredo-01/input.pcap", root / "test.pcap")
    (root / "test.rules").write_text(overlays.CARRIER_RULES.format(action="drop"))
    yield "carrier-teredo-inline", ["-k", "none", "--no-random", "--init-errors-fatal",
                                     "--simulate-ips"]

    # A policy can stop a flow before the second probe or on the
    # synthetic response that closes SMTP during STARTTLS.
    (root / "test.yaml").write_text(debug_config() + """
firewall:
  policies:
    app:
      default-policy: ["accept:hook"]
""")
    for name in ("smtp-rset-starttls", "smtp-startssl", "smtp-no-helo-rset", "smtp-quit"):
        shutil.copyfile(tests / name / "input.pcap", root / "test.pcap")
        for side, sid in (("request", 101), ("response", 104)):
            (root / "test.rules").write_text(
                "accept:hook ip:all any any -> any any (sid:100;)\n"
                f"drop:flow smtp:{side}_started any any -> any any (alert; sid:{sid};)\n")
            yield f"{name}-{side}-policy", [
                "--no-random", "--init-errors-fatal", "-k", "none", "--simulate-ips",
                "--firewall-rules-exclusive", "test.rules", "--set", "app-layer.protocols.smtp.enabled=yes",
            ]

    # A packet that ends inspection can still have a protocol anomaly.
    # In firewall mode the IPS accept counter includes normalized packets.
    samples = (tests / "smtp-errors/smtperr.pcap", tests / "smtp-bug-5989/input.pcap")
    for capture, (rules, settings) in smtp_decisions(samples):
        shutil.copyfile(capture, root / "test.pcap")
        (root / "test.yaml").write_text(debug_config() + settings)
        (root / "test.rules").write_text(rules)
        phase = "request" if "smtp:request_started" in rules else "response"
        yield f"{capture.parent.name}-{phase}-policy", [
            "--no-random", "--init-errors-fatal", "-k", "none", "--simulate-ips",
            "--firewall-rules-exclusive", "test.rules", "--set", "app-layer.protocols.smtp.enabled=yes",
        ]
    shutil.copyfile(tests / "smtp-bug-5989/input.pcap", root / "test.pcap")
    (root / "test.rules").write_text("")
    (root / "test.yaml").write_text(debug_config())
    yield "smtp-ips-normalization", ["-k", "none", "--no-random", "--simulate-ips"]

    # With STARTTLS pending, inline EOF only probes TLS if the
    # replacement parser can still receive bytes.
    (root / "test.rules").write_text("")
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [imap,anomaly,flow,stats]
stream:
  reassembly:
    randomize-chunk-size: no
""")
    shutil.copyfile(tests / "imap-starttls/input.pcap", root / "test.pcap")
    for depth, parser in ((128, 1), (64, 1), (0, 128), (64, 128),
                          (128, 128), (128, 0), (512, 256), (0, 0)):
        yield f"imap-upgrade-{depth}-{parser}", [
            "-k", "none", "--simulate-ips", "--init-errors-fatal",
            "--set", "app-layer.protocols.imap.enabled=yes",
            "--set", f"stream.reassembly.depth={depth}",
            "--set", f"app-layer.protocols.imap.stream-depth={parser}",
        ]

    # GRE transports the ARP payload without an inner Ethernet header.
    # A child drop still permits pre-flow inspection on the carrier,
    # while ordinary IP filtering runs only for an accepted child.
    shutil.copyfile(tests / "decode-arp-3/arp-encap.pcap", root / "test.pcap")
    for child in ("drop:packet", "accept:hook"):
        (root / "test.yaml").write_text(f"""%YAML 1.1
---
unix-command: {{enabled: no}}
outputs:
  - eve-log:
      enabled: yes
      types:
        - alert
        - arp
        - drop: {{alerts: yes, flows: all, verdict: yes}}
        - stats
firewall:
  policies:
    packet:
      filter: ["{child}"]
""")
        for hook in ("all", "pre_flow"):
            for action in ("accept:hook", "drop:packet"):
                (root / "test.rules").write_text(f"{action} ip:{hook} any any -> any any (alert; sid:100;)\n")
                yield f"gre-arp-{child.split(':')[0]}-{hook}-{action.split(':')[0]}", [
                    "-k", "none", "--simulate-ips", "--no-random", "--init-errors-fatal",
                    "--firewall-rules-exclusive", "test.rules",
                ]

    # IGMP has IP options and no tracked flow. A pre-flow drop stops
    # before the option events. Only an IP rule can match the filter
    # again, but both link and IP pre-flow alerts stay queued.
    shutil.copyfile(tests / "igmp/igmp-v3-queries-01/tcpdump-gh-igmpv3-queries.pcap", root / "test.pcap")
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert,drop,stats]
""")
    for proto in ("ip", "ether"):
        for action in ("drop:packet", "accept:hook"):
            (root / "test.rules").write_text(
                f"{action} {proto}:pre_flow any any -> any any (alert; sid:100;)\n"
                "drop:packet ip:all any any -> any any (alert; sid:101;)\n")
            yield f"igmp-{proto}-pre-flow-{action.split(':')[0]}", [
                "-k", "none", "--simulate-ips", "--no-random", "--init-errors-fatal",
                "--firewall-rules-exclusive", "test.rules",
            ], "decoder.event.ipv4.opt_pad_required"

    # A midstream reply owns a frame in its first observed direction.
    # Keep the complete PDU alert, transaction and flow relationship.
    for app, path, label in (
            ("dns", "dns-reversed-udp-1/input.pcap", "dns-udp"),
            ("dns", "dns-reversed-tcp-1/dns.pcap", "dns-tcp"),
            ("llmnr", "llmnr/llmnr-udp/input.pcap", "llmnr-udp")):
        shutil.copyfile(tests / path, root / "test.pcap")
        (root / "test.rules").write_text(
            f'alert {app} any any -> any any (frame:{app}.pdu; content:"|00|"; sid:1;)\n')
        (root / "test.yaml").write_text(FRAME_CONFIG.replace("        - dcerpc\n", f"        - {app}\n"))
        args = ["-k", "none", "--init-errors-fatal", "--no-random", "--set", "stream.midstream=true"]
        yield f"frame-first-{label}", args
        yield f"frame-first-{label}-inline", [*args, "--simulate-ips"]

    shutil.copyfile(tests / "dns/dns-frames/input.pcap", root / "test.pcap")
    (root / "test.yaml").write_text(FRAME_CONFIG)
    (root / "test.rules").write_text("".join(
        f'alert {head} any any -> any any (frame:dns.pdu; content:"|00|"; sid:{i};)\n'
        for i, head in enumerate(("ip", "ipv4", "ipv6", "tcp-stream", "udp"), 1)))
    for shared in ("yes", "no"):
        yield f"frame-ip-family-{shared}", ["-k", "none", "--init-errors-fatal", "--no-random",
                                          "--set", "detect.mpm.frame.shared=" + shared]

    # Only an already enabled frame can reach a scalar rule under a
    # compatible header. A literal also needs its own parser's prefilter.
    for label, path, log, selectors in [
            ("http-upgrade", "http2-keywords2/input.pcap", True,
             [("http", "http1.response"), ("http", "http1.stream"), ("http", "http2.hdr")]),
            ("http-open", "http2-keywords2/input.pcap", False,
             [("http", "http1.request"), ("http1", "http1.response"), ("http1", "http1.stream")]),
            ("doh2", "dns-over-http2/dns_over_https.pcap", True,
             [("dns", "dns.pdu"), ("dns", "doh2.hdr"), ("http2", "doh2.stream")]),
            ("doh2-open", "dns-over-http2/dns_over_https.pcap", False,
             [("http2", "http2.hdr"), ("http2", "http2.stream")]),
            ("dns", "dns/dns-frames/input.pcap", True,
             [("dns", "doh2.hdr"), ("doh2", "dns.pdu"), ("doh2", "dns.stream")]),
            ("dcerpc", "dcerpc/dcerpc-dce-iface-02/input.pcap", True,
             [("dcerpc", "smb.nbss.pdu"), ("dcerpc", "smb.stream")]),
            ("smb", "smb-eicar-file/input.pcap", True,
             [("dcerpc", "dcerpc.hdr"), ("dcerpc", "smb.nbss.hdr")])]:
        shutil.copyfile(tests / path, root / "test.pcap")
        config = FRAME_CONFIG if log else FRAME_CONFIG.replace("        - frame\n", "        - stats\n").replace(
            "stats:\n  enabled: no", "stats:\n  enabled: yes")
        (root / "test.yaml").write_text(config)
        (root / "test.rules").write_text("".join(
            f"alert {name} any any -> any any (frame:{selector}; {term} sid:{2*i+j};)\n"
            for i, (name, selector) in enumerate(selectors)
            for j, term in enumerate(("bsize:>1;", 'content:"|00|";'), 1)))
        args = ["-k", "none", "--init-errors-fatal", "--no-random", "--set", "stream.midstream=true"]
        yield f"frame-related-{label}", args
        yield f"frame-related-{label}-inline", [*args, "--simulate-ips"]

    # A 101 handoff is not EOF. Reserve only the allocations made by
    # the actual parser callbacks before switching to HTTP/2.
    shutil.copyfile(tests / "http2-range/http2-range.pcap", root / "test.pcap")
    (root / "test.rules").write_text("")
    (root / "test.yaml").write_text(
        "%YAML 1.1\n---\noutputs:\n  - eve-log:\n      enabled: yes\n      types: [files, flow, stats]\n")
    for cap in (336, 672, 1024, 1200):
        args = ["-k", "none", "--no-random", "--set", f"app-layer.protocols.http.memcap={cap}"]
        counters = ("http.memcap", "http.memuse", "http.byterange.memuse")
        yield f"http-upgrade-memcap-{cap}", args, *counters
        yield f"http-upgrade-memcap-{cap}-inline", [*args, "--simulate-ips"], *counters

    # Keep the proxy charged until the next protocol's first delivery.
    # At 1024 the inner parser can start a transaction and still fail
    # before that delivery publishes the transaction counter.
    for name, limits in (("simple", (336, 672, 1024, 2600)), ("fragmented", (776,)),
                         ("tls", (4096,)), ("fail", (672,))):
        shutil.copyfile(tests / "http-connect" / f"http-connect-{name}" / "input.pcap", root / "test.pcap")
        for cap in limits:
            args = ["-k", "none", "--no-random", "--set", f"app-layer.protocols.http.memcap={cap}"]
            yield f"http-connect-{name}-memcap-{cap}", args, *counters
            yield f"http-connect-{name}-memcap-{cap}-inline", [*args, "--simulate-ips"], *counters

    # Keep refusals, failed delivery policy and the gapped response in
    # the fixed suite. The shorter captures stop before the final ACK.
    for case, prefixes in (("flowbit-oring", {10: (336,)}),
                           ("http-gap-simple", {11: (512,), 18: (672, 1024), 24: (672,),
                                                31: (336, 672, 4096)})):
        for stop, data in capture_prefixes(tests / case / "input.pcap"):
            for cap in prefixes.get(stop, ()):
                (root / "test.pcap").write_bytes(data)
                args = ["-k", "none", "--no-random", "--set", f"app-layer.protocols.http.memcap={cap}"]
                yield f"http-file-{case}-{stop}-{cap}", args, *counters
                if stop in (10, 31):
                    yield f"http-file-{case}-{stop}-{cap}-inline", [*args, "--simulate-ips"], *counters

    # A final out-of-order segment alone cannot confirm the hole.
    # Preserve the contiguous file and the no-hole control in both
    # fixed-length and EOF-delimited responses.
    for label, header in (("length", b"Content-Length: 20\r\n"), ("eof", b"")):
        for omit in (False, True):
            unfinished_capture(root / "test.pcap", header, omit)
            tail = "hole" if omit else "complete"
            yield f"http-unconfirmed-{label}-{tail}", ["-k", "none", "--no-random"], *counters

    # Releasing an inspected transaction before the next request
    # changes the budget available to later CONNECTs and range files.
    # Hold timeouts above the capture duration to isolate inspection.
    for case, limits in (("http-range-file", (336, 672)),
                         ("http1-connect-second-9201", (672, 1200, 6432, 8160))):
        shutil.copyfile(tests / case / "input.pcap", root / "test.pcap")
        for cap in limits:
            args = [*keep, "-k", "none", "--no-random", "--set", f"app-layer.protocols.http.memcap={cap}"]
            yield f"http-retire-{case}-{cap}", args, *counters
            yield f"http-retire-{case}-{cap}-inline", [*args, "--simulate-ips"], *counters

    # The last ACK only delivers its own inline EOF. Exercise the
    # opposite inspection group with and without a pending file.
    for case, limits, rule in (("flowbit-oring", (336, 512), "flow:to_client; http.stat_code;"),
                               ("http-gap-simple", (1024, 1200), "flow:to_server; http.method;")):
        shutil.copyfile(tests / case / "input.pcap", root / "test.pcap")
        (root / "test.rules").write_text(f"alert http any any -> any any ({rule} bsize:3; sid:1;)\n")
        for cap in limits:
            args = ["-k", "none", "--no-random", "--set", f"app-layer.protocols.http.memcap={cap}"]
            yield f"http-cursor-{case}-{cap}", args, *counters
            yield f"http-cursor-{case}-{cap}-inline", [*args, "--simulate-ips"], *counters
    (root / "test.rules").write_text("")

    # Without a file logger, an unmatched response can retire before
    # the next request. Keep a request rule as the opposite control.
    shutil.copyfile(tests / "http1-connect-second-9201/input.pcap", root / "test.pcap")
    (root / "test.yaml").write_text(
        "%YAML 1.1\n---\noutputs:\n  - eve-log:\n      enabled: yes\n      types: [flow, stats]\n")
    for name, rule in (("none", ""), ("response", "flow:to_client; http.response_body; bsize:>0;"),
                       ("request", "flow:to_server; http.method; bsize:3;")):
        (root / "test.rules").write_text(
            f"alert http any any -> any any ({rule} sid:1;)\n" if rule else "")
        for cap in (2096, 2600, 4096, 4711):
            args = [*keep, "-k", "none", "--no-random", "--set", f"app-layer.protocols.http.memcap={cap}"]
            yield f"http-no-file-{name}-{cap}", args, *counters
            yield f"http-no-file-{name}-{cap}-inline", [*args, "--simulate-ips"], *counters

    # A zero-length response still has a gap callback on the peer
    # delivery. Compare anomaly ownership with and without a rule.
    shutil.copyfile(tests / "http-sticky-location/http-sticky-location.pcap", root / "test.pcap")
    (root / "test.yaml").write_text(HTTP_GAP_CONFIG.replace("flow, stats", "flow, stats, alert, anomaly, files"))
    args = ["--no-random", "--init-errors-fatal", "-k", "none"]
    (root / "test.rules").write_text("")
    yield "http-late-gap", [*args, "--disable-detection"]
    (root / "test.rules").write_text(
        "alert http any any -> any any (flow:to_server; app-layer-event:http.invalid_gap; sid:1;)\n"
        "alert http any any -> any any (flow:to_server; app-layer-event:http.unable_to_match_response_to_request; sid:2;)\n")
    yield "http-late-gap-request", args

    # Compare the delivery packet for each alert and file. An append
    # failure and a truncated download cannot prove an exact file size.
    (root / "test.rules").write_text(FILE_RULES)
    (root / "test.yaml").write_text(
        "%YAML 1.1\n---\noutputs:\n  - eve-log:\n      enabled: yes\n      types: [alert, files, flow, stats]\n")
    for case, limits in (("http-range-file", (0, 336, 6000, 8160)),
                         ("http1-connect-second-9201", (0, 4096)),
                         ("flowbit-oring", (336, 4096)), ("http-gap-simple", (0, 4096))):
        shutil.copyfile(tests / case / "input.pcap", root / "test.pcap")
        for cap in limits:
            args = [*keep, "-k", "none", "--no-random", "--set", f"app-layer.protocols.http.memcap={cap}"]
            yield f"http-inspect-{case}-{cap}", args, *counters
            yield f"http-inspect-{case}-{cap}-inline", [*args, "--simulate-ips"], *counters

    # A pass before the peer has a rule group keeps that side's
    # raw cursor at zero. Later passes and packet drops still allow
    # the normal post-log prune on each established direction.
    (root / "test.yaml").write_text("""%YAML 1.1
---
flow-timeouts:
  tcp: {new: 500, closed: 500}
  udp: {new: 500, established: 500}
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert, flow, stats]
""")
    base = ["-k", "none", "--no-random", "--init-errors-fatal"]
    pool = ("tcp.segment_from_pool", "tcp.segment_from_cache", "tcp.reassembly_memuse")
    for label, capture in (("gre", "bug-5633-gre-02/gre-sample.pcap"),
                           ("tls", "bug-7264-tcp-3whs-ack-data-tls-01/input.pcap")):
        shutil.copyfile(tests / capture, root / "test.pcap")
        args = base if label == "gre" else [*base, "--simulate-ips"]
        for name, action, flags in (("early", "pass", ""), ("late", "pass", "flow:established; "),
                                    ("control", "alert", "")):
            (root / "test.rules").write_text(f"{action} tcp any any -> any any ({flags}sid:101;)\n")
            for raw in ("yes", "no"):
                yield (f"segment-pass-{label}-{name}-{raw}",
                       [*args, "--set", f"stream.reassembly.raw={raw}"], *pool)
        if label == "tls":
            shutil.copyfile(tests / Path(capture).with_name("test.rules"), root / "test.rules")
            yield "segment-pass-tls-application", args, *pool
    for label, capture in (("tls", "tls/tls-random/input.pcap"),
                           ("telnet", "telnet/telnet-01/telnet.pcap"),
                           ("ssh", "firewall/app-layer-protocol-unknown-tls-boundary/input.pcap")):
        shutil.copyfile(tests / capture, root / "test.pcap")
        for policy in ("drop", "accept"):
            (root / "test.rules").write_text(f"{policy}:packet tcp:all any any -> any any (alert; sid:101;)\n")
            yield (f"segment-firewall-{label}-{policy}",
                   [*base, "--simulate-ips", "--firewall-rules-exclusive", "test.rules"],
                   *pool, "firewall.accepted", "firewall.blocked")

    # Only a third ACK containing application data is itself eligible
    # for established packet rules. Keep a pure ACK as the control.
    for name, data in (("pure", b""), ("data", b"hello")):
        with (root / "test.pcap").open("wb") as output:
            output.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1500, 101))
            write_stream(output, 0, 9000, [(0, 2, b""), (1, 18, b""), (0, 16, data)])
        for action in ("alert", "pass", "drop"):
            flag = "alert; " if action == "pass" else ""
            (root / "test.rules").write_text(f"{action} tcp any any -> any any (flow:established; {flag}sid:1;)\n")
            for mode in ("ids", "ips"):
                opts = base if mode == "ids" else [*base, "--simulate-ips"]
                yield f"third-ack-{name}-{action}-{mode}", opts, *pool

    # Fast Open still uses the handshake window for the first data
    # ACK. Preserve the IPS decisions with detection disabled as well.
    shutil.copyfile(tests / "tcp-fastopen-10-syn-data-ignore/input.pcap", root / "test.pcap")
    (root / "test.rules").write_text("")
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types:
        - flow
        - stats
        - drop: {flows: all, verdict: yes}
""")
    for drop in ("yes", "no"):
        yield f"third-ack-fast-open-{drop}", [
            "-k", "none", "--no-random", "--init-errors-fatal", "--simulate-ips",
            "--disable-detection", "--set", f"stream.drop-invalid={drop}",
        ]

    # A response can arrive after an asynchronous request has already
    # been logged. Keep the transaction count and worker shutdown work
    # even when there is only one HTTP event in both runs.
    shutil.copyfile(tests / "alert-testmyids-midstream3/input.pcap", root / "test.pcap")
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert, flow, http, anomaly, stats]
""")
    for name, rules in (("empty", ""), ("protocol", protocol_rules()),
                        ("request", "alert http any any -> any any (http.method; bsize:>0; sid:1;)\n")):
        (root / "test.rules").write_text(rules)
        for flag in ("yes", "no"):
            for mode in ("ids", "ips"):
                opts = ["-k", "none", "--no-random", "--init-errors-fatal", "--set", "stream.midstream=yes",
                        "--set", f"stream.async-oneside={flag}"]
                if mode == "ips":
                    opts.append("--simulate-ips")
                yield (f"http-returning-peer-{name}-{flag}-{mode}", opts, "flow.wrk.flows_evicted_needs_work",
                       "flow.wrk.flows_evicted_pkt_inject", "flow.wrk.flows_injected")

    # Raw TCP content with stream_size may match one packet or span
    # adjacent segments. Keep controls for each explicit flow mode.
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert, flow, stats]
""")
    with (root / "test.pcap").open("wb") as output:
        output.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1500, 101))
        frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
        for _ in range(4):
            frames.extend([(0, 24, b"hello "), (0, 24, b"world"), (1, 24, b"hi server")])
        frames.extend([(0, 17, b""), (1, 17, b""), (0, 16, b"")])
        write_stream(output, 0, 9000, frames)
    for value in ("hello world", "hello", "world", "missing"):
        for flag, marker, negate in (("packet", ",no_stream", ""), ("stream", ",only_stream", ""),
                                     ("negated", "", "!"), ("both", "", "")):
            for size, constraint in (("start", ">,0"), ("early", "<,24"),
                                     ("late", ">,24"), ("exact", "=,22")):
                if flag != "both" and (size != "start" or value not in ("hello", "hello world")):
                    continue
                (root / "test.rules").write_text(
                    f'alert tcp any any -> any any (flow:established,to_server{marker}; '
                    f'stream_size:client,{constraint}; content:{negate}"{value}"; sid:1;)\n')
                for mode in ("ids", "ips"):
                    opts = ["-k", "none", "--no-random", "--init-errors-fatal"]
                    if mode == "ips":
                        opts.append("--simulate-ips")
                    yield (f"stream-size-{value.replace(' ', '-')}-{flag}-{size}-{mode}", opts,
                           "tcp.segment_from_pool", "tcp.segment_from_cache", "tcp.reassembly_memuse")

    # Application policies with ordinary content also register a raw
    # TCP group. Direction and server port still constrain registration.
    for number, app, pcap in (
            (283, "tls", "tls/tls-client-hello-frag-01/dump_mtu300.pcap"),
            (284, "http1", "firewall/lte-matrix-data/http1.pcap")):
        src = tests / "firewall" / f"ruletype-firewall-{number}-lte-mixed-proto-{app}-flow"
        shutil.copyfile(tests / pcap, root / "test.pcap")
        shutil.copyfile(src / "suricata.yaml", root / "test.yaml")
        lines = (src / "firewall.rules").read_text().splitlines()
        base = [line for line in lines if "sid:20" not in line]
        extras = [line for line in lines if "sid:20" in line]
        assert len(extras) == 4
        for label, rules in (
                ("full", extras), ("base", []), ("request", extras[:1]),
                ("other-address", extras[1:2]), ("smtp", extras[2:3]), ("http2", extras[3:]),
                ("other-port", [line.replace(" any (content:", " 8118 (content:") for line in extras]),
                ("partial", [line.replace(" any (content:", " [80,443] (content:") for line in extras]),
                ("reverse", ['accept:hook smtp:<response_data any any -> any any (content:"never"; sid:211;)']),
                ("negated", [extras[0].replace("content:", "content:!")]),
                ("response", ['accept:hook http1:<response_headers any any -> any any (content:"never"; sid:209;)'])):
            (root / "test.rules").write_text("\n".join([*base, *rules]) + "\n")
            yield (f"firewall-group-{app}-{label}", [
                "-k", "none", "--no-random", "--init-errors-fatal", "--simulate-ips",
                "--firewall-rules-exclusive", "test.rules"],
                "tcp.segment_from_pool", "tcp.segment_from_cache", "tcp.reassembly_memuse")

    # A final chunk may be clipped and still close normally. A later
    # callback truncates the file. A filestore rule can extend both
    # inspection and TCP reassembly during the current transaction.
    (root / "test.yaml").write_text(http_depth.CONFIG)
    for reverse, side in ((False, "request"), (True, "response")):
        for total, chunk, body, tcp, store, selected, force in (
                (12100, 600, 6000, 0, 0, False, True),
                (12100, 16000, 6000, 0, 0, False, True),
                (12100, 1400, 11999, 0, 0, False, True),
                (121000, 5100, 0, 64000, 200000, False, True),
                (121000, 5100, 0, 64000, 0, True, True),
                (121000, 5100, 49000, 64000, 100000, True, False),
                (121000, 5100, 49000, 64000, 200000, True, False),
                (121000, 5100, 0, 0, 66000, True, False),
                (1200100, 5100, 0, 0, 0, False, True),
                (1200100, 5100, 100000, 0, 0, True, True)):
            http_depth.capture(root / "test.pcap", reverse, total, chunk)
            (root / "test.rules").write_text(http_depth.rules(reverse, selected, sizes=total == 12100))
            for inline, mode in ((False, "ids"), (True, "ips")):
                label = f"http-depth-{side}-{total}-{chunk}-{body}-{tcp}-{store}-{mode}"
                yield (label, http_depth.options(reverse, inline, body, tcp, store, force),
                       "tcp.stream_depth_reached", "http.memcap", "http.memuse")

    # A flow selection can store a later upload without attaching
    # an additional rule match or raising that transaction's body depth.
    # Keep compressed inputs in the paired check, since the compressor
    # version can affect the wire lengths tracked here.
    (root / "test.yaml").write_text(http_depth.CONFIG)
    for group, reverse, selected, body, tcp, store in (
            ("keepalive", False, "first", 0, 0, 66000),
            ("keepalive", False, "first", 20000, 0, 66000),
            ("keepalive", True, "first", 0, 0, 66000),
            ("keepalive", True, "second", 20000, 64000, 200000),
            ("scope", False, "request,tx", 20000, 64000, 200000),
            ("scope", False, "request,flow", 20000, 64000, 200000),
            ("scope", False, "both,flow", 0, 64000, 0),
            ("scope", False, "response,tx", 20000, 64000, 0),
            ("multipart", False, "first", 6000, 64000, 200000),
            ("multipart", False, "second", 24000, 64000, 0),
            ("multipart", False, "request,tx", 6000, 64000, 200000),
            ("multipart", False, "request,tx", 24000, 64000, 0)):
        http_depth.transfers(root, group, reverse, selected)
        side = "response" if reverse else "request"
        label = f"http-{group}-{side}-{selected.replace(',', '-')}-{body}"
        for inline, mode in ((False, "ids"), (True, "ips")):
            for force, save in ((False, "select"), (True, "force")):
                yield (f"{label}-{mode}-{save}", http_depth.options(reverse, inline, body, tcp, store, force),
                       "tcp.stream_depth_reached", "http.memcap", "http.memuse")

    # Parsing a MIME boundary and inspecting a request are independent.
    # A file selector alone leaves the request body cursor untouched.
    (root / "test.yaml").write_text(http_depth.WITH_BODIES)
    prefix = "app-layer.protocols.http.libhtp.default-config.request-body-"
    for chunk, minimum, window in ((512, 2048, 512), (1600, 2048, 4096),
                                   (3200, 2048, 512), (8192, 0, 512)):
        http_depth.transfers(root, "multipart", False, "first", chunk)
        body, select = (root / "test.rules").read_text().splitlines(keepends=True)
        for kind, rule in (("body", body), ("file", ""), ("elsewhere", body.replace("-> any any", "-> any 8081"))):
            (root / "test.rules").write_text(rule + select)
            for inline, mode in ((False, "ids"), (True, "ips")):
                opts = http_depth.options(False, inline, 0, 0, 0, False)
                opts.extend(["--set", f"{prefix}minimal-inspect-size={minimum}",
                             "--set", f"{prefix}inspect-window={window}"])
                yield (f"multipart-window-{kind}-{chunk}-{mode}", opts,
                       "tcp.stream_depth_reached", "http.memcap", "http.memuse")

    # Preserve the original 4 KiB truncation and the alert on packet 19.
    source = tests / "bug-6617"
    shutil.copyfile(source / "suricata.yaml", root / "test.yaml")
    shutil.copyfile(source / "test.rules", root / "test.rules")
    shutil.copyfile(tests / "filestore-v2.1-forced" / "suricata-update-pdf.pcap", root / "test.pcap")
    yield "bug-6617", ["-k", "none", "--init-errors-fatal"]
    yield "bug-6617-inline", ["-k", "none", "--init-errors-fatal", "--simulate-ips"]

    # A flow selection takes effect on later parser updates. A
    # transaction selection already applies to a file on this packet.
    (root / "test.yaml").write_text(http_depth.WITH_BODIES)
    for label, opts in http_depth.completion_profiles(root, force=False):
        yield label, opts, "tcp.stream_depth_reached", "http.memcap", "http.memuse"

    # Keep identical literals on the stream, TCP PDU and UDP PDU.
    # The local port searches must leave each rule on its own transport.
    (root / "test.yaml").write_text(mpm.CONFIG)
    for case, protocol, port, needle in mpm.DNS_FRAMES:
        shutil.copyfile(tests / case / "input.pcap", root / "test.pcap")
        (root / "test.rules").write_text(mpm.frame_rules(protocol, port, needle))
        for mode, shared in (("single", "no"), ("full", "yes")):
            yield f"mpm-frame-{case.split('/')[-1]}-{shared}", [
                "-k", "none", *mpm.OPTIONS, "--set", f"detect.sgh-mpm-context={mode}",
                "--set", f"detect.mpm.frame.shared={shared}",
            ]

    # A connected CIP frame can finish after the corresponding
    # transaction is gone. Keep the same capture with partial EOFs.
    path = tests / "enip-keywords/enip_cip_example.pcap"
    for inline in (False, True):
        for frames in (False, True):
            config, rules, args = mpm.cip_profile(inline, True, frames)
            (root / "test.yaml").write_text(config)
            (root / "test.rules").write_text(rules)
            shutil.copyfile(path, root / "test.pcap")
            yield f"cip-connected-{int(inline)}-{int(frames)}", ["-k", "none", *args]
        for index, data in capture_prefixes(path):
            if index > 6:
                break
            if index in (2, 4, 6):
                (root / "test.pcap").write_bytes(data)
                yield f"cip-eof-{int(inline)}-{index}", ["-k", "none", *args]

    # A depth-limited stream retains a frame cursor even after the
    # logger has emitted a preview. Hold the ACK that also reaches
    # depth and both timeout directions of a partial negotiation.
    (root / "test.yaml").write_text(mpm.CONFIG.replace("        - quic\n", "        - rfb\n"))
    rfb = tests / "rfb-protocol-3.8/04-vnc-openwall-3.8.pcap"
    counters = ("flow.wrk.flows_evicted_needs_work", "flow.wrk.flows_evicted_pkt_inject")
    for inline in (False, True):
        mode = "inline" if inline else "passive"
        args = ["-k", "none", *mpm.OPTIONS] + (["--simulate-ips"] if inline else [])
        shutil.copyfile(rfb, root / "test.pcap")
        for depth in (16, 32, 50, 128, 1048576):
            (root / "test.rules").write_text(mpm.typed_frame_rules("rfb", "rfb.stream", "RFB")
                                             if depth != 1048576 else "")
            yield f"rfb-{mode}-{depth}", [*args, "--set", f"stream.reassembly.depth={depth}"], *counters
        (root / "test.rules").write_text("")
        for index, data in capture_prefixes(rfb):
            if index > 38:
                break
            if index in (12, 38):
                (root / "test.pcap").write_bytes(data)
                depth = 32 if index == 12 else 65536
                yield f"rfb-{mode}-packet-{index}", [*args, "--set", f"stream.reassembly.depth={depth}"], *counters
        shutil.copyfile(tests / "rfb-partial-tx/in.pcap", root / "test.pcap")
        (root / "test.rules").write_text('alert tcp any any -> any any (frame:rfb.stream; content:"|00|"; sid:2;)\n')
        yield f"rfb-{mode}-partial", [*args, "--set", "stream.reassembly.depth=32768"], *counters

    # On a protocol change the HTTP transaction logs on the first
    # synthetic packet. Rank its frame and transaction alerts together
    # on each packet, even when the frame logger is disabled.
    messages, stream = http_frame_rules()
    http = ('alert http any any -> any any (http.method; content:"GET"; sid:4;)\n'
            'alert http any any -> any any (http.stat_code; content:"101"; sid:5;)\n')
    for label, path in (("websocket", "websocket/basic_websockets.pcap"),
                        ("h2c", "http2-keywords2/input.pcap")):
        shutil.copyfile(tests / path, root / "test.pcap")
        for inline in (False, True):
            mode = "inline" if inline else "passive"
            for limit, rules in ((1, http + messages + stream), (2, messages + stream + http),
                                 (255, http + messages + stream), (None, http)):
                (root / "test.yaml").write_text(mpm.CONFIG if limit else mpm.CONFIG.replace("        - frame\n", ""))
                (root / "test.rules").write_text(rules)
                args = ["-k", "none", *mpm.OPTIONS, "--set", f"packet-alert-max={limit or 255}"]
                if inline:
                    args.append("--simulate-ips")
                yield f"upgrade-{label}-{mode}-{limit or 'no-frame'}", args

    # The capture link selects packet metadata, while the IP version
    # carried by the packet selects the decoder. Compare both readers.
    (root / "test.yaml").write_text(raw_links.CONFIG)
    (root / "test.rules").write_text(raw_links.RULES)
    for link in raw_links.LINKS:
        for version in (4, 6):
            for ng in (False, True):
                raw_links.fixture(root / "test.pcap", link, version, ng)
                kind = "pcapng" if ng else "pcap"
                yield (f"raw-{kind}-{link}-v{version}", ["-k", "none", "--no-random", "--init-errors-fatal"],
                       "decoder.raw", "decoder.ipv4", "decoder.ipv6", "decoder.tcp")

    # Host bits and IP-pair bits have independent ordering criteria.
    # A host writer that tests a pair runs before a pair-only writer.
    from check_hostbits import fixture as host_pairs
    host_pairs(root / "test.pcap")
    (root / "test.yaml").write_text(VERDICT_CONFIG.replace("VERDICT", "yes"))
    (root / "test.rules").write_text('''alert udp any any -> any any (content:"add"; xbits:set,pair,track ip_pair; sid:1;)
alert udp any any -> any any (content:"add"; hostbits:set,host; sid:2;)
alert udp any any -> any any (content:"add"; hostbits:set,both; xbits:isset,pair,track ip_pair; sid:3;)
alert udp any any -> any any (content:"add"; hostbits:isset,host; sid:4;)
alert udp any any -> any any (content:"add"; xbits:isset,pair,track ip_pair; sid:5;)
alert udp any any -> any any (content:"add"; hostbits:isset,both; xbits:set,more,track ip_pair; sid:6;)
''')
    for cap in (1, 2, 3, 15):
        yield f"host-pair-order-{cap}", ["-k", "none", "--no-random", "--init-errors-fatal",
                                         "--set", f"packet-alert-max={cap}"]

    # Direction-specific HTTP entropy buffers and metadata. Retain the
    # JSON representation of whole scores as well as fractional scores.
    from check_http_config import fixture as http_exchange
    http_exchange(root / "test.pcap")
    (root / "test.yaml").write_text(VERDICT_CONFIG.replace("VERDICT", "yes"))
    fields = ("uri", "host", "stat_code", "request_body", "response_body", "method", "stat_msg", "header")
    for sid, field in enumerate(fields, 1):
        (root / "test.rules").write_text(
            f"alert http any any -> any any (http.{field}; entropy: value > 0; sid:{sid};)\n")
        for mode in ("ids", "ips"):
            opts = ["-k", "none", "--no-random", "--init-errors-fatal"]
            if mode == "ips":
                opts.append("--simulate-ips")
            yield f"http-entropy-{field}-{mode}", opts

    import check_upgrade_delivery
    yield from check_upgrade_delivery.cases(root, tests)
    yield from check_upgrade_delivery.logger_cases(root, tests)
    yield from check_upgrade_delivery.action_cases(root, tests)
    yield from check_upgrade_delivery.websocket_batches(root, tests)
    yield from check_upgrade_delivery.mixed_cases(root, tests)
    yield from check_upgrade_delivery.packet_cases(root, tests)
    yield from check_upgrade_delivery.http1_cases(root, tests)
    yield from check_upgrade_delivery.http2_cases(root, tests)

    import check_encryption_modes
    yield from check_encryption_modes.pass_cases(root, tests)
    yield from check_encryption_modes.transition_cases(root, tests)
    yield from check_encryption_modes.repeat_cases(root, tests)
    yield from check_encryption_modes.close_cases(root, tests)
    yield from check_encryption_modes.ssh_delivery_cases(root, tests)
    yield from check_encryption_modes.connect_reset_cases(root, tests)

    # The TLS transaction event is shared across directions. A literal
    # can match before the event, while a later byte test needs a raw
    # window on that update. The final ACK has no new inline bytes.
    (root / "test.yaml").write_text(VERDICT_CONFIG.replace("VERDICT", "yes"))
    shutil.copyfile(tests / "tls-too-many-sans/input.pcap", root / "test.pcap")
    event = "app-layer-event:tls.too_many_subject_alternative_names;"
    for direction in ("both", "to_client", "to_server"):
        flow = "" if direction == "both" else f"flow:{direction}; "
        for order in ("first", "last"):
            rules = []
            for sid, test in enumerate((
                    "", "isdataat:1;", 'content:"example";', 'content:"no-such-marker-123";',
                    'pcre:"/example/";', "isdataat:65000;", "isdataat:5;", "isdataat:100;",
                    "isdataat:1800;", 'content:"example"; fast_pattern;', "flowint:events,+,1;"), 1):
                pair = (event, test) if order == "first" else (test, event)
                conditions = " ".join(pair).strip()
                rules.append(f"alert tls any any -> any any ({flow}{conditions} sid:{sid};)\n")
            (root / "test.rules").write_text("".join(rules))
            for mode in ("ids", "ips"):
                opts = ["-k", "none", "--no-random", "--init-errors-fatal"]
                if mode == "ips":
                    opts.append("--simulate-ips")
                yield f"tls-event-{direction}-{order}-{mode}", opts, "tcp.segment_from_pool"

    # In these mixed captures two TLS connection prefixes end inside
    # SSLv2 records. A separate HTTP request follows a leading TCP gap.
    # Returning all three descriptors is observable in later flows.
    from replay_corpus import window_config
    (root / "test.yaml").write_text(window_config("default", retain_non_tcp=True))
    (root / "test.rules").write_text("")
    for case in ("http-sticky-location", "http-sticky-server"):
        shutil.copyfile(tests / case / f"{case}.pcap", root / "test.pcap")
        for mode, flags in (("passive", []), ("inline", ["--simulate-ips"])):
            opts = ["-k", "none", "--no-random", "--init-errors-fatal", *flags]
            yield f"{case}-pool-{mode}", opts, "tcp.segment_from_pool", "tcp.segment_from_cache"

    # Pending frame IDs and payloads survive a lost segment or a
    # sliding TCP window. Include the actions and exception targets
    # when the worker cannot grow another buffer.
    for case, capture in (
            ("imap-gaps", "imap-gaps/input.pcap"),
            ("smb2-07-frames", "smb2-07/20171220_smb_psexec_add_user.pcap"),
            ("smb2-frames-gap-payload-logging",
             "smb2-frames-gap-payload-logging/smb2-peter-minus-p191.pcap"),
            ("smb2-frames-gap-payload-logging-02",
             "smb2-frames-gap-payload-logging-02/smb2-peter-minus-p191-p192.pcap")):
        shutil.copyfile(tests / capture, root / "test.pcap")
        shutil.copyfile(tests / case / "test.rules", root / "test.rules")
        settings = ["--set", "app-layer.protocols.imap.enabled=yes"] if case == "imap-gaps" else [
            "--set", "stream.midstream=true", "--set", "stream.reassembly.depth=0"]
        # Check worker handoff at the other allocation boundaries,
        # including a final unread reply in the shared payload window.
        extra = ("6kb", "8kb", "12kb", "24kb", "32kb", "96kb", "128kb", "1mb")
        for cap in ("default", "4kb", "16kb", "64kb", *extra):
            handoff = ("flow.wrk.flows_injected",) if cap in extra else ()
            base = window_config(cap, retain_non_tcp=True)
            for log, alert in (("alerts", "alert"), ("payload", "{alert: {payload: yes}}"),
                               ("frames", "alert, frame")):
                config = base.replace("flow, stats, http", f"{alert}, flow, stats, http")
                (root / "test.yaml").write_text(config)
                for mode, flags in (("passive", []), ("inline", ["--simulate-ips"])):
                    opts = ["-k", "none", "--no-random", "--init-errors-fatal", *settings, *flags]
                    yield (f"{case}-{cap}-{log}-{mode}", opts, "tcp.segment_from_pool",
                           "tcp.segment_from_cache", "tcp.reassembly_memuse", *handoff)

    # End reassembly only after a protocol has been identified without
    # a parser, and only on directions with no raw inspection remaining.
    # At 4 KiB a second stream buffer can trigger an exception.
    stream_rule = 'alert tcp any any -> any any (flow:only_stream; content:"sample-token"; sid:1;)'
    for proto, capture in (("enip", "enip-alert/enip_test1.pcap"),
                           ("pgsql", "pgsql/pgsql-query-keyword-01/input.pcap")):
        shutil.copyfile(tests / capture, root / "test.pcap")
        (root / "test.yaml").write_text("""%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      types: [flow, stats]
app-layer:
  protocols:
    enip:
      detection-ports: {dp: 44818}
""")
        for group, rule in (("empty", ""), ("raw", stream_rule)):
            (root / "test.rules").write_text(rule)
            for parser in ("no", "detection-only", "yes"):
                for mode, flags in (("passive", []), ("inline", ["--simulate-ips"])):
                    for cap in ("4kb", "8kb"):
                        for pickup in ("true", "false"):
                            opts = ["-k", "none", "--no-random", "--init-errors-fatal", *flags, "--set",
                                    f"app-layer.protocols.{proto}.enabled={parser}", "--set", f"stream.midstream={pickup}",
                                    "--set", "stream.reassembly.segment-prealloc=0", "--set", f"stream.reassembly.memcap={cap}"]
                            name = f"parser-{proto}-{group}-{parser}-{mode}-{cap}-pickup-{pickup}"
                            yield (name, opts, "tcp.segment_from_pool", "tcp.segment_from_cache",
                                   "tcp.reassembly_memuse", "flow.wrk.flows_injected")

    # The raw signature keeps both directions active. Directional
    # WebSocket rules also exercise the last HTTP flush at the upgrade.
    from replay_corpus import SETTINGS
    trace = SETTINGS.replace("threaded: yes", "threaded: no").replace("[flow, stats]", "[alert, flow, stats]")
    trace += """
app-layer:
  protocols:
    template:
      enabled: yes
      detection-ports: {dp: 7000}
    dnp3:
      detection-ports: {dp: 20000}
"""
    (root / "test.yaml").write_text(trace)
    for app, capture in (("krb5", "krb5-krb5_msg_type/input.pcap"),
                         ("imap", "imap-max-responses/input.pcap"),
                         ("smtp", "smtp-quit/input.pcap"),
                         ("template", "app-layer-template/input.pcap"),
                         ("tls", "smtp-tls-protodetect/input.pcap"),
                         ("telnet", "telnet/telnet-01/telnet.pcap"),
                         ("dnp3", "dnp3/dnp3-eve/input.pcap"),
                         ("websocket", "websocket-control-frag/input.pcap"),
                         ("websocket", "websocket-compressed/example_websocket.pcap"),
                         ("websocket", "websocket-ping/input.pcap"),
                         ("websocket", "websocket/basic_websockets.pcap")):
        shutil.copyfile(tests / capture, root / "test.pcap")
        groups = [("empty", ""), ("stream", stream_rule)]
        if app == "websocket":
            groups = [("stream", stream_rule),
                      ("request", 'alert tcp any any -> any any (flow:only_stream,to_server; content:"GET"; sid:1;)'),
                      ("response", 'alert tcp any any -> any any (flow:only_stream,to_client; content:"HTTP"; sid:1;)')]
        for group, rule in groups:
            (root / "test.rules").write_text(rule)
            for mode, flags in (("passive", []), ("inline", ["--simulate-ips"])):
                for cap in ("default", "4kb", "8kb"):
                    opts = ["-k", "none", "--no-random", "--set", f"app-layer.protocols.{app}.enabled=detection-only", *flags]
                    if cap != "default":
                        opts += ["--set", "stream.reassembly.segment-prealloc=0",
                                 "--set", f"stream.reassembly.memcap={cap}"]
                    name = f"detect-only-{Path(capture).parent.name}-{group}-{mode}-{cap}"
                    yield (name, opts, "tcp.segment_from_pool", "tcp.segment_from_cache",
                           "tcp.reassembly_memuse", "tcp.urgent_oob_data", "flow.wrk.flows_injected")

    # A score from a later signature, even one that fails its final
    # comparison, is visible on the first transaction alert of the packet.
    from check_frames import capture_path
    import check_transaction_buffers as buffers
    (root / "test.yaml").write_text(buffers.CONFIG)
    for proto, case, field in buffers.CASES + buffers.VALUE_CASES:
        shutil.copyfile(capture_path((tests / case).resolve()), root / "test.pcap")
        (root / "test.rules").write_text(buffers.ruleset(proto, buffers.mixed(field)))
        for mode, flags in (("passive", []), ("inline", ["--simulate-ips"])):
            name = f"values-{Path(case).name}-{field}-{mode}"
            yield name, ["-k", "none", *buffers.options(), *flags]

    # Rank stream, PDU and transaction matches together. Inspection
    # visits pipelined requests newest first, even with a low alert cap.
    from check_frames import CONFIG as MIXED_CONFIG
    for proto, case, field, part, byte in buffers.FRAME_CASES:
        if proto not in ("sip", "mqtt", "ldap", "smtp"):
            continue
        config = MIXED_CONFIG.replace("        - dcerpc\n", f"        - {proto}\n        - stats\n")
        (root / "test.yaml").write_text(config.replace("enabled: no", "enabled: yes"))
        shutil.copyfile(capture_path((tests / case).resolve()), root / "test.pcap")
        for label, rules, _, settings in buffers.mixtures(proto, field, part, byte):
            (root / "test.rules").write_text(rules)
            opts = ["-k", "none", "--init-errors-fatal", "--no-random"]
            for state in ("new", "closed", "established"):
                opts += ["--set", f"flow-timeouts.tcp.{state}=50000"]
            for mode, flags in (("passive", []), ("inline", ["--simulate-ips"])):
                yield f"frames-{case}-{label}-{mode}", [*opts, *settings, *flags]

    import check_file_buffers as file_buffers
    (root / "test.yaml").write_text(file_buffers.CONFIG)
    for label, capture, args in file_buffers.cases(root):
        shutil.copyfile(capture, root / "test.pcap")
        yield label, ["-k", "none", *args]

    import check_paired_http
    for label, capture, args in check_paired_http.cases(root):
        shutil.copyfile(capture, root / "test.pcap")
        counters = ("flow.wrk.flows_evicted_needs_work", "flow.wrk.flows_evicted_pkt_inject",
                    "tcp.pseudo", "detect.alerts_suppressed", "detect.alert_queue_overflow")
        extra = counters if label.startswith("paired-series-") else ()
        yield label, ["-k", "none", *args], *extra

    import check_http_eof_logs
    yield from check_http_eof_logs.combined_buffers(root, tests)
    yield from check_http_eof_logs.protocol_limits(root, tests)
    yield from check_http_eof_logs.header_eof(root, tests)
    yield from check_http_eof_logs.header_progress(root)
    yield from check_http_eof_logs.capture_history(root)

    # A frame and an application anomaly can share a packet without
    # carrying explicit direction fields. Preserve their wire order.
    from check_frames import CONFIG as frame_config
    shutil.copyfile(capture_path((tests / "output-eve-ftp-data").resolve()), root / "test.pcap")
    (root / "test.yaml").write_text(frame_config)
    (root / "test.rules").write_text("")
    held = ["-k", "none", "--no-random", "--init-errors-fatal"]
    for state in ("new", "closed", "established"):
        held.extend(["--set", f"flow-timeouts.tcp.{state}=50000"])
    yield "ftp-frame-anomaly-order", held
    yield "ftp-frame-anomaly-order-inline", [*held, "--simulate-ips"]

    yield from check_http_eof_logs.cases(root)
    yield from check_http_eof_logs.cases(root, actions=True)
    yield from check_http_eof_logs.cases(root, actions=True, capture=False)
    yield from check_http_eof_logs.cases(root, actions=True, capture=False, header=False)

    import check_response_detection
    yield from check_response_detection.cases(root)

    import check_midstream_delivery
    yield from check_midstream_delivery.cases(root, tests)
    yield from check_midstream_delivery.one_sided_cases(root, tests)
    yield from check_midstream_delivery.reset_cases(root)
    yield from check_midstream_delivery.reset_ack_cases(root, tests)
    yield from check_midstream_delivery.trace_cases(root)

    import check_pass_stream
    yield from check_pass_stream.cases(root, tests)

    import check_smb_transactions
    yield from check_smb_transactions.capacity_cases(root, tests)
    yield from check_smb_transactions.raw_depth_cases(root)
    yield from check_smb_transactions.file_depth_cases(root, tests)

    import check_nfs_delivery
    yield from check_nfs_delivery.eviction_cases(root, tests)

    import check_http_shutdown
    yield from check_http_shutdown.cases(root, tests)
    yield from check_http_shutdown.mixed_gaps(root, tests)
    yield from check_http_shutdown.sparse_http(root, tests)
    yield from check_http_shutdown.sparse_shutdown(root, tests)

    # A large jump in packet time schedules one additional manager
    # slice. A full sweep would expire 200 flows instead of 44.
    worker_capture(root / "test.pcap", batches=2, burst=True)
    (root / "test.rules").write_text("alert udp any any -> any 9000 (dsize:1; sid:1;)\n")
    (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert,flow,stats]
""")
    yield "autofp-clock-jump", [
        "--runmode", "autofp", "-k", "none", "--no-random",
        "--set", "threading.set-cpu-affinity=yes",
        "--set", "threading.cpu-affinity.worker-cpu-set.threads=4",
        "--set", "max-pending-packets=64", "--set", "flow-timeouts.udp.established=10",
    ]

    import check_absent_buffers
    yield from check_absent_buffers.fixtures(root, tests)
    import check_generic_buffers
    yield from check_generic_buffers.fixtures(root, tests)
    import check_rpc_buffers
    yield from check_rpc_buffers.fixtures(root, tests)


def canonical(value):
    # summarize returns counters keyed by digests and by pairs of
    # digests. Keep multiplicity, including identical flow labels.
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return sorted((canonical(k), canonical(v)) for k, v in value.items())
    if isinstance(value, (tuple, list)):
        return [canonical(v) for v in value]
    return value


# Retain the synthetic clock's timezone and precision. Capture times,
# flow lifetimes, transaction times and packet numbers stay exact.
def normalize(path, event):
    # Forced recycling happens synchronously in the lookup path.
    # Its packet clock is observable even though flow logs from
    # asynchronous shutdown normally have variable timestamps.
    forced = event["event_type"] == "flow" and event.get("flow", {}).get("reason") == "forced"
    stamp = event.get("timestamp")
    project(event, path.parent)
    # Each replay has its own log directory. A capture reference must
    # name a real file in that directory. Preserve its exact basename.
    if "capture_file" in event:
        capture = Path(event["capture_file"])
        if capture.parent != path.parent or not capture.is_file():
            raise ValueError(f"invalid capture reference {capture} in {path}")
        event["capture_file"] = capture.name
    if forced and stamp is not None:
        event["timestamp"] = stamp


def stable_counters(eve, extra=()):
    stats = final(eve)
    if stats is None:
        return None
    return {k: v for k, v in stats.items()
            if k.startswith(("app_layer.", "ips.")) or k in ("decoder.pkts", "decoder.bytes", "detect.alert")
            or k in extra}


def record_difference(left, right, extra=()):
    """Identify changes while both replay directories are still available."""
    changes, _, _ = compare_records(left, right, transform=normalize)
    a, b = stable_counters(left, extra), stable_counters(right, extra)
    if a is None or b is None:
        if a is not b:
            changes["stats_present"] = [a is not None, b is not None]
    else:
        keys = a.keys() | b.keys()
        changed = sorted(k for k in keys if k not in a or k not in b or fingerprint(a[k]) != fingerprint(b[k]))
        if changed:
            changes["counters"] = changed
    return changes


def outcome(eve, *, previous=False, extra=()):
    info = summarize(eve, normalize)
    kinds, links, order = info
    stable = stable_counters(eve, extra)
    # A previous binary may have missed the only alert. Retain that
    # mismatch if the run completed with stats. Never record it as
    # a new baseline or accept an empty output file.
    if not kinds and not (previous and stable is not None):
        raise ValueError(f"no non-stats events in {eve}")
    result = {"counts": {k: sum(v.values()) for k, v in kinds.items()},
              "events": fingerprint(canonical(kinds)).hex(),
              "links": fingerprint(canonical(links)).hex(),
              "order": fingerprint(canonical(order)).hex()}
    if stable is not None:
        result["counters"] = fingerprint(stable).hex()
    if "pcap_log.written" in extra:
        result["captures"] = {p.name: sha256(p.read_bytes()).hexdigest()
                              for p in sorted(eve.parent.glob("trace.pcap*"))}
    return result


def inputs(root, options, extra=()):
    # Counter selections form part of the fixture, alongside the
    # command line. Omitting a requested check changes the input hash.
    files = [sha256((root / name).read_bytes()).hexdigest() for name in INPUTS]
    return fingerprint([options, files, *extra]).hex()


def rejected_fixture(root, line):
    if line.startswith(b"Error: detect: error parsing signature at test.rules:"):
        return True
    quoted = re.fullmatch(
        rb'Error: detect: error parsing signature "(.+)" from file test.rules at line ([1-9][0-9]*)'
        rb' \[detect:engine/rules.rs:[0-9]+\]', line)
    if not quoted:
        return False
    rules = (root / "test.rules").read_bytes().splitlines()
    index = int(quoted[2]) - 1
    return index < len(rules) and rules[index].strip() == quoted[1]


def replay(binary, root, options, label, *, previous=False, extra=()):
    output = root / label
    output.mkdir()
    default_mode = [] if "--runmode" in options else ["--runmode", "single"]
    rules = [] if "--disable-detection" in options or "--firewall-rules-exclusive" in options else ["-S", "test.rules"]
    argv = [binary.resolve(), *default_mode, "-c", "test.yaml", "-r", "test.pcap",
            *rules, "-l", output, *options]
    proc = subprocess.run(argv, cwd=root, capture_output=True, timeout=30,
                          env={**os.environ, "TZ": "UTC", "LC_ALL": "C"})
    if proc.returncode:
        # A newly supported rule may prevent the old engine from
        # starting. Record only explicit rejection of a fixture rule.
        # The candidate and all reference runs must always succeed.
        if previous and proc.returncode == 1 and rules and "--init-errors-fatal" in options and any(
                rejected_fixture(root, line) for line in proc.stderr.splitlines()):
            return {"rejected_rule": True}
        if previous and proc.returncode == 1 and label.startswith("raw-"):
            # An older file reader may reject this capture before any
            # packets are logged. Keep this distinct from a crash.
            for link in (12, 778):
                if f"Error: unsupported PCAP link type {link}".encode() in proc.stderr.splitlines() or \
                        f"Error: unsupported link type {link}".encode() in proc.stderr.splitlines():
                    return {"rejected_link": link}
        raise RuntimeError(f"{binary} {label} exited {proc.returncode}: {proc.stderr[-500:]!r}")
    return outcome(output / "eve.json", previous=previous, extra=extra)


def compare(expected, current, previous=None):
    if expected.keys() != current.keys() or previous is not None and expected.keys() != previous.keys():
        raise ValueError("different case inventories")
    report = {}
    for name, baseline in expected.items():
        for run in (current, previous):
            if run is not None and run[name]["inputs"] != baseline["inputs"]:
                raise ValueError(f"{name} inputs differ from the recorded reference")
        old = previous is not None and baseline != previous[name]
        new = baseline != current[name]
        if previous is None:
            status = "different" if new else "matched"
        elif old and new:
            status = "still different" if previous[name] == current[name] else "changed difference"
        elif old:
            status = "fixed"
        else:
            status = "regressed" if new else "matched"
        fields = sorted(k for k in baseline.keys() | current[name].keys()
                        if baseline.get(k) != current[name].get(k))
        report[name] = (status, fields)
    return report


def check(args):
    recording = args.record or args.extend
    if recording:
        version = subprocess.check_output([args.binary, "-V"], text=True).strip()
        sv = subprocess.check_output(["git", "-C", args.sv, "rev-parse", "HEAD"], text=True).strip()
    if not args.record:
        saved = json.loads(BASELINE.read_text())
        if args.extend and (version != saved["reference"] or sv != saved["sv"]):
            raise ValueError("reference version or SV revision changed")
        baseline = saved["cases"]
    current, previous, differences = {}, {}, {}
    with tempfile.TemporaryDirectory(prefix="suricata-regressions-") as work:
        root = Path(work).resolve()
        for name, options, *extra in fixtures(root, args.sv):
            stamp = inputs(root, options, extra)
            if name in current:
                raise ValueError(f"duplicate case {name}")
            if not args.record and (not args.extend or name in baseline):
                if baseline.get(name, {}).get("inputs") != stamp:
                    raise ValueError(f"{name} inputs differ from the recorded reference")
                if args.extend:
                    current[name] = baseline[name]
                    continue
            result = replay(args.binary, root, options, name, extra=extra)
            current[name] = {"inputs": stamp, **result}
            if recording:
                for i in (1, 2):
                    if replay(args.binary, root, options, f"{name}-{i}", extra=extra) != result:
                        changes = record_difference(root / name / "eve.json", root / f"{name}-{i}" / "eve.json", extra)
                        raise ValueError(f"{name} reference varies on run {i + 1}: {changes}")
            if args.previous:
                label = name + "-previous"
                previous[name] = {"inputs": stamp, **replay(args.previous, root, options, label, previous=True, extra=extra)}
                if previous[name].get("rejected_rule"):
                    differences[name] = {"previous_rejected_rule": True}
                elif previous[name].get("rejected_link"):
                    differences[name] = {"previous_rejected_link": previous[name]["rejected_link"]}
                elif baseline[name] != current[name] and previous[name] != current[name]:
                    differences[name] = record_difference(root / label / "eve.json", root / name / "eve.json", extra)
    if recording:
        existing = len(baseline) if args.extend else 0
        if args.extend:
            removed = baseline.keys() - current.keys()
            if removed:
                raise ValueError(f"removed cases: {sorted(removed)}")
            if existing == len(current):
                raise ValueError("no new cases")
        with recording.open("x") as out:
            json.dump({"reference": version, "sv": sv, "cases": current}, out, indent=2, sort_keys=True)
            out.write("\n")
        print(f"Recorded {len(current) - existing} repeatable cases from {version}, preserved {existing}")
        return True
    report = compare(baseline, current, previous if args.previous else None)
    for name, (status, fields) in report.items():
        print(name, status, *fields)
        if name in differences:
            print("  Changes from previous run", json.dumps(differences[name], sort_keys=True))
    return all(not fields for _, fields in report.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--sv", type=Path, default=Path("../../verify/master"))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--previous", type=Path, help="classify changes from this earlier binary")
    mode.add_argument("--record", type=Path, help="write a new reference file after three identical runs")
    mode.add_argument("--extend", type=Path, help="copy existing cases unchanged and record only additions")
    args = parser.parse_args()
    return 0 if check(args) else 1


if __name__ == "__main__":
    raise SystemExit(main())
