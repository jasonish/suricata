"""Replay unmodified SV captures with frame logging and frame rules enabled."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from functools import lru_cache
from itertools import product
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import yaml


TESTS = Path(__file__).resolve().parents[3] / "verify/master/tests"

CONFIG = """%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - frame
        - dcerpc
        - anomaly
stats:
  enabled: no
stream:
  reassembly:
    randomize-chunk-size: no
"""

NFS = """alert nfs any any -> any any (flow:to_server; frame:nfs.rpc.pdu; content:"|00 01 86 a3|"; sid:103;)
alert nfs any any -> any any (flow:to_client; frame:nfs.rpc.hdr; content:"|00|"; sid:104;)
alert nfs any any -> any any (flow:to_server; frame:nfs.nfs4.ops; content:"|00|"; sid:105;)
"""

DNS = """alert udp any any -> any any (frame:llmnr.pdu; content:"|00|"; sid:1;)
alert tcp any any -> any any (frame:llmnr.pdu; content:"|00|"; sid:2;)
alert udp any any -> any any (frame:dns.pdu; content:"|00|"; sid:3;)
alert tcp any any -> any any (frame:dns.pdu; content:"|00|"; sid:4;)
alert udp any any -> any any (frame:mdns.pdu; content:"|00|"; sid:5;)
"""

GROUPS = {
    "dns": (DNS, ("dns/dns-frames",)),
    "llmnr": (DNS, ("llmnr/llmnr-udp", "llmnr/llmnr-tcp", "llmnr/llmnr-tcp-reassembly")),
    "dcerpc": ("""
alert dcerpc any any -> any any (frame:dcerpc.hdr; content:"|05 00|"; sid:201;)
alert dcerpc any any -> any any (frame:dcerpc.pdu; content:"|05 00|"; sid:202;)
alert dcerpc any any -> any any (frame:dcerpc.data; content:"|00|"; sid:203;)
""", ("dcerpc/dcerpc-frames",)),
    "nfs": (NFS, (
        "nfs3-read-attr-follows-0", "nfs3-01", "nfs4-01", "nfs4-read-toolarge",
        "nfs3-write-toolarge-claim",
    )),
}


STREAMS = {
    "dns": "dns/dns-frames",
    "llmnr": "llmnr/llmnr-tcp",
    "sip": "sip-tcp-body-frames",
    "ssh": "ssh-frames",
    "mqtt": "mqtt-frames",
    "ldap": "ldap-bind",
    "imap": "imap",
    "http2": "http2-frames",
    "doh2": "dns-over-http2",
}


def stream_frames(binary, root, case, protocol, side):
    out = root / protocol / side
    events = replay(binary, root, case, out, ["--init-errors-fatal", "--set", "stream.midstream=true"])
    return [event for event in events if event.get("app_proto") == protocol and
            event.get("frame", {}).get("type") == "stream"]


@lru_cache(maxsize=None)
def capture_times(capture):
    """One-based packet clocks in little-endian microsecond PCAP fixtures."""
    times = {}
    with capture.open("rb") as stream:
        assert stream.read(24)[:4] == bytes.fromhex("d4c3b2a1")
        while header := stream.read(16):
            seconds, usec, length, _ = struct.unpack("<IIII", header)
            times[len(times) + 1] = datetime.fromtimestamp(seconds, timezone.utc).replace(microsecond=usec)
            stream.seek(length, 1)
    return times


@lru_cache(maxsize=None)
def capture_path(case):
    folder = TESTS / case
    test = yaml.safe_load((folder / "test.yaml").read_text())
    capture = folder / (test.get("pcap") or "input.pcap")
    if not capture.exists():
        capture, = folder.glob("*.pcap")
    return capture


def records(binary, root, case, out, extra=(), *, mode="single"):
    out.mkdir(parents=True)
    capture = capture_path(case)
    process = subprocess.run([
        binary, "-c", root / "check.yaml", "-l", out, "-S", root / "test.rules",
        "-r", capture, "-k", "none", "--runmode", mode, *extra,
    ], env={**os.environ, "TZ": "UTC"}, capture_output=True, text=True, timeout=60)
    if process.returncode:
        sys.exit(f"{case} {binary} failed\n{process.stdout}\n{process.stderr}")
    with (out / "eve.json").open() as lines:
        yield from map(json.loads, lines)


def replay(binary, root, case, out, extra=()):
    ids = {}
    for event in records(binary, root, case, out, extra):
        if event["event_type"] not in {"alert", "frame", "anomaly", "packet", "dcerpc"}:
            continue
        if "flow_id" in event:
            event["flow_id"] = ids.setdefault(event["flow_id"], len(ids))
        yield event


def frame_order(records, *, numeric_ids=False):
    # Shutdown visits independent hash buckets in arbitrary order. Preserve
    # all record fields, wire order and the order within each timeout flow.
    wire = []
    shutdown = defaultdict(list)
    for event in records:
        if event.get("pkt_src") == "stream (flow timeout)":
            shutdown[event["flow_id"]].append(event)
        else:
            wire.append(event)
    if numeric_ids:
        return wire, shutdown
    # A flow can first appear at EOF with the frame logger disabled.
    # Its first-seen ID depends on the shutdown order itself. Group before
    # removing those IDs so merging two flows still fails the comparison.
    seen = {event.get("flow_id") for event in wire}
    unseen = []
    for key in list(shutdown):
        if key not in seen:
            unseen.append([{k: v for k, v in e.items() if k != "flow_id"}
                           for e in shutdown.pop(key)])
    return wire, shutdown, sorted(unseen, key=lambda group: json.dumps(group, sort_keys=True))


def smb_frames(reference, rust, root):
    # Keep short sessions alive through the capture so a concurrent timer
    # sweep cannot change which packet supplies the final timestamp.
    options = ["--init-errors-fatal", "--set", "stream.midstream=true",
               "--set", "stream.reassembly.depth=0", "--set", "flow-timeouts.tcp.new=500",
               "--set", "flow-timeouts.tcp.closed=500"]
    for case in ("smb-eicar-file-frames", "smb-named-pipe-ascii-frames", "smb2-07-frames",
                 "smb2-frames-gap-payload-logging", "smb2-frames-gap-payload-logging-02"):
        (root / "test.rules").write_bytes((TESTS / case / "test.rules").read_bytes())
        for logging in (False, True):
            # Enabling all types also changes the IDs used in alerts.
            config = CONFIG if logging else CONFIG.replace("        - frame\n", "")
            (root / "check.yaml").write_text(config)
            out = root / case / ("frames" if logging else "alerts")
            a = list(replay(reference, root, case, out / "reference", options))
            b = list(replay(rust, root, case, out / "rust", options))
            kinds = {e["event_type"] for e in a if e.get("app_proto") == "smb"}
            if "alert" not in kinds or ("frame" in kinds) != logging:
                sys.exit(f"{case} unexpected reference outputs with frame logging {logging}")
            if frame_order(a) != frame_order(b):
                sys.exit(f"{case} differing SMB records with frame logging {logging} ({len(a)} vs {len(b)})")
            print(f"{case} matched {len(a)} records with frame logging {logging}")

    # Include partial file transfers, gaps, compound requests, saturated
    # frame lists and two independent directional timeout packets.
    cases = []
    for name in Path(__file__).with_name("smb-cases.txt").read_text().split():
        case = name.lstrip("/")
        doc = yaml.safe_load((TESTS / case / "test.yaml").read_text())
        if doc.get("pcap") is not False and (doc.get("requires") or {}).get("pcap") is not False:
            cases.append(case)
    stream = 'alert tcp any any -> any any (frame:smb.stream; content:"|00|"; sid:1;)\n'
    pdu = 'alert smb any any -> any any (frame:smb2.pdu; content:"|fe|SMB"; sid:2;)\n'
    variants = list(frame_variants(pdu, stream)) + [
        ("log", "", True, []),
        ("nbss", 'alert smb any any -> any any (frame:nbss.pdu; content:"|00|"; sid:3;)\n', True, []),
        ("data", 'alert smb any any -> any any (frame:smb2.data; content:"|00|"; sid:4;)\n', True, []),
        ("start", stream.replace("sid:", "startswith; sid:"), True, []),
        ("size", stream.replace('content:"|00|";', 'bsize:>2;'), True, []),
        ("negated", stream.replace('content:"|00|";', 'content:!"|01|";'), True, []),
    ]
    paired_frames(reference, rust, root, "smb", cases, variants, per_flow=True, transactions=False)


def paired_frames(reference, rust, root, protocol, cases, variants, extra=(), *,
                  per_flow=False, transactions=True, packet_data=False):
    """Keep numeric IDs and compare the complete output, including timeout packets."""
    # Long-lived test connections must reach EOF without a background
    # timer sweep changing the owner, timestamps or order of their records.
    options = ["--init-errors-fatal", "--no-random", "--set", "flow-timeouts.tcp.new=50000",
               "--set", "flow-timeouts.tcp.closed=50000", "--set", "flow-timeouts.tcp.established=50000",
               *extra]
    # Telnet has a frame logger but no transaction logger.
    logger = "" if protocol == "telnet" else "        - " + protocol + "\n"
    config = CONFIG.replace("        - dcerpc\n", logger) if transactions else CONFIG
    if packet_data:
        config = config.replace("        - alert\n", """        - alert:
            packet: yes
            payload: yes
            payload-printable: yes
            payload-length: yes
""")
    def compare(pair):
        case, inline = pair
        args = [*options, *settings] + (["--simulate-ips"] if inline else [])
        out = root / protocol / label / case / ("inline" if inline else "passive")
        a, b = (list(records(binary, root, case, out / side, args))
                for binary, side in ((reference, "reference"), (rust, "rust")))
        if a != b and not (per_flow and frame_order(a, numeric_ids=True) ==
                           frame_order(b, numeric_ids=True)):
            first = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
            sys.exit(f"{out} record {first + 1} differs ({len(a)} vs {len(b)} records)")
        return (len(a), sum(e["event_type"] == "alert" and "frame" in e for e in a),
                sum(e["event_type"] == "frame" for e in a))

    pairs = total = alerts = frames = 0
    # Finish the whole variant before replacing its shared, read-only input files.
    with ThreadPoolExecutor(max_workers=4) as pool:
        for label, rules, logging, settings in variants:
            (root / "test.rules").write_text(rules)
            (root / "check.yaml").write_text(config if logging else config.replace("        - frame\n", ""))
            for count, hits, logged in pool.map(compare, product(cases, (False, True))):
                pairs += 1
                total += count
                alerts += hits
                frames += logged
    if not alerts or not frames:
        sys.exit(f"Missing {protocol} frame or alert coverage")
    print(f"{protocol} matched {pairs} replays, {total} records, {alerts} frame alerts, {frames} frames")


def packet_frames(reference, rust, root, protocol, cases, kinds):
    # The alert packet is the trigger. Stream payloads can start before
    # that packet and end at an earlier ACK, even in simulated IPS mode.
    # Enabling the stream logger changes how far pruning can advance.
    variants = []
    for kind in kinds:
        rule = f"alert tcp any any -> any any (frame:{protocol}.{kind}; bsize:>1; sid:1;)\n"
        variants.append((kind, rule, True, []))
        variants.append((kind + "-alerts", rule, False, []))
    paired_frames(reference, rust, root, protocol + "-packet", cases, variants,
                  per_flow=True, transactions=False, packet_data=True)


def frame_variants(pdu, stream):
    for label, rules in (("pdu", pdu), ("stream", stream), ("both", pdu + stream)):
        yield label, rules, True, []
        yield label + "-alerts", rules, False, []
    for order, rules in (("pdu-first", pdu + stream), ("stream-first", stream + pdu)):
        yield order + "-limit", rules, True, ["--set", "packet-alert-max=1"]


def ldap_frames(reference, rust, root):
    names = Path(__file__).with_name("ldap-cases.txt").read_text().split()
    cases = []
    for name in names:
        if not (TESTS / name / "test.yaml").is_file():
            nested, = TESTS.glob("*/" + name + "/test.yaml")
            name = str(nested.parent.relative_to(TESTS))
        cases.append(name)
    pdu = 'alert tcp any any -> any any (frame:ldap.pdu; content:"|00|"; sid:1;)\n'
    stream = 'alert tcp any any -> any any (frame:ldap.stream; content:"|00|"; sid:2;)\n'
    variants = list(frame_variants(pdu, stream))
    # Skip the first request, the first response or only larger messages.
    # One capture also restarts frame numbering at a TLS transition.
    for size in (16, 32, 64):
        setting = f"app-layer.protocols.ldap.max-message-size={size}"
        variants.append((f"message-{size}", pdu + stream, True, ["--set", setting]))
    paired_frames(reference, rust, root, "ldap", cases, variants)


def rfb_frames(reference, rust, root):
    cases = Path(__file__).with_name("rfb-cases.txt").read_text().split() + ["rfb-partial-tx"]
    pdu = 'alert rfb any any -> any any (frame:rfb.pdu; content:"|00|"; sid:1;)\n'
    stream = 'alert tcp any any -> any any (frame:rfb.stream; content:"|00|"; sid:2;)\n'
    variants = list(frame_variants(pdu, stream))
    # Cover a partial server name and sessions with a tail beyond the
    # configured stream depth.
    for order, rules in (("pdu-first", pdu + stream), ("stream-first", stream + pdu)):
        for label, setting in (("name", "app-layer.protocols.rfb.max-string-length=32"),
                               ("depth", "stream.reassembly.depth=32 KiB"),
                               ("unlimited", "stream.reassembly.depth=0")):
            variants.append((order + "-" + label, rules, True, ["--set", setting]))
    paired_frames(reference, rust, root, "rfb", cases, variants)


def imap_frames(reference, rust, root):
    cases = [s.lstrip("/") for s in Path(__file__).with_name("imap-cases.txt").read_text().split()]
    pdu = 'alert imap any any -> any any (frame:imap.pdu; content:"|20|"; sid:1;)\n'
    stream = 'alert tcp any any -> any any (frame:imap.stream; content:"|20|"; sid:2;)\n'
    variants = list(frame_variants(pdu, stream))
    positions = ('alert tcp any any -> any any (frame:imap.pdu; content:"|20|"; offset:1; depth:6; sid:3;)\n'
                 'alert tcp any any -> any any (frame:imap.pdu; content:"|0d 0a|"; endswith; sid:4;)\n'
                 'alert tcp any any -> any any (frame:imap.stream; content:"|2a|"; startswith; sid:5;)\n')
    sides = ('alert imap any any -> any any (flow:to_server; frame:imap.pdu; content:"|20|"; sid:3;)\n'
             'alert imap any any -> any any (flow:to_client; frame:imap.pdu; content:"|20|"; sid:4;)\n'
             'alert imap any any -> any any (frame:imap.stream; content:"|20|"; sid:5;)\n')
    for label, rules in (("positions", positions), ("sides", sides)):
        variants.extend([(label, rules, True, []), (label + "-alerts", rules, False, [])])
    for n in (1, 2):
        settings = ["--set", f"app-layer.protocols.imap.max-tx={n}",
                    "--set", f"app-layer.protocols.imap.max-responses={n}"]
        variants.append((f"max-{n}", pdu + stream, True, settings))
    paired_frames(reference, rust, root, "imap", cases, variants)


def ssh_frames(reference, rust, root):
    cases = [s.lstrip("/") for s in Path(__file__).with_name("ssh-cases.txt").read_text().split()]
    pdu = 'alert ssh any any -> any any (frame:ssh.record.pdu; content:"|00|"; sid:1;)\n'
    stream = 'alert tcp any any -> any any (frame:ssh.stream; content:"|00|"; sid:2;)\n'
    variants = list(frame_variants(pdu, stream))
    for kind in ("hdr", "data"):
        part = f'alert ssh any any -> any any (frame:ssh.record.{kind}; content:"|00|"; sid:1;)\n'
        variants.extend([(kind, part, True, []), (kind + "-stream", part + stream, True, [])])
    together = "".join(
        f'alert ssh any any -> any any (frame:ssh.{kind}; content:"|00|"; sid:{sid};)\n'
        for sid, kind in enumerate(("record.hdr", "record.data", "record.pdu", "stream"), 1))
    positions = ('alert tcp any any -> any any (frame:ssh.record.hdr; content:"|00|"; startswith; sid:3;)\n'
                 'alert tcp any any -> any any (frame:ssh.record.pdu; content:"|00|"; offset:1; depth:2; sid:4;)\n'
                 'alert tcp any any -> any any (frame:ssh.stream; content:"SSH-"; startswith; sid:5;)\n')
    for name, rules in (("all", together), ("positions", positions)):
        variants.extend([(name, rules, True, []), (name + "-alerts", rules, False, [])])
    # HASSH waits for a fragmented key exchange before the next
    # parser delivery. Bypass stops at the NEWKEYS transition.
    for option in ("hassh=yes", "encryption-handling=bypass"):
        variants.append((option, pdu + stream, True, ["--set", "app-layer.protocols.ssh." + option]))
    paired_frames(reference, rust, root, "ssh", cases, variants)


def tls_frames(reference, rust, root):
    # These captures include fragmented handshakes, coalesced records,
    # old and new protocol versions and three STARTTLS handoffs.
    cases = """
        detect-app-layer-state-01-tls-states detect-bidir-ja3 imap-starttls ldap-starttls
        smtp-startssl ssl_version_negated sslv2-tls-upgrade-01 tls-alpn-log-detect-02
        tls-dual-match-sni-cert tls-duplicate-hello tls-extra-alert tls/tls-altname-zero
        tls/tls-cert-chain-len tls/tls-cert-issuer tls/tls-cert-noissuer tls/tls-cert-validity
        tls/tls-certs-alert tls/tls-client-cert-01 tls/tls-client-hello-frag-01
        tls/tls-eve-custom-fields tls/tls-fin-close-data-01 tls/tls-issuer-zero
        tls/tls-issuerdn tls/tls-ja3s-no-server-data tls/tls-json-output-ids
        tls/tls-json-output-ips tls/tls-pre-1970 tls/tls-random tls/tls-sni-absent-terminality
        tls/tls-sni-fragmented-hello tls/tls-sni-renegotiation-terminality
        tls/tls-ssl-state-client-keyx-revisit tls/tls-ssl-state-sni-progress tls/tls-store-01
        tls/tls-store-02 tls/tls-subject tls/tls-subject-zero tls/tls-version-fragmented-hello
        tls/tls13-draft14 tls/tls13-draft18 tls/tls13-draft22 tls/tls13-draft23
        tls/tls13-draft28 tls/tls13-draft28-frames
    """.split()
    stream = 'alert tcp any any -> any any (frame:tls.stream; content:"|03|"; sid:2;)\n'
    variants = []
    for kind in ("hdr", "pdu", "data"):
        record = f'alert tls any any -> any any (frame:tls.{kind}; content:"|03|"; sid:1;)\n'
        for label, rules, log, settings in frame_variants(record, stream):
            if rules == stream and kind != "hdr":
                continue
            variants.append((kind + "-" + label, rules, log, settings))
    selectors = [("pdu", "03"), ("stream", "03"), ("data", "03"), ("hdr", "03"),
                 ("alert", "01"), ("ssl2.hdr", "01"), ("ssl2.pdu", "01")]
    together = "".join(
        f'alert tls any any -> any any (frame:tls.{kind}; content:"|{value}|"; sid:{sid};)\n'
        for sid, (kind, value) in enumerate(selectors, 1))
    positions = ('alert tls any any -> any any (frame:tls.pdu; content:"|16|"; startswith; sid:1;)\n'
                 'alert tls any any -> any any (frame:tls.data; content:"|03|"; offset:1; depth:4; sid:2;)\n')
    for name, rules in (("all", together), ("positions", positions)):
        variants.extend([(name, rules, True, []), (name + "-alerts", rules, False, [])])
    paired_frames(reference, rust, root, "tls", cases, variants)


def mqtt_frames(reference, rust, root):
    cases = [s.lstrip("/") for s in Path(__file__).with_name("mqtt-cases.txt").read_text().split()]
    pdu = 'alert mqtt any any -> any any (frame:mqtt.pdu; content:"|00|"; sid:1;)\n'
    stream = 'alert tcp any any -> any any (frame:mqtt.stream; content:"|00|"; sid:2;)\n'
    parts = ('alert mqtt any any -> any any (frame:mqtt.header; content:"|00|"; sid:3;)\n'
             'alert mqtt any any -> any any (frame:mqtt.data; content:"|00|"; sid:4;)\n')
    # Inspection can revisit the parsed prefix of a partial PUBLISH.
    # Its stream length can include bytes beyond the parser cursor.
    positions = ('alert tcp any any -> any any (frame:mqtt.stream; content:"|00|"; offset:40; sid:5;)\n'
                 'alert tcp any any -> any any (frame:mqtt.stream; content:"|10|"; startswith; sid:6;)\n')
    variants = list(frame_variants(pdu, stream))
    variants.extend([("parts", pdu + stream + parts, True, []),
                     ("parts-alerts", pdu + stream + parts, False, []),
                     ("positions", stream + positions, True, [])])
    for size in ("16", "32", "64 KiB"):
        setting = f"app-layer.protocols.mqtt.max-msg-length={size}"
        variants.append(("limit-" + size.split()[0], pdu + stream, True, ["--set", setting]))
    paired_frames(reference, rust, root, "mqtt", cases, variants)


def smtp_frames(reference, rust, root):
    # Use the same command rule and frame output across the SMTP corpus,
    # independently of which outputs each SV test requests.
    (root / "check.yaml").write_text(CONFIG)
    (root / "test.rules").write_text(
        'alert smtp any any -> any any (frame:smtp.command_line; content:"MAIL"; nocase; sid:1;)\n')
    cases = Path(__file__).with_name("smtp-cases.txt").read_text().split()
    matched = total = 0
    for name in cases:
        case = name.lstrip("/")
        if "smtp" not in case:
            continue
        for inline in (False, True):
            options = ["--init-errors-fatal"]
            if inline:
                options.append("--simulate-ips")
            out = root / case / ("inline" if inline else "passive")
            a, b = ([e for e in replay(binary, root, case, out / side, options)
                     if e.get("app_proto") == "smtp" and "frame" in e]
                    for binary, side in ((reference, "reference"), (rust, "rust")))
            if not a or len(a) != len(b):
                sys.exit(f"{case} unexpected SMTP frame counts {len(a)} vs {len(b)}")
            total += len(a)
            if a == b:
                matched += 1
                continue
            for i, (left, right) in enumerate(zip(a, b), 1):
                if left == right:
                    continue
                sys.exit(f"{case} SMTP record {i} differs with inline={inline}")
    if not matched:
        sys.exit("No matching SMTP frame cases")
    print(f"SMTP matched {matched} replays exactly, {total} records checked")

    # Include every capture in the group, including MIME-only and
    # file-depth tests. Check numeric flow IDs and both packet directions.
    kinds = ("stream", "data", "command_line", "response_line")

    def frame_rule(kind, sid=1, test="bsize:>1;"):
        return f"alert tcp any any -> any any (frame:smtp.{kind}; {test} sid:{sid};)\n"

    raw = 'alert smtp any any -> any any (flow:only_stream; content:"nonmatching-sample"; sid:2;)\n'
    file_data = 'alert smtp any any -> any any (file.data; content:"nonmatching-sample"; sid:3;)\n'
    variants = []
    for kind in kinds:
        variants.extend([
            (kind, frame_rule(kind), True, []),
            (kind + "-raw", frame_rule(kind) + raw, True, []),
            (kind + "-raw-alerts", frame_rule(kind) + raw, False, []),
            (kind + "-alerts", frame_rule(kind), False, []),
            (kind + "-content", frame_rule(kind, test='content:"|0d|";'), True, []),
        ])
    for label, kind, condition in (
        ("start", "data", 'content:"|32|"; startswith;'),
        ("large", "data", "bsize:>5000;"),
        ("small", "data", "bsize:<2500;"),
        ("negative", "command_line", 'content:!"|01|";'),
    ):
        variants.append((label, frame_rule(kind, test=condition), True, []))
    for label, order in (("first", ("stream", "data", "response_line", "command_line")),
                         ("last", ("data", "command_line", "response_line", "stream"))):
        rules = "".join(frame_rule(k, sid) for sid, k in enumerate(order, 1))
        variants.append((label, rules, True, []))
        variants.append((label + "-alerts", rules, False, []))
        variants.append((label + "-limit", rules, True, ["--set", "packet-alert-max=1"]))
    paired_frames(reference, rust, root, "smtp", [name.lstrip("/") for name in cases], variants,
                  per_flow=True, transactions=False)

    packet_frames(reference, rust, root, "smtp", [name.lstrip("/") for name in cases], kinds)

    # File inspection and the raw matcher can retain different prefixes
    # of an open DATA frame. Compare both the payload and its visible size.
    focused = ["smtp", "smtp-max-tx", "smtp-long-command", "smtp-long-DATA-line",
               "smtp-rfc2231", "file-data-prefilter", "smtp-data-rejected",
               "mime/smtp-mime-ct-boundary-over-64k", "smtp-frames-offset-01"]
    depths = []
    tracker = "app-layer.protocols.smtp.inspected-tracker"
    for kind in ("stream", "data"):
        rules = frame_rule(kind) + raw
        depths.append((kind + "-file", rules + file_data, True, []))
        depths.append((kind + "-file-alerts", rules + file_data, False, []))
        for minimum in (0, 1024, 4096, 65536):
            settings = ["--set", f"{tracker}.content-inspect-min-size={minimum}",
                        "--set", f"{tracker}.content-inspect-window=4096"]
            depths.append((f"{kind}-{minimum}", rules, True, settings))
            depths.append((f"{kind}-{minimum}-alerts", rules, False, settings))
    paired_frames(reference, rust, root, "smtp-depth", focused, depths,
                  per_flow=True, transactions=False)

    for case in ("smtp-long-DATA-line-02-frames", "smtp-long-DATA-line-03-frames-ips"):
        original = (TESTS / case / "test.rules").read_text()
        variants = [("log", original, True, []), ("alerts", original, False, [])]
        paired_frames(reference, rust, root, "smtp-mixed", [case], variants, transactions=False)


def implicit_frames(reference, rust, root):
    # Parsers without named frames still expose the TCP stream. Compare
    # stream inspection separately from the optional transaction loggers.
    for proto in ("rdp", "modbus", "pop3", "template", "dnp3", "pgsql", "ftp", "ftp-data"):
        family = "ftp" if proto == "ftp-data" else proto
        names = ["app-layer-template"] if family == "template" else (
            Path(__file__).with_name(f"{family}-cases.txt").read_text().split())
        cases = []
        for name in names:
            case = name.lstrip("/")
            doc = yaml.safe_load((TESTS / case / "test.yaml").read_text())
            if doc.get("pcap") is not False and (doc.get("requires") or {}).get("pcap") is not False:
                cases.append(case)
        options = []
        if proto in ("modbus", "dnp3", "pgsql", "template"):
            options += ["--set", f"app-layer.protocols.{proto}.enabled=yes"]
        if proto == "dnp3":
            options += ["--set", "app-layer.protocols.dnp3.detection-ports.dp=20000"]

        byte = "0d" if proto in ("ftp", "pop3") else "00"
        prefix = f"alert tcp any any -> any any (frame:{proto}.stream; "
        rule = prefix + f'content:"|{byte}|"; sid:1;)\n'
        variants = [
            ("log", "", True, []), ("content", rule, True, []), ("alerts", rule, False, []),
            ("start", rule.replace("sid:", "startswith; sid:"), True, []),
            ("size", prefix + "bsize:>2; sid:1;)\n", True, []),
            ("negated", prefix + 'content:!"|01|"; sid:1;)\n', True, []),
        ]
        if proto != "dnp3":  # DNP3 stream selectors require a TCP header.
            app = rule.replace("alert tcp ", f"alert {proto} ")
            variants += [
                ("app", app, True, []),
                ("bare", app.replace(f"frame:{proto}.", "frame:"), True, []),
            ]
        paired_frames(reference, rust, root, proto, cases, variants, options,
                      per_flow=True, transactions=False)


def nfs_cases():
    return [s.lstrip("/") for s in Path(__file__).with_name("nfs-cases.txt").read_text().split()]


def nfs_frames(reference, rust, root):
    cases = nfs_cases()
    pdu = 'alert nfs any any -> any any (frame:nfs.rpc.pdu; content:"|00|"; sid:1;)\n'
    stream = 'alert tcp any any -> any any (frame:nfs.stream; content:"|00|"; sid:2;)\n'
    common, extra = [], []
    for variant in frame_variants(pdu, stream):
        (common if variant[0] in ("pdu", "stream", "both") else extra).append(variant)
    paired_frames(reference, rust, root, "nfs", cases, common, per_flow=True)

    # Cover UDP and reassembled fragments, coalesced and partial records,
    # different XDR versions and file handoff with the frame logger disabled
    # or an alert limit, and inspect every nested frame type separately.
    focused = [
        "nfs2-log", "nfs3-01", "issue-9190-nfs-partial-reply-error", "issue-9188-nfs-zero-count-write",
        "nfs3-create-segmented", "nfs3-lookup-segmented", "nfs3-readdirplus-segmented",
        "nfs3-udp-malformed", "nfs3-udp-read-toolarge", "nfs3-udp-write-toolarge",
        "nfs4-partial-read-close", "nfs4-partial-write-createblk", "nfs3-read-toolarge",
        "nfs4-gss-privacy-partial", "nfs3-ooo-backward-write-split", "nfs3-ooo-backward-read-split",
    ]
    children = []
    for sid, kind in enumerate(("rpc.hdr", "rpc.creds", "rpc.data", "nfs.pdu", "nfs4.hdr",
                                "nfs4.ops", "nfs.status", "nfs4.status", "nfs4.pdu"), 1):
        rule = f'alert nfs any any -> any any (frame:nfs.{kind}; content:"|00|"; sid:{sid};)\n'
        children.append(rule)
        extra.append((kind, rule, True, []))
    extra.append(("children", "".join(children), True, []))
    paired_frames(reference, rust, root, "nfs", focused, extra, per_flow=True)


def krb_frames(reference, rust, root):
    cases = [s.lstrip("/") for s in Path(__file__).with_name("krb-cases.txt").read_text().split()]
    # This selector is accepted with both headers even though the
    # parser registers no named children in --list-app-layer-frames.
    stream = 'alert tcp any any -> any any (frame:krb5.stream; content:"|00|"; sid:1;)\n'
    variants = [("log", "", True, []), ("stream", stream, True, []),
                ("app", stream.replace("alert tcp", "alert krb5"), True, []),
                ("alerts", stream, False, [])]
    paired_frames(reference, rust, root, "krb5", cases, variants)


def dcerpc_frames(reference, rust, root):
    cases, focused = [], []
    for value in Path(__file__).with_name("dcerpc-cases.txt").read_text().split():
        case = value.lstrip("/")
        if not (TESTS / case / "test.yaml").is_file():
            case = "dcerpc/" + case
        if yaml.safe_load((TESTS / case / "test.yaml").read_text()).get("pcap") is False:
            continue
        cases.append(case)
        # Run the largest traces and mixed SMB workloads once in each
        # mode. Exercise individual frame types on the smaller RPC inputs.
        if case.startswith(("dcerpc/", "dcerpc-request", "dcerpc-issue", "dcerpc-tcp", "icmp-error-dcerpc")):
            if case not in ("dcerpc/dcerpc-frag-cnt-overflow", "dcerpc/zerologon"):
                focused.append(case)
    pdu = 'alert dcerpc any any -> any any (frame:dcerpc.pdu; content:"|00|"; sid:1;)\n'
    stream = 'alert tcp any any -> any any (frame:dcerpc.stream; content:"|00|"; sid:2;)\n'
    parts = ('alert dcerpc any any -> any any (frame:dcerpc.hdr; content:"|05 00|"; sid:3;)\n'
             'alert dcerpc any any -> any any (frame:dcerpc.data; content:"|00|"; sid:4;)\n')
    combined = parts + pdu.replace("|00|", "|05 00|") + stream
    paired_frames(reference, rust, root, "dcerpc", cases, [("both", pdu + stream, True, [])], per_flow=True)
    variants = [v for v in frame_variants(pdu, stream) if v[0] != "both"]
    for label, rules in (("parts", parts), ("all", combined),
                         ("start", combined.replace('"; sid', '"; startswith; sid')),
                         ("end", combined.replace('"; sid', '"; endswith; sid'))):
        variants.append((label, rules, True, []))
        variants.append((label + "-alerts", rules, False, []))
    paired_frames(reference, rust, root, "dcerpc", focused, variants, per_flow=True)
    # The direct TCP and UDP parsers share the registration limits.
    # Compare which call is retired, its delivery packet and the
    # amount of stub data exposed to detection and EVE.
    bounded = ["dcerpc/dcerpc-frames", "dcerpc/dcerpc-dce-stub-data-05",
               "dcerpc/dcerpc-udp-scapy", "dcerpc/dcerpc-ctxids"]
    stub = 'alert dcerpc any any -> any any (dce_stub_data; content:"|00 02|"; sid:5;)\n'
    variants = [(f"{key}-{n}", parts + stub, True, ["--set", f"app-layer.protocols.dcerpc.{key}={n}"])
                for key, values in (("max-tx", (0, 1, 3, 128)), ("max-stub-size", (1, 7, 128, "2 KiB")))
                for n in values]
    paired_frames(reference, rust, root, "dcerpc", bounded, variants, per_flow=True)


def telnet_frames(reference, rust, root):
    cases = [s.lstrip("/") for s in Path(__file__).with_name("telnet-cases.txt").read_text().split()]
    pdu = 'alert telnet any any -> any any (frame:telnet.pdu; content:"|20|"; sid:1;)\n'
    stream = 'alert tcp any any -> any any (frame:telnet.stream; content:"|20|"; sid:2;)\n'
    control = 'alert telnet any any -> any any (frame:telnet.ctl; content:"|ff|"; sid:3;)\n'
    data = 'alert telnet any any -> any any (frame:telnet.data; content:"|20|"; sid:4;)\n'
    combined = control + data + (pdu + stream).replace("|20|", "|ff|")
    variants = list(frame_variants(pdu, stream))
    for label, rules in (("ctl", control), ("data", data), ("all", combined),
                         ("space", combined.replace("|ff|", "|20|")),
                         ("start", combined.replace('"; sid', '"; startswith; sid')),
                         ("end", combined.replace('"; sid', '"; endswith; sid'))):
        variants.append((label, rules, True, []))
        variants.append((label + "-alerts", rules, False, []))
    paired_frames(reference, rust, root, "telnet", cases, variants)


def enip_frames(reference, rust, root):
    cases = Path(__file__).with_name("enip-cases.txt").read_text().split()
    pdu = 'alert enip any any -> any any (frame:enip.pdu; content:"|00|"; sid:1;)\n'
    stream = 'alert tcp any any -> any any (frame:enip.stream; content:"|00|"; sid:2;)\n'
    fields = {name: f'alert enip any any -> any any (frame:enip.{name}; content:"|00|"; sid:{i};)\n'
              for i, name in enumerate(("hdr", "data", "enip.item", "cip"), 3)}
    parts = "".join(fields.values())
    combined = parts + pdu + stream
    sizes = ('alert enip any any -> any any (frame:enip.hdr; bsize:24; sid:3;)\n'
             'alert enip any any -> any any (frame:enip.data; bsize:>0; sid:4;)\n')
    variants = list(frame_variants(pdu, stream))
    for label, rules in (("parts", parts), ("all", combined), ("size", sizes),
                         ("hdr", fields["hdr"]), ("item", fields["enip.item"]), ("cip", fields["cip"]),
                         ("start", combined.replace('"; sid', '"; startswith; sid')),
                         ("end", combined.replace('"; sid', '"; endswith; sid'))):
        variants.append((label, rules, True, []))
        variants.append((label + "-alerts", rules, False, []))
    paired_frames(reference, rust, root, "enip", cases, variants)


def websocket_frames(reference, rust, root):
    cases = [s.lstrip("/") for s in Path(__file__).with_name("websocket-cases.txt").read_text().split()]
    pdu = 'alert websocket any any -> any any (frame:websocket.pdu; content:"|81|"; sid:1;)\n'
    stream = 'alert tcp any any -> any any (frame:websocket.stream; content:"|81|"; sid:2;)\n'
    parts = ('alert websocket any any -> any any (frame:websocket.header; content:"|81|"; sid:3;)\n'
             'alert websocket any any -> any any (frame:websocket.data; content:"|20|"; sid:4;)\n')
    combined = parts + pdu + stream
    variants = list(frame_variants(pdu, stream))
    # Small limits exercise skip accounting both inside a parser
    # slice and across subsequent deliveries, including partial EOF.
    for label, rules in (("parts", parts), ("all", combined),
                         ("zero", combined.replace("|81|", "|00|").replace("|20|", "|00|")),
                         ("start", combined.replace('"; sid', '"; startswith; sid')),
                         ("end", combined.replace('"; sid', '"; endswith; sid'))):
        variants.append((label, rules, True, []))
        variants.append((label + "-alerts", rules, False, []))
        for size in (4, 8, 12, 16, 24, 32):
            setting = f"app-layer.protocols.websocket.max-payload-size={size}"
            variants.append((f"{label}-limit-{size}", rules, True, ["--set", setting]))
    paired_frames(reference, rust, root, "websocket", cases, variants)


def dns_frames(reference, rust, root):
    for proto, groups in (("dns", ("dns", "dnserr", "dnstx", "dnsv2")), ("llmnr", ("localdns",))):
        cases = [s.lstrip("/") for group in groups
                 for s in Path(__file__).with_name(group + "-cases.txt").read_text().split()
                 if proto != "llmnr" or s.startswith("/llmnr/")]
        pdu = f'alert {proto} any any -> any any (frame:{proto}.pdu; content:"|00|"; sid:1;)\n'
        stream = f'alert tcp any any -> any any (frame:{proto}.stream; content:"|00|"; sid:2;)\n'
        paired_frames(reference, rust, root, proto, cases, frame_variants(pdu, stream))
        # A response can be the first packet of a new flow, including
        # unicast answers to a multicast request. Check both alert and
        # transaction direction in passive and inline modes.
        pickup = (["dns-reversed-tcp-1", "dns-reversed-udp-1"] if proto == "dns" else [
            "llmnr/llmnr-udp", "llmnr/llmnr-authority-additional",
            "llmnr/llmnr-sticky-buffers", "llmnr/llmnr-hostname-match"])
        paired_frames(reference, rust, root, proto, pickup,
                      [("pickup", pdu + stream, True, ["--set", "stream.midstream=true"])])


def sip_frames(reference, rust, root):
    cases = [s.lstrip("/") for s in Path(__file__).with_name("sip-cases.txt").read_text().split()]
    pdu = 'alert sip any any -> any any (frame:sip.pdu; content:"|20|"; sid:1;)\n'
    stream = 'alert tcp any any -> any any (frame:sip.stream; content:"|20|"; sid:2;)\n'
    variants = list(frame_variants(pdu, stream))
    fields = ""
    for i, part in enumerate(("line", "headers", "body")):
        pair = (f'alert sip any any -> any any (flow:to_server; frame:sip.request.{part}; '
                f'content:"|20|"; sid:{3 + 2*i};)\n'
                f'alert sip any any -> any any (flow:to_client; frame:sip.response.{part}; '
                f'content:"|20|"; sid:{4 + 2*i};)\n')
        variants.append((part, pair, True, []))
        fields += pair
    variants.append(("all", fields + pdu + stream, True, []))
    variants.append(("fields", fields, False, []))
    for label, pattern, position in (("offset", "|20|", "offset:2; depth:29"),
                                     ("start", "SIP", "startswith"), ("end", "|0d 0a|", "endswith")):
        rules = (pdu + stream).replace('"|20|";', f'"{pattern}"; {position};')
        variants.append((label, rules, True, []))
    paired_frames(reference, rust, root, "sip", cases, variants)


def http_frame_rules():
    records = ('alert http any any -> any any (flow:to_server; frame:http1.request; content:"|20|"; sid:1;)\n'
               'alert http any any -> any any (flow:to_client; frame:http1.response; content:"|20|"; sid:2;)\n')
    stream = 'alert http any any -> any any (frame:http1.stream; content:"|20|"; sid:3;)\n'
    return records, stream


def http_depth_frames(reference, rust, root):
    # The depth event may inspect an inline frame one last time.
    # EOF can still log the offset of a pruned request or response.
    cases = ("alert-testmyids-frames", "alert-distance-within-1",
             "http-gap-simple-frames", "http-gap-simple-frames-ips")
    records, stream = http_frame_rules()
    variants = []
    for size in (32, 64, 128, 256, 512, 768, 1024, 1536, 2048):
        opts = ["--set", f"stream.reassembly.depth={size}"]
        for kind, rules in (("message", records), ("stream", stream), ("both", records + stream)):
            variants.append((f"depth-{size}-{kind}", rules, True, opts))
            variants.append((f"depth-{size}-{kind}-alerts", rules, False, opts))
    paired_frames(reference, rust, root, "http", cases, variants)


def http_frames(reference, rust, root):
    # Hold short connections through the last packet. A late reset
    # can flush the message frame while leaving the stream incomplete.
    # CONNECT also starts a second pair of stream frames in the tunnel.
    transitions = ("streamsize-rst-invalid-ack", "detect-flow-pkts", "elephant-flow-toclient-only",
                   "http2-errorcode")
    streams = ('alert tcp any any -> any any (frame:http1.stream; bsize:>1; sid:1;)\n'
               'alert tcp any any -> any any (frame:http2.stream; bsize:>1; sid:2;)\n')
    paired_frames(reference, rust, root, "http", transitions,
                  [("close-log", "", True, []), ("close-stream", streams, True, [])],
                  ["--set", "stream.midstream=true"], per_flow=True, transactions=False)
    cases = ["imap-protocol-detection-collisions"]
    for name in ("frame", "gap", "exchange", "event"):
        path = Path(__file__).with_name(f"http-{name}-cases.txt")
        cases.extend(s.lstrip("/") for s in path.read_text().split())
    records, stream = http_frame_rules()
    variants = list(frame_variants(records, stream))
    both = records + stream
    for label, pattern, position in (("offset", "|20|", "offset:3; depth:32"),
                                     ("start", "H", "startswith"), ("end", "|0a|", "endswith")):
        rules = both.replace('"|20|";', f'"{pattern}"; {position};')
        variants.append((label, rules, True, []))
    # The proxy capture includes many independent shutdown flows.
    cases = list(dict.fromkeys(cases))
    paired_frames(reference, rust, root, "http", cases, variants, per_flow=True)
    packet_frames(reference, rust, root, "http1", cases, ("request", "response", "stream"))


def http2_frames(reference, rust, root):
    cases = Path(__file__).with_name("h2-cases.txt").read_text().split()
    # Keep both connections of http2-diff-host-auth through EOF. The
    # capture outlasts the default closed timeout between the sessions.
    options = ["--init-errors-fatal", "--set", "stream.midstream=true",
               "--set", "flow-timeouts.tcp.closed=500"]
    prefix = "alert tcp any any -> any any (frame:"
    streams = "".join(f'{prefix}{proto}.stream; content:"|00|"; sid:{sid};)\n'
                      for sid, proto in enumerate(("http2", "doh2"), 1))
    sections = "".join(
        f'alert {proto} any any -> any any (frame:{proto}.{part}; content:"|00|"; sid:{1 + 3 * i + j};)\n'
        for i, proto in enumerate(("http2", "doh2")) for j, part in enumerate(("hdr", "data", "pdu")))
    matched = total = alerts = 0

    def compare(case, group, rules, logging=True, limit=None):
        nonlocal matched, total, alerts
        (root / "test.rules").write_text(rules)
        config = CONFIG if logging else CONFIG.replace("        - frame\n", "")
        if limit is not None:
            config += f"packet-alert-max: {limit}\n"
        (root / "check.yaml").write_text(config)
        for mode in ("passive", "inline"):
            extra = options + (["--simulate-ips"] if mode == "inline" else [])
            out = root / case / group / mode
            a, b = (list(replay(binary, root, case, out / side, extra))
                    for binary, side in ((reference, "reference"), (rust, "rust")))
            if frame_order(a) != frame_order(b):
                sys.exit(f"{case} differing {mode} HTTP/2 {group} records ({len(a)} vs {len(b)})")
            matched += 1
            total += len(a)
            alerts += sum("alert" in e and "frame" in e for e in a)

    combined = sections + streams.replace("sid:1;", "sid:7;").replace("sid:2;", "sid:8;")
    for name in cases:
        case = name.lstrip("/")
        compare(case, "streams", streams)
        compare(case, "alerts", streams, logging=False)
        compare(case, "sections", sections)
        compare(case, "section-alerts", sections, logging=False)
        compare(case, "combined", combined)

    # Exercise both rankings on a packet with more candidates than slots.
    compare("http2-keywords", "section-first", combined, limit=3)
    compare("http2-keywords", "stream-first",
            streams + f'{prefix}http2.hdr; content:"|00|"; sid:22;)\n', limit=3)

    fields = ('content:"|00|";', 'content:"|00|"; startswith;', 'content:"|00|"; endswith;',
              'content:"|00|"; depth:10;', 'content:"|00|"; offset:40000;', 'bsize:>100;',
              'content:!"never-here";', 'content:"PRI"; startswith;', 'content:"|20|";')
    for case in ("http2-keywords", "http2-frames", "http2-continuation", "dns-over-http2"):
        proto = "doh2" if case == "dns-over-http2" else "http2"
        compare(case, "windows", "".join(f"{prefix}{proto}.stream; {field} sid:{sid};)\n"
                                         for sid, field in enumerate(fields, 1)))

    # Only consumed bytes contribute to bsize. Incomplete DATA can already
    # appear in the alert's stream length on the same packet.
    sizes = (132, 16525, 32918, 49311, 65562, 65712)
    compare("dns-over-http2-limit", "size", "".join(
        f"{prefix}http2.stream; bsize:{size}; sid:{sid};)\n" for sid, size in enumerate(sizes, 1)))
    compare("http2-long-frame", "partial", "".join(
        f'alert http2 any any -> any any (flow:to_client; frame:http2.{part}; content:"|00|"; sid:{sid};)\n'
        for sid, part in enumerate(("hdr", "data", "pdu"), 1)))
    if not alerts:
        sys.exit("No reference HTTP/2 frame alerts")
    print(f"HTTP/2 and DoH2 matched {matched} replays, {total} records and {alerts} frame alerts")


def registration_cases(frames):
    """A message frame requires a parser. Detection alone can provide a stream."""
    selectors = sorted({(name, value) for wire, value in frames
                        for name in ("ip", wire, value.split(".", 1)[0])})
    for name, value in selectors:
        app, kind = value.split(".", 1)
        if app in ("http2", "doh2"):
            continue
        config = "app-layer.protocols." + ("http" if app == "http1" else app)
        for mode in ("no", "detection-only"):
            yield name, value, config + ".enabled=" + mode, kind != "stream" or mode == "no"
            if app not in ("dns", "dcerpc", "ldap", "llmnr", "sip", "nfs"):
                continue
            for wire, other in (("udp", "tcp"), ("tcp", "udp")):
                if kind == "stream":
                    # A TCP or IP header selects the generic stream even
                    # when only the UDP side of a protocol is registered.
                    rejected = name == app and wire == "tcp" and mode == "no"
                else:
                    rejected = name != other and (name == wire or (other, value) not in frames)
                yield name, value, f"{config}.{wire}.enabled={mode}", rejected
    for app in ("mdns", "ntp", "dhcp", "ike", "tftp", "snmp", "quic", "bittorrent-dht"):
        for name in ("ip", "tcp", "udp", app):
            yield name, app + ".stream", "", name in ("udp", app)


def header_frames(reference, rust, root, frames, captures):
    """The first frame buffer binds a parser without losing IP version."""
    families = ("ip", "ip4", "ip6", "ipv4", "ipv6")
    packets = ("tcp", "udp", "tcp-stream", "tcp-pkt", "icmp", "sctp")
    labels = {}
    invalid = []
    for value in sorted({value for _, value in frames}):
        app = value.split(".", 1)[0]
        for name in (*families, app, *packets):
            wire = "tcp" if name == "tcp-stream" else name
            if name in packets and (wire, value) not in frames:
                invalid.append((name, value))
            else:
                labels[len(labels) + 1] = name, value

    def source(name, value, sid, test):
        return f"alert {name} any any -> any any (frame:{value}; {test} sid:{sid};)\n"

    def load(args):
        index, rules, expected, setting = args
        options = ["--set", setting] if setting else []
        out = root / f"decl-{index}"
        out.mkdir()
        (out / "test.rules").write_text(rules)
        for binary in (reference, rust):
            result = subprocess.run([binary, "-T", "--init-errors-fatal", "-c", root / "check.yaml",
                                     "-l", out, "-S", out / "test.rules", *options],
                                    capture_output=True, text=True, timeout=30)
            if result.returncode != expected:
                raise AssertionError((binary, rules[:120], options, result.returncode, result.stderr[-250:]))

    content = 'content:"|00|";'
    group = "".join(source(name, value, i, content) for i, (name, value) in labels.items())
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [(0, group, 0, "")] + [(i, source(name, value, 1, content), 1, "")
                                      for i, (name, value) in enumerate(invalid, 1)]
        list(pool.map(load, jobs))
        modes = [(i, source(name, value, 1, content), int(rejected), setting)
                 for i, (name, value, setting, rejected) in enumerate(registration_cases(frames), len(jobs))]
        list(pool.map(load, modes))
    print(f"Matched {len(modes)} parser and transport settings including {sum(m[2] for m in modes)} rejections")
    print(f"Matched {len(labels)} frame header declarations and {len(invalid)} rejections")

    pairs = alerts = 0
    for app, cases in captures.items():
        # Include both transport paths on these mixed protocols. Keep one
        # representative per other parser, including both address families.
        inputs = cases if app in ("sip", "llmnr") else cases[:1]
        if app == "smb":
            inputs += ["smb2-07-frames"]
        for case, test, mode, shared in product(inputs, (content, "bsize:>1;"),
                                                 ("single", "full"), ("on", "off")):
            args = ["--init-errors-fatal", "--no-random", "--set", "stream.midstream=true",
                    "--set", "packet-alert-max=255", "--set", f"detect.sgh-mpm-context={mode}",
                    "--set", f"detect.mpm.frame.shared={shared}"]
            if case == "smb2-07-frames":
                # Match the clock control in smb_frames. Keep the FIN and
                # timeout paths separate from rule header selection.
                args.extend(["--set", "flow-timeouts.tcp.new=500", "--set", "flow-timeouts.tcp.closed=500"])
            rules = "".join(source(name, value, i, test) for i, (name, value) in labels.items()
                            if value.startswith(app + "."))
            (root / "test.rules").write_text(rules)
            paths = [root / f"header-{pairs}-{side}" for side in (0, 1)]
            a, b = [list(replay(binary, root, case, out, args))
                    for binary, out in zip((reference, rust), paths)]
            if frame_order(a) != frame_order(b):
                def counts(events):
                    return Counter(labels[e["alert"]["signature_id"]] for e in events if e["event_type"] == "alert")
                left, right = counts(a), counts(b)
                raise AssertionError((case, test, mode, shared, len(a), len(b), left - right, right - left))
            pairs += 1
            alerts += sum(e["event_type"] == "alert" for e in a)
    print(f"Matched {pairs} frame header pairs with {alerts} alerts under both sharing modes")


def related_frames(reference, rust, root, frames):
    """Test frame lookup across compatible application headers and upgrades."""
    headers = {
        "dns": ("dns", "doh2"),
        "http1": ("http", "http1"),
        "http2": ("doh2", "http", "http2"),
        "doh2": ("dns", "doh2", "http2"),
        "smb": ("dcerpc", "smb"),
        "dcerpc": ("dcerpc",),
    }
    selectors = {
        app: sorted({(name, value) for _, value in frames if value.startswith(app + ".")
                     for name in names}) for app, names in headers.items()
    }
    selectors["http"] = [(name, "http.stream") for name in ("http", "doh2", "tcp")]
    http = ("dns/dns-frames", "http2-frames", "dns-over-http2", "alert-testmyids-frames")
    smb = ("dcerpc/dcerpc-frames", "smb-eicar-file-frames")
    terms = ("bsize:>1;", 'content:"|00|";', 'content:!"|ed df be ef 71 56|";',
             "bsize:<15;", "bsize:>15;", 'pcre:"/./s";')

    def compare(case):
        app, name, test, log, inline = case
        args = ["--no-random", "--init-errors-fatal", "--set", "packet-alert-max=255",
                "--set", "stream.midstream=true"]
        if inline:
            args.append("--simulate-ips")
        with tempfile.TemporaryDirectory(dir=root) as d:
            folder = Path(d)
            config = CONFIG if log else CONFIG.replace("        - frame\n", "")
            (folder / "check.yaml").write_text(config)
            (folder / "test.rules").write_text("".join(
                f"alert {header} any any -> any any (frame:{value}; {test} sid:{i};)\n"
                for i, (header, value) in enumerate(selectors[app], 1)))
            a, b = (list(replay(binary, folder, name, folder / side, args))
                    for binary, side in ((reference, "reference"), (rust, "rust")))
            if frame_order(a) != frame_order(b):
                raise AssertionError((case, len(a), len(b)))
            return len(a), sum(e["event_type"] == "alert" for e in a)

    cases = [(app, *case) for app in selectors for case in product(
        smb if app in ("smb", "dcerpc") else http, terms, (False, True), (False, True))]
    with ThreadPoolExecutor(max_workers=4) as pool:
        events, alerts = zip(*pool.map(compare, cases))
    assert sum(alerts)
    print(f"Matched {len(cases)} related protocol frame pairs, {sum(events)} records and {sum(alerts)} alerts")


def size_frames(reference, rust, root):
    """Exercise each registered frame as a sticky buffer, with and without content."""
    (root / "check.yaml").write_text(CONFIG)

    def catalog(binary):
        result = subprocess.run([binary, "-l", root, "--list-app-layer-frames"],
                                capture_output=True, text=True, check=True, timeout=30)
        return [tuple(line.split(": ", 1)) for line in result.stdout.splitlines()
                if line.startswith(("tcp: ", "udp: "))]

    frames = catalog(reference)
    if not frames or sorted(frames) != sorted(catalog(rust)):
        sys.exit("App-layer frame inventories differ or are empty")
    accepted, rejected = [], []
    variants = defaultdict(list)
    for wire, full in frames:
        protocol, name = full.split(".", 1)
        for head, selector in ((wire, full), (protocol, full), (protocol, name)):
            for terms in ("bsize:>1;", 'content:"|00|"; bsize:>1;', 'bsize:>1; content:"|00|";'):
                sid = len(accepted) + len(rejected) + 1
                rule = f"alert {head} any any -> any any (frame:{selector}; {terms} sid:{sid};)\n"
                # The prefix in nfs.pdu and nfs.status is parsed as a
                # protocol name. NFS requires the full nfs.nfs.* spelling.
                if selector in ("nfs.pdu", "nfs.status"):
                    rejected.append(rule)
                else:
                    accepted.append(rule)
                if head == wire and terms == "bsize:>1;":
                    variants[protocol].append((full + "-" + wire, rule, True, []))

    # A single invalid declaration fails a fatal load. Verify each
    # rejection separately so no other error masks an accepted alias.
    for rules, expected in [("".join(accepted), 0), *((rule, 1) for rule in rejected)]:
        (root / "test.rules").write_text(rules)
        for binary in (reference, rust):
            result = subprocess.run([binary, "-T", "--init-errors-fatal", "-c", root / "check.yaml",
                                     "-l", root, "-S", root / "test.rules"],
                                    capture_output=True, text=True, timeout=60)
            if result.returncode != expected:
                sys.exit(f"{binary} frame check expected {expected}, got {result.returncode}: "
                         f"{rules[:128]}\n{result.stderr[-600:]}")
    print(f"Frame bsize matched {len(accepted)} valid and {len(rejected)} invalid declarations")

    captures = {
        "ssh": ["ssh-frames"],
        "rfb": ["rfb-frames"],
        "smb": ["smb-eicar-file-frames", "smb2-07-frames", "smb2-ooo-write-queue-cnt-split", "smb3-01"],
        "tls": ["tls/tls13-draft28-frames", "tls/tls-client-hello-frag-01"],
        "smtp": ["smtp-frames-offset-01", "smtp"],
        "dcerpc": ["dcerpc/dcerpc-frames"],
        "dns": ["dns/dns-frames"],
        "llmnr": ["llmnr/llmnr-tcp", "llmnr/llmnr-udp"],
        "mdns": ["mdns"],
        "sip": ["sip-body-frames", "sip-tcp-body-frames"],
        "websocket": ["websocket", "websocket-control-frag"],
        "telnet": ["telnet/telnet-01"],
        "imap": ["imap"],
        "nfs": ["nfs3-01"],
        "mqtt": ["mqtt-frames"],
        "http1": ["alert-testmyids-frames"],
        "http2": ["http2-frames"],
        "doh2": ["dns-over-http2"],
        "ldap": ["ldap-bind"],
    }
    header_frames(reference, rust, root, frames, captures)
    related_frames(reference, rust, root, frames)
    if set(captures) != set(variants):
        sys.exit(f"Frame bsize coverage changed for {set(captures) ^ set(variants)}")
    for protocol, cases in captures.items():
        settings = ["--set", "stream.midstream=true"] if protocol == "http2" else []
        paired_frames(reference, rust, root, f"{protocol}-bsize", cases, variants[protocol],
                      extra=settings, per_flow=True, transactions=False)
        # Check the alert byte fields both with and without an
        # independent frame logger retaining the start of the stream.
        packet_variants = []
        for label, rule, _, options in variants[protocol]:
            packet_variants.append((label, rule, True, options))
            packet_variants.append((label + "-alerts", rule, False, options))
        paired_frames(reference, rust, root, f"{protocol}-bsize-packet", cases, packet_variants,
                      extra=settings, per_flow=True, transactions=False, packet_data=True)


def check(reference, rust):
    with tempfile.TemporaryDirectory(prefix="frames.", dir="target") as folder:
        root = Path(folder)
        (root / "check.yaml").write_text(CONFIG)
        for protocol, (rules, cases) in GROUPS.items():
            (root / "test.rules").write_text(rules)
            for case in cases:
                a = list(replay(reference, root, case, root / (case + "-reference")))
                b = list(replay(rust, root, case, root / (case + "-rust")))
                for kind in ("alert", "frame"):
                    if not any(e["event_type"] == kind and e.get("app_proto") == protocol for e in a):
                        sys.exit(f"{case} missing reference {kind}")
                if len(a) != len(b):
                    sys.exit(f"{case} expected {len(a)} frame events and alerts, got {len(b)}")
                for i, (left, right) in enumerate(zip(a, b), 1):
                    if left != right:
                        keys = [k for k in left.keys() | right.keys() if left.get(k) != right.get(k)]
                        sys.exit(f"{case} record {i} differs in {sorted(keys)}")
                print(f"{case} matched {len(a)} frame events and alerts")

        for protocol, case in STREAMS.items():
            (root / "test.rules").write_text(
                f'alert tcp any any -> any any (frame:{protocol}.stream; content:"|00|"; sid:1;)\n'
                f'alert {protocol} any any -> any any (frame:{protocol}.stream; content:"|20|"; sid:2;)\n')
            a = stream_frames(reference, root, case, protocol, "reference")
            b = stream_frames(rust, root, case, protocol, "rust")
            if {e["event_type"] for e in a} != {"frame", "alert"} or a != b:
                sys.exit(f"{case} differing {protocol} stream frames or alerts")
            print(f"{case} matched {len(a)} {protocol} stream events and alerts")

        smb_frames(reference, rust, root)
        ldap_frames(reference, rust, root)
        rfb_frames(reference, rust, root)
        tls_frames(reference, rust, root)
        mqtt_frames(reference, rust, root)
        ssh_frames(reference, rust, root)
        imap_frames(reference, rust, root)
        smtp_frames(reference, rust, root)
        http_frames(reference, rust, root)
        http_depth_frames(reference, rust, root)
        sip_frames(reference, rust, root)
        dns_frames(reference, rust, root)
        websocket_frames(reference, rust, root)
        enip_frames(reference, rust, root)
        telnet_frames(reference, rust, root)
        implicit_frames(reference, rust, root)
        nfs_frames(reference, rust, root)
        krb_frames(reference, rust, root)
        dcerpc_frames(reference, rust, root)
        http2_frames(reference, rust, root)
        size_frames(reference, rust, root)


if __name__ == "__main__":
    check(*sys.argv[1:])
