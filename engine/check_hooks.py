"""Check transaction hooks on unmodified, independent SV captures."""
from pathlib import Path
import subprocess
import sys
import tempfile

from check_frames import CONFIG, STREAMS, records


CASES = {
    **STREAMS,
    "smb": "smb2-01 smb1-01 smb1-02 dcerpc/dcerpc-3109",
    "nfs": (
        "nfs3-01 nfs4-01 nfs3-read-attr-follows-0 nfs3-create-segmented "
        "nfs3-lookup-segmented nfs3-inorder-partial-completion nfs3-ooo-fill-completion "
        "nfs3-ooo-file-sync-terminal nfs4-read-toolarge nfs3-write-toolarge-claim"),
    "http1": "http-all-headers http-close-headers http-body-inspect http-chunked",
    "mdns": "mdns",
    "tls": "ja4-tls",
    "smtp": (
        "smtp-quit smtp-rset smtp-errors smtp-eve smtp-data-rejected "
        "smtp-bdat-last-next-mail smtp-bdat-multichunk-next-mail "
        "smtp-bdat-pipelined-next-mail smtp-ehlo-reset smtp-helo-reset-after-rcpt "
        "smtp-attachment-md5 smtp-frames-offset-01 smtp-file-data-01 smtp-file-data-02 "
        "smtp-md5 smtp-rfc2231 smtp-bdat-bad-tail-next-mail smtp-bdat-bad-tail-reply-queue "
        "smtp-bdat-multichunk-inspection smtp-bdat-zero-last-next-mail smtp-bug-5981 "
        "smtp-bug-5989 smtp-bug-6053 smtp-ehlo-reset-after-rejected-data "
        "smtp-extract-url-schemes smtp-frames-offset-02 smtp-keywords "
        "smtp-long-DATA-line-02-frames smtp-long-DATA-line-03-frames-ips "
        "smtp-long-DATA-line smtp-long-command smtp-max-tx smtp-no-helo-quit "
        "smtp-no-helo-rset-helo-mail smtp-no-helo-rset "
        "smtp-pipelined-post-data-rset-sequence smtp-pipelined-rset-after-complete "
        "smtp-pipelined-rset-data-replies smtp-pipelining smtp-raw-extraction "
        "smtp-rejected-ehlo-preserves-envelope smtp-rset-starttls smtp-startssl "
        "smtp-tls-protodetect smtp-to-comma smtp-url-base64 smtp-url-schemes-bug-5174 smtp"),
    "ftp": (
        "ftp-quit ftp-epsv output-eve-ftp-data ftp/ftp-download-active "
        "ftp/ftp-upload-passive ftp/ftp-reply-code-no-message ftp/ftp-too-long-response "
        "ftp/ftp-too-many-preliminary-responses ftp/ftp-bounce "
        "detect-ftp/ftp-command-01 ftp-retr-bypass-realserver"),
    "dcerpc": ("dcerpc/dcerpc-3109 dcerpc/dcerpc-udp-scapy dcerpc/dcerpc-frames "
                "dcerpc/dcerpc-dce-iface-01 dcerpc/dcerpc-auth3-5133"),
    "modbus": "modbus",
    "enip": "enip-alert",
    "ftp-data": "output-eve-ftp-data",
    "tftp": "output-eve-tftp-01",
    "ike": "ikev1-rules",
    "krb5": "krb5-probing",
    "quic": "quic-v2",
    "dhcp": "dhcp-eve-extended",
    "rfb": "rfb-rules",
    "pgsql": "pgsql/pgsql-5524",
    "telnet": "telnet/telnet-01",
    "websocket": "websocket",
    "template": "app-layer-template",
    "rdp": "rdp-protocol",
    "bittorrent-dht": "bittorrent-dht",
    "pop3": "pop3",
    "snmp": "snmp-v2c-get",
    "ntp": "ntp-keywords",
    "dnp3": "dnp3/dnp3-eve",
}

# Nested DCE/RPC runs under SMB. Telnet and DNP3 do not expose transactions
# to these hook signatures on the selected inputs.
NEGATIVE = {("dcerpc", "dcerpc/dcerpc-3109"), ("telnet", "telnet/telnet-01"),
            ("dnp3", "dnp3/dnp3-eve"), ("smtp", "smtp-tls-protodetect")}


def alerts(binary, root, case, out, extra, mode, timers=False):
    flows, events, ids = {}, [], {}
    for event in records(binary, root, case, out, extra, mode=mode):
        if event["event_type"] == "flow":
            flows[event["flow_id"]] = event
        elif event["event_type"] == "alert":
            events.append(event)
    # At shutdown the reference walks a hash table. Keep packet order
    # and the entire sequence on each flow. Only group the final timeout
    # records that share a capture index, by the connection they describe.
    if events:
        last = len(events)
        while last and events[last - 1].get("pkt_src") == "stream (flow timeout)" and \
                events[last - 1].get("pcap_cnt") == events[-1].get("pcap_cnt"):
            last -= 1

        def connection(event):
            flow = flows[event["flow_id"]]
            return (flow["flow"]["start"], flow["src_ip"], flow.get("src_port"),
                    flow["dest_ip"], flow.get("dest_port"))

        events[last:] = sorted(events[last:], key=connection)
        if timers:
            # This trace spans six years. The reference flow manager can
            # drain the oldest flow during replay instead of at shutdown.
            # Preserve wire order and every connection's full sequence.
            wire, expired, closed = [], [], set()
            for event in events:
                if event.get("pkt_src") == "stream (flow timeout)":
                    closed.add(event["flow_id"])
                    expired.append(event)
                else:
                    if event["flow_id"] in closed:
                        sys.exit(f"{case} {binary} wire alert after connection timeout")
                    wire.append(event)
            events = wire + sorted(expired, key=connection)
    for event in events:
        flow = flows.get(event["flow_id"])
        if not flow or event.get("parent_id") != flow.get("parent_id"):
            sys.exit(f"{case} {binary} inconsistent alert and flow IDs")
        if event.get("app_proto") == "ftp-data":
            parent = flows.get(event.get("parent_id"))
            if not parent or parent.get("app_proto") != "ftp" or flow is parent:
                sys.exit(f"{case} {binary} missing FTP control flow")
        for key in ("flow_id", "parent_id"):
            if key in event:
                event[key] = ids.setdefault(event[key], len(ids))
        # Payload names come from a hash set. Keep all values and duplicates.
        if "payload" in event.get("ike", {}):
            event["ike"]["payload"].sort()
    return events


def async_expiry(reference, rust):
    """Identify timer-only differences that merit another exact reference run."""
    def split(events):
        wire, timers, closed = [], [], set()
        for event in events:
            if event.get("pkt_src") == "stream (flow timeout)":
                timers.append(event)
                closed.add(event["flow_id"])
            elif event["flow_id"] in closed:
                return None, []
            else:
                wire.append(event)
        return wire, timers

    left, early = split(reference)
    right, at_end = split(rust)
    if left is None or left != right or not early or len(early) != len(at_end):
        return False
    for a, b in zip(early, at_end):
        if "pcap_cnt" in a or "pcap_cnt" not in b:
            return False
        if not a["flow"]["start"] <= a["timestamp"] <= b["timestamp"]:
            return False
        if dict(a, pcap_cnt=b["pcap_cnt"], timestamp=b["timestamp"]) != b:
            return False
    return True


def check(reference, rust):
    with tempfile.TemporaryDirectory(prefix="hooks.", dir="target") as folder:
        root = Path(folder)
        config = root / "check.yaml"
        config.write_text(CONFIG.replace("        - anomaly", "        - flow\n        - anomaly"))
        args = ["--init-errors-fatal"]
        for name in ("template", "pgsql", "modbus", "dnp3", "enip"):
            args.extend(["--set", f"app-layer.protocols.{name}.enabled=yes"])
        default_args = args.copy()
        args.extend(["--set", "stream.midstream=true"])
        listing = subprocess.check_output([
            reference, "-c", config, "-l", root, *args, "--list-app-layer-hooks"
        ], text=True, timeout=60).splitlines()
        for protocol, cases in CASES.items():
            hooks = [line for line in listing if line.startswith(protocol + ":")]
            if not hooks:
                sys.exit(f"Missing reference hooks for {protocol}")
            (root / "test.rules").write_text("".join(
                f"alert {hook} any any -> any any (sid:{sid};)\n"
                for sid, hook in enumerate(hooks, 1)))
            exercise = {"dcerpc": "dcerpc/dcerpc-frames", "ftp": "ftp-epsv", "smtp": "smtp-rset"}
            for case in cases.split():
                limits = ()
                if protocol == "websocket":
                    limits = (1, 3, 64)
                elif case == exercise.get(protocol, cases.split()[0]) and (protocol, case) not in NEGATIVE:
                    limits = (1, 3)
                variants = [("default", args, "single")]
                for limit in limits:
                    variants.append((f"cap-{limit}", [*args, "--set", f"packet-alert-max={limit}"], "single"))
                if case in ("smtp-errors", "modbus"):
                    # Keep a strict comparison of timeout timestamps and
                    # packet indices with all flows alive until EOF.
                    long_lived = args.copy()
                    for state in ("new", "established", "closed"):
                        long_lived.extend(["--set", f"flow-timeouts.tcp.{state}=315360000"])
                    variants.append(("expiry-at-eof", long_lived, "single"))
                if case == "smtp-rset-starttls":
                    variants.append(("no-midstream", default_args, "single"))
                if case == "smtp-max-tx":
                    variants.append(("autofp", args, "autofp"))
                for variant, extra, mode in variants:
                    path = root / protocol / case / variant
                    label = f"{protocol} {case} {variant}"
                    timers = case == "smtp-errors" and variant == "default"
                    a = alerts(reference, root, case, path / "reference", extra, mode, timers)
                    b = alerts(rust, root, case, path / "rust", extra, mode, timers)
                    if bool(a) == ((protocol, case) in NEGATIVE):
                        sys.exit(f"{label} unexpected reference count {len(a)}")
                    if len(a) != len(b):
                        sys.exit(f"{label} expected {len(a)} alerts, got {len(b)}")
                    if case == "modbus" and variant != "expiry-at-eof" and async_expiry(a, b):
                        # A reference flow-manager tick can deliver the same
                        # four alerts between wire packets. Require an exact
                        # match from a fresh run with the original settings.
                        for attempt in range(1, 4):
                            again = alerts(reference, root, case, path / f"reference-{attempt}", extra, mode)
                            if again == b:
                                print(f"{label} matched full reference sequence on replay {attempt}")
                                a = again
                                break
                            if not async_expiry(again, b):
                                break
                    for i, (left, right) in enumerate(zip(a, b), 1):
                        if timers and "pcap_cnt" not in left and left.get("pkt_src") == "stream (flow timeout)":
                            # An asynchronous timeout has the flow manager's
                            # clock and no associated wire packet. Require a
                            # time within the trace on both sides.
                            end = max(e["timestamp"] for e in a if "pcap_cnt" in e)
                            for record in (left, right):
                                if not record["flow"]["start"] <= record["timestamp"] <= end:
                                    sys.exit(f"{label} alert {i} invalid timer timestamp")
                            left = {k: v for k, v in left.items() if k != "timestamp"}
                            right = {k: v for k, v in right.items() if k not in ("timestamp", "pcap_cnt")}
                        if left != right:
                            keys = [k for k in left.keys() | right.keys()
                                    if k not in left or k not in right or left[k] != right[k]]
                            sys.exit(f"{label} alert {i} differs in {sorted(keys)}")
                    print(f"{label} matched {len(a)} hook alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
