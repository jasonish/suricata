"""Verify SMB transactions, named pipes, reassembly and file delivery."""
from collections import Counter
import json
from pathlib import Path
import shutil
import sys
import tempfile

from check_frames import capture_path, records


CONFIG = """%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      types: [alert, anomaly, smb, files, flow]
stats:
  enabled: no
stream:
  reassembly:
    randomize-chunk-size: no
"""
LONG = "threshold/threshold-rule-flow-backoff-single-flow"
NETBIOS = "smb2-ntlmssp-negotiateflags"
CASES = [
    ("smb-length-5770", []),
    ("smb-length-5786", ["smb.max-write-size=200"]),
    ("bug-8629-async-oneside", ["stream.async-oneside=true", "smb.max-tx=3"]),
    (LONG, []),
    # Exercise lookup eviction on SMB1 and SMB2. File and RPC READs
    # compete for offsets, and TRANS shares session capacity with CREATE.
    *((case, ["smb.max-" + key + "-cache-size=1"])
      for case in ("smb-length-5770", LONG)
      for key in ("guid", "read-offset", "tree", "session", "dcerpc-frag")),
    (LONG, ["smb.max-read-offset-cache-size=2"]),
    ("smb-length-5770", ["smb.max-guid-cache-size=2"]),
    *((LONG, ["smb.dcerpc.max-stub-size=" + size]) for size in ("1", "12", "128", "2 KiB")),
    (NETBIOS, []),
    *((NETBIOS, ["smb.detection-ports.dp=" + ports]) for ports in ("445", "139", "139, 445")),
]


def capacity_cases(root, tests):
    """Count file, pipe and ordinary transactions against the same limit."""
    from check_http_shutdown import COUNTERS
    from check_transaction_logging import CONFIG as config

    packet = "alert tcp any any -> any any (flow:established; sid:1;)\n"
    stream = 'alert tcp any any -> any any (flow:only_stream; content:"SMB"; sid:1;)\n'
    trace = "{stream: {all: yes}}, "
    frames = "frame, " + trace

    def replay(name, limit, rule, log, inline, chunk=None):
        (root / "test.rules").write_text(rule or "")
        (root / "test.yaml").write_text(config.replace("alert, flow,", f"alert, {log}flow,"))
        args = ["-k", "none", "--no-random", "--init-errors-fatal",
                "--set", f"app-layer.protocols.smb.max-tx={limit}"]
        if rule is None:
            args.append("--disable-detection")
        if inline:
            args.append("--simulate-ips")
        if chunk:
            args.extend(["--set", f"stream.reassembly.toserver-chunk-size={chunk}"])
        return name, args, *COUNTERS, "tcp.segment_from_cache"

    # The low limit can stop parsing before a response, between two
    # CLOSEs or during a compound request. Leave room in the controls.
    for case in ("smb2-07-frames", "smb2-01", "smb2-09-trunc-file-logging",
                 "smb2-03-rule", "smb-length-5770", "bug-8629"):
        shutil.copyfile(capture_path((tests / case).resolve()), root / "test.pcap")
        logs = ("", trace, frames) if case == "bug-8629" else ("",)
        for limit in (3, 128):
            for group, rule in enumerate(("", packet, stream)):
                for log, extra in enumerate(logs):
                    for inline in (0, 1):
                        name = f"smb-cap-{case}-{limit}-{group}-{log}-{inline}"
                        yield replay(name, limit, rule, extra, inline)

    # A stopped parser can still have a pending group at shutdown.
    # Compare the request and response cursors independently.
    shutil.copyfile(capture_path((tests / "bug-8629").resolve()), root / "test.pcap")
    rules = (None, "", packet, packet.replace("flow:", "flow:to_server,"),
             packet.replace("flow:", "flow:to_client,"))
    for limit in (1, 2, 3, 6, 32):
        for group, rule in enumerate(rules):
            if limit == 3 and rule in ("", packet):
                continue  # Covered above with the stream logger.
            for inline in (0, 1):
                name = f"smb-cap-group-{limit}-{group}-{inline}"
                yield replay(name, limit, rule, trace, inline)

    # Retire the parser while the raw and frame cursors straddle
    # each other. The configured default (2560) is checked above.
    for chunk in (128, 512, 1024, 2048, 2488, 2500, 2540, 2600, 3000, 4096):
        yield replay(f"smb-cap-window-{chunk}", 3, stream, frames, True, chunk)


def raw_depth_cases(root):
    # This single session exceeds 1 MiB in the response direction.
    # Only the SMB parser raises the depth. No files are stored.
    from check_http_shutdown import COUNTERS

    shutil.copyfile(capture_path("filestore-filecontainer-smb"), root / "test.pcap")
    config = CONFIG.replace("enabled: no", "enabled: yes").replace(
        "alert, anomaly, smb, files, flow", "alert, files, flow, stats")
    (root / "test.yaml").write_text(config)
    for direction in ("to_server", "to_client"):
        rule = f'alert tcp any any -> any any (flow:established,only_stream,{direction}; content:"SMB"; sid:1;)\n'
        (root / "test.rules").write_text(rule)
        for tcp, smb in (("1mb", "0"), ("64kb", "0"), ("64kb", "2mb"), ("0", "0")):
            options = ["-k", "none", "--no-random", "--init-errors-fatal",
                       "--set", "stream.reassembly.depth=" + tcp,
                       "--set", "app-layer.protocols.smb.stream-depth=" + smb]
            for mode in ("ids", "ips"):
                name = f"smb-raw-depth-{direction}-{tcp}-{smb}-{mode}"
                args = options + (["--simulate-ips"] if mode == "ips" else [])
                yield name, args, *COUNTERS, "tcp.segment_from_cache", "tcp.stream_depth_reached"


def file_depth_cases(root, tests):
    from check_http_shutdown import COUNTERS

    case = tests / "filestore-filecontainer-smb"
    shutil.copyfile(capture_path(case.resolve()), root / "test.pcap")
    config = (case / "suricata.yaml").read_text()
    assert "magic-file" not in config and "  - file-store:" in config
    files = config.split("  - file-store:")[0] + "\nunix-command: {enabled: no}\n"
    store = config + "\nunix-command: {enabled: no}\n"
    signature = (case / "test.rules").read_text()
    magic = signature.replace(" filestore;", "")
    assert magic != signature
    options = ["--no-random", "--init-errors-fatal"]
    trace = "files\n        - {stream: {all: yes}}"

    # The file-store depth is selected only if a rule requests storage
    # and a store is active. Use the default system magic database.
    for group, rule in enumerate((signature, magic)):
        (root / "test.rules").write_text(rule)
        for log, output in enumerate(("files", trace)):
            for enabled, settings in enumerate((files, store)):
                (root / "test.yaml").write_text(settings.replace("- files", "- " + output))
                name = f"smb-store-{group}-{log}-{enabled}"
                yield name, options, *COUNTERS, "tcp.segment_from_cache"

    # The first direction to hit depth varies with the limit. A file
    # logger can finish before its SMB transaction. Keep the named pipe
    # replies, logger order and pending work counters in the comparison.
    groups = (magic, "", 'alert smb any any -> any any (file.name; content:"example"; sid:1;)\n',
              'alert tcp any any -> any any (flow:only_stream,to_client; content:"example"; sid:1;)\n')
    for group, rule in enumerate(groups):
        (root / "test.rules").write_text(rule)
        for log, output in enumerate(("files", "files\n        - smb", trace)):
            (root / "test.yaml").write_text(files.replace("- files", "- " + output))
            profiles = [("64kb", ("64kb", "1mb", "2mb", "0"))]
            if group == 0 or (group == 1 and log == 1):
                profiles.append(("32kb", ("32kb", "128kb", "256kb", "512kb", "768kb", "1536kb")))
            for tcp, depths in profiles:
                for depth in depths:
                    args = [*options, "--set", "stream.reassembly.depth=" + tcp,
                            "--set", "app-layer.protocols.smb.stream-depth=" + depth]
                    for mode in ("ids", "ips"):
                        name = f"smb-limit-{group}-{log}-{depth}-{mode}"
                        opts = args + (["--simulate-ips"] if mode == "ips" else [])
                        yield name, opts, *COUNTERS, "tcp.segment_from_cache", "tcp.stream_depth_reached"


def projection(rows, asynchronous):
    def flow_key(e):
        return tuple(e.get(k) for k in ("src_ip", "src_port", "dest_ip", "dest_port", "proto",
                                        "app_proto", "app_proto_ts", "app_proto_tc")) + (
            e["flow"]["start"], e["flow"]["end"], e["flow"]["pkts_toserver"], e["flow"]["pkts_toclient"])

    timers = {e["flow_id"]: e["timestamp"] for e in rows if e["event_type"] == "flow"}
    flows = {e["flow_id"]: flow_key(e) for e in rows
             if e["event_type"] == "flow" and e.get("proto") == "TCP"}
    assert len(flows) == len(set(flows.values()))
    result = Counter()
    sizes = []
    for row in rows:
        kind = row["event_type"]
        if kind == "flow":
            if row["flow_id"] in flows:
                result[("flow", flows[row["flow_id"]], row["flow"].get("tx_cnt"))] += 1
            continue
        if kind not in ("smb", "alert", "anomaly", "fileinfo"):
            continue
        ident = row.pop("flow_id")
        flow = flows[ident]
        if row.get("pkt_src") == "stream (flow timeout)":
            # The reference manager can expire an idle connection during
            # this trace. Require the flow's clock on every timeout and
            # compare exact times and cursors again with expiry at EOF.
            assert row["timestamp"] == timers[ident]
            if asynchronous:
                row.pop("timestamp")
                row.pop("pcap_cnt", None)
        if kind == "smb":
            assert row["smb"]["id"] == row["tx_id"] + 1
            rpc = row["smb"].get("dcerpc", {})
            for direction in ("req", "res"):
                if direction in rpc:
                    sizes.append(rpc[direction]["stub_data_size"])
        result[(kind, flow, json.dumps(row, sort_keys=True))] += 1
    assert any(k[0] == "smb" for k in result)
    return result, max(sizes, default=0)


def check_andx(root, reference, native):
    # The capture has a one-way LOCKING_ANDX followed by a chained write.
    # The reply goes to the first transaction still present for that MID.
    rules = [
        ("", (True, True)),
        ('alert tcp any any -> any 113 (content:"never"; sid:1;)', (True, False)),
        ('alert tcp any any -> any any (flow:to_client; content:"never"; sid:1;)', (True, False)),
        ('alert tcp any any -> any any (flow:to_server; content:"never"; sid:1;)', (False, True)),
        ('alert http any any -> any any (http.uri; content:"never"; sid:1;)', (False, True)),
        ('alert smb any any -> any any (file.data; content:"never"; sid:1;)', (False, False)),
    ]
    for i, (rule, replies) in enumerate(rules):
        (root / "test.rules").write_text(rule + "\n")
        for ips in (False, True):
            results = []
            for side, binary in enumerate((reference, native)):
                out = root / f"andx-{i}-{ips}-{side}"
                rows = list(records(binary, root, "smb-eicar-andx", out, ["--simulate-ips"] if ips else []))
                tx, = [e for e in rows if e["event_type"] == "smb" and e["tx_id"] == 8]
                assert tx["smb"]["command"] == "SMB1_COMMAND_LOCKING_ANDX"
                assert tx["smb"].get("status") == ("STATUS_SUCCESS" if replies[ips] else None), out
                results.append(projection(rows, False))
            assert results[0] == results[1], (rule, ips, list((results[0][0] - results[1][0]).items())[:1])
    print(f"Matched {2 * len(rules)} chained SMB1 comparisons")


def check(reference, native):
    root = Path(tempfile.mkdtemp(dir="target", prefix="smb-tx."))
    print(root, flush=True)
    (root / "check.yaml").write_text(CONFIG)
    check_andx(root, reference, native)
    (root / "test.rules").write_text("")
    total = Counter()
    variants = [(case, options, False) for case, options in CASES]
    for case in ("smb-length-5770", NETBIOS):
        variants.append((case, ["smb.detection-ports.dp=139, 445"], True))
    # This capture overlaps multiple handles with different opening
    # and closing orders. Keep file_id paired with tx_id and digest.
    stored = "smb2-file-hash-vbs-attachment"
    variants.append((stored, [], False))
    for i, (case, options, asynchronous) in enumerate(variants):
        if case == stored:
            (root / "check.yaml").write_text(CONFIG.replace("stats:", """  - file-store:
      version: 2
      enabled: yes
      force-filestore: yes
      stream-depth: 0
stats:"""))
        extra = []
        if not asynchronous:
            for state in ("new", "closed", "established"):
                extra.extend(["--set", "flow-timeouts.tcp." + state + "=86400"])
        for key in options:
            extra.extend(["--set", ("app-layer.protocols." if key.startswith("smb.") else "") + key])
        (left, size), (right, other) = [
            projection(list(records(binary, root, case, root / f"{i}-{side}", extra)), asynchronous)
            for side, binary in enumerate((reference, native))]
        assert left == right, (case, options, list((left-right).items())[:1], list((right-left).items())[:1])
        assert size == other
        if case == stored:
            files = [json.loads(k[2])["fileinfo"] for k in left if k[0] == "fileinfo"]
            assert len(files) == 5 and len({f["file_id"] for f in files}) == 5
            assert all(f["stored"] and f["sha256"] for f in files)
        if case == LONG and options and options[0].startswith("smb.dcerpc.max-stub-size="):
            limit = options[0].split("=")[1]
            assert size == (2048 if limit == "2 KiB" else int(limit)), (case, size, limit)
        if case == NETBIOS:
            expected = 35 if any("139" in v for v in options) else 27
            assert sum(n for k, n in left.items() if k[0] == "smb") == expected, options
        for key, n in left.items():
            total[key[0]] += n
    print(f"Matched {len(variants)} SMB comparisons {dict(total)}")


if __name__ == "__main__":
    check(*sys.argv[1:])
