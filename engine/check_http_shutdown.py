"""HTTP frame, stream and transaction order at pass, drop and shutdown."""
from itertools import product
import shlex
import shutil
import struct

import yaml

from check_transaction_logging import CONFIG


COUNTERS = ("flow.wrk.flows_evicted_needs_work", "flow.wrk.flows_evicted_pkt_inject",
            "tcp.urgent_oob_data", "tcp.reassembly_gap", "tcp.pseudo", "tcp.segment_from_pool",
            "detect.alerts_suppressed", "detect.alert_queue_overflow")


def passes(source):
    # Vary each of the stream, URI and frame signatures independently.
    # In particular an implicit pass consumes one slot without an event.
    lines = source.splitlines()
    assert len(lines) == 3 and all(line.startswith("drop tcp ") for line in lines)
    for modes in product(("pass", "report", "alert", "silent", "omit"), repeat=3):
        if modes.count("omit") > 1 or not {"pass", "report"}.intersection(modes):
            continue
        rules = []
        for line, mode in zip(lines, modes):
            if mode == "omit":
                continue
            action = "pass" if mode in ("pass", "report") else "alert"
            option = {"report": "alert; ", "silent": "noalert; "}.get(mode, "")
            rules.append(line.replace("drop tcp", action + " tcp").replace("sid:", option + "sid:"))
        yield "-".join(modes), "\n".join(rules) + "\n"


def cases(root, tests):
    case = tests / "tcp-urgp-01-oob"
    shutil.copyfile(case / "tcp-urgent1.pcap", root / "test.pcap")
    actions = (case / "suricata.rules").read_text()
    groups = {
        "drop": actions, "alert": actions.replace("drop tcp", "alert tcp"), "empty": "",
        "tcp": "alert tcp any any -> any any (flow:established; sid:11;)\n",
        "http": "alert http any any -> any any (http.method; bsize:>0; sid:12;)\n",
        "raw": 'alert tcp any any -> any any (content:"HTTP"; sid:13;)\n',
        "pass": "pass tcp any any -> any 9090 (flow:established; sid:14;)\n",
    }
    for logging in (("http", "files"), ("http",), ("files",), ()):
        types = ", ".join(("alert", "flow", *logging, "stats"))
        (root / "test.yaml").write_text(
            "%YAML 1.1\n---\noutputs:\n  - eve-log:\n      enabled: yes\n"
            f"      filename: eve.json\n      types: [{types}]\n")
        profiles = groups.copy()
        if len(logging) == 2:
            profiles.update(passes(actions))
        for name, text in profiles.items():
            (root / "test.rules").write_text(text)
            for mode, ips in product(("oob", "inline"), ("ids", "ips")):
                args = ["--no-random", "--init-errors-fatal", "-k", "none",
                        "--set", f"stream.reassembly.urgent.policy={mode}"]
                if ips == "ips":
                    args.append("--simulate-ips")
                yield f"urgent-{'-'.join(logging) or 'basic'}-{name}-{mode}-{ips}", args, *COUNTERS

    # Use the unchanged rule sets and options, including the two default
    # policy checks that refer back to the older captures.
    for name in ("tcp-urgp-01-oob", "tcp-urgp-02-drop-ips", "tcp-urgp-03-inline",
                 "tcp-urgp-04-2byte-XY", "tcp-urgp-06-oob-within-limit",
                 "tcp-urgp-07-oob-exceed-limit", "tcp-urgp-08-oob-exceed-limit-gap",
                 "tcp-urgp-09-oob-exceed-limit-inline", "tcp/issue-8978-urgent-default-policy",
                 "tcp/issue-8978-urgent-default-oob-limit-ips"):
        case = tests / name
        cfg = yaml.safe_load((case / "test.yaml").read_text())
        source = case / cfg["pcap"] if "pcap" in cfg else next(case.glob("*.pcap"))
        rules = case / cfg.get("rules", "suricata.rules")
        shutil.copyfile(source, root / "test.pcap")
        (root / "test.yaml").write_text(CONFIG)
        shutil.copyfile(rules, root / "test.rules")
        args = ["--no-random", "--init-errors-fatal"]
        for arg in cfg["args"]:
            args.extend(shlex.split(arg))
        yield f"tcp-end-{case.name}", args, *COUNTERS
        if name == "tcp-urgp-07-oob-exceed-limit":
            # Separate the lifetime of the retained request frame from
            # that of the raw search window and its last acknowledgment.
            lines = rules.read_text().splitlines()
            assert len(lines) == 4
            for mask in range(15):
                (root / "test.rules").write_text("".join(
                    line + "\n" for i, line in enumerate(lines) if mask & (1 << i)))
                yield f"tcp-end-gap-{mask}", args, *COUNTERS


def mixed_gaps(root, tests):
    # The raw window and the message frames share TCP storage. A gap
    # can leave one live when the other has finished inspecting it.
    from check_frames import http_frame_rules

    frames, _ = http_frame_rules()
    raw = 'alert tcp any any -> any any (content:"HTTP"; sid:3;)\n'
    file = 'alert http any any -> any any (flow:to_client; file.data; content:"test"; sid:4;)\n'
    uri = 'alert http any any -> any any (http.uri; bsize:>1; sid:6;)\n'
    base = ["--no-random", "-k", "none", "--init-errors-fatal"]
    (root / "test.yaml").write_text(CONFIG)
    for case in ("http-gap-simple", "http-gap-double", "http-gap-whole-body",
                 "http-gap-beyond-body", "http-pipeline-files-with-gap"):
        shutil.copyfile(tests / case / "input.pcap", root / "test.pcap")
        for group, text in (("raw", raw), ("frames", frames), ("mixed", frames + raw)):
            (root / "test.rules").write_text(text)
            for chunk, mode in product((None, 128, 2048), ("ids", "ips")):
                args = base.copy()
                if chunk:
                    for side in ("toserver", "toclient"):
                        args.extend(["--set", f"stream.reassembly.{side}-chunk-size={chunk}"])
                if mode == "ips":
                    args.append("--simulate-ips")
                yield f"{case}-{group}-{chunk or 'default'}-{mode}", args, *COUNTERS

    # In the pipelined capture the third response outlives the first
    # gap. Compare preview bytes, markers, frame completion, repeat
    # alerts and segment counts as the response window slides.
    shutil.copyfile(tests / "http-pipeline-files-with-gap/input.pcap", root / "test.pcap")
    settings = "app-layer.protocols.http.libhtp.default-config.response-body-"
    sizes = ((4096, 32768), (0, 32768), (65536, 256), (0, 1024),
             (2048, 8192), (4096, 4096), (0, 131072))
    for group, other in (("raw", ""), ("file", file), ("uri", uri), ("frames", frames)):
        (root / "test.rules").write_text(raw + other)
        for (limit, minimum), mode in product(sizes, ("ids", "ips")):
            args = [*base, "--set", f"{settings}limit={limit}",
                    "--set", f"{settings}minimal-inspect-size={minimum}"]
            if mode == "ips":
                args.append("--simulate-ips")
            yield f"http-gap-history-{group}-{limit}-{minimum}-{mode}", args, *COUNTERS


def sticky_connections(tests, wanted, case="http-sticky-location"):
    # Select both directions by the first packet in the SV capture.
    # Keep each original record header, timestamp, checksum and payload.
    from check_pcap_history import packets

    source = tests / case / f"{case}.pcap"
    with source.open("rb") as handle:
        header = handle.read(24)
    assert header[:4] == b"\xd4\xc3\xb2\xa1" and struct.unpack_from("<I", header, 20)[0] == 1
    selected = {}
    records = {}
    for number, (fields, data) in enumerate(packets(source), 1):
        if len(data) < 54 or data[12:14] != b"\x08\x00" or data[23] != 6:
            continue
        tcp = 14 + (data[14] & 15) * 4
        key = frozenset((data[26:30] + data[tcp:tcp + 2], data[30:34] + data[tcp + 2:tcp + 4]))
        if number in wanted:
            assert key not in selected
            selected[key] = number
            records[number] = {}
        if key in selected:
            records[selected[key]][number] = struct.pack("<4I", *fields) + data
    assert records.keys() == set(wanted)
    return header, records


def sparse_rules():
    from check_frames import http_frame_rules

    frames, stream = http_frame_rules()
    raw = 'alert tcp any any -> any any (content:"HTTP"; sid:3;)\n'
    all_rules = frames + stream + raw.replace("sid:3", "sid:4")
    return {"raw": raw, "messages": frames, "both": frames + raw, "frames": frames + stream,
            "all": all_rules, "empty": ""}


def sparse_profiles(name, chunks, cache=False):
    for chunk, mode in product(chunks, ("ids", "ips")):
        args = ["--no-random", "--init-errors-fatal", "-k", "none"]
        if chunk:
            for side in ("toserver", "toclient"):
                args.extend(["--set", f"stream.reassembly.{side}-chunk-size={chunk}"])
        if mode == "ips":
            args.append("--simulate-ips")
        counters = (*COUNTERS, "tcp.segment_from_cache") if cache else COUNTERS
        yield f"{name}-{chunk or 'default'}-{mode}", args, *counters


def sparse_http(root, tests):
    # Missing requests, stale FIN/ACKs, an out-of-order response and
    # server resets. HTTP and raw inspection share the same TCP window.
    streams = (1190, 195, 3363, 8282)
    resets = (1214, 2677, 3226, 6925, 7021, 7168, 7559, 7618)
    header, records = sticky_connections(tests, (*streams, *resets, 11475))
    groups = sparse_rules()
    frames, raw = groups["messages"], groups["raw"]
    base = ["--no-random", "--init-errors-fatal", "-k", "none"]
    (root / "test.yaml").write_text(CONFIG)
    for first, packets in records.items():
        (root / "test.pcap").write_bytes(header + b"".join(packets.values()))
        name = f"http-sparse-{first}"
        for group, rules in groups.items():
            (root / "test.rules").write_text(rules)
            chunks = [0]
            if first in streams and group in ("raw", "both", "all"):
                chunks.extend((128, 2048, 8192))
            yield from sparse_profiles(f"{name}-{group}", chunks)
        if first in resets:
            for direction in ("to_server", "to_client", "no_stream"):
                (root / "test.rules").write_text(raw.replace("content:", f"flow:{direction}; content:"))
                yield f"{name}-{direction}", base, *COUNTERS

    # An out-of-window ACK can consume a notification for the next
    # packet without advancing raw inspection. Omit each combination of
    # the four close packets. The unmodified case is already above.
    (root / "test.rules").write_text(frames)
    for mask in range(1, 16):
        kept = (p for i, p in enumerate(records[1190].values()) if not (53 <= i < 57 and mask & (1 << (i - 53))))
        (root / "test.pcap").write_bytes(header + b"".join(kept))
        yield f"http-sparse-1190-omit-{mask}", base, *COUNTERS


def sparse_shutdown(root, tests):
    from check_application_records import HTTP_GAPS

    groups = sparse_rules()
    paired = ("raw", "messages", "both")
    trace = CONFIG.replace("alert, flow, stats,", "alert, flow, stats, {stream: {all: yes}},")
    assert CONFIG != trace

    # The HTTP rules also register raw consumers on other TCP sessions.
    # Check the actual trace flags as well as descriptor reuse after TLS
    # gives up parsing one side of a connection with missing data.
    header, records = sticky_connections(tests, (395, 4371, 4499, 6246))
    for first, packets in records.items():
        (root / "test.pcap").write_bytes(header + b"".join(packets.values()))
        for group, config in product(paired, ("trace", "chunks")):
            (root / "test.rules").write_text(groups[group])
            (root / "test.yaml").write_text(trace if config == "trace" else CONFIG)
            chunks = (0,) if config == "trace" else (128, 2048, 8192)
            yield from sparse_profiles(f"tls-gap-{first}-{group}", chunks, cache=True)

    # A pending response at timeout can release both a frame alert
    # and a raw alert on the same synthetic packet.
    (root / "test.yaml").write_text(CONFIG)
    header, records = sticky_connections(tests, (8282,), case="http-sticky-server")
    (root / "test.pcap").write_bytes(header + b"".join(records[8282].values()))
    for group, rules in groups.items():
        (root / "test.rules").write_text(rules)
        yield from sparse_profiles(f"http-server-8282-{group}", (0,), cache=True)

    # Two reordered responses close just before the next connection
    # needs their segments. Individually each connection takes the same
    # number of descriptors even if the release happens too late.
    header, records = sticky_connections(tests, (6269, 6289, 6330))
    for firsts in ((6269, 6330), (6289, 6330), (6269, 6289, 6330)):
        merged = sorted(p for n in firsts for p in records[n].items())
        (root / "test.pcap").write_bytes(header + b"".join(wire for _, wire in merged))
        label = "-".join(map(str, firsts))
        for group in paired:
            (root / "test.rules").write_text(groups[group])
            yield from sparse_profiles(f"http-reuse-{label}-{group}", (128, 512, 2048), cache=True)

    # Keep unmodified captures as a cross-check of unrelated streams,
    # counters and event order, including records at shutdown.
    for capture in HTTP_GAPS:
        shutil.copyfile(tests / capture, root / "test.pcap")
        for group in paired:
            (root / "test.rules").write_text(groups[group])
            label = capture.split("/")[0]
            yield from sparse_profiles(f"{label}-{group}", (0, 128, 2048), cache=True)
