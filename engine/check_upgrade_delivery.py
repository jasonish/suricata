"""Compare HTTP upgrades and the change of logger masks on forced DoH2."""
from itertools import permutations, product
import shutil

from check_application_shutdown import GROUPS
from check_frames import capture_path
from check_http_shutdown import COUNTERS
from check_protocol_notifications import upgrade_rules
from check_transaction_logging import CONFIG


OPTIONS = ["-k", "none", "--no-random", "--init-errors-fatal"]
TRACK = (*COUNTERS, "tcp.segment_from_cache")
TRACE = "{stream: {all: yes}}, "
UPGRADES = ("http2-range", "websocket-ping", "websocket-control-frag",
            "http2-h2c-doh2-force-proto-change")
DOH2 = "detect-bidir-doh2-tc-fast-pattern"
PACKET = "alert tcp any any -> any any (flow:established; sid:1;)\n"
STREAM = 'alert tcp any any -> any any (flow:only_stream; content:"HTTP"; sid:1;)\n'


def setup(root, tests, case):
    path = (tests / case).resolve()
    shutil.copyfile(capture_path(path), root / "test.pcap")
    return path


def cases(root, tests):
    # The initial handoff and subsequent detect/log packets use the
    # same alert and frame loggers. Their positions relative to the
    # HTTP transaction and the stream trace must survive the switch.
    for case in (*UPGRADES, DOH2, "subslice/subslice-05", "transform-strip-pseudo-headers"):
        path = setup(root, tests, case)
        groups = {}
        if case in UPGRADES or case == DOH2:
            groups.update(off=None, packet=PACKET, stream=STREAM)
        groups["app"] = upgrade_rules() if case in UPGRADES else (path / "test.rules").read_text()
        for name, rules in groups.items():
            (root / "test.rules").write_text(rules or "")
            for log, extra in enumerate(("", TRACE, "frame, " + TRACE)):
                config = CONFIG.replace("alert, flow,", f"alert, {extra}flow,")
                (root / "test.yaml").write_text(config)
                for inline in (0, 1):
                    args = OPTIONS.copy()
                    if rules is None:
                        args.append("--disable-detection")
                    if inline:
                        args.append("--simulate-ips")
                    yield f"upgrade-log-{path.name}-{name}-{log}-{inline}", args, *TRACK


def logger_cases(root, tests):
    # A SETTINGS transaction can still be pending when DNS takes
    # over. Register HTTP/2, DoH2 and file output independently.
    setup(root, tests, DOH2)
    for mask, frames in product(range(8), range(2)):
        loggers = ("http2", "doh2", "files")
        levels = "".join(name + ", " for bit, name in enumerate(loggers) if mask & (1 << bit))
        extra = ("frame, " if frames else "") + TRACE
        config = CONFIG.replace("http2, doh2, dns, tls, files, ", levels)
        (root / "test.yaml").write_text(config.replace("alert, flow,", f"alert, {extra}flow,"))
        for name, rules in GROUPS.items():
            (root / "test.rules").write_text(rules)
            for inline in (0, 1):
                args = OPTIONS + (["--simulate-ips"] if inline else [])
                yield f"upgrade-doh2-log-{mask}-{frames}-{name}-{inline}", args, *TRACK


def websocket_batches(root, tests):
    # At most 259 simultaneous frames per direction, including the
    # stream. Keep the transaction count independent of frame slots.
    # Check reuse on consecutive ACKs and accumulation on passive drop.
    from check_protocol import write_stream
    import struct
    request = (b"GET /updates HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\n"
               b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\r\n")
    response = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
    config = CONFIG.replace("alert, flow,", "alert, frame, " + TRACE + "flow,")
    (root / "test.yaml").write_text(config)
    for n, batch in ((2, 1), (2, 80), (90, 1), (2, 100), (1, 120), (1, 270)):
        frames = [(0, 2, b""), (1, 18, b""), (0, 16, b""), (0, 24, request), (1, 16, b""),
                  (1, 24, response), (0, 16, b"")]
        frames.extend([(1, 24, b"\x81\x06notice" * batch), (0, 16, b"")] * n)
        with (root / "test.pcap").open("wb") as out:
            out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
            write_stream(out, 0, 80, frames)
        if batch in (100, 270):
            for part, log in product(("pdu", "data", "header"), (True, False)):
                (root / "test.yaml").write_text(config if log else config.replace("frame, ", ""))
                byte = "n" if part == "data" else "|81|"
                rules = f'alert websocket any any -> any any (frame:websocket.{part}; content:"{byte}"; sid:1;)\n'
                (root / "test.rules").write_text(rules)
                for inline in (0, 1):
                    args = OPTIONS + (["--simulate-ips"] if inline else [])
                    yield f"ws-batch-{n}-{batch}-{part}-{int(log)}-{inline}", args, *TRACK, "detect.alert"
            (root / "test.yaml").write_text(config)
        if batch == 270:
            continue
        for action in ("alert", "pass", "drop", "pass:packet", "drop:packet"):
            rules = (f'{action} tcp-stream any any -> any any (content:"|0d|"; sid:1;)\n'
                     'alert tcp any any -> any any (flow:established; sid:2;)\n')
            (root / "test.rules").write_text(rules)
            for inline in (0, 1):
                args = OPTIONS + (["--simulate-ips"] if inline else [])
                yield f"ws-batch-{n}-{batch}-{action.replace(':', '-')}-{inline}", args, *TRACK, "detect.alert"


def action_cases(root, tests):
    # Each side of the handshake contains CR. Check the two synthetic
    # packets and their wire carrier with both packet and flow actions.
    # A silent pass contributes to detect.alert without an EVE alert.
    companions = {
        "payload": "alert tcp any any -> any any (dsize:>0; sid:2;)\n",
        "ip": "alert ip any any -> any any (sid:2;)\n",
        "established": PACKET.replace("sid:1", "sid:2"),
    }
    for case in UPGRADES:
        setup(root, tests, case)
        for action in ("pass", "pass:packet", "drop", "drop:packet", "alert"):
            stream = f'{action} tcp-stream any any -> any any (content:"|0d|"; sid:1;)\n'
            for name, rule in companions.items():
                (root / "test.rules").write_text(stream + rule)
                for log, extra in enumerate(("", "frame, " + TRACE)):
                    config = CONFIG.replace("alert, flow,", f"alert, {extra}flow,")
                    (root / "test.yaml").write_text(config)
                    for inline in (0, 1):
                        args = OPTIONS + (["--simulate-ips"] if inline else [])
                        mode = action.replace(":", "-")
                        yield f"upgrade-{case}-{mode}-{name}-{log}-{inline}", args, *TRACK


def mix_rules(stream_first):
    # The stream signature and packet match can compete for the last
    # transaction guess on one of the two synthetic packets.
    header = PACKET.replace("sid:1", "sid:8") if stream_first else PACKET
    stream = STREAM.replace("sid:1", "priority:1; sid:2" if stream_first else "sid:2")
    return (header + stream +
            'alert http any any -> any any (http.method; content:"GET"; sid:3;)\n'
            'alert http any any -> any any (http.stat_code; content:"101"; sid:4;)\n')


def mixed_cases(root, tests):
    for case in UPGRADES:
        setup(root, tests, case)
        (root / "test.rules").write_text(mix_rules(False))
        for log, order in enumerate(permutations(("alert", "frame", "{stream: {all: yes}}"))):
            cfg = CONFIG.replace("alert, flow,", ", ".join(order) + ", flow,")
            (root / "test.yaml").write_text(cfg)
            for guess, inline in product(range(2), repeat=2):
                args = OPTIONS + (["--set", "detect.guess-applayer-tx=true"] if guess else [])
                if inline:
                    args.append("--simulate-ips")
                yield f"upgrade-mix-{case}-{log}-{guess}-{inline}", args, *TRACK
        cfg = CONFIG.replace("alert, flow,", "alert, frame, " + TRACE + "flow,")
        (root / "test.yaml").write_text(cfg)
        for first, limit, inline in product(range(2), range(4), range(2)):
            (root / "test.rules").write_text(mix_rules(first))
            args = OPTIONS + ["--set", "detect.guess-applayer-tx=true", "--set",
                              f"detect.stream-tx-log-limit={limit}"]
            if inline:
                args.append("--simulate-ips")
            yield f"upgrade-limit-{case}-{first}-{limit}-{inline}", args, *TRACK


def packet_cases(root, tests):
    # Include protocol, frame and file records alongside the alerts
    # compared in check_protocol_packets.py.
    from check_protocol_packets import CAPTURES, PREDICATES, modes

    (root / "test.yaml").write_text(CONFIG + "\npacket-alert-max: 250\n")
    for protocols in ("http http1 websocket", "http http1 http2"):
        rules = "".join(
            f"alert {proto} any any -> any any ({test} sid:{100 * group + n};)\n"
            for group, proto in enumerate(protocols.split())
            for n, test in enumerate(PREDICATES, 1))
        (root / "test.rules").write_text(rules)
        for capture in CAPTURES[protocols]:
            path = tests / capture
            pcap = path if path.suffix == ".pcap" else path / "input.pcap"
            label = pcap.parent.name
            if not label.startswith("websocket") and label != "http2-range":
                continue
            shutil.copyfile(pcap, root / "test.pcap")
            for (limit, guess), inline in product(modes(label), range(2)):
                args = OPTIONS.copy()
                if inline:
                    args.append("--simulate-ips")
                if guess:
                    args.extend(("--set", "detect.guess-applayer-tx=true"))
                if limit is not None:
                    args.extend(("--set", f"detect.stream-tx-log-limit={limit}"))
                yield f"upgrade-proto-{label}-{inline}-{limit}-{int(guess)}", args, *TRACK


def selections(root, name, rules):
    (root / "test.rules").write_text(rules)
    (root / "test.yaml").write_text(CONFIG)
    for inline in (0, 1):
        args = OPTIONS + (["--simulate-ips"] if inline else [])
        yield f"upgrade-select-{name}-{inline}", args, *TRACK


def http1_cases(root, tests):
    from check_app_protocol import web

    # A switching response can have a status and individual fields
    # without advancing the aggregate buffers beyond response_headers.
    flows = ("", "flow:to_server; ", "flow:to_client; ")
    fields = ("http.header", "http.header.raw", "http.header_names", "http.protocol", "http.cookie")
    for case in (*UPGRADES, "http-request-line"):
        setup(root, tests, case)
        for proto in ("http1", "http"):
            rules = "".join(
                f"alert {proto} any any -> any any ({flow}{field}; {test}; sid:{100*d+10*j+k};)\n"
                for d, flow in enumerate(flows)
                for j, field in enumerate(fields) if flow or field != "http.header.raw"
                for k, test in enumerate(("bsize:>0", 'content:"e"; nocase', 'content:"Upgrade"; nocase'), 1))
            yield from selections(root, f"block-{case}-{proto}", rules)

    client = ("http.response_header", "http.response_line", "http.stat_msg")
    for case in ("web", "websocket-ping", "http2-range"):
        if case == "web":
            web(root / "test.pcap")
        else:
            setup(root, tests, case)
        for field in ("http.protocol", "http.header", "http.header_names", "http.connection", *client):
            directions = flows[::2] if field in client else flows
            rules = "".join(
                f"alert http1 any any -> any any ({flow}{field}; {test}; sid:{10*d+k};)\n"
                for d, flow in enumerate(directions)
                for k, test in enumerate(("bsize:>0", 'content:"HTTP"; nocase', 'content:"Upgrade"; nocase'), 1))
            yield from selections(root, f"field-{case}-{field}", rules)


def http2_cases(root, tests):
    # Generic HTTP can start a paired inspection on HTTP/2 before
    # there is enough data to detect DoH2. Include a split POST and
    # contrast http.response_body with a protocol-neutral file.data.
    groups = {
        "basic": ('http.method; content:"GET"', 'http.method; content:"POST"',
                  'http.uri; content:"/"', 'http.stat_code; content:"200"', "http.header; bsize:>0"),
        "headers": tuple(f"http.{field}; bsize:>0" for field in (
            "host", "header_names", "protocol", "content_type", "request_body", "response_body")),
        "files": ("flow:to_server; file.data; bsize:>0", "flow:to_client; file.data; bsize:>0"),
        "body": ("flow:to_client; http.response_body; bsize:>0",),
        "paired": ('http.method; content:"GET"; http.stat_code; content:"200"',
                   'http.method; content:"POST"; http.stat_code; content:"200"',
                   'http.uri; content:"/"; http.stat_code; content:"200"',
                   'http.method; content:"GET"; http.stat_code; content:"101"'),
    }
    for case in (UPGRADES[-1], DOH2, "http2-range", "dns-over-http2",
                 "bug-9117-doh2-split-data", "http2-doh2-tx-log"):
        setup(root, tests, case)
        for name, checks in groups.items():
            arrow = "=>" if name == "paired" else "->"
            for proto in ("http", "http1", "http2", "doh2", "tcp"):
                if proto == "http1" and name != "basic":
                    continue
                rules = "".join(
                    f"alert {proto} any any {arrow} any any ({test}; sid:{sid};)\n"
                    for sid, test in enumerate(checks, 1))
                yield from selections(root, f"{case}-{proto}-{name}", rules)
