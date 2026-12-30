"""Compare TCP pickup direction, HTTP file setup and close-wait verdicts."""
from itertools import product
import shutil
import struct

from check_http_shutdown import COUNTERS
from check_protocol import write_stream
from check_transaction_logging import CONFIG


def split_response(path, cut, close):
    message = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nexample.test"
    header = message.index(b"example.test")
    at = {"whole": 0, "status": 10, "headers": header, "body": header + 2}[cut]
    frames = [(1, 24, message[:at])] if at else []
    frames.extend([(1, 24, message[at:]), (0, 16, b"")])
    if close:
        frames.extend([(0, 17, b""), (1, 17, b""), (0, 16, b"")])
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1500, 101))
        write_stream(stream, 0, 80, frames)


def handshake(path, packets, window):
    frames = [(1, 18, b""), (0, 16, b""), (0, 24, b"hello"), (1, 16, b"")]
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1500, 101))
        write_stream(stream, 0, 80, frames[:packets])
        if packets >= 2:
            # Raw IPv4, two fixed-size TCP headers. The second
            # packet supplies the final handshake ACK's window.
            stream.seek(24 + 16 + 40 + 16 + 20 + 14)
            stream.write(struct.pack(">H", window))


def signature(proto, keyword=""):
    return f"alert {proto} any any -> any any ({keyword}sid:1;)\n"


def profile(root, label, rule, inline, policy, raw="yes"):
    (root / "test.rules").write_text(rule)
    opts = ["--no-random", "--init-errors-fatal", "-k", "none", "--set", "stream.midstream=true",
            "--set", "stream.midstream-policy=" + policy, "--set", "stream.reassembly.raw=" + raw]
    if inline:
        opts.append("--simulate-ips")
    name = f"pickup-{label}-{policy}-{'ips' if inline else 'ids'}-{raw}"
    return name, opts, *COUNTERS, "tcp.segment_from_cache"


def trace_cases(root):
    # A single packet reader has a PCAP cursor at shutdown. AutoFP
    # workers do not. Check the final packet and both directions'
    # stream flags with no raw group, a pair or just one side.
    (root / "test.yaml").write_text(CONFIG.replace("alert, flow", "alert, {stream: {all: yes}}, flow"))
    handshake = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    request = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody"
    for count in (1, 3):
        for profile, data in enumerate(([], [(0, 24, b"hello")],
                [(0, 24, request), (1, 24, response)], [(0, 24, request), (1, 24, response), (0, 16, b"")],
                [(0, 24, request)], [(0, 24, request), (1, 16, b"")],
                [(0, 24, request), (1, 16, b""), (1, 24, response)])):
            with (root / "test.pcap").open("wb") as stream:
                stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1500, 101))
                for client in range(count):
                    write_stream(stream, client, 80 if profile >= 2 else 9000, handshake + data)
            stream_rule = 'alert tcp any any -> any any (flow:established,only_stream; content:"body"; sid:1;)\n'
            for rules, rule in enumerate(("", stream_rule,
                    stream_rule.replace("only_stream", "only_stream,to_server"),
                    stream_rule.replace("only_stream", "only_stream,to_client"))):
                (root / "test.rules").write_text(rule)
                for runmode in ("single", "autofp"):
                    for mode in ("ids", "ips"):
                        args = ["-k", "none", "--no-random", "--init-errors-fatal", "--runmode", runmode,
                                "--set", "threading.set-cpu-affinity=yes",
                                "--set", "threading.cpu-affinity.worker-cpu-set.threads=2"]
                        if mode == "ips":
                            args.append("--simulate-ips")
                        yield f"trace-eof-{count}-{profile}-{rules}-{runmode}-{mode}", args, *COUNTERS


def one_sided_cases(root, tests):
    from check_frames import capture_path

    # Include handshakes that begin with either SYN or SYN/ACK,
    # a response ending on a FIN, and an IMAP response with data
    # immediately after the SYN/ACK.
    captures = ("tcp-async-01", "alert-testmyids-async", "http-async-cli",
                "http-async-srv", "http-async", "stream-async/http/stream-async-6063-cli-01",
                "stream-async/http/stream-async-6063-srv-01", "stream-async/stream-async-8339-02",
                "stream-async/stream-async-8339-03")
    trace = "{stream: {all: yes}}, "
    for case in (*captures, "bug-8629-async-oneside"):
        path = (tests / case).resolve()
        shutil.copyfile(capture_path(path), root / "test.pcap")
        smb = case == "bug-8629-async-oneside"
        keyword = "SMB" if smb else "HTTP"
        rules = ("", "alert tcp any any -> any any (flow:established; sid:1;)\n",
                 f'alert tcp any any -> any any (flow:only_stream; content:"{keyword}"; sid:1;)\n')
        options = ("app-layer.protocols.smb.max-tx=3", "app-layer.protocols.smb.max-tx=128") if smb else (
            "stream.midstream=false", "stream.midstream=true")
        loggers = ("", trace, "frame, " + trace) if smb else (trace,)
        for opt, group, log, inline in product(range(2), range(len(rules)), range(len(loggers)), range(2)):
            args = ["-k", "none", "--no-random", "--init-errors-fatal",
                    "--set", options[opt], "--set", "stream.async-oneside=true"]
            if inline:
                args.append("--simulate-ips")
            (root / "test.rules").write_text(rules[group])
            (root / "test.yaml").write_text(CONFIG.replace("alert, flow,", f"alert, {loggers[log]}flow,"))
            yield f"async-{path.name}-{opt}-{group}-{log}-{inline}", args, *COUNTERS, "tcp.segment_from_cache"


def reset_ack_cases(root, tests):
    # An accepted RST with zero ACK can carry a diagnostic. Ensure the
    # pending stream match belongs to the reset instead of a timeout.
    from check_frames import capture_path

    path = (tests / "streamsize-rst-invalid-ack").resolve()
    shutil.copyfile(capture_path(path), root / "test.pcap")
    rules = {
        "off": None,
        "size": (path / "test.rules").read_text(),
        "packet": "alert tcp any any -> any any (flow:established; sid:1;)\n",
        "miss": 'alert tcp any any -> any any (flow:only_stream; content:"marker"; sid:1;)\n',
    }
    checks = ('content:"HTTP"', 'content:"GET"', 'content:"OK"', 'isdataat:1', 'content:!"marker"')
    for direction in ("", "to_server,", "to_client,"):
        for i, check in enumerate(checks):
            name = direction.rstrip(",") or "either"
            rules[f"{name}-{i}"] = f"alert tcp any any -> any any (flow:{direction}only_stream; {check}; sid:1;)\n"

    for name, text in rules.items():
        (root / "test.rules").write_text(text or "")
        for log, extra in enumerate(("", "{stream: {all: yes}}, ", "frame, {stream: {all: yes}}, ")):
            (root / "test.yaml").write_text(CONFIG.replace("alert, flow,", f"alert, {extra}flow,"))
            for inline in (0, 1):
                args = ["-k", "none", "--no-random", "--init-errors-fatal"]
                if text is None:
                    args.append("--disable-detection")
                if inline:
                    args.append("--simulate-ips")
                yield f"reset-ack-{name}-{log}-{inline}", args, *COUNTERS, "tcp.segment_from_cache"


def reset_cases(root):
    # A reset closes an established connection without adding a byte
    # to the parser input. Check the TCP sequence reported on the
    # packet and the stream_size comparison on that same delivery.
    handshake = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    turns = ([], [(0, 24, b"abc"), (1, 16, b"")],
             [(0, 24, b"abc"), (1, 24, b"xyz"), (0, 16, b"")])
    sizes = product(("server", "client"), (1, 2, 4, 5))
    signatures = "".join(
        f"alert tcp any any -> any any (stream_size:{side},=,{size}; sid:{sid};)\n"
        for sid, (side, size) in enumerate(sizes, 1))
    config = CONFIG.replace("alert, flow", "alert, {stream: {all: yes}}, flow")
    (root / "test.yaml").write_text(config)
    for index, direction, flags in product(range(len(turns)), (0, 1), (4, 20)):
        with (root / "test.pcap").open("wb") as stream:
            stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1500, 101))
            write_stream(stream, 0, 9000, handshake + turns[index] + [(direction, flags, b"")])
        for group, rules in enumerate(("", signatures)):
            (root / "test.rules").write_text(rules)
            for mode in ("ids", "ips"):
                options = ["--no-random", "--init-errors-fatal", "-k", "none"]
                if mode == "ips":
                    options.append("--simulate-ips")
                yield f"reset-{index}-{direction}-{flags}-{group}-{mode}", options, *COUNTERS


def cases(root, tests):
    path = root / "test.pcap"
    boot = (("synack", "5"), ("request", "3"), ("response", ""))
    # Each direction has its own timeout packet and logger order.
    trace = "{stream: {all: yes}}"
    for order, loggers in (("first", f"{trace}, alert,"), ("last", f"alert, {trace},")):
        config = CONFIG.replace("alert, flow, stats,", loggers + " flow, stats,")
        assert config != CONFIG
        (root / "test.yaml").write_text(config)
        for packet, source in boot:
            shutil.copyfile(tests / f"alert-testmyids-midstream{source}/input.pcap", path)
            for group, rule in (("none", ""), ("raw", signature("tcp", 'content:"GET"; ')),
                                ("protocol", signature("http"))):
                label = f"{packet}-{order}-{group}"
                for policy, inline, raw in product(("pass-flow", "ignore"), (False, True), ("yes", "no")):
                    yield profile(root, label, rule, inline, policy, raw)

        # A file opened on the first inline packet can retain the
        # default hashes. Receiving headers alone must not select them.
        for cut, close in product(("whole", "status", "headers", "body"), (False, True)):
            split_response(path, cut, close)
            for group, rule in (("none", ""), ("http", signature("http"))):
                label = f"split-{cut}-{int(close)}-{order}-{group}"
                for policy, inline in product(("pass-flow", "ignore"), (False, True)):
                    yield profile(root, label, rule, inline, policy)

    # At the final ACK a smaller window replaces the SYN/ACK window.
    # A later data window instead retains its cumulative right edge.
    for packets, window in product(range(1, 5), (180, 32768, 45000)):
        if packets == 1 and window != 32768:
            continue
        handshake(path, packets, window)
        for policy, inline, raw in product(("pass-flow", "ignore"), (False, True), ("yes", "no")):
            yield profile(root, f"window-{packets}-{window}", "", inline, policy, raw)

    (root / "test.yaml").write_text(CONFIG)
    # TCP header and stream event rules still see a rejected packet.
    shutil.copyfile(tests / "alert-testmyids-midstream/input.pcap", path)
    rules = (("tcp", ""), ("tcp", "flow:established; "), ("tcp", "tcp.flags:A+; "),
             ("tcp", "stream-event:closewait_invalid_ack; "),
             ("tcp", "stream-event:closewait_ack_out_of_window; "),
             ("http", ""), ("http", "flow:established; "), ("tcp", "app-layer-protocol:http; "),
             ("tcp", "flow:to_client; "), ("tcp", "flow:to_server; "))
    for index, (proto, keyword) in enumerate(rules):
        yield profile(root, f"verdict-{index}", signature(proto, keyword), True, "ignore")

    groups = ("", signature("tcp", "flow:to_server; "), signature("tcp", "flow:to_client; "),
              signature("tcp"), signature("http", "flow:to_client; "),
              signature("http", "flow:to_server; "), signature("tcp", 'content:"example"; '),
              signature("udp"))
    for cut in ("whole", "status", "headers", "body"):
        split_response(path, cut, True)
        for index, rule in enumerate(groups):
            yield profile(root, f"shutdown-{cut}-{index}", rule, True, "ignore")
