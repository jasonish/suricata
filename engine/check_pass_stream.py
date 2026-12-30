"""Exercise TCP stream diagnostics and HTTP file state after a pass."""
from itertools import product
import shutil
import struct

from check_protocol import write_stream
from check_transaction_logging import CONFIG


def captures(root, tests):
    # The stock case sends data with both SYNs of a simultaneous
    # open. Neither endpoint negotiated TCP Fast Open.
    path = root / "test.pcap"
    shutil.copyfile(tests / "util-action-tests/util-action-05/input.pcap", path)
    yield "simultaneous"

    handshake = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    end = [(0, 17, b""), (1, 17, b""), (0, 16, b"")]
    hello = [(0, 24, b"hello"), (1, 24, b"world"), (0, 16, b"")]

    def exchange(request):
        return [(0, 24, request),
                (1, 24, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"), (0, 16, b"")]

    get = exchange(b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
    post = exchange(b"POST /submit.txt HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\n\r\nbody")
    for label, port, frames in (
        ("syn", 9000, handshake[:1]),
        ("synack", 9000, handshake[:2]),
        ("handshake", 9000, handshake),
        ("open", 9000, handshake + hello),
        ("closed", 9000, handshake + hello + end),
        ("get", 80, handshake + get),
        ("get-fin", 80, handshake + get + end),
        ("post", 80, handshake + post),
        ("post-fin", 80, handshake + post + end),
        ("persistent-fin", 80, handshake + post * 2 + end),
        ("persistent", 80, handshake + post * 3),
    ):
        with path.open("wb") as stream:
            stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1500, 101))
            write_stream(stream, 0, port, frames)
        yield label


def cases(root, tests):
    config = CONFIG.replace("alert, flow, stats,", "alert, flow, stats, {stream: {all: yes}},")
    assert config != CONFIG and "tls, files," in config
    early = 'pass ip any any -> any any (sid:1;)\n'
    late = 'pass tcp any any -> any any (flow:established; sid:2;)\n'
    raw = 'alert tcp any any -> any any (content:"hello"; sid:5;)\n'
    counters = ("flow.wrk.flows_evicted_needs_work", "flow.wrk.flows_evicted_pkt_inject",
                "tcp.pseudo", "tcp.segment_from_pool", "tcp.segment_from_cache", "tcp.reassembly_gap",
                "detect.alerts_suppressed", "detect.alert_queue_overflow")
    for capture in captures(root, tests):
        for group, rule in (("syn", early), ("syn-raw", early + raw),
                            ("est", late), ("est-raw", late + raw), ("empty", ""), ("raw", raw)):
            (root / "test.rules").write_text(rule)
            variants = [("default", config, [])]
            # When the first packet passes, the reverse direction
            # never applies the rule group's file flags. Check that
            # disabling raw reassembly does not change these hashes.
            if capture in ("get", "get-fin") and rule in (early, early + raw, late, late + raw):
                for force, enabled in product(("", "md5", "sha256"), ("yes", "no")):
                    cfg = config if not force else config.replace(
                        "tls, files,", "tls, {files: {force-hash: [" + force + "]}},")
                    variants.append((f"{force or 'auto'}-{enabled}", cfg,
                                     ["--set", f"stream.reassembly.raw={enabled}"]))
            for variant, yaml, extra in variants:
                (root / "test.yaml").write_text(yaml)
                for mode, flags in (("ids", []), ("ips", ["--simulate-ips"])):
                    name = f"tcp-pass-{capture}-{group}-{variant}-{mode}"
                    yield name, ["--no-random", "--init-errors-fatal", "-k", "none", *extra, *flags], *counters
