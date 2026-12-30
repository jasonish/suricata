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


def mix_rules(stream_first):
    # The stream signature and packet match can compete for the last
    # transaction guess on one of the two synthetic packets.
    header = PACKET.replace("sid:1", "sid:8") if stream_first else PACKET
    stream = STREAM.replace("sid:1", "priority:1; sid:2" if stream_first else "sid:2")
    return (header + stream +
            'alert http any any -> any any (http.method; content:"GET"; sid:3;)\n'
            'alert http any any -> any any (http.stat_code; content:"101"; sid:4;)\n')


def mixed_cases(root, tests):
    for case in UPGRADES[:3]:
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
