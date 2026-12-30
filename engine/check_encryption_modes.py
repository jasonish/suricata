"""Compare encrypted protocol transitions, segment allocation and ordered EVE logs."""
from itertools import product
from pathlib import Path
import shutil
import sys
import tempfile

from check_frames import capture_path, http_frame_rules
from check_http_shutdown import COUNTERS
from check_transaction_logging import CONFIG
from paired_profiles import SIZE, STREAM, batch


MODES = (None, "track-only", "full", "bypass")
CLIENT = 'alert tcp any any -> any any (flow:established,to_client; sid:3;)\n'
SERVER = 'alert tcp any any -> any any (flow:established,to_server; sid:4;)\n'
SSH_CAPTURES = ("ssh-newkeys", "ssh-hassh", "ssh-hassh-reassembled", "bypass-ssh-enabled")
TLS_CAPTURES = ("bypass-depth-disabled", "tls/tls-cert-issuer", "sslv2-tls-upgrade-01",
                "tls-fragmented-9167", "tls/tls-store-02", "tls/tls-fin-close-data-01",
                "tls-extra-alert", "tls-alpn-log-detect-02")
DETECTION = """alert tcp any any -> any any (app-layer-protocol:failed; sid:91;)
alert tcp any any -> any any (app-layer-protocol:http; sid:92;)
alert tcp any any -> any any (app-layer-protocol:unknown; sid:93;)
alert tcp any any -> any any (dsize:>0; sid:94;)
alert tcp any any -> any any (stream-event:reassembly_seq_gap; sid:95;)
"""


def profiles():
    # The final ACK carrying data can disable reassembly before its own
    # payload enters the window. Include both directions of the final FIN.
    packet = 'alert ssh any any -> any any (sid:5;)\n'
    banner = 'alert tcp any any -> any any (content:"SSH-"; sid:6;)\n'
    rules = (None, "", STREAM, packet, CLIENT, SERVER, SIZE, STREAM + SIZE, STREAM + packet, banner)
    for case, mode, ips, signatures in product(SSH_CAPTURES, MODES, (False, True), rules):
        yield "ssh", case, mode, ips, signatures, ()
    # Vary the point at which an acknowledged stream can return its
    # segment descriptors, with and without the inline history window.
    for mode, ips, size in product(MODES[1:], (False, True), (128, 512, 1024, 4096, 16384)):
        options = tuple(f"stream.reassembly.{side}-chunk-size={size}" for side in ("toserver", "toclient"))
        yield "ssh", "ssh-hassh-reassembled", mode, ips, STREAM, options

    # Exercise partial records, upgrades, close notification and a
    # ChangeCipherSpec delivered on the ACK of the opposite direction.
    packet = 'alert tls any any -> any any (sid:7;)\n'
    rules = (None, "", STREAM, packet, CLIENT, SERVER, SIZE, STREAM + SIZE, STREAM + packet)
    for case, mode, ips, signatures in product(TLS_CAPTURES, MODES, (False, True), rules):
        yield "tls", case, mode, ips, signatures, ()
    subset = (TLS_CAPTURES[0], TLS_CAPTURES[1], TLS_CAPTURES[-1])
    for case, mode, ips, size in product(subset, MODES[1:], (False, True), (128, 512, 1024, 4096, 16384)):
        options = tuple(f"stream.reassembly.{side}-chunk-size={size}" for side in ("toserver", "toclient"))
        yield "tls", case, mode, ips, STREAM, options


def trace_profiles():
    for profile in profiles():
        _, _, _, _, signatures, options = profile
        if not options and signatures in (None, "", STREAM, SIZE):
            yield profile

    # Compare both synthetic packets during HTTP upgrades and the
    # direction of the first probe afterwards. Keep ordinary parser
    # deliveries as controls for raw inspection, pruning and EOF.
    captures = ("websocket-compressed", "websocket-ping", "http-connect/http-connect-fragmented",
                "http2-range", "imap", "nfs3-inorder-partial-completion", "rdp-protocol",
                "ssh-banner-only", "ssh-frames", "pop3", "modbus", "dns/dns-tcp-www-google-com",
                "dns/dns-tcp-multirequest-buffer", "http-request-line", "alert-distance-within-1",
                "detect-ftp/ftp-active-dynamic_port-01", "smb-version-keyword", "mqtt-binary-message",
                "dnp3/dnp3-del-measure", "detect-ldap-attribute")
    for case, ips, signatures in product(captures, (False, True), (None, "", STREAM, SIZE)):
        yield "tcp", case, None, ips, signatures, ()


def depth_profiles(*, rules=False):
    # Exercise records that end immediately before or after the
    # threshold. Acknowledgements govern passive parser delivery.
    sizes = (32, 64, 128, 256, 512, 1024, 2048, 4096, 8192)
    record = ('alert tls any any -> any any (frame:tls.pdu; content:"|03|"; sid:61;)\n'
              'alert tls any any -> any any (frame:tls.hdr; content:"|03|"; sid:62;)\n')
    stream = 'alert tcp any any -> any any (frame:tls.stream; content:"|03|"; sid:63;)\n'
    signatures = (record, stream, record + stream) if rules else (DETECTION,)
    for rule, case, ips, size in product(signatures, TLS_CAPTURES, (False, True), sizes):
        yield "tls", case, None, ips, rule, (f"stream.reassembly.depth={size}",)


def connect_profiles():
    # The same input carries CONNECT, direct connections, missing
    # prefixes and late resets. Validate checksums on the original wire
    # packets, including those that can only trigger packet rules.
    settings = [(), ("app-layer.protocols.tls.enabled=no",)]
    settings.extend((f"stream.reassembly.depth={n}",) for n in (39, 128, 256, 512, 768, 1024, 1536, 2048, 4096, 8192))
    for ips, signatures, options in product((False, True), (None, DETECTION, STREAM), settings):
        yield "tls", "bug-2482-01", None, ips, signatures, options


def http_profiles(*, rules=False):
    # Probe the same prefixes before and after an HTTP CONNECT. Some
    # handshakes need checksum validation disabled to reach the parser.
    cases = ("alert-testmyids-frames", "http-gap-simple-frames", "http-gap-simple-frames-ips",
             "alert-distance-within-1", "bug-7390", "http-connect/http-connect-simple",
             "http-connect/http-connect-fragmented", "http-connect/http-connect-tls",
             "http-connect/http-connect-fail", "http1-connect-second-9201",
             "iponly-midstream-01", "uricontent/detect-uricontent-06")
    records, stream = http_frame_rules()
    groups = (None, records, stream, records + stream) if rules else (DETECTION,)
    depths = (32, 64, 128, 256, 512, 768, 1024, 1536, 2048, 4096, 8192)
    for signatures, case, ips, size in product(groups, cases, (False, True), depths):
        yield "http", case, None, ips, signatures, (f"stream.reassembly.depth={size}",)


def pass_cases(root, tests):
    """Keep the selected TCP rule groups through a pass and a subsequent close."""
    case = tests / "feature-5976-zero-stats-01"
    shutil.copyfile(capture_path(case.resolve()), root / "test.pcap")
    base = (case / "suricata.yaml").read_text().replace("null-values: false", "null-values: true")
    raw = (case / "test.rules").read_text()
    allow, deny = raw.splitlines()[:2]
    groups = (raw, allow, deny, allow + "\n" + deny, allow.replace("pass ", "alert "),
              deny.replace("drop ", "alert "), deny.replace("drop ", "pass "), "")
    for group, lines in enumerate(groups):
        (root / "test.rules").write_text(lines + "\n")
        for log in range(4):
            cfg = base if log % 2 == 0 else base.replace("        - tls:\n            extended: yes\n", "")
            if log >= 2:
                cfg = cfg.replace("        - flow", "        - {stream: {all: yes}}\n        - flow")
            (root / "test.yaml").write_text(cfg)
            for runmode, mode in product(("single", "autofp"), ("ips", "ids")):
                args = ["-k", "none", "--no-random", "--init-errors-fatal", "--runmode", runmode,
                        "--set", "threading.set-cpu-affinity=yes", "--set", "threading.cpu-affinity.worker-cpu-set.threads=2"]
                if mode == "ips":
                    args.append("--simulate-ips")
                yield f"tls-pass-{group}-{log}-{runmode}-{mode}", args, *COUNTERS


def transition_cases(root, tests):
    """Compare stream traces, alerts and transaction order on the two flush packets."""
    config = CONFIG.replace("alert, flow,", "alert, {stream: {all: yes}}, flow,")
    (root / "test.yaml").write_text(config)
    for proto, captures in (("ssh", SSH_CAPTURES), ("tls", TLS_CAPTURES)):
        for index, case in enumerate(captures):
            shutil.copyfile(capture_path((tests / case).resolve()), root / "test.pcap")
            for group, action in enumerate(("", "alert", "pass")):
                rules = f"{action} {proto} any any -> any any (sid:1;)\n" if action else ""
                (root / "test.rules").write_text(rules)
                for mode, inline in product(MODES, (False, True)):
                    args = ["-k", "none", "--no-random", "--init-errors-fatal"]
                    if mode:
                        args.extend(("--set", f"app-layer.protocols.{proto}.encryption-handling={mode}"))
                    if inline:
                        args.append("--simulate-ips")
                    yield f"{proto}-ack-{index}-{group}-{mode or 'default'}-{int(inline)}", args, *COUNTERS


def repeat_cases(root, tests):
    """Preserve the field selection and resumption setting of each TLS logger."""
    cases = ("tls/tls-cert-issuer", "sslv2-tls-upgrade-01", "tls/tls-fin-close-data-01", "tls-alpn-log-detect-02")
    loggers = ("tls", "{tls: {extended: yes}}", "{tls: {custom: [version]}}",
               "{tls: {session-resumption: no, custom: [version, serial]}}")
    for index, case in enumerate(cases):
        shutil.copyfile(capture_path((tests / case).resolve()), root / "test.pcap")
        for group, rules in enumerate(("", "alert tls any any -> any any (sid:1;)\n")):
            (root / "test.rules").write_text(rules)
            for i, j in ((0, 0), (0, 1), (1, 0), (1, 1), (2, 3), (3, 2), (1, 2), (2, 0)):
                cfg = CONFIG.replace("dns, tls, files", f"dns, {loggers[i]}, {loggers[j]}, files")
                (root / "test.yaml").write_text(cfg)
                for inline in (False, True):
                    args = ["-k", "none", "--no-random", "--init-errors-fatal"]
                    if inline:
                        args.append("--simulate-ips")
                    yield f"tls-log-{index}-{group}-{i}-{j}-{int(inline)}", args, *COUNTERS


def close_cases(root, tests):
    """Check frame and TCP logging during passive and inline shutdown."""
    both = "pass tls any any -> any any (sid:1;)\n"
    reply = "pass tls any any -> any any (flow:to_client; sid:1;)\n"
    request = "pass tls any any -> any any (flow:to_server; sid:1;)\n"
    tcp = "pass tcp any any -> any any (flow:established; sid:1;)\n"
    alert = both.replace("pass ", "alert ")
    drop = both.replace("pass ", "drop ")
    close = ("tls-extra-alert", "sslv2-tls-upgrade-01", "tls/tls-fin-close-data-01", "tls/tls-cert-issuer")
    delivery = ("tls/tls-client-hello-frag-01", "tls/tls-certs-alert", "tls-fragmented-9167", "tls/tls-store-02",
                "tls-alpn-log-detect-02", "tls/tls-cert-chain-len", "tls/tls13-draft28-frames", "tls-dual-match-sni-cert")
    profiles = (
        ("close", close, (both, reply, request, tcp, alert, drop), ("", "tls, ", "frame, ", "frame, tls, ")),
        ("delivery", delivery, (alert, drop, reply.replace("pass ", "drop "), request.replace("pass ", "drop "),
                                tcp.replace("pass ", "drop "), both), ("", "frame, ")),
    )
    for label, captures, groups, outputs in profiles:
        for index, case in enumerate(captures):
            shutil.copyfile(capture_path((tests / case).resolve()), root / "test.pcap")
            for group, rules in enumerate(groups):
                (root / "test.rules").write_text(rules)
                for log, logger in enumerate(outputs):
                    cfg = CONFIG.replace("alert, flow,", f"alert, {logger}{{stream: {{all: yes}}}}, flow,")
                    (root / "test.yaml").write_text(cfg)
                    for inline in (False, True):
                        args = ["-k", "none", "--no-random", "--init-errors-fatal"]
                        if inline:
                            args.append("--simulate-ips")
                        yield f"tls-{label}-{index}-{group}-{log}-{int(inline)}", args, *COUNTERS


def ssh_delivery_cases(root, tests):
    """Track frame order across NEWKEYS, FIN, reset and worker EOF."""
    opts = ["-k", "none", "--no-random", "--init-errors-fatal", "--set", "decoder.vxlan.enabled=true"]
    captures = ("vxlan-decoder-03", "ssh-hassh", "ssh-newkeys", "ssh-hassh-reassembled",
                "bypass-ssh-enabled", "ssh-frames")
    groups = ("", "alert ssh any any -> any any (sid:1;)\n",
              "alert tcp any any -> any any (flow:established; sid:1;)\n",
              'alert tcp any any -> any any (flow:only_stream; content:"SSH"; sid:1;)\n')
    outputs = ("{stream: {all: yes}}, ", "frame, {stream: {all: yes}}, ")
    # The per-side stream flush also delivers alerts combining TCP
    # data with a transaction selector. Check the position of the SSH
    # record between the two batches with and without frame logging.
    from check_transaction_buffers import fields, ruleset, ssh_fields
    mixed = tuple(ruleset("ssh", checks("ssh.software")) for checks in (fields, ssh_fields))
    profiles = [("wire-ssh", captures, groups, outputs, opts),
                ("mixed-ssh", captures[1:], mixed, ("", *outputs),
                 [*opts, "--set", "stream.midstream=true", "--set", "app-layer.protocols.template.enabled=yes"]),
                ("nodetect-ssh", captures[:-1], ("",), ("", *outputs), opts + ["--disable-detection"])]
    for label, cases, declarations, logs, options in profiles:
        for index, case in enumerate(cases):
            shutil.copyfile(capture_path((tests / case).resolve()), root / "test.pcap")
            for group, rules in enumerate(declarations):
                (root / "test.rules").write_text(rules)
                prefix = f"{label}-{index}-{group}" if len(declarations) > 1 else f"{label}-{index}"
                for log, extra in enumerate(logs):
                    (root / "test.yaml").write_text(CONFIG.replace("alert, flow,", f"alert, {extra}flow,"))
                    for m, mode in enumerate(("track-only", "full", "bypass")):
                        for ips in (0, 1):
                            args = options + ["--set", "app-layer.protocols.ssh.encryption-handling=" + mode]
                            if ips:
                                args.append("--simulate-ips")
                            yield f"{prefix}-{log}-{m}-{ips}", args, *COUNTERS
                            if label != "mixed-ssh" or log or mode == "bypass":
                                continue
                            for size in (128, 512, 1024):
                                chunks = [item for side in ("toserver", "toclient")
                                          for item in ("--set", f"stream.reassembly.{side}-chunk-size={size}")]
                                yield f"chunk-{prefix}-{size}-{m}-{ips}", args + chunks, *COUNTERS


def connect_reset_cases(root, tests):
    """Mixed CONNECT and direct TLS flows share the worker segment cache."""
    from paired_profiles import configuration

    shutil.copyfile(capture_path((tests / "bug-2482-01").resolve()), root / "test.pcap")
    for trace in (False, True):
        (root / "test.yaml").write_text(configuration(validate=True, frames=True, trace=trace))
        for group, signatures in enumerate((None, DETECTION, STREAM)):
            (root / "test.rules").write_text(signatures or "")
            for inline in (False, True):
                args = ["--no-random", "--init-errors-fatal"]
                if signatures is None:
                    args.append("--disable-detection")
                if inline:
                    args.append("--simulate-ips")
                yield f"connect-reset-{int(trace)}-{group}-{int(inline)}", args, *COUNTERS, "tcp.segment_from_cache"


def check(programs):
    root = Path(tempfile.mkdtemp(prefix="encryption-modes.", dir="target")).resolve()
    print(root, flush=True)
    batch(programs, root / "encryption", profiles())
    batch(programs, root / "stream-trace", trace_profiles(), trace=True)
    batch(programs, root / "TLS-depth", depth_profiles(), validate=True)
    # Frame consumers retain a sliding window across ACKs and protocol
    # changes, including when a packet reaches depth on its own side.
    batch(programs, root / "TLS-frame-depth", depth_profiles(), validate=True, frames=True)
    for log in (False, True):
        batch(programs, root / ("TLS-frame-rules" + ("-log" if log else "")),
              depth_profiles(rules=True), validate=True, frames=log)
    batch(programs, root / "CONNECT", connect_profiles(), validate=True)
    batch(programs, root / "CONNECT-frames", connect_profiles(), validate=True,
          frames=True)
    # The stream logger also observes the two synthetic deliveries at
    # handoff, any final probe and ACKs in gaps. Compare each profile
    # with both frame and stream logging active in the same output.
    batch(programs, root / "CONNECT-stream", connect_profiles(), validate=True, frames=True, trace=True)
    batch(programs, root / "HTTP-depth", http_profiles(), http=True, validate=True, frames=True)
    batch(programs, root / "HTTP-depth-unchecked", http_profiles(), http=True, frames=True)
    batch(programs, root / "HTTP-frame-rules", http_profiles(rules=True), http=True, frames=True)


if __name__ == "__main__":
    check([Path(p).resolve() for p in sys.argv[1:]])
