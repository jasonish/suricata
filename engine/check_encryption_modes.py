"""Compare encrypted protocol transitions, segment allocation and ordered EVE logs."""
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path
import subprocess
import sys
import tempfile

from audit_counters import final
from audit_records import compare
from check_frames import capture_path, http_frame_rules
from replay_corpus import SETTINGS


CONFIG = SETTINGS.replace("threaded: yes", "threaded: no").replace(
    "[flow, stats]", "[flow, stats, alert, anomaly, ssh, tls]")
COUNTERS = ("tcp.", "app_layer.", "ips.", "exception_policy.", "decoder.", "flow.end.",
            "flow.total", "flow_bypassed.", "detect.alert")
MODES = (None, "track-only", "full", "bypass")
STREAM = 'alert tcp any any -> any any (content:"test marker"; sid:1;)\n'
SIZE = 'alert tcp any any -> any any (dsize:>0; sid:2;)\n'
CLIENT = 'alert tcp any any -> any any (flow:established,to_client; sid:3;)\n'
SERVER = 'alert tcp any any -> any any (flow:established,to_server; sid:4;)\n'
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
    captures = ("ssh-newkeys", "ssh-hassh", "ssh-hassh-reassembled", "bypass-ssh-enabled")
    packet = 'alert ssh any any -> any any (sid:5;)\n'
    banner = 'alert tcp any any -> any any (content:"SSH-"; sid:6;)\n'
    rules = (None, "", STREAM, packet, CLIENT, SERVER, SIZE, STREAM + SIZE, STREAM + packet, banner)
    for case, mode, ips, signatures in product(captures, MODES, (False, True), rules):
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


def batch(programs, root, cases, *, validate=False, sum_segments=False, frames=False, http=False, trace=False):
    root.mkdir()
    config = root / "config.yaml"
    settings = CONFIG.replace("ssh, tls]", "ssh, tls, frame]") if frames else CONFIG
    if http:
        settings = settings.replace("ssh, tls", "http, tls")
    if trace:
        # Leave application loggers off so they cannot extend the life
        # of an unfinished transaction or alter the TCP timeout trace.
        settings = settings.replace("anomaly, ssh, tls", "{stream: {all: yes}}")
    if validate or http or trace:
        # Keep all flows through shutdown so the clocks, retirement
        # reasons and flow identities can be compared without projection.
        settings += "\nflow-timeouts:\n"
        for proto in ("tcp", "udp", "icmp", "default"):
            settings += f"  {proto}: {{new: 86400, established: 86400, closed: 86400}}\n"
    config.write_text(settings)

    def pair(item):
        index, profile = item
        protocol, case, mode, ips, signatures, options = profile
        directory = root / str(index)
        directory.mkdir()
        args = ["-c", config, "--no-random", "--runmode=single", "--init-errors-fatal",
                "-r", capture_path(case)]
        if not validate:
            args.extend(("-k", "none"))
        if mode:
            args.extend(("--set", f"app-layer.protocols.{protocol}.encryption-handling={mode}"))
        if ips:
            args.append("--simulate-ips")
        for option in options:
            args.extend(("--set", option))
        if signatures is None:
            args.append("--disable-detection")
        else:
            rules = directory / "test.rules"
            rules.write_text(signatures)
            args.extend(("-S", rules))
        logs = []
        for binary, label in zip(programs, ("reference", "rust")):
            out = directory / label
            out.mkdir()
            with (out / "console").open("wb") as console:
                subprocess.run([binary, "-l", out, *args], stdout=console, stderr=subprocess.STDOUT,
                               check=True, timeout=60)
            logs.append(out / "eve.json")
        changes, records, _ = compare(*logs)
        assert not changes, (index, profile, changes)
        left, right = map(final, logs)
        assert left and right and records, (index, profile, "missing EVE output")
        if sum_segments:
            # The two allocators reclaim acknowledged segments at
            # different times. Compare total descriptors, including
            # reuse. Keep pool and cache separate on the smaller inputs.
            for stats in (left, right):
                stats["tcp.segments"] = sum(stats.pop("tcp.segment_from_" + source, 0)
                                            for source in ("pool", "cache"))
            assert left["tcp.segments"] > 0
        fields = {k: (left.get(k), right.get(k)) for k in left.keys() | right.keys()
                  if k.startswith(COUNTERS) and left.get(k) != right.get(k)}
        assert not fields, (index, profile, fields)
        return records

    with ThreadPoolExecutor(max_workers=4) as workers:
        results = list(workers.map(pair, enumerate(cases)))
    print(f"Matched {len(results)} {root.name} profiles, {sum(results)} EVE records and counters", flush=True)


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
    batch(programs, root / "CONNECT", connect_profiles(), validate=True, sum_segments=True)
    batch(programs, root / "CONNECT-frames", connect_profiles(), validate=True,
          sum_segments=True, frames=True)
    batch(programs, root / "HTTP-depth", http_profiles(), http=True, validate=True, frames=True)
    batch(programs, root / "HTTP-depth-unchecked", http_profiles(), http=True, frames=True)
    batch(programs, root / "HTTP-frame-rules", http_profiles(rules=True), http=True, frames=True)


if __name__ == "__main__":
    check([Path(p).resolve() for p in sys.argv[1:]])
