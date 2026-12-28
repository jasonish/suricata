"""Compare encrypted protocol transitions, segment allocation and ordered EVE logs."""
from itertools import product
from pathlib import Path
import sys
import tempfile

from check_frames import http_frame_rules
from paired_profiles import SIZE, STREAM, batch


MODES = (None, "track-only", "full", "bypass")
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


def connect_traces():
    # One input covers protocol handoff, an unresolved response at
    # shutdown and ACKs inside gaps. Compare packet, frame and stream
    # logger order with stream rules and with raw inspection disabled.
    for profile in connect_profiles():
        _, _, _, inline, signatures, settings = profile
        if inline:
            continue
        if signatures is None and settings == ("stream.reassembly.depth=256",):
            yield profile
        if signatures == STREAM and settings in ((), ("app-layer.protocols.tls.enabled=no",),
                ("stream.reassembly.depth=39",), ("stream.reassembly.depth=256",),
                ("stream.reassembly.depth=4096",), ("stream.reassembly.depth=8192",)):
            yield profile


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
    batch(programs, root / "CONNECT-stream", connect_traces(), validate=True, frames=True, trace=True)
    batch(programs, root / "HTTP-depth", http_profiles(), http=True, validate=True, frames=True)
    batch(programs, root / "HTTP-depth-unchecked", http_profiles(), http=True, frames=True)
    batch(programs, root / "HTTP-frame-rules", http_profiles(rules=True), http=True, frames=True)


if __name__ == "__main__":
    check([Path(p).resolve() for p in sys.argv[1:]])
