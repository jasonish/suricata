"""Compare encrypted protocol transitions, segment allocation and ordered EVE logs."""
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path
import subprocess
import sys
import tempfile

from audit_counters import final
from audit_records import compare
from check_frames import capture_path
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
    captures = ("bypass-depth-disabled", "tls/tls-cert-issuer", "sslv2-tls-upgrade-01",
                "tls-fragmented-9167", "tls/tls-store-02", "tls/tls-fin-close-data-01",
                "tls-extra-alert", "tls-alpn-log-detect-02")
    packet = 'alert tls any any -> any any (sid:7;)\n'
    rules = (None, "", STREAM, packet, CLIENT, SERVER, SIZE, STREAM + SIZE, STREAM + packet)
    for case, mode, ips, signatures in product(captures, MODES, (False, True), rules):
        yield "tls", case, mode, ips, signatures, ()
    for case, mode, ips, size in product((captures[0], captures[1], captures[-1]),
                                         MODES[1:], (False, True), (128, 512, 1024, 4096, 16384)):
        options = tuple(f"stream.reassembly.{side}-chunk-size={size}" for side in ("toserver", "toclient"))
        yield "tls", case, mode, ips, STREAM, options


def check(programs):
    root = Path(tempfile.mkdtemp(prefix="encryption-modes.", dir="target")).resolve()
    print(root, flush=True)
    config = root / "config.yaml"
    config.write_text(CONFIG)

    def pair(item):
        index, profile = item
        protocol, case, mode, ips, signatures, options = profile
        directory = root / str(index)
        directory.mkdir()
        args = ["-c", config, "--no-random", "-k", "none", "--runmode=single", "--init-errors-fatal",
                "-r", capture_path(case)]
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
        fields = {k: (left.get(k), right.get(k)) for k in left.keys() | right.keys()
                  if k.startswith(COUNTERS) and left.get(k) != right.get(k)}
        assert not fields, (index, profile, fields)
        return records

    with ThreadPoolExecutor(max_workers=4) as workers:
        results = list(workers.map(pair, enumerate(profiles())))
    print(f"Matched {len(results)} encryption profiles, {sum(results)} EVE records and counters")


if __name__ == "__main__":
    check([Path(p).resolve() for p in sys.argv[1:]])
