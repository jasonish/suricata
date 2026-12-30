"""Replay file selectors with explicit protocol headers and generic TCP rules."""
from collections import Counter
from pathlib import Path
import shutil
import sys
import tempfile

from check_file_metadata import inputs, large_h1, protocol_for, step_h2
from check_transaction_logging import CONFIG
from transaction_replay import compare_order, ordered, replay


def selectors(proto):
    yield "file.data"
    yield "file.magic"
    # An explicit HTTP/2 rule rejects file.name during signature setup.
    if proto != "http2":
        yield "file.name"


def basic(proto, key):
    for test in ('bsize:>0;', 'pcre:"/./s";', 'bsize:>4096;', 'to_lowercase; bsize:>0;',
                 'to_lowercase; content:"text";', 'content:".";', 'content:!"|f8 fd fe fd|";'):
        yield f"{key}; {test}"


def mixed(proto, key):
    for second in ("file.data", "file.name", "file.magic"):
        if second != "file.name" or proto != "http2":
            yield f"{key}; bsize:>0; {second}; bsize:>0;"


def wire(proto, key):
    for test in ('content:"|00|";', 'content:!"|f8 fd fe fd|";', 'content:"|0d 0a|";', 'content:"Hello";'):
        yield f"{test} {key}; bsize:>0;"


def windows(proto, key):
    if key != "file.data":
        return
    for test in ('bsize:>65536;', 'bsize:>1000000;', 'bsize:>2000000;', 'content:"."; offset:55250;',
                 'to_lowercase; content:"a"; offset:42300;', 'bsize:>900000; content:"a"; startswith;',
                 'content:"|00|"; depth:9;', 'content:!"|fa fe fd ff|"; offset:65535;'):
        yield f"{key}; {test}"


def signatures(proto, kind):
    tests = (test for key in selectors(proto) for test in kind(proto, key))
    return "".join(f"alert {proto} any any -> any any ({test} sid:{sid};)\n"
                   for sid, test in enumerate(tests, 1))


def profiles(name, proto):
    if proto == "smb":
        yield from (basic, mixed, wire, windows)
    elif proto in ("nfs", "ftp-data", "http1", "http2"):
        yield from (basic, mixed, wire)


def type_profiles():
    # A scalar test can stop at the first matching object. A missing
    # fast pattern on another buffer can skip type detection entirely.
    yield "exists", ["file.magic; bsize:>0;"]
    yield "miss", ["file.magic; bsize:>512;"]
    yield "fast", ['file.magic; content:"text";']
    yield "pattern", ['file.magic; pcre:"/text/";']
    yield "absent", ['file.magic; pcre:"/ABCDEF/";']
    yield "data", ['file.data; content:"1234567890"; file.magic; bsize:>0;']
    yield "stream", ['content:"1234567890"; file.magic; bsize:>0;']
    yield "both", ["file.magic; bsize:>0;", "file.magic; bsize:>512;"]


def cases(root):
    options = ["--no-random", "--init-errors-fatal", "--set", "stream.midstream=true"]
    for name, capture in inputs(root):
        proto = protocol_for(name)
        for profile in profiles(name, proto):
            for header in (proto, "tcp"):
                (root / "test.rules").write_text(signatures(header, profile))
                label = f"files-{name}-{header}-{profile.__name__}"
                yield label + "-passive", capture, options
                yield label + "-inline", capture, [*options, "--simulate-ips"]

        if name.startswith("range-"):
            for profile, tests in type_profiles():
                signatures_for_type = "".join(f"alert {proto} any any -> any any ({test} sid:{sid};)\n"
                                              for sid, test in enumerate(tests, 1))
                (root / "test.rules").write_text(signatures_for_type)
                label = f"type-{name}-{profile}"
                yield label + "-passive", capture, options
                yield label + "-inline", capture, [*options, "--simulate-ips"]

    # Check that a stream hit can precede file creation, that its
    # direction is retained, and that close retires the file.
    (root / "test.rules").write_text(signatures("http1", wire))
    for separate in (False, True):
        for chunk in (512, 1448, 4096, 5000, 8192):
            for upload in (True, False):
                side = "request" if upload else "response"
                label = f"file-stream-{side}-{chunk}-{'split' if separate else 'together'}"
                path = root / f"{label}.pcap"
                large_h1(path, upload, chunk=chunk, separate=separate, blocks=53)
                yield label + "-passive", path, options
                yield label + "-inline", path, [*options, "--simulate-ips"]

    (root / "test.rules").write_text(signatures("http2", wire))
    for size in (256, 512, 32768, 38400, 65536):
        # Vary the DATA frame size independently of the total size.
        chunks = (256, 512, 1448, 4096, 5000, 8192, 16384) if size == 38400 else (512, 8192)
        for chunk in chunks:
            for upload in (True, False):
                side = "request" if upload else "response"
                for separate in (True, False):
                    label = f"h2-stream-{side}-{size}-{chunk}-{'split' if separate else 'together'}"
                    path = root / f"{label}.pcap"
                    step_h2(path, upload, chunk, separate, size)
                    yield label + "-passive", path, options
                    yield label + "-inline", path, [*options, "--simulate-ips"]


def files(records):
    return [e for e in records if e["event_type"] in ("fileinfo", "alert")]


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="file-buffers.")).resolve()
    print(root, flush=True)
    (root / "check.yaml").write_text(CONFIG)
    (root / "test.yaml").write_text("pcap: test.pcap\n")
    totals = Counter()
    for i, (label, capture, opts) in enumerate(cases(root), 1):
        shutil.copyfile(capture, root / "test.pcap")
        results = [replay(Path(binary).resolve(), root, root, root / (label + suffix), opts)
                   for binary, suffix in ((reference, "-c"), (native, "-rust"))]
        (left, counters), (right, actual) = results
        assert counters == actual, (label, counters, actual)
        compare_order(label, ordered(files(left)), ordered(files(right)))
        totals.update(e["event_type"] for e in files(left))
    print(f"Matched {i} file buffer pairs, {totals['alert']} alerts and {totals['fileinfo']} file records")


if __name__ == "__main__":
    check(*sys.argv[1:])
