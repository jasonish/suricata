"""Compare HTTP/1 file inspection, storage rules and TCP depth."""
import gzip
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from audit_records import compare
from check_http_ranges import records, streamed_download, streamed_upload
from check_protocol import write_stream

CONFIG = """%YAML 1.1
---
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert, files, flow, stats]
  - file-store:
      version: 2
      enabled: yes
      force-filestore: yes
      write-fileinfo: yes
"""
WITH_BODIES = CONFIG.replace("[alert, files, flow, stats]",
                             "[{alert: {http-body: yes, http-body-printable: yes}}, files, flow, stats]")
FIRST_RULE = ('alert http any any -> any any (flow:to_server; file.name; '
              'content:"first.txt"; filestore; sid:2;)\n')
MARKER = b"ordinary-late-marker"
SIZES = (">0", "<9000", ">=6000", "6000", "!42", ">7000", "<12000", "4000<>9000",
         "11999", "12100", "<=6000")


def declarations(programs, root):
    count = 0
    for key in ("stream-depth", "max-open-files"):
        for value in ("no", "NO", "bad", "false", "0", "1", "64 KiB", "65536", "65537",
                      "1.5 mb", "4GB", "8tb", "4294967296"):
            outcomes = []
            for binary in programs:
                args = [binary, "-T", "-l", root, "-c", root / "test.yaml", "--set",
                        "stream.reassembly.depth=65536", "--set", f"outputs.1.file-store.{key}={value}"]
                p = subprocess.run(args, text=True, capture_output=True, cwd=root, timeout=30)
                assert p.returncode in (0, 1), (key, value, p.returncode)
                channels = [[line.split(" [", 1)[0] for line in text.splitlines()
                             if line.startswith(("Error:", "Warning: output-filestore:"))]
                            for text in (p.stdout, p.stderr)]
                outcomes.append((p.returncode, channels))
            assert outcomes[0] == outcomes[1], (key, value, outcomes)
            count += 1
    print(f"Matched {count} file-store configuration values, errors and warnings", flush=True)


def rules(reverse, select, sizes=False):
    direction = "to_client" if reverse else "to_server"
    prefix = f"alert http any any -> any any (flow:{direction}; "
    if sizes:
        source = "".join(f"{prefix}filesize:{test}; sid:{sid};)\n"
                         for sid, test in enumerate(SIZES, 1))
    else:
        field = "file.data" if reverse else "http.request_body"
        source = f'{prefix}{field}; content:"{MARKER.decode()}"; sid:1;)\n'
        if not select:
            source += f"{prefix}filesize:>1048576; sid:2;)\n"
    if select:
        source += f'{prefix}file.name; content:"large.txt"; filestore; sid:50;)\n'
    return source


def capture(path, reverse, total, chunk):
    fixture = streamed_download if reverse else streamed_upload
    fixture(path, total, chunk, tail=MARKER)


def options(reverse, inline, body, tcp=0, storage=0, force=True):
    field = "response" if reverse else "request"
    args = ["-k", "none", "--no-random", "--init-errors-fatal",
            "--set", f"app-layer.protocols.http.libhtp.default-config.{field}-body-limit={body}",
            "--set", f"stream.reassembly.depth={tcp}", "--set", f"outputs.1.file-store.stream-depth={storage}",
            "--set", f"outputs.1.file-store.force-filestore={'yes' if force else 'no'}"]
    if inline:
        args.append("--simulate-ips")
    return args


def write_messages(path, messages, chunk):
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    for request, response in messages:
        for side, payload in enumerate((request, response)):
            for offset in range(0, len(payload), chunk):
                frames.extend([(side, 24, payload[offset:offset + chunk]), (1 - side, 16, b"")])
    frames.extend([(1, 17, b""), (0, 17, b""), (1, 16, b"")])
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        write_stream(out, 0, 80, frames)
    return len(frames)


def sample(size):
    data = b"".join(b"temperature sample %06d 32.5 C, normal\n" % i for i in range(size // 32 + 1))
    return data[:size - len(MARKER)] + MARKER


def exchange(name, data, reverse, compress=False, multipart=False):
    mime = "multipart/form-data; boundary=example" if multipart else "text/plain"
    headers = f"Content-Type: {mime}\r\n"
    if compress:
        headers += "Content-Encoding: gzip\r\n"
        data = gzip.compress(data, mtime=0)
    body = (headers + f"Content-Length: {len(data)}\r\n\r\n").encode() + data
    method = "GET" if reverse else "POST" if multipart else "PUT"
    request = f"{method} /{name}.txt HTTP/1.1\r\nHost: sample.local\r\n".encode()
    if reverse:
        return request + b"\r\n", b"HTTP/1.1 200 OK\r\n" + body
    return request + body, b"HTTP/1.1 204 No Content\r\n\r\n"


def multipart_message(sizes):
    parts = []
    for name, size in sizes:
        header = (f'--example\r\nContent-Disposition: form-data; name="upload"; filename="{name}.txt"\r\n'
                  'Content-Type: text/plain\r\n\r\n')
        parts.append(header.encode() + sample(size) + b"\r\n")
    return exchange("first", b"".join(parts) + b"--example--\r\n", False, multipart=True)


def large_forms(root):
    # Small deliveries on a long open part should resume the MIME scan.
    # Keep another part before the large file in the second form.
    for sizes in ((("first", 8388608),), (("first", 12000), ("second", 2097152))):
        write_messages(root / "test.pcap", [multipart_message(sizes)], 1024)
        (root / "test.rules").write_text(FIRST_RULE)
        for inline in (False, True):
            yield f"large-form-{len(sizes)}", options(False, inline, 0)


def transfers(root, group, reverse, selection, chunk=3200):
    if group == "gzip":
        messages = [exchange("large", sample(121000), reverse, compress=True)]
    elif group == "multipart":
        messages = [multipart_message((("first", 12000), ("second", 81000)))]
    else:
        messages = [exchange("first", sample(40500), reverse), exchange("second", sample(81000), reverse)]
    write_messages(root / "test.pcap", messages, chunk)
    direction = "to_client" if reverse else "to_server"
    field = "file.data" if reverse else "http.request_body"
    prefix = f"alert http any any -> any any (flow:{direction}; "
    source = f'{prefix}{field}; content:"{MARKER.decode()}"; sid:1;)\n'
    if "," in selection:
        source += ('alert http any any -> any any (flow:to_server; http.uri; content:"first"; '
                   f'filestore:{selection}; sid:2;)\n')
    elif selection:
        source += f'{prefix}file.name; content:"{selection}.txt"; filestore; sid:2;)\n'
    (root / "test.rules").write_text(source)


def transfer_profiles(root, force=True):
    for reverse in (False, True):
        for chunk in (600, 1600):
            for selection in ("", "large"):
                transfers(root, "gzip", reverse, selection, chunk)
                for body in (0, 49000):
                    for tcp, storage in ((64000, 0), (64000, 100000), (64000, 200000), (0, 0), (0, 66000)):
                        for inline in (False, True):
                            yield f"gzip-{chunk}-{selection}", options(reverse, inline, body, tcp, storage, force)

    for group, reverse, selections in (
            ("keepalive", True, ("", "first", "second")),
            ("keepalive", False, ("", "first", "second")),
            ("scope", False, ("both,tx", "both,flow", "request,tx", "request,flow", "response,tx", "response,flow")),
            ("multipart", False, ("", "first", "second", "request,tx"))):
        for selection in selections:
            transfers(root, group, reverse, selection)
            limits = (0, 6000, 24000) if group == "multipart" else (0, 20000)
            for body in limits:
                for tcp, storage in ((64000, 0), (64000, 100000), (64000, 200000), (0, 0), (0, 66000),
                                     (130000, 170000)):
                    for inline in (False, True):
                        yield f"{group}-{selection}", options(reverse, inline, body, tcp, storage, force)


def completion_profiles(root, force):
    # The first file closes before the first decision. The next file is
    # delivered either in one callback or across several packets.
    for reverse in (False, True):
        direction = "response" if reverse else "request"
        messages = [exchange("first", sample(3000), reverse), exchange("second", sample(7000), reverse)]
        for chunk in (3200, 14000):
            write_messages(root / "test.pcap", messages, chunk)
            for side, scope in ((direction, "tx"), (direction, "flow"), ("both", "flow")):
                rule = f'alert http any any -> any any (filestore:{side},{scope}; sid:1;)\n'
                (root / "test.rules").write_text(rule)
                for body in (1024, 4096):
                    for inline, mode in ((False, "ids"), (True, "ips")):
                        label = f"http-closed-{direction}-{chunk}-{side}-{scope}-{body}-{mode}"
                        yield label, options(reverse, inline, body, 0, 0, force)


def multipart_profiles(root):
    prefix = "app-layer.protocols.http.libhtp.default-config.request-body-"
    for chunk in (512, 1600, 3200, 8192, 14000):
        transfers(root, "multipart", False, "first", chunk)
        body, select = (root / "test.rules").read_text().splitlines(keepends=True)
        for kind, rule in (("body", body), ("file", ""), ("elsewhere", body.replace("-> any any", "-> any 8081"))):
            (root / "test.rules").write_text(rule + select)
            for minimum, window in ((2048, 512), (2048, 4096), (0, 512), (32768, 8192)):
                for inline in (False, True):
                    for force in (False, True):
                        opts = options(False, inline, 0, 0, 0, force)
                        opts.extend(["--set", f"{prefix}minimal-inspect-size={minimum}",
                                     "--set", f"{prefix}inspect-window={window}"])
                        yield f"multipart-{kind}-{chunk}-{minimum}-{window}", opts


def zero_overlap(binary, root):
    # On the reference this short window lost the second file. Keep the
    # full checks for both saved files here, outside the paired count.
    transfers(root, "multipart", False, "first", 512)
    prefix = "app-layer.protocols.http.libhtp.default-config.request-body-"
    expected = {hashlib.sha256(sample(size)).hexdigest() for size in (12000, 81000)}
    for inline in (False, True):
        for force in (False, True):
            opts = options(False, inline, 0, 0, 0, force)
            opts.extend(["--set", f"{prefix}minimal-inspect-size=128",
                         "--set", f"{prefix}inspect-window=0"])
            with tempfile.TemporaryDirectory(dir=root) as temp:
                out = Path(temp) / "rust"
                objects, _, count, _ = replay(binary, root, out, opts)
                assert objects == expected and count == 3, (opts, objects, count)
                rows = list(map(json.loads, (out / "eve.json").read_bytes().splitlines()))
                assert [r["alert"]["signature_id"] for r in rows if r["event_type"] == "alert"] == [2, 1, 2]
    print("Verified both retained multipart files with zero overlap in four Rust runs", flush=True)


def profiles(root):
    for reverse in (False, True):
        for chunk in (600, 1400, 5200, 16000):
            capture(root / "test.pcap", reverse, 12100, chunk)
            for inline in (False, True):
                for select in (False, True):
                    (root / "test.rules").write_text(rules(reverse, select, sizes=True))
                    for body in (0, 6000, 11999, 12100):
                        yield f"size-{chunk}-{select}", options(reverse, inline, body)

        capture(root / "test.pcap", reverse, 1200100, 5100)
        for inline in (False, True):
            for select in (False, True):
                (root / "test.rules").write_text(rules(reverse, select))
                for body in (0, 100000, 1150000, 1350000):
                    yield f"marker-{select}", options(reverse, inline, body)

        capture(root / "test.pcap", reverse, 121000, 5100)
        for inline in (False, True):
            for label, source in (("empty", ""), ("size", rules(reverse, False)), ("rule", rules(reverse, True))):
                (root / "test.rules").write_text(source)
                for body in (0, 49000):
                    for tcp, storage in ((64000, 0), (64000, 100000), (64000, 200000),
                                         (0, 0), (0, 66000), (130000, 200000)):
                        for force in (False, True):
                            yield label, options(reverse, inline, body, tcp, storage, force)

    # Forced storage keeps every file. Check the decoded bytes shown
    # by alerts independently of the complete stored object. Then
    # verify which files an explicit rule actually stores on its own.
    (root / "test.yaml").write_text(WITH_BODIES)
    yield from transfer_profiles(root)
    yield from multipart_profiles(root)
    yield from large_forms(root)
    for force in (False, True):
        yield from completion_profiles(root, force)
    (root / "test.yaml").write_text(CONFIG)
    yield from transfer_profiles(root, force=False)


def replay(binary, root, out, opts):
    run(binary, root, out, opts)
    return collect(out)


def run(binary, root, out, opts, prefix=()):
    out.mkdir()
    args = [*prefix, binary, "--runmode", "single", "-c", root / "test.yaml", "-r", root / "test.pcap",
            "-S", root / "test.rules", "-l", out, *opts]
    p = subprocess.run(args, cwd=out, capture_output=True, timeout=45)
    assert p.returncode == 0, (args, p.returncode, p.stderr[:300])


def collect(out):
    rows = list(map(json.loads, (out / "eve.json").read_bytes().splitlines()))
    stats = next(r["stats"] for r in reversed(rows) if r["event_type"] == "stats")
    stored = [r for r in rows if r["event_type"] == "fileinfo" and r["fileinfo"]["stored"]]
    # Some flows contain both selected and unselected files.
    objects, reports = records(out, len(stored), False, check_log=False)
    assert reports == sorted(stored, key=lambda row: row["fileinfo"]["file_id"])
    return (objects.keys(), stats["http"], stats["detect"]["alert"],
            stats["tcp"]["stream_depth_reached"])


def check(programs):
    count = 0
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        (root / "test.yaml").write_text(CONFIG)
        declarations(programs, root)
        for label, opts in profiles(root):
            with tempfile.TemporaryDirectory(dir=root) as temp:
                paths = [Path(temp) / side for side in ("reference", "rust")]
                values = [replay(p, root, path, opts) for p, path in zip(programs, paths)]
                diff, events, _ = compare(*(path / "eve.json" for path in paths))
                assert events and not diff and values[0] == values[1], (count, label, opts, diff, values)
                count += 1
        (root / "test.yaml").write_text(WITH_BODIES)
        zero_overlap(programs[1], root)
    print(f"Matched {count} HTTP depth profiles, file bytes, alerts, file reports and counters")


if __name__ == "__main__":
    check([Path(p).resolve() for p in sys.argv[1:]])
