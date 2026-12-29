"""Compare HTTP/1 file inspection, storage rules and TCP depth."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from audit_records import compare
from check_http_ranges import records, streamed_download, streamed_upload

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


def replay(binary, root, out, opts):
    out.mkdir()
    args = [binary, "--runmode", "single", "-c", root / "test.yaml", "-r", root / "test.pcap",
            "-S", root / "test.rules", "-l", out, *opts]
    p = subprocess.run(args, cwd=out, capture_output=True, timeout=45)
    assert p.returncode == 0, (args, p.returncode, p.stderr[:300])
    rows = list(map(json.loads, (out / "eve.json").read_bytes().splitlines()))
    stats = next(r["stats"] for r in reversed(rows) if r["event_type"] == "stats")
    stored = [r for r in rows if r["event_type"] == "fileinfo" and r["fileinfo"]["stored"]]
    objects, _ = records(out, len(stored), bool(stored), check_log=False)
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
    print(f"Matched {count} HTTP depth profiles, file bytes, alerts, file reports and counters")


if __name__ == "__main__":
    check([Path(p).resolve() for p in sys.argv[1:]])
