"""Check TCP stream and HTTP body outputs in packet and file order."""
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_data import CONFIG
from check_protocol import write_stream


def sample(path, turns, size, close, http):
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i in range(2):
            packets = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
            for n in range(turns):
                sent = bytes([65 + i + n * 3]) * size
                reply = bytes([97 + i + n * 3]) * (size + n)
                if http:
                    sent = (f"POST /file{i}-{n} HTTP/1.1\r\nHost: example.com\r\n"
                            f"Content-Length: {len(sent)}\r\n\r\n").encode() + sent
                    reply = (f"HTTP/1.1 200 OK\r\nContent-Length: {len(reply)}\r\n\r\n").encode() + reply
                pieces = 2 if size > 128 else 1
                for k, body in enumerate((sent, reply)):
                    for j in range(pieces):
                        packets.append((k, 24, body[len(body) * j // pieces:len(body) * (j + 1) // pieces]))
            # Stop on a request or response, sometimes acknowledging
            # only the first portion of the final body.
            if close in ("post", "partpost"):
                del packets[-pieces:]
            if close in ("partpost", "partial"):
                packets.insert(-1, (int(close == "partpost"), 16, b""))
            if close == "hold":
                packets.append((1, 16, b""))
            if close in ("ack", "fin"):
                packets.append((0, 16, b""))
            if close == "fin":
                packets.extend([(1, 17, b""), (0, 17, b""), (1, 16, b"")])
            write_stream(stream, i, 80 if http else 9000, packets)


def data_logs(binary, root, source, label, ips, rules, setting):
    out = root / label
    out.mkdir()
    args = [binary, "-r", source, "-l", out, "-c", root / "test.yaml",
            "--runmode", "single", "-k", "none", "--no-random"]
    if ips:
        args.append("--simulate-ips")
    if setting:
        args.extend(["--set", "stream." + setting])
    if rules is None:
        args.append("--disable-detection")
    else:
        args.extend(["-S", root / f"{rules}.rules"])
    proc = subprocess.run(args, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, (args, proc.stderr[:300])
    return {str(p.relative_to(out)): p.read_bytes() for p in out.rglob("*") if p.is_file()}


def check(reference, rust, root):
    (root / "test.yaml").write_text(CONFIG)
    (root / "empty.rules").write_text("")
    # A rule for an unrelated server port can leave one direction
    # without a matching stream group.
    headers = ("any any -> any 9000", "any 9000 -> any any", "any any <> any 9000", "any any -> any 80")
    for i, header in enumerate(headers):
        (root / f"{i}.rules").write_text(
            f'alert tcp {header} (flow:only_stream; content:"sample"; sid:1;)\n')
    jobs = []
    settings = (None, "reassembly.depth=128", "reassembly.raw=no", "inline=yes", "inline=no")
    ends = ("open", "ack", "fin", "post", "partial", "partpost", "hold")
    for turns, size, end, http in product((1, 3), (16, 512, 8192), ends, (False, True)):
        source = root / f"{turns}-{size}-{end}-{int(http)}.pcap"
        if end in ("open", "ack", "fin"):
            modes = [("empty", setting) for setting in settings]
            if not http:
                modes.extend((rule, None) for rule in (*range(len(headers)), None))
        elif http:
            modes = [("empty", None)]
        else:
            continue
        sample(source, turns, size, end, http)
        for ips, (rule, setting) in product((False, True), modes):
            jobs.append((source, ips, rule, setting))

    def pair(job):
        i, (source, ips, rule, setting) = job
        a, b = [data_logs(binary, root, source, f"{i}-{side}", ips, rule, setting)
                for binary, side in ((reference, "ref"), (rust, "rust"))]
        assert a and "tcp-data.log" in a, job
        if a != b:
            changed = sorted(p for p in a.keys() | b.keys() if a.get(p) != b.get(p))
            raise AssertionError((job, changed))
        return len(a), sum(map(len, a.values()))

    with ThreadPoolExecutor(max_workers=4) as workers:
        counts = list(workers.map(pair, enumerate(jobs)))
    files, size = map(sum, zip(*counts))
    print(f"Matched {len(jobs)} stream logging pairs, {files} files and {size} bytes")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="target", prefix="stream-logs.") as tmp:
        check(*sys.argv[1:], Path(tmp).resolve())
