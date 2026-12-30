"""Compare file type, digest and storage metadata across simultaneous outputs."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_file_xff import fixture
from check_http_ranges import frame, large_h2, two_ranges
from check_protocol import write_stream

TESTS = Path(__file__).resolve().parents[3] / 'verify/master/tests'
SHARES = {
    'nfs3-01': 'nfs',
    'nfs3-ooo-fill-completion': 'nfs',
    'nfs4-01': 'nfs',
    'smb2-async-read': 'smb',
    'smb2-file-overlap': 'smb',
    'smb1-ooo-write-queue-cnt': 'smb',
    'smb2-ooo-write-queue-cnt': 'smb',
}
SV = {
    **{name: f"{name}/input.pcap" for name in SHARES},
    'slices': 'lua-scfileinfo/filecontainer-http-slice.pcap',
    'truncated': 'filestore-filecontainer-http/filecontainer-http.pcap',
    'ftp': 'output-eve-ftp-data/input.pcap',
    'mail': 'lua/lua-file-store-id-smtp-attach/input.pcap',
    'attachment': 'smtp-file-data-01/input.pcap',
}


LOGGER = r"""
local files = require("suricata.file")
local config = require("suricata.config")
local out
function init(args) return {type = "file"} end
function setup(args)
    out = assert(io.open(config.log_path() .. "/file.log", "a"))
end
function log(args)
    local f = files.get_file()
    out:write(f:file_id(), "\t", f:tx_id(), "\t", tostring(f:name()), "\t", f:size(), "\t", f:get_state(),
        "\t", tostring(f:is_stored()), "\t", tostring(f:magic()), "\t", tostring(f:md5()),
        "\t", tostring(f:sha1()), "\t", tostring(f:sha256()), "\n")
end
function deinit(args) out:close() end
"""


def large_h1(path, upload, *, chunk=8192, separate=False, blocks=352):
    body = bytes(range(256)) * blocks
    header = f"Content-Type: application/octet-stream\r\nContent-Length: {len(body)}\r\n\r\n".encode()
    request = (b"POST" if upload else b"GET") + b" /plain.bin HTTP/1.1\r\nHost: sample.local\r\n"
    reply = b"HTTP/1.1 200 OK\r\n"
    stream = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    for direction, message in enumerate((request, reply)):
        carries_body = (direction == 0) == upload
        data = message + (header + body if carries_body else b"Content-Length: 0\r\n\r\n")
        if separate and carries_body:
            stream += [(direction, 24, message + header), (1 - direction, 16, b"")]
            data = body
        for offset in range(0, len(data), chunk):
            stream += [(direction, 24, data[offset:offset + chunk]), (1 - direction, 16, b"")]
    stream += [(1, 17, b""), (0, 17, b""), (1, 16, b"")]
    with path.open("xb") as out:
        out.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        write_stream(out, 0, 80, stream)


def upload_h2(path):
    headers = b"\x83\x86\x84\x01\x0bexample.org"
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    settings = frame(4, 0, 0, struct.pack(">HI", 4, 131072))
    window = frame(8, 0, 0, struct.pack(">I", 65536))
    stream = [(0, 2, b""), (1, 18, b""), (0, 16, b""), (0, 24, preface + frame(4)),
              (1, 24, settings + frame(4, 1) + window),
              (0, 24, frame(4, 1) + frame(1, 4, 1, headers)), (1, 16, b"")]
    data = bytes(range(256)) * 352
    for offset in range(0, len(data), 8192):
        chunk = data[offset:offset + 8192]
        stream.append((0, 24, frame(0, int(offset + len(chunk) == len(data)), 1, chunk)))
        stream.append((1, 16, b""))
    stream += [(1, 24, frame(1, 5, 1, b"\x88")), (0, 16, b""),
               (1, 17, b""), (0, 17, b""), (1, 16, b"")]
    with path.open("xb") as out:
        out.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        write_stream(out, 0, 80, stream)


def step_h2(path, upload, chunk, separate, size):
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    headers = (b"\x83" if upload else b"\x82") + b"\x86\x84\x01\x0bexample.org"
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b""),
              (0, 24, preface + frame(4)), (1, 24, frame(4) + frame(4, 1)),
              (0, 24, frame(4, 1) + frame(1, 4 if upload else 5, 1, headers))]
    if not upload:
        frames.append((1, 24, frame(1, 4, 1, b"\x88")))
    direction = int(not upload)
    if separate:
        frames.append((1 - direction, 16, b""))
    data = (bytes(range(256)) * ((size + 255) // 256))[:size]
    for i in range(0, len(data), chunk):
        body = frame(0, int(i + chunk >= len(data)), 1, data[i:i + chunk])
        if i == 0 and not separate:
            body = frames.pop()[2] + body
        frames.extend([(direction, 24, body), (1 - direction, 16, b"")])
    if upload:
        frames.extend([(1, 24, frame(1, 5, 1, b"\x88")), (0, 16, b"")])
    frames.extend([(1, 17, b""), (0, 17, b""), (1, 16, b"")])
    with path.open("xb") as out:
        out.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        write_stream(out, 0, 80, frames)


def inputs(root):
    for name in ("upload", "download"):
        path = root / f"{name}.pcap"
        fixture(path, name == "upload")
        yield name, path
    for h2 in (False, True):
        for order in ((0, 1), (1, 0)):
            name = f"range-{int(h2)}-{order[0]}"
            path = root / f"{name}.pcap"
            two_ranges(path, order, False, h2=h2)
            yield name, path
    for name in ("request", "response"):
        path = root / f"{name}.pcap"
        large_h1(path, name == "request")
        yield name, path
    upload_h2(root / "h2-request.pcap")
    yield "h2-request", root / "h2-request.pcap"
    large_h2(root / "large.pcap")
    yield "large", root / "large.pcap"
    for name, relative in SV.items():
        yield name, TESTS / relative


def configuration(root, case):
    store = case in ("store", "eve", "both", "plain")
    eve_magic = case in ("eve", "memory")
    eve_hash = "md5, SHA1, sha256" if eve_magic else "md5" if case == "both" else ""
    second = "force-magic: on, force-hash: [sha1]" if case == "both" else ""
    forced = case in ("store", "disabled", "no-detection")
    return f"""%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      filename: first.json
      types:
        - alert:
        - files:
            force-magic: {"yes" if eve_magic else "no"}
            force-hash: [{eve_hash}]
  - eve-log:
      enabled: yes
      filename: second.json
      types:
        - files: {{{second}}}
  - lua:
      enabled: yes
      scripts-dir: {root}
      scripts: [file.lua]
  - file-store:
      enabled: {"yes" if store else "no"}
      version: 2
      write-fileinfo: yes
      force-filestore: yes
      force-magic: {"true" if forced else "false"}
      force-hash: [{"md5, sha1" if forced else ""}]
"""


def replay(binary, root, capture, out, case, inline, overrides):
    out.mkdir()
    rules = ["--disable-detection"] if case == "no-detection" else ["-S", root / "test.rules"]
    cmd = [binary, "-c", root / "test.yaml", "-l", out, *rules,
           "-r", capture, "-k", "none", "--no-random", "--runmode=single"]
    for override in overrides:
        cmd.extend(("--set", override))
    if inline:
        cmd.append("--simulate-ips")
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=20)
    assert proc.returncode == 0, (cmd, proc.stderr[-320:])
    first, second = (list(map(json.loads, (out / name).read_text().splitlines()))
                     for name in ("first.json", "second.json"))
    lua = (out / "file.log").read_text().splitlines()
    assert [e for e in first if e["event_type"] == "fileinfo"] == second, out
    assert len(second) == len(lua) > 0, (out, len(second), len(lua))
    sidecars, objects = {}, {}
    for path in (out / "filestore").rglob("*"):
        if not path.is_file():
            continue
        if path.parent == out / "filestore/tmp":
            # The reference leaves this unfinished write in its private staging
            # directory. Only compare published files and their metadata.
            assert capture == TESTS / "nfs3-01/input.pcap" and path.stat().st_size == 17, path
            continue
        if path.suffix == ".json":
            sidecars[path.relative_to(out)] = json.loads(path.read_text())
        else:
            data = path.read_bytes()
            assert sha256(data).hexdigest() == path.name, (out, path.name)
            objects[path.relative_to(out)] = data
    stored = [e for e in second if e["fileinfo"]["stored"]]
    if case in ("disabled", "rule", "memory", "no-detection"):
        assert not objects and not sidecars and not stored, out
    elif case == "no-sidecars":
        assert objects and not sidecars and stored == second, out
    else:
        if case != "select":
            assert stored == second and objects, out
        assert len(stored) == len(sidecars), out
        assert {p.name for p in objects} == {e["fileinfo"]["sha256"] for e in stored}, out
        for record in sidecars.values():
            if record in second:
                continue
            info = record["fileinfo"]
            # A short unfinished share can reach the store before EVE
            # classifies it. Compare both channels exactly between binaries.
            assert capture.parent.name in SHARES and info["state"] == "TRUNCATED", out
            assert info["size"] < 512 and "magic" not in info, out
            assert any({**e, "fileinfo": {k: v for k, v in e["fileinfo"].items() if k != "magic"}}
                       == record for e in second), out
    return first, lua, sidecars, objects


def protocol_for(name):
    protocol = "http1"
    if name in SHARES:
        protocol = SHARES[name]
    elif name in ("large", "h2-request") or name.startswith("range-1-"):
        protocol = "http2"
    elif name in ("mail", "attachment"):
        protocol = "smtp"
    elif name == "ftp":
        protocol = "ftp-data"
    return protocol


def rules_for(name):
    protocol = protocol_for(name)
    # Match the system database on this host. Results are compared
    # directly and never hard-code its MIME or descriptive strings.
    for header in (protocol, "tcp"):
        yield "".join(f'alert {header} any any -> any any (file.magic; content:"{word}"; '
                      f'nocase; sid:{i};)\n' for i, word in enumerate(("text", "data", "image"), 1))
    if name in ("upload", "download", "large"):
        other = "http2" if protocol == "http1" else "http1"
        yield f'alert {other} any any -> any any (file.magic; content:"text"; sid:1;)\n'
        for port in ("any 81 -> any any", "any any -> any 81", "any 80 -> any any", "any any -> any 80"):
            yield f'alert http {port} (file.magic; content:"text"; sid:1;)\n'
        for direction in ("to_server", "to_client"):
            yield (f'alert http any any -> any any (flow:{direction}; file.magic; '
                   'content:"text"; sid:1;)\n')


def cases(name):
    if name.startswith("nfs"):
        yield "no-detection", False, "", ()
    for case in ("disabled", "store", "memory", "eve", "both", "plain"):
        yield case, False, "", ()
    for rules in rules_for(name):
        for inline in (False, True):
            yield "rule", inline, rules, ()
    if name in ("upload", "download", "request", "response"):
        # An early alert, the first inspection of a file, and file
        # completion can fall on three different deliveries.
        side = "request" if name in ("upload", "request") else "response"
        small = name in ("upload", "download")
        needle = "exa" if small else "|00 01 02|"
        key = f"app-layer.protocols.http.libhtp.default-config.{side}-body-limit"
        checks = (("file.name", "."), ("file.data", needle), (f"http.{side}_body", needle))
        rules = "".join(f'alert http any any -> any any ({field}; content:"{pattern}"; sid:{sid};)\n'
                        for sid, (field, pattern) in enumerate(checks, 1))
        for inline in (False, True):
            for limit in ((None, 4) if small else (None, 512, 16384, 0)):
                yield "eve", inline, rules, () if limit is None else (f"{key}={limit}",)
    if name in ("request", "response", "large", "h2-request"):
        for inline in (False, True):
            for mode in ("eve", "memory"):
                for depth in (16384, 32768, 66000):
                    yield mode, inline, "", (f"stream.reassembly.depth={depth}",)
                if name in ("request", "response"):
                    for limit in (512, 16384):
                        key = f"app-layer.protocols.http.libhtp.default-config.{name}-body-limit"
                        yield mode, inline, "", (f"{key}={limit}",)


def check(reference, native):
    totals = Counter()
    with tempfile.TemporaryDirectory(dir="target", prefix="file-metadata-") as temp:
        root = Path(temp).resolve()
        (root / "file.lua").write_text(LOGGER)
        for name, capture in inputs(root):
            for index, (case, inline, rules, overrides) in enumerate(cases(name)):
                (root / "test.yaml").write_text(configuration(root, case))
                (root / "test.rules").write_text(rules)
                a, b = (replay(binary, root, capture, root / f"{name}-{index}-{i}", case, inline, overrides)
                        for i, binary in enumerate((reference, native)))
                for channel, left, right in zip(("eve", "lua", "sidecars", "objects"), a, b):
                    assert left == right, (name, case, index, inline, overrides, channel, len(left), len(right))
                    totals[channel] += len(left)
                totals["alerts"] += sum(e["event_type"] == "alert" for e in a[0])
                totals["pairs"] += 1
    assert totals["alerts"], totals
    print(f"Matched {totals['pairs']} file metadata pairs, {2 * totals['eve'] - totals['alerts']} EVE "
          f"records including {totals['alerts']} alerts, {totals['lua']} Lua callbacks, "
          f"{totals['sidecars']} sidecars and {totals['objects']} objects")


if __name__ == "__main__":
    check(*sys.argv[1:])
