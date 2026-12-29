"""Compare libhtp defaults, destination profiles, overrides and validation."""
import hashlib
from io import BytesIO
import json
import re
from textwrap import indent
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_protocol import write_stream


PROFILES = """\
default-config:
  personality: IDS
  path-convert-lowercase: yes
  query-plusspace-decode: yes
  request_body_limit: 4
server-config:
  - subnet:
      address: [198.51.100.0/24, "2001:db8::/32"]
      personality: Apache_2_2
      request-body-limit: 0
  - host:
      address: [198.51.100.2]
      personality: IDS
      uri-include-all: yes
      query-plusspace-decode: yes
      request-body-limit: 4
"""

REQUEST = (b"POST http://site.example/Mixed%2FCase?q=a+b HTTP/1.1\r\n"
           b"Host: site.example\r\nContent-Length: 12\r\n\r\nabcd")
REPLY = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nabcd"
URIS = ("/mixed/case?q=a b", "/Mixed%2FCase?q=a+b", "http://site.example/Mixed/Case?q=a b",
        "/Mixed/Case?q=a b", "/Mixed/Case?q=a+b")


def fixture(path, requests=(REQUEST, b"efghijkl"), targets=(0xCB007101, 0xC6336401, 0xC6336402),
            replies=(REPLY, b"efghijkl")):
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1500, 101))
        for i, target in enumerate(targets):
            endpoints = [(0xC0000201, 10000 + i), (target, 80)]
            seq = [100, 400]
            frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
            for chunk in requests:
                frames += [(0, 24, chunk), (1, 16, b"")]
            for chunk in replies:
                frames += [(1, 24, chunk), (0, 16, b"")]
            frames += [(0, 17, b""), (1, 17, b""), (0, 16, b"")]
            for j, (direction, flags, payload) in enumerate(frames):
                src, dst = endpoints[direction], endpoints[1-direction]
                ip = struct.pack(">BBHHHBBHII", 0x45, 0, 40+len(payload), 0, 0, 64, 6, 0, src[0], dst[0])
                ack = seq[1-direction] if flags & 16 else 0
                tcp = struct.pack(">HHIIHHHH", src[1], dst[1], seq[direction], ack, 0x5000|flags, 32768, 0, 0)
                seq[direction] += len(payload) + (1 if flags & 3 else 0)
                frame = ip + tcp + payload
                stream.write(struct.pack(">IIII", 100+i, j, len(frame), len(frame)) + frame)


def run(binary, root, out, config, *overrides, test=False, pairs=3):
    out.mkdir()
    args = [binary, "-c", config, "-l", out, "-S", root / "test.rules", "--runmode", "single"]
    args += ["-T"] if test else ["-r", root / "input.pcap", "-k", "none"]
    for setting in overrides:
        args += ["--set", setting]
    with (out / "log").open("wb") as log:
        status = subprocess.run(args, stdout=log, stderr=log, timeout=30).returncode
    if test:
        return status
    assert status == 0, (out / "log").read_text()
    alerts = []
    ids = {}
    for line in (out / "eve.json").read_text().splitlines():
        event = json.loads(line)
        if event["event_type"] not in {"alert", "flow", "http"}:
            continue
        pair = max(event["src_port"], event["dest_port"]) - 10000
        assert ids.setdefault(pair, event["flow_id"]) == event["flow_id"]
        if event["event_type"] == "alert":
            alerts.append((pair, event["alert"]["signature_id"], event.get("tx_id"),
                           event.get("pcap_cnt"), event["direction"]))
    assert set(ids) == set(range(pairs))
    return sorted(alerts)


def streamed_body_rules(binaries, root):
    """Check which delivery matches, including conditions outside the body."""
    cfg = Path("engine/suricata.yaml")
    prefix = "app-layer.protocols.http.libhtp.default-config."
    chunks = [b"abcd1234", b"efgh5678", b"ijkl9012", b"mnop3456"]
    for side, direction in (("request", "to_server"), ("response", "to_client")):
        requests = [b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"]
        replies = [b"HTTP/1.1 204 No Content\r\n\r\n"]
        if side == "request":
            requests = [b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 32\r\n\r\n" + chunks[0], *chunks[1:]]
        else:
            replies = [b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n" + chunks[0], *chunks[1:]]
        fixture(root / "input.pcap", requests, (0xCB007101,), replies)
        body = "http.request_body" if side == "request" else "file.data"
        cases = [
            f'{body}; content:"efgh";',
            f'http.header; content:!"other"; {body}; content:"efgh";',
            f'http.header; bsize:>0; {body}; content:"efgh";',
            f'{body}; content:"5678"; endswith;',
            f'{body}; content:!"mnop";',
            f'{body}; content:!"abcd";',
            f'{body}; content:"efgh"; bsize:16;',
            f'{body}; bsize:8;',
            f'{body}; bsize:32;',
            f'{body}; content:"ijkl";',
        ]
        (root / "test.rules").write_text("".join(
            f'alert http any any -> any any (flow:{direction}; {case} sid:{i};)\n'
            for i, case in enumerate(cases, 1)))
        for window, limit in ((30, 0), (8, 0), (30, 16)):
            for inline in ("yes", "no"):
                settings = [prefix + v for v in (
                    f"{side}-body-limit={limit}", f"{side}-body-inspect-window={window}",
                    f"{side}-body-minimal-inspect-size=10", "randomize-inspection-sizes=no",
                    f"http-body-inline={inline}")]
                tag = f"delivery-{side}-{window}-{limit}-{inline}"
                expected, actual = [run(binary, root, root / f"{tag}-{i}", cfg, *settings, pairs=1)
                                    for i, binary in enumerate(binaries)]
                assert expected == actual, (tag, expected, actual)
                hits = {sid: packet for _, sid, _, packet, _ in actual}
                second = 8 if side == "request" else 10
                assert all(hits[i] == second for i in (1, 2, 3, 4, 7)), (tag, hits)
                assert (8 in hits) == (inline == "yes") and (10 in hits) == (limit == 0), (tag, hits)
    print("HTTP streaming matched 12 request and response delivery profiles with ten rules each")


def overlapping_windows(binaries, root):
    """Compare rank, direction and packet for literals split over successive windows."""
    cfg = Path("engine/suricata.yaml")
    prefix = "app-layer.protocols.http.libhtp.default-config."
    size = 16 * 1024
    data = bytearray(b" " * size)
    positions = [0, 4093, 6143, 8192, 10235, 13250, 15358, size - 6]
    for n, pos in enumerate(positions):
        data[pos:pos+6] = f"ITEM{n:02}".encode()
    chunks = [data[i:i+1024] for i in range(0, size, 1024)]
    for side, field in (("response", "file.data"), ("request", "http.request_body")):
        request = [b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"]
        reply = [b"HTTP/1.1 204 No Content\r\n\r\n"]
        header = f"Content-Length: {size}\r\n\r\n".encode()
        if side == "request":
            request = [b"POST / HTTP/1.1\r\nHost: a\r\n" + header + chunks[0], *chunks[1:]]
        else:
            reply = [b"HTTP/1.1 200 OK\r\n" + header + chunks[0], *chunks[1:]]
        fixture(root / "input.pcap", request, (0xCB007101,), reply)
        (root / "test.rules").write_text("".join(
            f'alert http any any -> any any ({field}; content:"item{i:02}"; nocase; sid:{i+1};)\n'
            for i in range(80)))
        for inline in ("yes", "no"):
            settings = [prefix + v for v in (
                f"{side}-body-limit=0", f"{side}-body-inspect-window=6144",
                f"{side}-body-minimal-inspect-size=8192", "randomize-inspection-sizes=no",
                f"http-body-inline={inline}")]
            tag = f"overlap-{side}-{inline}"
            expected, actual = [run(binary, root, root / f"{tag}-{i}", cfg, *settings, pairs=1)
                                for i, binary in enumerate(binaries)]
            assert expected == actual, (tag, expected, actual)
            assert [row[1] for row in actual] == list(range(1, len(positions)+1)), (tag, actual)
    print("Matched 32 HTTP body alerts over overlapping 6 KiB inspection windows")


def unfinished_capture(path, length, omit):
    reply = b"HTTP/1.1 200 OK\r\n" + length + b"\r\nfirst"
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b""),
              (0, 24, b"GET /part HTTP/1.1\r\nHost: a\r\n\r\n"),
              (1, 24, reply), (0, 16, b""), (1, 24, b"extra"), (1, 24, b"bytes")]
    packets = BytesIO()
    write_stream(packets, 0, 80, frames)
    packets.seek(0)
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1500, 101))
        for index in range(len(frames)):
            header = packets.read(16)
            body = packets.read(struct.unpack(">IIII", header)[2])
            if not omit or index != len(frames) - 2:
                out.write(header + body)


def unfinished_responses(binaries, root):
    """EOF closes the parser, but a pending hole leaves the file truncated."""
    (root / "test.rules").write_text("")
    for i, (length, omit, state, size) in enumerate([
            (b"Content-Length: 20\r\n", True, "TRUNCATED", 5),
            (b"", True, "TRUNCATED", 5),
            (b"Content-Length: 20\r\n", False, "CLOSED", 15),
            (b"", False, "CLOSED", 15)]):
        unfinished_capture(root / "input.pcap", length, omit)
        results = []
        for j, binary in enumerate(binaries):
            folder = root / f"unfinished-{i}-{j}"
            run(binary, root, folder, Path("engine/suricata.yaml"), pairs=1)
            results.append([row["fileinfo"] for row in map(json.loads, (folder / "eve.json").open("rb"))
                            if row["event_type"] == "fileinfo"])
        assert results[0] == results[1], (i, results)
        assert [(f["state"], f["size"], f["gaps"]) for f in results[0]] == [(state, size, False)]
    print("Matched four HTTP/1 file states with and without a queued segment at EOF")


def response_filenames(binaries, root):
    """HTTP/1 uses literal filename parameters and falls back to the URI path."""
    request = b"GET /fallback HTTP/1.1\r\nHost: a\r\n\r\n"
    config = Path("engine/suricata.yaml")
    (root / "test.rules").write_text(
        'alert http any any -> any any (file.name; content:"bin"; sid:1;)\n')
    for i, (value, name) in enumerate([
            (b'filename="a.bin"', "a.bin"),
            (b'filename="b.bin";', 'b.bin";'),
            (b'FILENAME="c;d.bin"; size=5', "c;d.bin"),
            (b'filename=one.bin; filename=two.bin', "one.bin"),
            (b'filename=path\\;file.bin; size=5', "path\\;file.bin"),
            (b"filename*=utf-8''e.bin", "/fallback"),
            (b"filename = f.bin", "/fallback")]):
        reply = (b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; " + value +
                 b"\r\nContent-Length: 5\r\n\r\nhello")
        fixture(root / "input.pcap", [request], [0xCB007101], [reply])
        results = []
        for j, binary in enumerate(binaries):
            folder = root / f"filename-{i}-{j}"
            alerts = run(binary, root, folder, config, pairs=1)
            files = [row["fileinfo"] for row in map(json.loads, (folder / "eve.json").open("rb"))
                     if row["event_type"] == "fileinfo"]
            results.append((alerts, files))
        assert results[0] == results[1], (value, results)
        assert [f["filename"] for f in results[0][1]] == [name], (value, results[0])
    print("Matched seven HTTP/1 response filename and file.name rule cases")


def trailers(binaries, root):
    # Exercise both arrival in one delivery and completion on a separate
    # packet. The URI and Host header intentionally name different hosts.
    request = (b"POST http://Origin.Example:8080/index HTTP/1.1\r\nHost: proxy.example\r\n"
               b"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n", b"X-Order: tea\r\n\r\n")
    reply = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
             b"21\r\nXYZ_klm_1234abcd_XYZ_klm_5678abcd\r\n0\r\n", b"X-Reply: sent\r\n\r\n")
    config = Path("engine/suricata.yaml")
    options = [
        'flow:to_server; http.host.raw; content:"origin.example"; nocase;',
        'flow:to_server; http.host.raw; content:"proxy.example";',
        'flow:to_server; http.header; content:"X-Order|3a| tea";',
        'flow:to_server; http.header.raw; content:"X-Order|3a| tea";',
        'flow:to_server; http.header; content:"proxy.example";',
        'flow:to_client; http.header; content:"X-Reply|3a| sent";',
        'flow:to_client; http.header.raw; content:"X-Reply|3a| sent";',
    ]
    for n in (1234, 5678):
        options.append('file.data; content:"XYZ"; content:"_klm_"; distance:0; '
                       f'content:"abcd"; distance:4; byte_test:4,=,{n},-8,relative,string;')
    rules = [f'alert http any any -> any any ({opts} sid:{i};)' for i, opts in enumerate(options, 1)]
    (root / "test.rules").write_text("\n".join(rules) + "\n")
    for split in (False, True):
        fixture(root / "input.pcap", request if split else [b"".join(request)],
                [0xCB007101], reply if split else [b"".join(reply)])
        expected, actual = [run(b, root, root / f"trailer-{split}-{i}", config, pairs=1)
                            for i, b in enumerate(binaries)]
        assert expected == actual, (split, expected, actual)
        # The combined headers get a second inspection on the split
        # request. File alerts belong to the original body delivery only.
        hits = [1, 3, 4, 5, 6, 7, 8, 9]
        if split:
            hits.insert(4, 5)
        assert [a[1] for a in expected] == hits, expected
    print("HTTP authority, trailers and relative file comparisons matched both delivery patterns")


def multipart_boundaries(binaries, root):
    def chunk(data):
        return b"%x\r\n" % len(data) + data + b"\r\n"

    post = (b"POST /upload HTTP/1.1\r\nHost: www.example.com\r\n"
            b"Content-Type: multipart/form-data; boundary=AaB03x\r\nTransfer-Encoding: chunked\r\n\r\n")
    first = chunk(b'--AaB03x\r\nContent-Disposition: form-data; name="a"; filename="a.bin"\r\n'
                  b'Content-Type: application/octet-stream\r\n\r\nMZ' + b'a' * 58 + b"\r\n--AaB03x\r\n")
    start = chunk(b'Content-Disposition: form-data; name="b"; filename="b.bin"\r\n'
                  b'Content-Type: application/octet-stream\r\n\r\n' + b'B' * 100)
    last = chunk(b'B' * 100 + b"\r\n--AaB03x--\r\n")
    end = chunk(b"")
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    options = [
        'file.data; content:"MZ"; startswith; filesize:<1000;',
        'file.data; content:"BBBB"; startswith; filesize:<1000;',
        'file.data; content:"MZ";', 'file.data; content:"BBBB";',
        'file.data; content:"BBBB"; filesize:60;', 'file.data; content:"MZ"; filesize:200;',
        'filesize:60;', 'filesize:200;',
        'file.data; content:"MZ"; file.data; content:"BBBB";',
        'file.name; content:"b.bin"; file.data; content:"MZ";',
    ]
    (root / "test.rules").write_text("".join(
        f"alert http any any -> any any ({opts} sid:{i};)\n" for i, opts in enumerate(options, 1)))
    layouts = [
        [post, first, start, last, end], [post, first + start, last + end],
        [post + first + start + last + end], [post, first, start + last + end],
        [post + first, start, last + end],
    ]
    for i, chunks in enumerate(layouts):
        fixture(root / "input.pcap", chunks, [0xCB007101], [reply])
        setting = "app-layer.protocols.http.libhtp.default-config.request-body-minimal-inspect-size=1 mb"
        expected, actual = [run(b, root, root / f"parts-{i}-{j}", Path("engine/suricata.yaml"), setting, pairs=1)
                            for j, b in enumerate(binaries)]
        assert expected and expected == actual, (i, expected, actual)
        if i == 0:
            assert [(sid, p) for _, sid, _, p, _ in expected if sid <= 2] == [(1, 8), (1, 12), (2, 12)]
    print("HTTP multipart file inspection matched five delivery patterns")


def file_depth(binaries, root):
    """A storage match only extends the file for later body callbacks."""
    config = root / "file-depth.yaml"
    config.write_text("""%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      types: [files, alert, http, flow]
  - file-store:
      version: 2
      enabled: yes
libhtp:
  default-config:
    personality: IDS
    request-body-limit: 1
    response-body-limit: 1
""")
    (root / "test.rules").write_text("alert http any any -> any any (filestore; sid:1;)\n")
    for download in (False, True):
        for split in (False, True):
            head = b"Content-Type: text/plain\r\nContent-Length: 21\r\n\r\n"
            body = [head + b"A"*10, b"B"*11]
            if not split:
                body = [b"".join(body)]
            if download:
                request = [b"GET /file HTTP/1.1\r\nHost: x\r\n\r\n"]
                response = [b"HTTP/1.1 200 OK\r\n" + body[0], *body[1:]]
            else:
                request = [b"POST /file HTTP/1.1\r\nHost: x\r\n" + body[0], *body[1:]]
                response = [b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"]
            fixture(root / "input.pcap", request, [0xC6336401], response)
            expected = b"A" + (b"B"*11 if split else b"")
            digest = hashlib.sha256(expected).hexdigest()
            results = []
            for i, binary in enumerate(binaries):
                out = root / f"depth-{download}-{split}-{i}"
                alerts = run(binary, root, out, config, pairs=1)
                records = []
                for row in (out / "eve.json").read_text().splitlines():
                    event = json.loads(row)
                    if event["event_type"] in {"alert", "fileinfo"}:
                        records.append((event.get("pcap_cnt"), event.get("files", event.get("fileinfo"))))
                assert len(alerts) == 1 and len(records) == 2, (out, alerts, records)
                assert records[1][1]["sha256"] == digest, (out, records)
                assert (out / "filestore" / digest[:2] / digest).read_bytes() == expected
                results.append((alerts, records))
            assert results[0] == results[1], (download, split, results)
    print("HTTP file depth matched upload and download timing, bytes, hashes and file records")


def multipart(binaries, root):
    config = root / "attachments.yaml"
    config.write_text("""%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      types: [files, alert, http, flow]
  - file-store:
      version: 2
      enabled: yes
""")
    (root / "test.rules").write_text(
        'alert http any any -> any any (filename:"second.txt"; filestore; sid:42;)\n')
    uploads = [(b"first.txt", b"first object"), (b"second.txt", b"second object")]
    parts = [b'--test\r\nContent-Disposition: form-data; name="upload"; filename="' + name +
             b'"\r\nContent-Type: text/plain\r\n\r\n' + data + b'\r\n' for name, data in uploads]
    end = b"--test--\r\n"
    length = len(b"".join(parts) + end)
    request = (b"POST /form HTTP/1.1\r\nHost: site.example\r\nContent-Type: multipart/form-data; boundary=test\r\n"
               b"Content-Length: %d\r\n\r\n" % length)
    for tag, chunks in [("together", [request+b"".join(parts)+end]),
                        ("split", [request+parts[0]+parts[1][:8], parts[1][8:]+end])]:
        fixture(root / "input.pcap", chunks, [0xC6336401])
        results = []
        for i, binary in enumerate(binaries):
            out = root / f"{tag}-{i}"
            alerts = run(binary, root, out, config, pairs=1)
            records = []
            for row in (out / "eve.json").read_text().splitlines():
                event = json.loads(row)
                if event["event_type"] in {"alert", "fileinfo"}:
                    records.append((event.get("pcap_cnt"), event.get("files", event.get("fileinfo"))))
            for j, (_, data) in enumerate(uploads):
                digest = hashlib.sha256(data).hexdigest()
                path = out / "filestore" / digest[:2] / digest
                # Suricata applies the decision to all files still in
                # the transaction. The split request has retired file 1.
                assert path.exists() == (tag == "together" or j == 1), path
                if path.exists():
                    assert path.read_bytes() == data
            assert len(alerts) == 1 and alerts[0][1] == 42
            results.append((alerts, records))
        assert results[0] == results[1], (tag, results)
    print("HTTP multipart storage matched both shared and split request packets")


if __name__ == "__main__":
    root = Path(tempfile.mkdtemp(prefix="http-profile.", dir="target")).resolve()
    print(root, flush=True)
    fixture(root / "input.pcap")
    rules = [f'alert http any any -> any any (http.uri; content:"{uri}"; startswith; endswith; sid:{i};)'
             for i, uri in enumerate(URIS, 1)]
    for i, direction in enumerate(("request", "response")):
        for j, content in enumerate(("abcd", "ijkl")):
            rules.append(f'alert http any any -> any any (http.{direction}_body; content:"{content}"; sid:{10+i*2+j};)')
        for j, (content, modifiers) in enumerate([("defg", ""), ("ijkl", "offset:8; depth:4;"), ("efgh", "startswith;")]):
            rules.append(f'alert http any any -> any any (http.{direction}_body; content:"{content}"; {modifiers} sid:{20+i*3+j};)')
    (root / "test.rules").write_text("\n".join(rules) + "\n")
    base = Path("engine/suricata.yaml").read_text()
    before, section = base.split("      libhtp:\n", 1)
    after = re.split(r"(?m)^(?= {0,6}\S)", section, maxsplit=1)[1]

    def config_file(name, profiles):
        path = root / (name + ".yaml")
        path.write_text(before + "      libhtp:\n" + indent(profiles, "        ") + after)
        return path

    current = config_file("current", PROFILES)
    legacy = root / "legacy.yaml"
    legacy.write_text(before + after + "\nlibhtp:\n" + indent(PROFILES, "  "))
    window = PROFILES.replace("  request_body_limit: 4", """  request-body-limit: 0
  http-body-inline: no
  randomize-inspection-sizes: no
  request-body-minimal-inspect-size: 3
  response-body-minimal-inspect-size: 3
  request-body-inspect-window: 1
  response-body-inspect-window: 1""")
    narrow = config_file("narrow", window)
    wide = config_file("wide", window.replace("window: 1", "window: 32"))
    immediate = config_file("inline", PROFILES.replace("  request_body_limit: 4", "  http-body-inline: yes"))
    prefix = "app-layer.protocols.http.libhtp.default-config."
    for tag, config, settings in [
        ("current", current, []),
        ("legacy", legacy, []),
        ("narrow", narrow, []),
        ("wide", wide, []),
        ("inline", immediate, []),
        ("override", current, [prefix + "path-convert-lowercase=no"]),
    ]:
        expected = run(sys.argv[1], root, root / (tag+"-reference"), config, *settings)
        actual = run(sys.argv[2], root, root / (tag+"-rust"), config, *settings)
        assert [(n, sid) for n, sid, *_ in expected if sid < 10] == [(0, 4 if settings else 1), (1, 2), (2, 3)], expected
        assert expected == actual, (tag, set(expected)-set(actual), set(actual)-set(expected))
        if tag in {"narrow", "wide"}:
            hits = {sid for pair, sid, *_ in expected if pair == 0}
            assert (20 in hits, 23 in hits) == (tag == "wide",) * 2, (tag, hits)
            assert (21 in hits, 24 in hits) == (tag == "wide",) * 2, (tag, hits)
            assert not {22, 25} & hits, (tag, hits)
    for i, setting in enumerate(("meta-field-limit=0", "lzma-memlimit=0", "lzma-enabled=invalid",
                                "compression-bomb-count=0", "decompression-time-limit=1000001",
                                "max-tx=invalid", "headers-limit=invalid", "randomize-inspection-range=101",
                                "response-body-inspect-window=invalid", "request-body-minimal-inspect-size=invalid")):
        statuses = [run(binary, root, root / f"invalid-{i}-{j}", current, prefix+setting, test=True)
                    for j, binary in enumerate(sys.argv[1:3])]
        assert statuses == [1, 1], (setting, statuses)
    print("HTTP profiles matched per-server normalization, body rules, aliases and validation")
    file_depth(sys.argv[1:3], root)
    multipart(sys.argv[1:3], root)
    trailers(sys.argv[1:3], root)
    multipart_boundaries(sys.argv[1:3], root)
    response_filenames(sys.argv[1:3], root)
    unfinished_responses(sys.argv[1:3], root)
    streamed_body_rules(sys.argv[1:3], root)
    overlapping_windows(sys.argv[1:3], root)
