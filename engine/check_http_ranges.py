"""Compare HTTP/1, h2c and mixed range extraction, even without EVE."""
from datetime import datetime
from functools import partial
from io import BytesIO
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_pcap_history import packets
from check_protocol import write_stream
from check_shipped_rules import ROOT, TESTS


def records(directory, count, eve, *, check_log=True):
    objects = {}
    sidecars = {}
    for path in (directory / "filestore").glob("*/*"):
        if path.suffix == ".json":
            record = json.loads(path.read_bytes())
            info = record["fileinfo"]
            file_id = info["file_id"]
            timestamp = int(datetime.fromisoformat(record["timestamp"]).timestamp())
            assert path.name == f"{info['sha256']}.{timestamp}.{file_id}.json", path
            assert file_id not in sidecars and info["stored"], (path, info)
            sidecars[file_id] = record
        else:
            data = path.read_bytes()
            assert hashlib.sha256(data).hexdigest() == path.name, path
            objects[path.name] = data
        assert path.parent.name == path.name[:2], path
    assert len(sidecars) == count, (directory, len(sidecars), count)
    assert {e["fileinfo"]["sha256"] for e in sidecars.values()} == objects.keys()
    for record in sidecars.values():
        info = record["fileinfo"]
        assert len(objects[info["sha256"]]) == info["size"], info
    log = directory / "eve.json"
    if check_log:
        assert log.exists() == eve
    if eve:
        events = [e for e in map(json.loads, log.read_bytes().splitlines()) if e["event_type"] == "fileinfo"]
        assert len(events) == count and len({e["fileinfo"]["file_id"] for e in events}) == count
        for event in events:
            assert event == sidecars[event["fileinfo"]["file_id"]], event
    else:
        events = [sidecars[k] for k in sorted(sidecars)]
    return objects, events


def normalize(events, mode, size):
    # A complete object belongs to the worker that closed the last
    # outstanding hole. Check its association locally in autofp and
    # compare its bytes and stable metadata across the two runs.
    flows = {}
    tuples = {}
    result = []
    parts = set()
    for event in events:
        key = tuple(event[k] for k in ("src_ip", "src_port", "dest_ip", "dest_port", "proto"))
        ident = event.pop("flow_id")
        assert flows.setdefault(key, ident) == ident and tuples.setdefault(ident, key) == key
        info = event["fileinfo"]
        if info["size"] != size:
            parts.add((key, event.get("pcap_cnt"), info["tx_id"]))
    for event in events:
        info = event["fileinfo"]
        if mode != "single":
            info.pop("file_id")
            if info["size"] == size:
                key = tuple(event[k] for k in ("src_ip", "src_port", "dest_ip", "dest_port", "proto"))
                assert (key, event.get("pcap_cnt"), info.pop("tx_id")) in parts
                event = {"fileinfo": info}
        result.append(json.dumps(event, sort_keys=True))
    return result if mode == "single" else sorted(result)


def replay(binary, capture, config, count, size, mode, eve):
    with tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="ranges.") as work:
        cmd = [binary, "--runmode", mode, "-c", config, "-r", capture, "-l", work, "-S", "/dev/null",
               "-k", "none", "--set", "app-layer.protocols.http2.enabled=true",
               "--set", "outputs.1.file-store.write-fileinfo=yes"]
        if not eve:
            cmd.extend(["--set", "outputs.0.eve-log.enabled=no"])
        proc = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
        assert proc.returncode == 0, (cmd, proc.stderr[-1000:])
        objects, events = records(Path(work), count, eve)
        assert sum(e["fileinfo"]["size"] == size for e in events) == 1
        return objects, normalize(events, mode, size)


def frame(kind, flags=0, stream=0, payload=b""):
    return len(payload).to_bytes(3, "big") + struct.pack(">BBI", kind, flags, stream) + payload


def large_h2(path):
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    headers = b"\x82\x86\x84\x01\x0bexample.org"
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b""),
              (0, 24, preface + frame(4)), (1, 24, frame(4) + frame(4, 1)),
              (0, 24, frame(4, 1) + frame(8, 0, 0, struct.pack(">I", 65536)) +
                frame(1, 5, 1, headers) + frame(8, 0, 1, struct.pack(">I", 65536))), (1, 24, frame(1, 4, 1, b"\x88"))]
    data = bytes(range(256)) * 352
    for i in range(0, len(data), 8192):
        end = i + 8192 == len(data)
        frames.extend([(1, 24, frame(0, int(end), 1, data[i:i + 8192])), (0, 16, b"")])
    frames.extend([(1, 17, b""), (0, 17, b""), (1, 16, b"")])
    with path.open("xb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        write_stream(stream, 0, 80, frames)
    return data


def h2_range(uri, span, size, chunk):
    # HPACK literal with an indexed name, without indexing or Huffman coding.
    def literal(index, text):
        data = text.encode("ascii")
        field = bytes([index]) if index < 15 else bytes([15, index - 15])
        return field + bytes([len(data)]) + data

    request = b"\x82\x86" + literal(4, uri) + literal(1, "sample.local") + literal(50, "bytes=" + span)
    response = b"\x8a" + literal(30, f"bytes {span}/{size}") + literal(28, str(len(chunk)))
    return [(0, 24, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4)),
            (1, 24, frame(4) + frame(4, 1)),
            (0, 24, frame(4, 1) + frame(1, 5, 1, request)),
            (1, 24, frame(1, 4, 1, response) + frame(0, 1, 1, chunk))]


def two_ranges(path, order, eof, *, offset=0, h2=False, paths=("/sample.txt",) * 2, disposition=""):
    """The first transfer closes on the wire. The second may close at EOF."""
    data = b"First-half of a sample-range and second!"
    half = len(data) // 2
    with path.open("xb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for index, part in enumerate(order):
            start = part * half
            chunk = data[start:start + half]
            span = f"{start}-{start + len(chunk) - 1}"
            frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
            if h2:
                frames.extend(h2_range(paths[index], span, len(data), chunk))
            else:
                request = (f"GET {paths[index]} HTTP/1.1\r\nHost: sample.local\r\n"
                           f"Range: bytes={span}\r\n\r\n").encode()
                response = (f"HTTP/1.1 206 Partial Content\r\nContent-Type: text/plain\r\n"
                            f"Content-Range: bytes {span}/{len(data)}\r\n{disposition}"
                            f"Content-Length: {len(chunk)}\r\n\r\n").encode() + chunk
                frames.extend([(0, 24, request), (1, 16, b""), (1, 24, response)])
            if not index or not eof:
                frames.extend([(0, 16, b""), (1, 17, b""), (0, 17, b""), (1, 16, b"")])
            write_stream(out, offset + 2 * index, 80, frames)
    return data


def detection(binary, root, name, size):
    out = root / name
    out.mkdir()
    cmd = [binary, "-l", out, "-k", "none", "--runmode", "single",
           "--init-errors-fatal", "-S", root / "test.rules", "-c", root / "test.yaml",
           "-r", root / "sample.pcap", "--set", "app-layer.protocols.http2.enabled=true",
           "--set", "outputs.1.file-store.write-fileinfo=yes"]
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
    assert proc.returncode == 0, (binary, proc.stderr[:500])
    rows = []
    flows = {}
    tuples = {}
    saved = {}
    for event in map(json.loads, (out / "eve.json").read_bytes().splitlines()):
        if event["event_type"] not in ("fileinfo", "alert"):
            continue
        key = tuple(event[k] for k in ("src_ip", "src_port", "dest_ip", "dest_port", "proto"))
        flow = event["flow_id"]
        assert flows.setdefault(key, flow) == flow and tuples.setdefault(flow, key) == key
        if (info := event.get("fileinfo")) and info["stored"]:
            assert info["file_id"] not in saved
            saved[info["file_id"]] = event
        rows.append((key, event.get("pcap_cnt"), event.get("tx_id"), event.get("direction"),
                     event.get("alert", {}).get("signature_id"), event.get("files"), info))
    objects, sidecars = records(out, len(saved), False, check_log=False)
    assert {s["fileinfo"]["file_id"]: s for s in sidecars} == saved
    matched = [r for r in rows if r[4] == 1]
    assert len(matched) == 1 and len(matched[0][5]) == 2
    assert sum(f["size"] == size for f in matched[0][5]) == 1
    return rows, objects


def inspect_ranges(reference, rust, config):
    count = 0
    for order, eof in [((0, 1), False), ((1, 0), False), ((0, 1), True), (None, False)]:
        for store in ("force", "rule", "none"):
            with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
                root = Path(work)
                path = root / "sample.pcap"
                settings = config.read_text().replace("        - files", "        - alert\n        - files")
                if store != "force":
                    settings = settings.replace("force-filestore: yes", "force-filestore: no")
                (root / "test.yaml").write_text(settings)
                if order:
                    body = two_ranges(path, order, eof)
                    size = len(body)
                else:
                    path.write_bytes((TESTS / "http2-range/http2-range.pcap").read_bytes())
                    size = 69
                select = " filestore;" if store == "rule" else ""
                options = [f"http.response_body; bsize:{size};{select}",
                           f"file.data; bsize:{size};", f"filesize:{size};"]
                if order:
                    digest = hashlib.sha256(body).hexdigest()
                    (root / "digests").write_text(digest + "\n")
                    # Body and file checks can select different files,
                    # but size and digest must refer to one file.
                    options.extend(['http.response_body; content:"sample-range";',
                                    'http.response_body; content:"First";', 'file.data; content:"second";',
                                    'file.data; content:"sample-range";', 'filesha256:digests;',
                                    'file.data; content:"sample-range"; filesize:20;',
                                    'file.data; bsize:20; filesha256:digests;',
                                    'filesize:20; filesha256:digests;'])
                (root / "test.rules").write_text("".join(
                    f"alert http any any -> any any (flow:to_client; {opt} sid:{i};)\n"
                    for i, opt in enumerate(options, 1)))
                a = detection(reference, root, "ref", size)
                b = detection(rust, root, "native", size)
                if a != b:
                    raise AssertionError((order, eof, store, len(a[0]), len(b[0]),
                                          next(((x, y) for x, y in zip(a[0], b[0]) if x != y), None)))
                if order:
                    sids = {r[4] for r in a[0]}
                    assert {8, 9, 10} <= sids and 11 not in sids, sids
                count += 1
    print(f"Matched {count} HTTP range inspection, alert and storage cases")


def advance_clock(capture, seconds, usec):
    packet = BytesIO()
    write_stream(packet, 67, 8089, [(0, 2, b"")])
    with capture.open("ab") as out:
        out.write(struct.pack(">II", seconds, usec) + packet.getvalue()[8:])


def accounting(binary, root, name, options, test=False, *, inline=False):
    out = root / name
    out.mkdir()
    extra = [arg for opt in options.split() for arg in ("--set", "app-layer.protocols.http." + opt)]
    if inline:
        extra.append("--simulate-ips")
    capture = root / "sample.pcap"
    if options == "byterange.timeout=0":
        # End in the next second so both managers have a chance to
        # release unreferenced ranges. Otherwise the last sample races
        # with the reference manager on the same packet timestamp.
        capture = out / "clock.pcap"
        capture.write_bytes((root / "sample.pcap").read_bytes())
        advance_clock(capture, 101, 0)
    mode = ["-T"] if test else ["-r", capture]
    args = [binary, "-c", root / "test.yaml", "-S", root / "test.rules", "-l", out,
            "--no-random", "--runmode", "single", "-k", "none", *extra, *mode]
    proc = subprocess.run(args, capture_output=True, text=True, timeout=30)
    if test:
        return proc.returncode, "Error parsing http.memcap" in proc.stderr
    assert proc.returncode == 0, (args, proc.stderr[:500])
    events = list(map(json.loads, (out / "eve.json").read_bytes().splitlines()))
    final = [e["stats"] for e in events if e["event_type"] == "stats"][-1]
    sizes = [e["fileinfo"]["size"] for e in events if e["event_type"] == "fileinfo"]
    counters = [final["app_layer"][k][proto] for k in ("flow", "tx", "error")
                for proto in ("http", "http2")]
    flows = sorted((e["src_port"], e.get("app_proto"), e["flow"].get("tx_cnt"),
                    e["flow"].get("exception_policy")) for e in events if e["event_type"] == "flow")
    return final["http"], counters, sizes, flows, final["detect"]["alert"]


def range_config(root):
    (root / "test.rules").touch()
    (root / "test.yaml").write_text(
        "%YAML 1.1\n---\noutputs:\n  - eve-log:\n      enabled: yes\n      types: [files, flow, stats]\n")


def upgrade_accounting(reference, rust):
    """Upgrades and CONNECT retire HTTP after the final delivery without a synthetic EOF."""
    from check_frames import capture_path

    cases = ("http2-range", "http2-frames", "http-upgrade-h2c-case-insensitve",
             "websocket", "websocket-compressed", "websocket-control-frag", "websocket-ping",
             "http-connect/http-connect-simple", "http-connect/http-connect-fragmented",
             "http-connect/http-connect-fail", "http-connect/http-connect-tls")
    limits = (0, 1, 103, 104, 335, 336, 440, 512, 672, 776, 1024, 1200, 1824, 2096,
              2432, 2600, 4096, 6432, 8160, 16384)
    count = 0
    for case in cases:
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
            root = Path(work)
            (root / "sample.pcap").write_bytes(capture_path(case).read_bytes())
            range_config(root)
            for inline in (False, True):
                for limit in limits:
                    a, b = (accounting(binary, root, f"upgrade-{count}-{side}", f"memcap={limit}",
                                       inline=inline) for side, binary in enumerate((reference, rust)))
                    assert a == b, (case, inline, limit, a, b)
                    if case == "http-connect/http-connect-simple" and struct.calcsize("P") == 8:
                        if limit == 672:
                            # The retiring connection prevents allocation of the new one.
                            assert a[1][4]["alloc"] == 1 and a[3][0][2] is None, a
                        if limit == 1024:
                            # The failed delivery creates a transaction visible to the
                            # flow logger without incrementing the HTTP counter.
                            assert a[1][2] == a[1][4]["parser"] == a[3][0][2] == 1, a
                    if case == "http2-range":
                        if limit == 0:
                            assert sorted(a[2]) == [11, 11, 11, 11, 29, 69], a
                        if limit == 1024 and not inline and struct.calcsize("P") == 8:
                            assert a[0]["memcap"] == 9 and sorted(a[2]) == [11, 11, 29], a
                    count += 1
    print(f"Matched {count} upgrade limits, HTTP allocation and parser counters, file sizes and flows")


def capture_prefixes(path):
    data = path.read_bytes()
    end = 24
    for index, (_, packet) in enumerate(packets(path), 1):
        end += 16 + len(packet)
        yield index, data[:end]


def file_accounting(reference, rust):
    # A failed open with files enabled keeps an ordinary transaction
    # outstanding. Check both the completed flow and timeout delivery at
    # each packet boundary, including the missing response segment.
    limits = (0, 103, 104, 335, 336, 359, 363, 401, 432, 456, 502, 512, 565, 568, 571,
              590, 591, 600, 618, 632, 633, 636, 672, 712, 750, 776, 898, 906, 972, 1024,
              1200, 1824, 2432, 2600, 3000, 3060, 4096, 4321, 4592, 4711, 5052, 5400,
              6500, 7291, 8192, 16384)
    count = 0
    for case in ("flowbit-oring", "http-gap-simple"):
        capture = TESTS / case / "input.pcap"
        for stop, data in capture_prefixes(capture):
            if stop < 3:
                continue
            with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
                root = Path(work)
                range_config(root)
                (root / "sample.pcap").write_bytes(data)
                for inline in (False, True):
                    for cap in limits if len(data) == capture.stat().st_size else (336, 512, 672, 1024):
                        a, b = (accounting(binary, root, f"file-{count}-{side}", f"memcap={cap}",
                                           inline=inline) for side, binary in enumerate((reference, rust)))
                        assert a == b, (case, stop, inline, cap, a, b)
                        count += 1
    print(f"Matched {count} HTTP file admission and timeout comparisons")


# Reuse the selectors across the comparison and the pinned replays.
FILE_RULES = "".join(
    f"alert http any any -> any any (flow:to_client; {term} sid:{sid};)\n"
    for sid, term in enumerate(("http.response_body; bsize:>0;", "file.data; bsize:>0;",
                                "filesize:>0;", "file.name; bsize:>0;"), 201))
FILE_RULES += "".join(
    f"alert http any any -> any any (flow:to_client; filesize:{expr}; sid:{sid};)\n"
    for sid, expr in enumerate((">=10", "4096", "<6000", ">4096", "!42", "1<>5000",
                                ">=4096", ">1", ">2048", "14", "<2048"), 301))


def file_inspection(reference, rust):
    from audit_records import compare

    # The same failed file may be visible on an alert without ever
    # reaching the standalone file logger. Check each delivery and
    # transaction alongside the independent allocation counters.
    limits = (0, 104, 336, 440, 512, 672, 776, 1024, 1200, 1440, 1824, 2096, 2432, 2600,
              3000, 3200, 3440, 3672, 4096, 4321, 4592, 4711, 5052, 5400, 6000, 6432,
              7291, 8160, 8192, 12288, 16384)
    count = 0
    for case in ("http1-connect-second-9201", "http-range-file", "flowbit-oring", "http-gap-simple"):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            range_config(root)
            (root / "sample.pcap").write_bytes((TESTS / case / "input.pcap").read_bytes())
            (root / "test.rules").write_text(FILE_RULES)
            config = root / "test.yaml"
            config.write_text(config.read_text().replace("files, flow, stats", "alert, files, stats"))
            for inline in (False, True):
                for cap in limits:
                    names = (f"ref-{count}", f"rust-{count}")
                    a, b = (accounting(binary, root, name, f"memcap={cap}", inline=inline)
                            for name, binary in zip(names, (reference, rust)))
                    assert a == b, (case, inline, cap, a, b)
                    diff, _, _ = compare(*(root / name / "eve.json" for name in names))
                    assert not diff, (case, inline, cap, diff)
                    count += 1
    print(f"Matched {count} HTTP file rule profiles, alert placement and file metadata")


def lifecycle_accounting(reference, rust):
    # Keep the original capture clock and timeouts here. The fixed
    # regression suite uses long timeouts to pin individual flow reasons.
    limits = (0, 336, 512, 672, 776, 1024, 1200, 1824, 2096, 2432, 2600, 4096, 4711, 6432, 8160, 16384)
    count = 0
    for case in ("http1-connect-second-9201", "http-range-file", "flowbit-oring", "http-gap-simple"):
        capture = TESTS / case / "input.pcap"
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            range_config(root)
            config = (root / "test.yaml").read_text()
            # Truncating after each connection changes which parser
            # releases the last reservation on shutdown.
            if case == "http1-connect-second-9201":
                for stop, data in capture_prefixes(capture):
                    if stop not in (18, 36, 56, 76, 90):
                        continue
                    (root / "sample.pcap").write_bytes(data)
                    for inline in (False, True):
                        for cap in limits:
                            a, b = (accounting(binary, root, f"prefix-{count}-{side}", f"memcap={cap}",
                                               inline=inline) for side, binary in enumerate((reference, rust)))
                            assert a == b, (case, stop, inline, cap, a, b)
                            count += 1
            (root / "sample.pcap").write_bytes(capture.read_bytes())
            for types, rule in (("files, flow, stats", ""),
                                ("flow, stats", ""),
                                ("http, flow, stats", ""),
                                ("flow, stats", "flow:to_client; http.response_body; bsize:>0;"),
                                ("flow, stats", "flow:to_server; http.method; bsize:3;"),
                                ("http, files, flow, stats", ""),
                                ("files, flow, stats", "flow:to_client; http.stat_code; bsize:3;"),
                                ("files, flow, stats", "flow:to_server; http.method; bsize:3;")):
                (root / "test.yaml").write_text(config.replace("files, flow, stats", types))
                (root / "test.rules").write_text(
                    f"alert http any any -> any any ({rule} sid:1;)\n" if rule else "")
                for inline in (False, True):
                    for cap in limits:
                        a, b = (accounting(binary, root, f"cursor-{count}-{side}", f"memcap={cap}",
                                           inline=inline) for side, binary in enumerate((reference, rust)))
                        assert a == b, (case, types, rule, inline, cap, a, b)
                        count += 1
    print(f"Matched {count} HTTP inspection, file logging and transaction retirement comparisons")


def range_limits(reference, rust):
    # Account for one row, one entry and exactly one 20-byte buffered block.
    base = "byterange.hash-size=1 byterange.prealloc=1 byterange.memcap="
    cases = ["", "byterange.hash-size=16", "byterange.prealloc=2",
             "byterange.hash-size=1 byterange.prealloc=0", "byterange.memcap=200kb",
             "byterange.timeout=0", base + "235", base + "236"]
    depth = "libhtp.default-config.response-body-limit="
    cases.extend(depth + str(n) for n in (5, 19, 20, 25, 40))
    cases.extend(depth + "5 " + base + cap for cap in ("235", "236"))
    count = 0
    for order in [(0, 1), (1, 0), (0,), (1,)]:
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
            root = Path(work)
            two_ranges(root / "sample.pcap", order, False)
            range_config(root)
            limits = [0, 1, 103, 104, 200, 208, 335, 336, 337, 370, 438, 440,
                      500, 650, 700, 800, 1024, 4096, 5000, 6880, 7000, 8000, "64kb"]
            budgets = [f"memcap={n}" for n in limits] if len(order) == 2 else []
            if order == (0, 1):
                for label, binary in [("ref", reference), ("native", rust)]:
                    result = accounting(binary, root, label + "-bad", "memcap=bad", test=True)
                    assert result == (1, True), (label, result)
            for index, opts in enumerate(cases + budgets):
                a = accounting(reference, root, f"ref-{index}", opts)
                b = accounting(rust, root, f"native-{index}", opts)
                assert a == b, (order, opts, a, b)
                if order == (1, 0) and opts.startswith(base):
                    assert (40 in a[2]) == opts.endswith("236"), (opts, a)
                if opts.startswith(depth):
                    limit = int(opts.split()[0].split("=")[1])
                    assert (40 in a[2]) == (limit >= 20 and len(order) == 2), (order, opts, a)
                count += 1
    # A response may cover multiple HTP callbacks after the file logger
    # reaches its limit. Keep the declared range and the actual file
    # length separate until the message is complete.
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
        root = Path(work)
        range_config(root)
        (root / "sample.pcap").write_bytes((TESTS / "http-range-file/input.pcap").read_bytes())
        for limit in (1, 4096, 6515, 9999, 10000, 10001, 0):
            opts = depth + str(limit)
            a = accounting(reference, root, f"ref-{limit}", opts)
            b = accounting(rust, root, f"native-{limit}", opts)
            assert a == b, (opts, a, b)
            assert (146515 in a[2]) == (limit == 0 or limit >= 10000), (opts, a)
            count += 1
    print(f"Matched {count} HTTP range budgets, partial objects and completion cases")


    # HTTP/2 shares the delayed block cap but uses its own file allocator.
    # Vary the query and parent directory while keeping the final name fixed.
    count = 0
    for order in [(0,), (1,), (0, 1), (1, 0)]:
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
            root = Path(work)
            range_config(root)
            two_ranges(root / "sample.pcap", order, False, h2=True,
                       paths=("/a/sample.txt?part=1", "/b/sample.txt?part=2"))
            for index, opts in enumerate(cases + ["memcap=1", "memcap=2095", "memcap=2096"]):
                a = accounting(reference, root, f"ref-{index}", opts)
                b = accounting(rust, root, f"native-{index}", opts)
                assert a == b, (order, opts, a, b)
                if opts.startswith("memcap="):
                    assert (40 in a[2]) == (len(order) == 2), (order, opts, a)
                    assert a[0]["memuse"] == a[0]["memcap"] == 0, a
                count += 1
    print(f"Matched {count} HTTP/2 file and delayed block budgets")

    for paths, disposition, joined in [
        (("/a?part=1", "/a?part=2"), "", True),
        (("/a/same", "/b/same"), "", False),
        (("/a", "/b"), 'Content-Disposition: attachment; filename="a.txt"\r\n', True),
        (("/ab", "/a%62"), "", True),
    ]:
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
            root = Path(work)
            range_config(root)
            two_ranges(root / "sample.pcap", (1, 0), False, paths=paths, disposition=disposition)
            a = accounting(reference, root, "ref", "")
            b = accounting(rust, root, "native", "")
            assert a == b and (40 in a[2]) == joined, (paths, a, b)


def streamed_download(path, total, chunk, start=None, *, tail=b""):
    request = "GET /large.txt HTTP/1.1\r\nHost: sample.local\r\n"
    status, span = "200 OK", ""
    if start is not None:
        end = start + total - 1
        request += f"Range: bytes={start}-{end}\r\n"
        status = "206 Partial Content"
        span = f"Content-Range: bytes {start}-{end}/{total * 2}\r\n"
    request = (request + "\r\n").encode()
    response = (f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\n{span}"
                f"Content-Length: {total}\r\n\r\n").encode() + b"x" * (total - len(tail)) + tail
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b""), (0, 24, request), (1, 16, b"")]
    for offset in range(0, len(response), chunk):
        frames.extend([(1, 24, response[offset:offset + chunk]), (0, 16, b"")])
    frames.extend([(1, 17, b""), (0, 17, b""), (1, 16, b"")])
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        write_stream(out, 0, 80, frames)


def streamed_upload(path, total, chunk, *, tail=b""):
    request = (f"PUT /large.txt HTTP/1.1\r\nHost: sample.local\r\nContent-Type: text/plain\r\n"
               f"Content-Length: {total}\r\n\r\n").encode() + b"x" * (total - len(tail)) + tail
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    for offset in range(0, len(request), chunk):
        frames.extend([(0, 24, request[offset:offset + chunk]), (1, 16, b"")])
    frames.extend([(1, 24, b"HTTP/1.1 204 No Content\r\n\r\n"), (0, 16, b""),
                   (1, 17, b""), (0, 17, b""), (1, 16, b"")])
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        write_stream(out, 0, 80, frames)


def large_transfers(reference, rust):
    """Compare stored bytes and both file reports at and above one MiB."""
    count = 0
    config = """%YAML 1.1
---
unix-command: {enabled: no}
stream:
  reassembly:
    depth: 0
outputs:
  - eve-log:
      enabled: yes
      types: [alert, files, flow, stats]
  - file-store:
      enabled: yes
      version: 2
      force-filestore: yes
      write-fileinfo: yes
      stream-depth: 0
"""
    for direction, fixture in (("request", streamed_upload), ("response", streamed_download)):
        for total in (1048575, 1048576, 1048577, 1555555):
            with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
                root = Path(work)
                (root / "test.yaml").write_text(config)
                (root / "test.rules").touch()
                fixture(root / "sample.pcap", total, 1400)
                for depth in (0, 100000, 1200000):
                    expected = min(total, depth or total)
                    opts = f"libhtp.default-config.{direction}-body-limit={depth}"
                    outcomes = []
                    for name, prog in (("left", reference), ("right", rust)):
                        run = f"{name}-{depth}"
                        counters = accounting(prog, root, run, opts)
                        objects, events = records(root / run, 1, True)
                        assert list(objects.values()) == [b"x" * expected], (direction, total, depth, name)
                        outcomes.append((counters, normalize(events, "single", expected)))
                    assert outcomes[0] == outcomes[1], (direction, total, depth, outcomes)
                    count += 1
    print(f"Matched {count} HTTP storage depths, file hashes, sidecars and transfer lengths")


def stream_growth(reference, rust):
    cases = [(12100, chunk, 0, depth) for chunk in (600, 1400, 4600, 14000)
             for depth in (6000, 7100, 9999, 12100, 0)]
    cases.extend((71000, 1400, start, depth) for start in (0, 71000)
                 for depth in (4096, 64000, 71000, 0))
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
        root = Path(work)
        range_config(root)
        for i, (total, chunk, start, depth) in enumerate(cases):
            streamed_download(root / "sample.pcap", total, chunk, start)
            opts = f"libhtp.default-config.response-body-limit={depth}"
            a = accounting(reference, root, f"ref-{i}", opts)
            b = accounting(rust, root, f"native-{i}", opts)
            assert a == b, (cases[i], a, b)
    print(f"Matched {len(cases)} in-order and delayed HTTP range stream allocations")


def file_outcomes(root, name):
    events = map(json.loads, (root / name / "eve.json").read_bytes().splitlines())
    return [(e.get("pcap_cnt"), e["timestamp"], e.get("tx_id"), e.get("direction"), e["fileinfo"])
            for e in events if e["event_type"] == "fileinfo"]


def file_pressure(reference, rust, direction, fixture, *, end=20000):
    count = 0
    states = set()
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
        root = Path(work)
        range_config(root)
        for chunk in (600, 1400, 5200):
            fixture(root / "sample.pcap", 12100, chunk)
            caps = list(range(1000, end + 1, 500))
            if direction == "request":
                caps.extend((14920, 14940, 14960, 15050))
            for cap in caps:
                opts = f"libhtp.default-config.{direction}-body-limit=6000 memcap={cap}"
                label = f"{chunk}-{cap}"
                a = accounting(reference, root, "ref-" + label, opts)
                b = accounting(rust, root, "native-" + label, opts)
                assert a == b, (label, a, b)
                left = file_outcomes(root, "ref-" + label)
                right = file_outcomes(root, "native-" + label)
                assert left == right, (label, left, right)
                states.add(left[0][-1]["state"] if left else None)
                if direction == "request" and chunk == 5200 and cap == 5000:
                    assert [(event[-1]["state"], event[-1]["size"]) for event in left] == [
                        ("ERROR", 5104), ("ERROR", 5200), ("CLOSED", 1796)], left
                count += 1
    assert {None, "ERROR", "TRUNCATED"} <= states, states
    print(f"Matched {count} HTTP {direction} file cases and counters under memory pressure")


def idle_expiry(reference, rust):
    # A different flow advances the replay clock. Each object was opened a
    # few microseconds after t=100, so check both sides of the same second.
    count = repeats = 0
    for h2 in (False, True):
        for part in (0, 1):
            held = None
            for seconds, usec in [(103, 50), (104, 0), (104, 50), (105, 0)]:
                with tempfile.TemporaryDirectory(dir=ROOT / "target") as work:
                    root = Path(work)
                    range_config(root)
                    capture = root / "sample.pcap"
                    two_ranges(capture, (part,), False, h2=h2)
                    advance_clock(capture, seconds, usec)
                    args = "byterange.timeout=4"
                    a = accounting(reference, root, "ref", args)
                    b = accounting(rust, root, "native", args)
                    expired = (seconds, usec) > (104, 0)
                    if not h2:
                        assert bool(b[0]["memuse"]) != expired, b
                    if not expired:
                        held = a
                    else:
                        # A 20-byte delayed block exists only for the second
                        # half. Check the native clock independently of the
                        # final stats sample from the reference manager.
                        assert held[0]["byterange"]["memuse"] - b[0]["byterange"]["memuse"] == 20 * part, b
                        for attempt in range(2):
                            # The last stats sample can precede the reference
                            # manager's expiry pass. Only resample an exact
                            # copy of the previous unexpired result.
                            if a == b or a != held:
                                break
                            print("Reference still held range at final sample", h2, part, seconds, usec)
                            repeats += 1
                            a = accounting(reference, root, f"ref-repeat-{attempt}", args)
                    assert a == b, (h2, part, seconds, usec, a, b)
                    count += 1
    print(f"Matched {count} HTTP/1 and HTTP/2 idle range expiry cases, {repeats} reference resamples")


def range_owner(reference, rust):
    """Compare the range completion event under the stock header transform rule."""
    from audit_events import events
    from audit_records import compare
    from audit_variation import project

    config = Path(reference).resolve().parents[1] / "suricata.yaml"
    capture = TESTS / "http2-range/http2-range.pcap"
    rules = TESTS / "transform-header-lowercase/test.rules"
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp).resolve()
        control = None
        for mode in ("single", "autofp"):
            owners = []
            for index, program in enumerate((reference, rust)):
                out = root / f"{mode}-{index}"
                out.mkdir()
                cmd = [program, "-k", "none", "--set", "app-layer.protocols.http2.enabled=true",
                       "--init-errors-fatal", "-l", out, "-c", config, "-r", capture,
                       "-S", rules, "--runmode", mode]
                with (out / "log").open("w") as log:
                    subprocess.run(cmd, check=True, stdout=log, stderr=log, timeout=30)
                path = out / "eve.json"
                rows = list(events(path))
                assert sum(row["event_type"] == "alert" for row in rows) == 15, path
                files = [row for row in rows if row["event_type"] == "fileinfo"]
                assert len(files) == 6, path
                completed, = [row for row in files if row["fileinfo"]["size"] == 69]
                part, = [row for row in files if row is not completed and
                         row["pcap_cnt"] == completed["pcap_cnt"]]
                assert completed["fileinfo"]["tx_id"] == part["fileinfo"]["tx_id"], path
                assert {**completed, "fileinfo": part["fileinfo"]} == part, path
                owners.append(completed["pcap_cnt"])
                if mode == "single":
                    assert completed["pcap_cnt"] == 114, path

                # Single-worker ownership and order must agree exactly.
                # In AutoFP, check the completing worker's record against its
                # local part above. Compare the file metadata and all 42 other
                # records, retaining their ownership and order.
                def clocks(path, event):
                    project(event, root)

                parts = out / "parts.json"
                with parts.open("w") as f:
                    for row in rows:
                        if row is not completed:
                            print(json.dumps(row), file=f)
                if control is None:
                    control = path, parts, completed["fileinfo"]
                else:
                    original, partial_log, info = control
                    assert completed["fileinfo"] == info, path
                    if mode == "single":
                        delta, left, right = compare(original, path, transform=clocks)
                        assert not delta and left == right == 43, (path, delta, left, right)
                    delta, left, right = compare(partial_log, parts, transform=clocks)
                    assert not delta and left == right == 42, (path, delta, left, right)
            print(f"HTTP/2 file completed on packet {owners} in {mode} with 15 alerts and six file records")


def main(reference, rust):
    range_owner(reference, rust)
    upgrade_accounting(reference, rust)
    file_accounting(reference, rust)
    lifecycle_accounting(reference, rust)
    file_inspection(reference, rust)
    config = TESTS / "http2-range/suricata.yaml"
    inspect_ranges(reference, rust, config)
    range_limits(reference, rust)
    stream_growth(reference, rust)
    large_transfers(reference, rust)
    file_pressure(reference, rust, "response", streamed_download)
    file_pressure(reference, rust, "request", streamed_upload)
    for start in (0, 12100):
        fixture = partial(streamed_download, start=start)
        file_pressure(reference, rust, "response", fixture, end=28000)
    idle_expiry(reference, rust)
    total = 0
    for name, count, size in [("http2-range", 6, 69), ("http-range-file", 16, 146515),
                              ("http-range-multiflows", 42, 37323)]:
        capture, = (TESTS / name).glob("*.pcap")
        for mode, eve in (("single", True), ("single", False), ("autofp", True)):
            args = capture, config, count, size, mode, eve
            a, b = [replay(binary, *args) for binary in (reference, rust)]
            assert a[0] == b[0], (name, mode, eve, a[0].keys() ^ b[0].keys())
            if a[1] != b[1]:
                raise AssertionError((name, mode, eve, next((i, j) for i, j in zip(a[1], b[1]) if i != j)))
            total += len(a[1])
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        capture = Path(tmp) / "http2.pcap"
        data = large_h2(capture)
        a, b = [replay(binary, capture, config, 1, len(data), "single", True) for binary in (reference, rust)]
        assert a == b and list(a[0].values()) == [data], (a[1], b[1])
    print(f"Matched {total} HTTP range files and sidecars and {len(data)} bytes of HTTP/2 DATA")


if __name__ == "__main__":
    main(*sys.argv[1:])
