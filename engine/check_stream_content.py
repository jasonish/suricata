"""Compare packet, reassembled and packet-only alert timing and capture values."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_host import flow_labels
from check_protocol import write_stream


CONDITIONS = [
    'content:"hello"; startswith;',
    'content:"hello"; offset:0;',
    'content:"hello"; depth:5;',
    'content:"hello"; content:"world"; endswith; distance:0;',
    'content:"hello"; content:!"moon"; endswith;',
    'content:!"moon";',
    'content:!"hello";',
    'content:!"moon"; startswith;',
    'pcre:"/hello/"; pcre:"/world$/R";',
    r'content:"world"; pcre:"/\.$/R";',
    'content:"world"; content:"."; within:1;',
    'content:"hello"; content:"world"; within:6;',
    'content:"hello"; content:"world"; within:6; content:"."; distance:0;',
    'content:"hello"; content:"world"; distance:0; content:"."; within:1;',
    'content:"hello"; content:"world"; distance:1; within:5;',
    'content:"hello";',
    'content:"hello"; content:"world";',
    'content:"hello"; content:"world"; endswith;',
    'content:"hello"; content:"world"; distance:0;',
    'content:"hello"; content:"world"; distance:0; within:6;',
    'content:"hello"; startswith; content:"world"; endswith;',
    'content:"hello"; depth:5; content:"world";',
    'content:"hello"; content:"world"; offset:6;',
    'content:"hello"; content:"world"; distance:0; within:6; endswith;',
    'content:"hello"; content:!"moon";',
    'content:"hello"; content:!"moon"; distance:0; within:6;',
    'content:!"moon"; content:"world";',
    'content:"hello"; pcre:"/world$/";',
    'content:"hello"; pcre:"/world$/R";',
    'pcre:"/hello/"; content:"world";',
    'pcre:"/hello world$/";',
    'content:"world"; endswith;',
    'content:"world"; offset:6;',
    'content:"world"; startswith;',
    'content:"world"; content:"hello";',
    'content:"hello"; content:"world"; threshold:type limit,track by_src,count 1,seconds 60;',
]

MODES = [
    [],
    ["--set", "stream.reassembly.toserver-chunk-size=1"],
    ["--simulate-ips"],
    ["--set", "stream.inline=yes"],
    ["--set", "stream.inline=yes", "--set", "stream.reassembly.toserver-chunk-size=10"],
    ["--set", "stream.reassembly.toserver-chunk-size=6"],
]


def cases():
    rules = "".join(
        f"alert tcp any any -> any 9000 (flow:established,to_server{scope}; {test} sid:{100*i+j};)\n"
        for i, scope in enumerate(("", ",only_stream", ",no_stream"))
        for j, test in enumerate(CONDITIONS, 1))
    for parts in [
            [b"hello world"], [b"hello ", b"world"], [b"hell", b"o world"],
            [b"hello world", b"hello world"], [b"hello ", b"world", b"."],
            [b"moon.", b"hello world", b".", b"moon"], [b"hello ", b"moon", b"world."],
            [b"world.", b"hello ", b"world", b"moon"]]:
        yield 9000, parts, rules, MODES

    # Writers can be silent. The later reader must see the updated
    # value even if the write came from the newly delivered stream.
    variables = [
        'content:"hello"; flowbits:set,seen; noalert;',
        'content:"world"; flowbits:isset,seen;',
        'content:"world"; flowbits:isnotset,seen;',
        'content:"hello"; flowint:counter,=,1; noalert;',
        'content:"world"; flowint:counter,==,1;',
        'content:"moon"; flowbits:unset,seen; noalert;',
        'content:"hello"; content:"world"; flowbits:isset,seen;',
        'content:"moon";',
        'content:"world";',
    ]
    stateful = "".join(
        f"alert tcp any any -> any 9000 (flow:established,to_server; {test} sid:{j};)\n"
        for j, test in enumerate(variables, 1))
    for parts in [[b"hello world"], [b"hel", b"lo ", b"world"], [b"world", b"hello world"],
                  [b"hello ", b"moon", b"world"], [b"hello world", b"hello world"]]:
        yield 9000, parts, stateful, MODES

    # The complete exchanges used in rules/legacy/signatures.rs sig06..09.
    for version, needle in [("1.1", "two"), ("1.1", "three"), ("1.0", "one"), ("1.0", "two")]:
        body = "".join(f"GET /{name}/ HTTP/{version}\r\nHost: {name}.example.org\r\n\r\n\r\n"
                       for name in ("one", "two")).encode()
        pattern = r"\d\.\d" if version == "1.1" else r"1\.0"
        capture = (r'alert tcp any any -> any any (msg:"HTTP URI cap"; content:"GET "; depth:4; '
                   rf'pcre:"/GET (?P<pkt_http_uri>.*) HTTP\/{pattern}\r\n/G"; sid:1;)')
        uri = f'alert tcp any any -> any any (msg:"HTTP URI test"; uricontent:"{needle}"; sid:2;)'
        yield 80, [body], f"{capture}\n{uri}\n", MODES[:4]


def replay(binary, root, mode, out):
    out.mkdir()
    args = [binary, "-c", "engine/suricata.yaml", "--runmode=single", "--no-random",
            "--init-errors-fatal", "--set", "packet-alert-max=255", "-S", root / "test.rules",
            "-k", "none", "-l", out, "-r", root / "input.pcap", "--set",
            "stream.reassembly.randomize-chunk-size=no", *mode]
    with (out / "log").open("wb") as log:
        subprocess.run(args, stdout=log, stderr=subprocess.STDOUT, timeout=30, check=True)
    alerts, labels = [], {}
    for row in map(json.loads, (out / "eve.json").read_bytes().splitlines()):
        if row["event_type"] == "alert":
            row.update(flow_labels(row, labels))
            alerts.append(row)
    return alerts


def body_chunks(base, reference, native):
    """An HTTP body callback can release less than one raw TCP chunk."""
    total = count = 0
    for direction, name in enumerate(("request", "response")):
        folder = base / name
        folder.mkdir()
        side = "to_client" if direction else "to_server"
        (folder / "test.rules").write_text(
            f'alert tcp any any -> any any (flow:established,{side},only_stream; '
            'content:"hello"; fast_pattern; content:"world"; distance:0; sid:1;)\n'
            f'alert tcp any any -> any any (flow:established,{side},only_stream; '
            'content:"hello"; content:"end"; distance:0; sid:2;)\n')
        frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
        if direction:
            frames.append((0, 24, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
            line = b"HTTP/1.1 200 OK\r\n"
        else:
            line = b"POST / HTTP/1.1\r\nHost: a\r\n"
        header = line + b"Content-Length: 5120\r\n\r\n"
        for i in range(10):
            part = (b"hello world" if i < 9 else b"end").ljust(512, b".")
            frames.extend([(direction, 24, (header if i == 0 else b"") + part),
                           (1 - direction, 16, b"")])
        frames.extend([(direction, 17, b""), (1 - direction, 17, b""), (direction, 16, b"")])
        with (folder / "input.pcap").open("wb") as out:
            out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
            write_stream(out, 0, 80, frames)
        prefix = f"app-layer.protocols.http.libhtp.default-config.{name}-body-"
        for i, (minimum, limit) in enumerate([(1024, 1536), (1024, 0), (2048, 1024), (8192, 0)]):
            mode = ["--set", f"{prefix}minimal-inspect-size={minimum}", "--set", f"{prefix}limit={limit}"]
            expected, actual = [replay(binary, folder, mode, folder / f"{i}-{j}")
                                for j, binary in enumerate((reference, native))]
            assert expected and expected == actual, (folder, i, len(expected), len(actual))
            total += len(expected)
            count += 1
    print(f"Matched {count} HTTP body trigger replays with {total} ordered raw alerts")


def main(reference, native):
    base = Path(tempfile.mkdtemp(dir="target", prefix="stream-content.")).resolve()
    print(base, flush=True)
    total = count = 0
    for index, (port, parts, rules, modes) in enumerate(cases()):
        folder = base / str(index)
        folder.mkdir()
        (folder / "test.rules").write_text(rules)
        frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
        for part in parts:
            frames.extend([(0, 24, part), (1, 16, b"")])
        frames.extend([(0, 17, b""), (1, 17, b""), (0, 16, b"")])
        with (folder / "input.pcap").open("wb") as out:
            out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
            write_stream(out, 0, port, frames)
        for n, mode in enumerate(modes):
            expected, actual = [replay(binary, folder, mode, folder / f"{n}-{i}")
                                for i, binary in enumerate((reference, native))]
            assert expected and expected == actual, (folder, n, len(expected), len(actual))
            total += len(expected)
            count += 1
    print(f"Matched {count} TCP content replays with {total} ordered alerts")
    body_chunks(base, reference, native)


if __name__ == "__main__":
    main(*sys.argv[1:])
