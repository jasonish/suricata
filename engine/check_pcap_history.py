"""Compare conditional TCP history and rotated PCAP files across protocol changes."""
from concurrent.futures import ThreadPoolExecutor
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_protocol import write_stream


CONFIG = """%%YAML 1.1
---
stats: {enabled: yes}
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert, stats]
  - pcap-log:
      enabled: yes
      filename: trace.pcap
      conditional: %s
      ts-format: usec
"""

RULES = {
    "wire": ('tcp', 'flow:to_server,established,no_stream; content:"/select";'),
    "request": ('tcp', 'flow:to_server,established; content:"/select";'),
    "response": ('tcp', 'flow:to_client,established; content:"xyz";'),
    "uri": ('http', 'http.uri; content:"/select";'),
}


def capture(path, count, split, end):
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    for i in range(count):
        last = i == count - 1
        uri = b"select" if last else b"one"
        request = b"GET /" + uri + b" HTTP/1.1\r\nHost: example.org\r\n\r\n"
        body = b"xyz" if last else b"abc"
        response = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n" + body
        for side, data in enumerate((request, response)):
            if last and side == 1 and end.startswith("request"):
                break
            for part in ((data[:15], data[15:]) if split else (data,)):
                frames.append((side, 24, part))
            frames.append((1 - side, 16, b""))
    if end in ("request", "response"):
        frames.pop()  # The last payload has no ACK until EOF.
    if end in ("fin", "tie"):
        frames.extend([(0, 17, b""), (1, 17, b""), (0, 16, b"")])
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 1500, 101))
        write_stream(out, 0, 80, frames)
    if end == "tie":
        data = bytearray(path.read_bytes())
        offset = 24
        for _ in frames:
            struct.pack_into(">I", data, offset + 4, 0)
            offset += 16 + struct.unpack_from(">I", data, offset + 8)[0]
        path.write_bytes(data)


def run(binary, base, side, ips, minimum, chunk):
    out = base / side
    out.mkdir()
    cmd = [binary, "-c", base / "test.yaml", "-l", out, "--no-random", "--init-errors-fatal",
           "-r", base / "in.pcap", "--runmode=single", "-k", "none", "-S", base / "test.rules"]
    if ips:
        cmd.append("--simulate-ips")
    if minimum is not None:
        http = "app-layer.protocols.http.libhtp.default-config."
        cmd += ["--set", http + "randomize-inspection-sizes=no", "--set", "stream.reassembly.randomize-chunk-size=no"]
        for body, direction in (("request", "toserver"), ("response", "toclient")):
            cmd += ["--set", f"{http}{body}-body-minimal-inspect-size={minimum}",
                    "--set", f"stream.reassembly.{direction}-chunk-size={chunk}"]
    with (out / "console.log").open("wb") as log:
        subprocess.run(cmd, stdout=log, stderr=log, check=True, timeout=30)
    with (out / "eve.json").open() as stream:
        events = list(map(json.loads, stream))
    stats, = [e["stats"] for e in events if e["event_type"] == "stats"]
    def filename(event):
        if "capture_file" not in event:
            return None
        path = Path(event["capture_file"])
        assert path.parent == out and path.is_file(), (event["capture_file"], out)
        return path.name

    alerts = [(e["pcap_cnt"], e["direction"], e["pkt_src"], e.get("tx_id"), e["timestamp"], filename(e))
              for e in events if e["event_type"] == "alert"]
    return dict(alerts=alerts, pcap=stats["pcap_log"], pool=stats["tcp"]["segment_from_pool"],
                cache=stats["tcp"]["segment_from_cache"],
                files={p.name: p.read_bytes() for p in out.glob("trace.pcap*")})


def cases():
    flags = (False, True)
    modes = ("alerts", "tag")
    yield from product((1, 4, 22), flags, flags, ("wire", "request", "uri"), modes, ("fin",), (None,), (None,))
    # Vary the position of the left edge within a retained segment.
    yield from product((6, 32), flags, flags, ("request", "response"), ("alerts",),
                       ("fin",), (0, 1, 64, 128, 32768), (64, 256, 2560))
    yield from product((1, 4), flags, flags, RULES, modes,
                       ("tie", "request", "request-ack", "response", "response-ack"), (None,), (None,))


def alert_files(root, reference, rust):
    # Alert logging observes the file open at its position in the list.
    # Exercise the initial match and the tagged packets that follow it.
    count = 0
    for mode, first, action in product(("all", "alerts", "tag"), (False, True), ("", "packet: yes")):
        base = root / f"names-{count}"
        base.mkdir()
        capture(base / "in.pcap", 1, False, "fin")
        config = CONFIG % mode
        if first:
            eve = config.index("  - eve-log:")
            pcap = config.index("  - pcap-log:")
            config = config[:eve] + config[pcap:] + config[eve:pcap]
        if action:
            config = config.replace("[alert, stats]", "[{alert: {" + action + "}}, stats]")
        (base / "test.yaml").write_text(config)
        (base / "test.rules").write_text(
            'alert tcp any any -> any any (flow:stateless; sid:1;)\n'
            'alert tcp any any -> any 80 (flags:S; tag:session,4,packets; sid:2;)\n')
        a, b = [run(binary, base, label, False, None, None)
                for binary, label in [(reference, "reference"), (rust, "rust")]]
        assert a == b and a["files"], (base, [k for k in a if a[k] != b[k]])
        names = [item[-1] for item in a["alerts"]]
        assert len(names) >= 3 and names[-1] and bool(names[0]) == first, (base, names)
        count += 1
    print(f"Matched {count} alert capture_file checks across both output orders")


def packets(path):
    data = path.read_bytes()
    assert len(data) >= 24
    byteorder = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}[data[:4]]
    offset = 24
    while offset < len(data):
        fields = struct.unpack_from(byteorder + "4I", data, offset)
        offset += 16
        end = offset + fields[2]
        assert end <= len(data)
        yield fields, data[offset:end]
        offset = end


def rotated_output(root, source, native):
    # The Ethernet input has no 40-byte records. Protocol changes insert
    # raw IP/TCP ACKs on the triggering clock, including the final flush.
    files = sorted(root.glob("log.pcap.*"))
    assert len(files) == 3
    headers, extra = [], []
    index = nonzero = 0
    for path in files:
        count = 0
        for fields, data in packets(path):
            count += 1
            if index < len(source) and (fields, data) == source[index]:
                index += 1
                continue
            assert fields[2:] == (40, 40) and data[0] == 0x45 and data[9] == 6 and data[33] == 16
            assert fields[:2] == source[min(index, len(source) - 1)][0][:2]
            # On this input these two checksums vary between C replays.
            # A Rust flush always constructs both fields from zero.
            if data[10:12] + data[36:38] != bytes(4):
                assert not native
                nonzero += 1
            extra.append((index, fields, data[:10], data[12:36], data[38:]))
        with path.open("rb") as stream:
            headers.append((path.name, stream.read(24), count))
    assert index == len(source) == 13675 and len(extra) == 426
    assert [n for _, _, n in headers] == [4741, 5304, 4056]
    return headers, extra, nonzero


def protocol_changes(root, reference, rust):
    tests = Path("../../verify/master/tests").resolve()
    source = tests / "bug-2482-01/proxyCONNECT_443.pcap"
    config = tests / "pcap-log-uncompressed-01/suricata.yaml"
    held = root / "held.yaml"
    held.write_text(config.read_text().replace("  - pcap-log:", """  - eve-log:
      enabled: yes
      filename: details.json
      types: [flow, stats]
  - pcap-log:"""))
    original = list(packets(source))
    assert min(fields[2] for fields, _ in original) > 40
    expected, summaries, held_files = None, None, None
    for hold in (False, True):
        options = []
        if hold:
            for state in ("new", "established", "closed", "bypassed"):
                options += ["--set", f"flow-timeouts.tcp.{state}=410000000"]
        for i, binary in enumerate((reference, reference, rust)):
            out = root / f"connect-{hold}-{i}"
            out.mkdir()
            subprocess.run([binary, "--runmode=single", "--init-errors-fatal", "--disable-detection",
                            "-l", out, "-r", source, "-c", held if hold else config, *options],
                           capture_output=True, check=True, timeout=30)
            headers, changes, nonzero = rotated_output(out, original, i == 2)
            if expected is None:
                expected = headers, changes
            assert expected == (headers, changes), out
            engine = map(json.loads, (out / "eve.json").read_bytes().splitlines())
            messages = [row["engine"]["message"] for row in engine]
            recycled, = [int(m.split()[0]) for m in messages if m.endswith("flows processed")]
            assert "read 1 file, 13675 packets, 11414474 bytes" in messages
            print(f"{out.name} logged {nonzero} synthetic records with nonzero checksums and {recycled} recycled flows")
            if not hold:
                continue
            assert not nonzero
            payloads = [p.read_bytes() for p in sorted(out.glob('log.pcap.*'))]
            if held_files is None:
                held_files = payloads
            assert held_files == payloads, out
            events = list(map(json.loads, (out / "details.json").read_bytes().splitlines()))
            stats, = [e["stats"] for e in events if e["event_type"] == "stats"]
            assert stats["pcap_log"] == {"written": 14101, "filtered_bpf": 0}
            assert stats["flow"]["recycler"]["recycled"] == recycled == 117
            assert stats["flow"]["total"] == 265
            flows = [e for e in events if e["event_type"] == "flow"]
            assert len({e.pop("flow_id") for e in flows}) == len(flows) == 265
            for e in flows:
                e.pop("timestamp")
                assert e["flow"]["reason"] == "shutdown"
            current = sorted(json.dumps(e, sort_keys=True) for e in flows)
            if summaries is None:
                summaries = current
            assert summaries == current, out
    print("Matched 13675 original packets, 426 protocol changes, three files and 265 held flows")


def main(reference, rust):
    root = Path(tempfile.mkdtemp(dir="target", prefix="pcap-history.")).resolve()
    print(root, flush=True)
    alert_files(root, reference, rust)
    protocol_changes(root, reference, rust)

    def compare(case):
        count, split, ips, key, mode, end, minimum, chunk = case
        base = root / "-".join(map(str, case))
        base.mkdir()
        capture(base / "in.pcap", count, split, end)
        (base / "test.yaml").write_text(CONFIG % mode)
        proto, match = RULES[key]
        tag = " tag:session,3,packets;" if mode == "tag" else ""
        (base / "test.rules").write_text(f"alert {proto} any any -> any any ({match}{tag} sid:1;)\n")
        a = run(reference, base, "reference", ips, minimum, chunk)
        b = run(rust, base, "rust", ips, minimum, chunk)
        # Both inline chunks contain the selected path in their stream window.
        expected = 2 if split and ips and key == "request" else 1
        if key == "response" and end.startswith("request"):
            expected = 0
        assert len(a["alerts"]) == expected, base
        assert a == b, (base, [k for k in a if a[k] != b[k]])
        return a["pcap"]["written"]

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(compare, cases()))
    print(f"Matched {len(results)} conditional PCAP pairs and {sum(results)} records including filenames and bytes")


if __name__ == "__main__":
    main(*sys.argv[1:])
