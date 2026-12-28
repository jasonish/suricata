"""Compare distribution event rules, their transactions, files and counters."""
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_protocol import write_stream
from check_shipped_rules import BASE, ROOT, TESTS


def datagrams(out, index, port, payloads):
    for number, data in enumerate(payloads):
        ip = struct.pack(">BBHHHBBHII", 0x45, 0, 28 + len(data), 0, 0, 64, 17, 0,
                         0xc0000201, 0xc6336401)
        frame = ip + struct.pack(">HHHH", 20000 + index, port, len(data) + 8, 0) + data
        out.write(struct.pack(">IIII", 100, index * 10 + number, len(frame), len(frame)) + frame)


def messages():
    for count in (100, 101):
        yield b"X-Header: Value\r\n" * count + b"\r\nbody\r\n"
    yield b"Content-Type: text/plain\r\n\r\n" + b"http://example.test/\r\n" * 1001
    part = (b"--x\r\nContent-Disposition: attachment; filename=a.txt\r\n"
            b"Content-Type: text/plain\r\n\r\nhello\r\n")
    yield b"Content-Type: multipart/mixed; boundary=x\r\n\r\n" + part * 101 + b"--x--\r\n"
    yield b"".join(f"Content-Type: multipart/mixed; boundary=x{i}\r\n\r\n--x{i}\r\n".encode()
                   for i in range(101)) + b"\r\nend\r\n"


def write_message(out, index, body, split=None, start=None):
    chunks = [(0, 24, body + b".\r\n")] if split is None else [
        (0, 24, body[:split]), (1, 16, b""), (0, 24, body[split:] + b".\r\n")]
    write_stream(out, index, 25, [
        (0, 2, b""), (1, 18, b""), (0, 16, b""),
        (1, 24, b"220 ready\r\n"), (0, 24, b"HELO example.test\r\n"),
        (1, 24, b"250 OK\r\n"), (0, 24, b"MAIL FROM:<sender@example.test>\r\n"),
        (1, 24, b"250 OK\r\n"), (0, 24, b"RCPT TO:<one@example.test>\r\n"),
        (1, 24, b"250 OK\r\n"), (0, 24, b"DATA\r\n"),
        (1, 24, b"354 continue\r\n"), *chunks,
        (1, 24, b"250 OK\r\n"), (0, 24, b"QUIT\r\n"), (1, 24, b"221 closing\r\n"),
        (0, 17, b""), (1, 17, b""), (0, 16, b""),
    ], start=start)


def fixture(path):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        # ENIP register_session around max-tx=2. TCP can deliver multiple
        # requests in the same parser call, UDP delivers them separately.
        session = struct.pack("<HHIIQIHH", 0x65, 4, 0, 0, 0, 0, 1, 0)
        for i in range(3):
            datagrams(out, i, 44818, [session] * (i + 1))
        handshake = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
        finish = [(0, 17, b""), (1, 17, b""), (0, 16, b"")]
        for i in range(3):
            write_stream(out, i, 44818, handshake + [
                (0, 24, session * (i + 2)), (1, 16, b""), (0, 16, b""),
            ] + finish)
        # SNMP GetNext requests, followed by a different version, an
        # unrecognized v3 security model or a truncated capture.
        v1 = (bytes.fromhex("3022 020100 0406") + b"sample" +
              bytes.fromhex("a115 020400000001 020100 020100 300730050601010500"))
        v2 = v1[:4] + b"\x01" + v1[5:]
        v3 = bytes.fromhex("303e 020103 3011 020400000002 020300ffe3 040104 020104 0410 "
                           "300e 0400 020100 020100 0400 0400 0400 3014 0400 0400 a00e "
                           "020400000003 020100 020100 3000")
        datagrams(out, 3, 161, [v1, v2, v2, v1])
        datagrams(out, 4, 161, [v2, v3])
        datagrams(out, 5, 161, [v2, v2[:15]])
        ping = b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe"
        datagrams(out, 6, 50000, [ping, ping[:33]])
        datagrams(out, 7, 50000, [ping, ping[:-1]])
        datagrams(out, 8, 5060, [b"OPTIONS sip:test@example.com SIP/2.0\r\nUser-Agent: \xff\r\n\r\n"])
        ntp = b"\x23" + bytes(47)
        datagrams(out, 9, 123, [ntp, ntp[:10]])
        for i, command in enumerate([b"RETR", b"STOR", b"APPE", b"LIST", b"RETR name"], 10):
            write_stream(out, i, 21, handshake + [
                (1, 24, b"220 ready\r\n"), (0, 24, b"USER anonymous\r\n"),
                (1, 24, b"230 OK\r\n"), (0, 24, b"PORT 192,0,2,1,7,138\r\n"),
                (1, 24, b"200 OK\r\n"), (0, 24, command + b"\r\n"),
                (1, 24, b"550 no file\r\n"), (0, 16, b""),
            ] + finish)
        for i, body in enumerate(messages(), 20):
            write_message(out, i, body)


def replay(program, work, capture, config, rules, settings=()):
    with tempfile.TemporaryDirectory(dir=work) as logs:
        args = [program, "--runmode", "single", "--init-errors-fatal", "-k", "none",
                "-c", config, "-S", rules, "-l", logs, "-r", capture]
        for setting in settings:
            args.extend(["--set", setting])
        proc = subprocess.run(args, text=True, capture_output=True, timeout=60)
        assert proc.returncode == 0, (args, proc.stderr[-1000:])
        with (Path(logs) / "eve.json").open() as stream:
            return list(map(json.loads, stream))


def normalized(events):
    # The fixture has distinct five-tuples. Keep all timestamps, match
    # each ID to its owning flow and disregard only flow table traversal.
    flows = {}
    keys = {}
    for e in events:
        if e["event_type"] == "flow":
            key = tuple(e[k] for k in ("proto", "src_ip", "src_port", "dest_ip", "dest_port"))
            assert key not in flows and e["flow_id"] not in keys
            keys[e["flow_id"]] = key
            flows[key] = e
    ordered = []
    stats = None
    for e in events:
        if e["event_type"] == "stats":
            stats = e["stats"]["app_layer"]
            continue
        e["flow_id"] = keys[e["flow_id"]]
        if e["event_type"] != "flow":
            ordered.append(e)
    assert stats and len(flows) == 23 and len(ordered) == 185
    assert sum(e["event_type"] == "fileinfo" for e in ordered) == 101
    hits = Counter(e["alert"]["signature_id"] for e in ordered if e["event_type"] == "alert")
    assert hits == {2232004: 6, 2234000: 4, 2238002: 3, 2238001: 1, 2243000: 2,
                    2280003: 1, 2220025: 1, 2220026: 1, 2220027: 1, 2220028: 1}, hits
    return ordered, flows, stats


def protocols(programs, work):
    fixture(work / "input.pcap")
    config = work / "input.yaml"
    config.write_text(BASE.read_text().replace("        - snmp\n", "        - snmp\n        - enip\n"))
    names = ("snmp", "ntp", "ftp", "smtp", "bittorrent", "sip", "enip")
    rules = work / "events.rules"
    rules.write_text("\n".join((ROOT / f"rules/{name}-events.rules").read_text() for name in names))
    settings = ["app-layer.protocols.enip.enabled=yes", "app-layer.protocols.enip.max-tx=2"]
    ref, native = [normalized(replay(p, work, work / "input.pcap", config, rules, settings))
                   for p in programs]
    for a, b in zip(ref[0], native[0], strict=True):
        assert a == b, (a["event_type"], a.get("pcap_cnt"), [k for k in a.keys() | b if a.get(k) != b.get(k)])
    assert ref[1] == native[1], "flow records differ"
    assert ref[2] == native[2], "app_layer counters differ"
    print(f"Matched {len(ref[0])} ordered records, {len(ref[1])} flows and application counters")

def decoder_limits(programs, work):
    tracks = ["by_rule", "by_src", "by_dst", "by_both", "by_flow"]
    for name, event, proto, count in (
        ("decode-unknown-1", "ethernet.unknown_ethertype", "pkthdr", 20),
        ("bug-7146", "ipv4.unknown_protocol", "ipv4", 8),
    ):
        # Four copies of the original packet, straddling an inclusive
        # sixty-second window. No flow can be created for either input.
        raw = (TESTS / name / "input.pcap").read_bytes()
        order = "<" if raw[:4] == b"\xd4\xc3\xb2\xa1" else ">"
        _, _, captured, size = struct.unpack_from(order + "IIII", raw, 24)
        assert len(raw) == 40 + captured
        capture = work / f"{name}.pcap"
        capture.write_bytes(raw[:24] + b"".join(
            struct.pack(order + "IIII", 1700000000 + t, 0, captured, size) + raw[40:]
            for t in [0, 1, 60, 61]))
        rules = work / f"{name}.rules"
        rules.write_text("".join(
            f"alert {proto} any any -> any any (decode-event:{event}; "
            f"threshold:type limit, track {track}, count 1, seconds 60; sid:{sid};)\n"
            for sid, track in enumerate(tracks, 1)))
        ref, native = [[(e["pcap_cnt"], e["alert"]["signature_id"], e["alert"]["action"])
                        for e in replay(p, work, capture, BASE, rules) if e["event_type"] == "alert"]
                       for p in programs]
        assert ref == native and len(ref) == count, (name, ref, native)
    print("Matched all five threshold tracking modes on Ethernet and IPv4 decoder events")


if __name__ == "__main__":
    binaries = [Path(p).resolve() for p in sys.argv[1:]]
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        protocols(binaries, Path(tmp))
        decoder_limits(binaries, Path(tmp))
