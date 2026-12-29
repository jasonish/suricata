"""Replay application detection boundaries and ordered application events."""
from pathlib import Path
import struct
import sys
import tempfile

from audit_records import compare as compare_records
from check_ldap import BIND, REPLY
from check_protocol import write_stream
from check_reassembly import replay, setup


REQUEST = (b"GET /index.html HTTP/1.0\r\nHost: localhost\r\n"
           b"User-Agent: ApacheBench/2.3\r\nAccept: */*\r\n\r\n")
RESPONSE = (b"HTTP/1.1 200 OK\r\nDate: Fri, 23 Sep 2011 06:29:39 GMT\r\n"
            b"Server: Apache/2.2.15 (Unix) DAV/2\r\nLast-Modified: Thu, 04 Nov 2010 15:04:46 GMT\r\n"
            b'ETag: "ab8965-2c-4943b7a7f7f80"\r\nAccept-Ranges: bytes\r\nContent-Length: 44\r\n'
            b"Connection: close\r\nContent-Type: text/html\r\nX-Pad: avoid browser bug\r\n\r\n"
            b"<html><body><h1>It works!</h1></body></html>")
METHODS = """GET PUT POST HEAD TRACE OPTIONS CONNECT DELETE PATCH PROPFIND PROPPATCH
MKCOL COPY MOVE LOCK UNLOCK CHECKOUT UNCHECKOUT CHECKIN UPDATE LABEL REPORT
MKWORKSPACE MKACTIVITY MERGE INVALID VERSION-CONTROL BASELINE-CONTROL""".split()


def exchanges():
    """Client requests and server responses from the src/app-layer.c packet tests."""
    request, response = REQUEST, RESPONSE
    yield [(0, request), (1, response), (0, b"")]
    yield [(0, request[:2]), (1, b""), (0, request[2:]), (1, response), (0, b"")]
    yield [(0, request), (1, b"X" + response[1:]), (0, b"")]
    yield [(0, request), (1, b"XTTP"), (0, b""), (1, response[4:]), (0, b"")]
    yield [(0, b"H" + request[1:]), (1, response), (0, b"")]
    yield [(1, response), (0, request), (1, b"")]
    yield [(0, request), (1, b"\x05\x00MB\x00\x01" + response[6:]), (0, b"")]
    bad = b"GGI /indGGI /ind\xff"
    yield [(0, bad[:8]), (1, b""), (0, b"DDE /ind\xff"), (1, b"Ut" + response[2:]), (0, b"")]
    yield [(0, bad), (1, b""), (1, b"Ut" + response[2:]), (0, b"")]
    yield [(0, bad), (1, b""), (1, b"UtTP"), (0, b""), (1, response[4:]), (0, b"")]


def project(rows):
    result = []
    by_flow = {}
    for row in rows:
        kind = row["event_type"]
        if kind not in ("flow", "http", "anomaly", "alert"):
            continue
        # Flow IDs are run specific. Each TCP tuple below is unique.
        key = (row["src_port"], row["dest_port"])
        if key[1] >= 10000:
            key = key[::-1]
        assert by_flow.setdefault(row["flow_id"], key) == key
        content = row["alert"]["signature_id"] if kind == "alert" else row.get(kind)
        if kind == "flow":
            content = tuple(row["flow"][k] for k in
                            ("pkts_toserver", "pkts_toclient", "state", "reason"))
        fields = tuple(row.get(k) for k in
                       ("pcap_cnt", "pkt_src", "tx_id", "direction",
                        "app_proto", "app_proto_ts", "app_proto_tc"))
        result.append((key, kind, fields, content))
    assert len(by_flow) == len(set(by_flow.values()))
    # The order of separate flow teardowns depends on the hash table.
    return sorted(result, key=lambda item: item[0])


def compare(root, binaries, name, traces):
    with (root / "test.pcap").open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, (port, messages) in enumerate(traces):
            frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
            frames.extend((side, 24 if data else 16, data) for side, data in messages)
            write_stream(out, i, port, frames)
    left, right = [project(replay(binary, root, f"{name}-{side}", [], False))
                   for side, binary in enumerate(binaries)]
    for a, b in zip(left, right):
        assert a == b, (name, a, b)
    assert len(left) == len(right), (name, len(left), len(right))
    flows = [fields[4] for _, kind, fields, _ in left if kind == "flow"]
    assert len(flows) == len(traces)
    return flows


def terminal_replies(root, binaries):
    # Passive replay may first identify HTTP on a reply left for the
    # shutdown drain. Compare both directions and the capture cursor.
    request = b"NOTIFY /event HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\n\r\n"
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    start = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    cases = [
        [(0, 24, request), (0, 17, b""), (1, 16, b""), (1, 25, reply)],
        [(0, 24, request), (1, 24, reply), (0, 16, b"")],
        [(0, 24, b"GET /"), (1, 24, b"ordinary reply!")],
    ]
    (root / "test.rules").write_text("")
    for i, frames in enumerate(cases):
        with (root / "test.pcap").open("wb") as out:
            out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
            write_stream(out, 0, 2869, start + frames)
        results = [project(replay(binary, root, f"final-{i}-{n}", [], False))
                   for n, binary in enumerate(binaries)]
        assert results[0] == results[1], (i, results)
        assert [kind for _, kind, _, _ in results[0]] == ["anomaly", "http", "flow"]
        fields = results[0][-1][2]
        assert fields[4:] == (("http", "failed", None) if i < 2 else ("http", None, "failed"))


def pickup(root, binaries, name, config):
    """One-sided TCP captures on both sides of each probe boundary."""
    ports = (21, 23, 25, 53, 80, 88, 110, 143, 389, 443, 445, 465, 1883, 2049,
             3389, 5900, 8053, 9001, 9002, 9003, 44818)
    traces = [(p, side, n) for p in ports for side in range(2)
              for n in (16, 17, 24, 25, 36, 37)]
    (root / "test.yaml").write_text(config + "stream:\n  midstream: yes\n")
    with (root / "test.pcap").open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, (port, side, n) in enumerate(traces):
            write_stream(out, i, port, [(side, 24, b"x" * n)])

    def result(rows):
        flows = {(r["src_port"], r["dest_port"]):
                 (r.get("app_proto"), r.get("app_proto_ts"), r.get("app_proto_tc"),
                  r["flow"]["pkts_toserver"], r["flow"]["pkts_toclient"])
                 for r in rows if r["event_type"] == "flow"}
        assert len(flows) == len(traces)
        stats = [r["stats"]["app_layer"]["flow"] for r in rows if r["event_type"] == "stats"][-1]
        return flows, stats

    left, right = [result(replay(binary, root, f"pickup-{name}-{i}", [], False))
                   for i, binary in enumerate(binaries)]
    for key, ref in left[0].items():
        assert right[0].get(key) == ref, (name, key, ref, right[0].get(key))
    assert left[1] == right[1], (name, {k: (v, right[1].get(k)) for k, v in left[1].items()
                                       if right[1].get(k) != v})
    return left


def udp_profiles():
    query = b"\0\1\1\0\0\1\0\0\0\0\0\0\x07example\0\0\1\0\1"
    answer = query[:2] + b"\x81\x80" + query[4:]
    common = ["a", "aq", "aR", "aBqR", "aRqR", "qBqR", "qRqR", "qRuR"]
    dns = ["a", "aa", "aaaa", "aBaBaBaB", "aaaRRqq", "aqR", "aRqR", "aBqR",
           "qRqR", "qBqR", "aRqRqRqR", "qRqRqRqR", "qqqqRRRR", "aBaB"]
    list_services = struct.pack("<H", 4) + bytes(22)
    return [
        # Keep completed requests while the other signature group
        # still needs to inspect them. Exercise repeated message IDs.
        ("ldap", 389, BIND, REPLY, common + ["qBRqR", "qBBqRR", "qRaRR", "qaR",
                                            "qRRq", "qqRR", "qqRqRR", "qqRRuR",
                                            "aQ", "aQrQ", "aQrQr", "rQrQ"]),
        ("enip", 44818, list_services, list_services, common + ["qBRqR", "qBBqRR", "qRaRR", "qaR"]),
        ("dns", 53, query, answer, dns),
        ("ntp", 123, b"\x23" + bytes(47), b"\x24" + bytes(47), common),
        ("sip", 5060, b"OPTIONS sip:example.org SIP/2.0\r\nContent-Length: 0\r\n\r\n",
         b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n", common),
    ]


def datagrams(root, binaries):
    yaml = root / "test.yaml"
    config = yaml.read_text()
    for app, port, request, reply, sequences in udp_profiles():
        yaml.write_text(config.replace("        - http", "        - " + app))
        udp_sessions(root, binaries, app, port, request, reply, sequences)


def udp_capture(root, service, query, answer, sequences):
    # Lowercase denotes the first direction, uppercase the opposite.
    # A valid reply can identify the protocol after a failed request.
    # Two failures exhaust both probes. After identification, the padded
    # datagram from the worker rotation test must stay with the parser.
    bodies = {"q": query, "R": answer, "Q": query, "r": answer, "a": b"sample",
              "B": b"reply", "u": b"\x04" + bytes(1000)}
    with (root / "test.pcap").open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        n = 0
        for port, sequence in enumerate(sequences, 20000):
            for message in sequence:
                src, dst = (0xc0000201, port), (0xc6336401, service)
                if message.isupper():
                    src, dst = dst, src
                data = bodies[message]
                udp = struct.pack(">HHHH", src[1], dst[1], 8 + len(data), 0) + data
                packet = struct.pack(">BBHHHBBHII", 0x45, 0, 20 + len(udp), n, 0, 64, 17, 0,
                                     src[0], dst[0]) + udp
                out.write(struct.pack(">IIII", 100, n, len(packet), len(packet)) + packet)
                n += 1
    return n


def udp_rules(app, size):
    modes = ["failed", "unknown", app, "failed,to_server", "failed,to_client", "failed,final",
             f"!{app}", f"{app},final", f"{app},either"]
    return "alert udp any any -> any any (dsize:>0; sid:11;)\n" + "".join(
        f"alert udp any any -> any any ({size}app-layer-protocol:{mode}; sid:{sid};)\n"
        for sid, mode in enumerate(modes, 1))


def udp_sessions(root, binaries, app, service, query, answer, sequences):
    n = udp_capture(root, service, query, answer, sequences)
    total = 0
    for inline in (False, True):
        for size in ("", "dsize:>0; "):
            (root / "test.rules").write_text(udp_rules(app, size))
            logs, results = [], []
            for i, binary in enumerate(binaries):
                label = f"udp-{app}-{inline}-{bool(size)}-{i}"
                rows = replay(binary, root, label, [], inline=inline)
                logs.append(root / label / "eve.json")
                ordered = [(e["pcap_cnt"], e["alert"]["signature_id"]) for e in rows
                           if e["event_type"] == "alert"]
                stats = rows[-1]["stats"]
                results.append((ordered, stats["detect"]["alert"], stats["app_layer"]))
            diff, left, right = compare_records(*logs)
            assert not diff and left == right and left > n, (app, inline, size, diff)
            assert results[0] == results[1], (app, inline, size)
            assert results[0][2]["flow"]["failed_udp"] == sum(s.startswith("a") for s in sequences)
            total += left
    print(f"Matched {4 * len(sequences)} UDP {app} sessions, {total} records and directional probe counters")


def check(reference, native):
    with tempfile.TemporaryDirectory(prefix="app-probes-", dir="target") as tmp:
        root = Path(tmp)
        setup(root)
        yaml = root / "test.yaml"
        config = yaml.read_text().replace("        - alert", "        - alert\n        - http")
        yaml.write_text(config)
        (root / "test.rules").write_text("".join(
            f"alert tcp any any -> any any (app-layer-protocol:{app}; sid:{sid};)\n"
            for sid, app in enumerate(("http", "dcerpc", "failed", "unknown"), 1)))
        binaries = [reference, native]
        for i, messages in enumerate(exchanges()):
            compare(root, binaries, f"session-{i}", [(80, messages)])
        methods = [(9001, [(0, method.encode() + suffix + REQUEST[4:]), (1, b"")])
                   for verb in METHODS for method, suffix in [(verb, b" "), (verb.lower(), b"\t")]]
        assert compare(root, binaries, "methods", methods) == ["http"] * len(methods)

        def sizes(ports):
            return [(port, [(0, b"A" * n), (1, b""), (1, b"B" * m), (0, b"")])
                    for port in ports for n in (16, 17, 24, 25) for m in (9, 10, 14, 15)]

        traces = sizes([80, 53, 9001, 8053])
        defaults = compare(root, binaries, "defaults", traces)
        yaml.write_text(config + """app-layer:
  protocols:
    http2:
      detection-ports:
        dp: 9001
    dns:
      tcp:
        detection-ports:
          dp: 8053
""")
        moved = compare(root, binaries, "moved", traces)
        assert defaults != moved
        custom = yaml.read_text() + """    smb:
      detection-ports:
        dp: 9002
    mqtt:
      detection-ports:
        dp: 9003
"""
        baseline = pickup(root, binaries, "default", config)
        moved = pickup(root, binaries, "moved", custom)
        assert baseline != moved
        print(f"Matched {2 * len(baseline[0])} one-sided captures and protocol flow counters")
        yaml.write_text(config)
        terminal_replies(root, binaries)
        datagrams(root, binaries)
        print(f"Matched 13 sessions, {len(methods)} method probes and {2 * len(traces)} port probes")


if __name__ == "__main__":
    check(*sys.argv[1:])
