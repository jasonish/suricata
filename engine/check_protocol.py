"""Measure when both TCP protocol probes end on unclassified traffic."""
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def write_stream(stream, i, port, frames, *, start=None):
    if start is None:
        start = i * len(frames)
    endpoints = [(0xC0000201, 10000 + i), (0xC6336401, port)]
    seq = [100, 400]
    for j, (direction, flags, payload) in enumerate(frames):
        src, dst = endpoints[direction], endpoints[1-direction]
        header = struct.pack(">BBHHHBBHII", 0x45, 0, 40+len(payload), 0, 0, 64, 6, 0, src[0], dst[0])
        ack = seq[1-direction] if flags & 16 else 0
        tcp = struct.pack(">HHIIHHHH", src[1], dst[1], seq[direction], ack, 0x5000|flags, 32768, 0, 0)
        seq[direction] += len(payload) + (1 if flags & 3 else 0)
        frame = header + tcp + payload
        stream.write(struct.pack(">IIII", 100, start + j, len(frame), len(frame)) + frame)


def mqtt_fixture(path):
    """One two-topic subscription and one two-topic removal in MQTT 5."""
    def message(kind, payload):
        return bytes([kind, len(payload)]) + payload

    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0x00, 0, 1500, 101))
        frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
        for request, response in [
            (message(0x10, b"\x00\x04MQTT\x05\x02\x00\x3c\x00\x00\x04test"), message(0x20, bytes(3))),
            (message(0x82, b"\x00\x01\x00\x00\x06topicX\x00\x00\x06topicY\x00"),
             message(0x90, b"\x00\x01\x00\x00\x00")),
            (message(0xa2, b"\x00\x02\x00\x00\x06topicX\x00\x06topicY"),
             message(0xb0, b"\x00\x02\x00\x00\x00")),
        ]:
            frames.extend([(0, 24, request), (1, 24, response), (0, 16, b"")])
        frames.extend([(0, 24, b"\xe0\x00"), (1, 16, b""), (0, 17, b""), (1, 17, b""), (0, 16, b"")])
        write_stream(stream, 0, 1883, frames)


def fixture(path):
    sizes = [0, *range(1, 34), 40, 50, 64, 100, 128, 200, 300, 512]
    pairs = [(n, 512) for n in sizes] + [(512, n) for n in sizes]
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1500, 101))
        for i, (request, response) in enumerate(pairs):
            frames = [(0, 2, b""), (1, 18, b""), (0, 16, b""), (0, 24, b"x" * request), (1, 16, b""),
                      (1, 24, b"x" * response), (0, 16, b""), (0, 17, b""), (1, 17, b""), (0, 16, b"")]
            write_stream(stream, i, 9000, frames)
    return pairs


def replay(binary, root, out, *extra):
    out.mkdir()
    subprocess.run([binary, "-c", "engine/suricata.yaml", "-l", out, "-S", root / "test.rules",
                    "-r", root / "input.pcap", "-k", "none", "--runmode", "single", *extra], check=True, timeout=30)
    flows = {}
    alerts = []
    ids = {}
    for line in (out / "eve.json").read_text().splitlines():
        event = json.loads(line)
        if event["event_type"] not in {"alert", "flow"}:
            continue
        pair = max(event["src_port"], event["dest_port"]) - 10000
        if ids.setdefault(pair, event["flow_id"]) != event["flow_id"]:
            raise AssertionError(f"flow association changed within pair {pair}")
        if event["event_type"] == "flow":
            assert pair not in flows
            flows[pair] = event.get("app_proto")
        else:
            alerts.append((pair, event["pcap_cnt"], event["direction"],
                           event["alert"]["signature_id"], event.get("app_proto")))
    return flows, sorted(alerts)


def dns_links(binary, out, limit, guess):
    """Packet-only DNS signatures consume a shared UDP transaction log budget."""
    out.mkdir()
    case = Path(__file__).resolve().parents[3] / "verify/master/tests/bug-5197"
    args = [binary, "-c", "engine/suricata.yaml", "-l", out, "-r", case / "input.pcap",
            "-S", case / "test.rules", "-k", "none", "--runmode", "single",
            "--set", "mpm-algo=ac", "--set", "spm-algo=bm",
            "--set", f"detect.stream-tx-log-limit={limit}", "--set", f"detect.guess-applayer-tx={guess}"]
    subprocess.run(args, check=True, capture_output=True, timeout=30)
    events = [json.loads(s) for s in (out / "eve.json").read_text().splitlines()]
    alerts = [e for e in events if e["event_type"] == "alert"]
    assert len(alerts) == 7 and all("tx_guessed" not in e for e in alerts)
    assert sum("tx_id" in e for e in alerts) == min(limit, len(alerts))
    assert all(("dns" in e) == ("tx_id" in e) for e in alerts)
    return [(e["alert"]["signature_id"], e["pcap_cnt"], e.get("tx_id"), e.get("dns")) for e in alerts]


def mqtt_limits(binary, root, out, topic, limit):
    """Topic inspection limits must leave transaction logging intact."""
    out.mkdir()
    capture = root / "mqtt.pcap"
    args = [binary, "-c", "engine/suricata.yaml", "-l", out, "-r", capture,
            "-S", root / "mqtt.rules", "-k", "none", "--runmode", "single",
            "--set", "mpm-algo=ac", "--set", "spm-algo=bm",
            "--set", f"app-layer.protocols.mqtt.{topic}-topic-match-limit={limit}"]
    subprocess.run(args, check=True, capture_output=True, timeout=30)
    events = [json.loads(s) for s in (out / "eve.json").read_text().splitlines()]
    messages = [e for e in events if e["event_type"] == "mqtt" and topic in e["mqtt"]]
    assert len(messages) == 1
    logged = messages[0]["mqtt"][topic]["topics"]
    assert len(logged) == 2
    alerts = []
    for event in events:
        if event["event_type"] != "alert":
            continue
        assert event["flow_id"] == messages[0]["flow_id"]
        alerts.append((event["alert"]["signature_id"], event.get("pcap_cnt"),
                       event["direction"], event.get("tx_id"), event["alert"]["action"]))
    return logged, sorted(alerts)


def check_mqtt_limits(root, reference, rust):
    mqtt_fixture(root / "mqtt.pcap")
    for topic in ("subscribe", "unsubscribe"):
        (root / "mqtt.rules").write_text(
            f'alert mqtt any any -> any any (mqtt.{topic}.topic; content:"topicX"; sid:1;)\n'
            f'alert mqtt any any -> any any (mqtt.{topic}.topic; content:"topicY"; sid:2;)\n'
            f'alert mqtt any any -> any any (mqtt.type:{topic},0; sid:3;)\n'
            'alert mqtt any any -> any any (mqtt.type:count 2; mqtt.reason_code:0,1; sid:4;)\n')
        for limit in (1, 2, 0, -1):
            name = f"mqtt-{topic}-{limit}"
            expected = mqtt_limits(reference, root, root / (name + "-reference"), topic, limit)
            actual = mqtt_limits(rust, root, root / (name + "-rust"), topic, limit)
            ids = [item[0] for item in expected[1]]
            assert 1 in ids and (2 in ids) == (limit != 1) and 3 in ids and 4 in ids, (name, ids)
            assert expected == actual, (name, expected, actual)
    print("MQTT topics and indexed keywords matched eight limit settings")


def packet_rules(binary, root, case, name, rules):
    out = root / name
    out.mkdir()
    capture = Path(__file__).resolve().parents[3] / "verify/master/tests" / case / "input.pcap"
    (out / "test.rules").write_text("".join(
        f"alert {proto} any any -> any any ({options} sid:{sid};)\n"
        for sid, (proto, options) in enumerate(rules, 1)))
    args = [binary, "-c", "engine/suricata.yaml", "-l", out, "-r", capture,
            "-S", out / "test.rules", "-k", "none", "--runmode", "single",
            "--set", "mpm-algo=ac", "--set", "spm-algo=bm",
            # Both builds flush during shutdown. A concurrent timeout sweep
            # in the 94-second TLS capture can otherwise race the reader.
            "--set", "flow-timeouts.tcp.closed=300", "--set", "flow-timeouts.tcp.new=300"]
    subprocess.run(args, check=True, capture_output=True, timeout=30)
    # Check the flow identity before substituting a stable tuple. Multiple
    # timeout packets can share the number of the last real packet.
    by_id, by_tuple = {}, {}
    alerts = Counter()
    with (out / "eve.json").open() as stream:
        for line in stream:
            event = json.loads(line)
            if event["event_type"] != "alert":
                continue
            flow = event["flow"]
            key = tuple(flow.get(k) for k in ("start", "src_ip", "src_port", "dest_ip", "dest_port"))
            fid = event.pop("flow_id")
            assert by_id.setdefault(fid, key) == key and by_tuple.setdefault(key, fid) == fid
            alerts[json.dumps(event, sort_keys=True)] += 1
    return alerts


def check_packet_rules(root, reference, rust):
    tests = [
        ("tls", "tls/tls-subjectaltname", [
            "", "flow:to_server,established;", "flow:to_client;",
            "flowint:cc,isnotset; flowint:cc,+,1;", "tls.version:1.2;",
            "flowbits:set,b;", "flowint:dd,+,1;", "dsize:0;",
        ]),
        ("ip", "detect-vlan-id", [
            "vlan.id:count 3;", "vlan.id:>199,nb 3;", "vlan.id:300,any,1:2;",
            "vlan.id:300,all,1:-1;", "vlan.id:400,oob_or -1;",
            "vlan.id:>100,all_or_absent;", "vlan.id:500,or_absent;",
        ]),
    ]
    for proto, case, bodies in tests:
        rules = [(proto, body) for body in bodies]
        expected = packet_rules(reference, root, case, proto + "-ref", rules)
        actual = packet_rules(rust, root, case, proto + "-rust", rules)
        ids = {json.loads(key)["alert"]["signature_id"] for key in expected}
        assert set(range(1, len(rules) + 1)) <= ids, (case, ids)
        if expected != actual:
            missing, extra = expected - actual, actual - expected
            raise AssertionError(f"{case}: {missing.total()} missing, {extra.total()} extra, "
                                 f"first difference {next(iter(missing or extra))}")
        print(f"{case} matched {expected.total()} complete alert records")


if __name__ == "__main__":
    root = Path(tempfile.mkdtemp(prefix="protocol.", dir="target")).resolve()
    print(root)
    sizes = fixture(root / "input.pcap")
    (root / "test.rules").write_text('alert tcp any any -> any any (content:"xxxx"; sid:1;)\nalert tcp any any -> any any (app-layer-protocol:failed; sid:2;)\n')
    expected = replay(sys.argv[1], root, root / "reference")
    actual = replay(sys.argv[2], root, root / "rust")
    assert len(expected[0]) == len(sizes) and expected[1]
    for i, pair in enumerate(sizes):
        assert expected[0][i] == actual[0][i], f"{pair}: protocol failure state differs"
    if actual[1] != expected[1]:
        diff = Counter(expected[1]) - Counter(actual[1]) or Counter(actual[1]) - Counter(expected[1])
        raise AssertionError(f"protocol alerts differ: {diff.most_common(3)}")
    print(f"Protocol detection matched {len(sizes)} flows and {len(expected[1])} alerts")

    args = ("--set", "stream.reassembly.depth=50")
    expected = replay(sys.argv[1], root, root / "limited-reference", *args)
    actual = replay(sys.argv[2], root, root / "limited-rust", *args)
    assert len(expected[0]) == len(sizes) and not any(expected[0].values())
    assert actual == expected, "protocol detection after depth truncation differs"
    print(f"Depth-limited detection matched {len(sizes)} flows and {len(expected[1])} alerts")


    for limit, guess in [(0, "no"), (2, "no"), (2, "yes"), (7, "yes")]:
        prefix = f"dns-{limit}-{guess}"
        expected = dns_links(sys.argv[1], root / (prefix + "-reference"), limit, guess)
        actual = dns_links(sys.argv[2], root / (prefix + "-rust"), limit, guess)
        assert expected == actual, f"{prefix} UDP transaction metadata differs"
    print("DNS packet associations matched four limit and guessing settings")
    check_mqtt_limits(root, sys.argv[1], sys.argv[2])
    check_packet_rules(root, sys.argv[1], sys.argv[2])
