"""Byte comparisons for packet, stream, transaction and decoder alerts."""
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv6Address
from itertools import chain
import filecmp
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import check_application_actions as actions
from check_eve_addresses import ip, udp
from check_protocol_packets import capture_paths, run_capture
from check_protocol import mqtt_fixture, write_stream
from check_transport_modes import datagram


RULES = """alert udp any any -> any any (msg:"udp"; sid:1; rev:2;)
alert udp any any -> any any (content:"ABC"; sid:2;)
alert tcp-pkt any any -> any any (dsize:>0; msg:"wire"; sid:3;)
alert tcp-stream any any -> any any (content:"example"; msg:"stream"; sid:4;)
alert http any any -> any any (http.uri; content:"sample"; msg:"query"; sid:5;)
alert http any any -> any any (http.stat_code; content:"200"; msg:"reply"; sid:6;)
alert icmp any any -> any any (msg:"icmp"; sid:7;)
"""
DNS = """alert dns any any -> any any (msg:"dns"; dns.query; content:"example"; sid:8;)
alert dns any any -> any any (msg:"dns wire"; content:"example"; sid:9;)
"""
VARIABLES = r"""alert udp any any -> any any (msg:"bit"; flowbits:set,alpha; sid:21;)
alert udp any any -> any any (msg:"count"; flowint:beta,=,7; sid:22;)
alert udp any any -> any any (msg:"word"; pcre:"/(?P<flow_word>ABC) (?P<pkt_short>xyz)/"; sid:23;)
alert udp any any -> any any (msg:"symbol"; pcre:"/(?P<flow_symbol>!.+)/s"; sid:24;)
"""
DECODER = """alert pkthdr any any -> any any (msg:"new frame"; decode-event:ethernet.unknown_ethertype; sid:31;)
alert pkthdr any any -> any any (decode-event:ethernet.unknown_ethertype; sid:32;)
"""
MQTT = 'alert mqtt any any -> any any (msg:"subscribe"; mqtt.type:SUBSCRIBE; sid:33;)\n'


def http(path, split, closed):
    request = b"GET /sample HTTP/1.1\r\nHost: example.org\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    for direction, body, edge in [(0, request, 22), (1, response, 17)]:
        if split:
            frames.append((direction, 24, body[:edge]))
            body = body[edge:]
        frames.extend([(direction, 24, body), (1-direction, 16, b"")])
    if closed:
        frames.extend([(0, 17, b""), (1, 17, b""), (0, 16, b"")])
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        write_stream(stream, 0, 80, frames)


def single(path, link, data):
    header = struct.pack(">IHHIIIIIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535,
                         link, 100, 0, len(data), len(data))
    path.write_bytes(header + data)


def examples(root):
    for split in (False, True):
        for closed in (False, True):
            path = root / f"http-{split}-{closed}.pcap"
            http(path, split, closed)
            yield path, RULES, []
            yield path, RULES, ["detect.guess-applayer-tx=true"]
            yield path, RULES, ["detect.guess-applayer-tx=true", "detect.stream-tx-log-limit=1"]
    yield path, RULES, ["packet-alert-max=1"]
    yield path, RULES.replace("alert http", "drop http"), []
    yield path, RULES.replace("alert tcp-pkt", "drop tcp-pkt"), []
    path = root / "udp.pcap"
    datagram(path, 19000, b"ABC xyz !\x00\x11\xfe")
    for rules in (RULES, VARIABLES, RULES.replace("alert udp", "drop udp")):
        yield path, rules, []
    yield path, RULES, ["packet-alert-max=1"]
    yield path, RULES, ["outputs.0.alert-debug.enabled=no"]
    for n, data in enumerate((b"", b"Z")):
        path = root / f"short-{n}.pcap"
        datagram(path, 19000, data, replies=1)
        yield path, RULES, []
    path = root / "ntp.pcap"
    datagram(path, 123, b"\x23" + bytes(47))
    yield path, RULES, []
    path = root / "dns.pcap"
    datagram(path, 53, b"\x12\x34\x01\0\0\x01" + bytes(6) + b"\x07example\x03org\0\0\x01\0\x01")
    yield path, RULES + DNS, []
    more = """alert dns any any -> any any (sid:10;)
alert dns any any -> any any (content:"org"; sid:11;)
alert udp any any -> any any (content:"org"; sid:12;)
"""
    for enabled in ("yes", "no"):
        for limit in (0, 1, 4):
            yield path, RULES + DNS + more, [f"detect.guess-applayer-tx={enabled}",
                                            f"detect.stream-tx-log-limit={limit}"]
    path = root / "mqtt.pcap"
    mqtt_fixture(path)
    yield path, RULES + MQTT, []
    path = Path("../../verify/master/tests/detect-icmp-id-01/input.pcap")
    yield path, RULES, []
    yield path, RULES.replace("alert icmp", "drop icmp"), []
    path = root / "ipv6.pcap"
    single(path, 101, ip(IPv6Address("2001:db8::10").packed, IPv6Address("2001:db8::20").packed,
                         17, udp(15339, 19000, b"ABC on IPv6\n")))
    for value in ("yes", "no"):
        yield path, RULES, [f"outputs.0.alert-debug.ipv6-compress={value}"]
    path = root / "experimental.pcap"
    single(path, 1, bytes.fromhex("02000000000102000000000288b5") + b"example" + bytes(39))
    yield path, DECODER, []
    yield path, DECODER.replace("alert pkthdr", "drop pkthdr"), []
    # A repeated payload dump fills the fixed-size reference record.
    path = root / "limit.pcap"
    datagram(path, 19000, b"ABCD" * 2048)
    yield path, "".join(f'alert udp any any -> any any (msg:"volume"; sid:{i+151};)\n'
                        for i in range(32)), ["packet-alert-max=64"]


def run(binary, root, capture, inline, options):
    command = [binary, "-c", root / "test.yaml", "-l", root, "-S", root / "test.rules",
               "--no-random", "-k", "none", "-r", capture, "--runmode", "single", "--init-errors-fatal"]
    if inline:
        command.append("--simulate-ips")
    for option in options:
        command.extend(["--set", option])
    result = subprocess.run(command, capture_output=True, timeout=30)
    assert result.returncode == 0, (command, result.stderr, result.stdout)
    return {p.name: p.read_bytes() for p in root.glob("*.log")}


def applications(reference, rust, root):
    """Include deferred frames, upgrades, alert hooks and multi-packet transactions."""
    captures = capture_paths(root)
    for label in ("smb2-named-pipe-unicode", "smb3-01"):
        captures[label] = Path("../../verify/master/tests") / label / "input.pcap"

    def compare(job):
        (proto, label, tests), inline = job
        config = actions.CONFIG.replace("VERDICT", "no")
        if proto == "enip":
            config = config.replace("new: 500, closed: 500",
                                    "new: 410000000, established: 410000000, closed: 410000000")
        with tempfile.TemporaryDirectory(dir=root) as directory:
            path = Path(directory)
            (path / "test.yaml").write_text(config + "  - alert-debug: {enabled: yes}\n")
            rules = path / f"{proto.partition(':')[0]}.rules"
            rules.write_text("".join(f"alert {proto} any any -> any any ({test} sid:{n};)\n"
                                     for n, test in enumerate(tests, 1)))
            for name, binary in (("reference", reference), ("rust", rust)):
                run_capture(binary, path / name, captures[label], rules, inline)
            a, b = (path / name / "alert-debug.log" for name in ("reference", "rust"))
            size = a.stat().st_size
            # SMB3 includes a negative control. Do not silently compare
            # two empty log files for a positive case.
            assert (size == 0) == (label == "smb3-01"), job
            assert filecmp.cmp(a, b, shallow=False), (job, size, b.stat().st_size)
            return size

    cases = chain(actions.HTTP, actions.APPLICATIONS, actions.HOOKS, actions.FRAMES)
    with ThreadPoolExecutor(max_workers=3) as pool:
        sizes = list(pool.map(compare, ((case, mode) for case in cases for mode in (False, True))))
    print(f"Matched {len(sizes)} application debug logs, {sizes.count(0)} empty and {sum(sizes)} bytes")


def check(reference, rust):
    pairs = records = size = 0
    with tempfile.TemporaryDirectory(prefix="alert-debug.") as directory:
        root = Path(directory)
        for i, (pcap, rules, options) in enumerate(examples(root)):
            for inline in (False, True):
                logs = []
                for name, binary in [("reference", reference), ("rust", rust)]:
                    out = root / f"{name}-{pairs}"
                    out.mkdir()
                    (out / "test.rules").write_text(rules)
                    (out / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
stats: {enabled: no}
outputs:
  - alert-debug: {enabled: yes}
  - fast: {enabled: yes}
""")
                    logs.append(run(binary, out, pcap, inline, options))
                a, b = logs
                case = (i, pcap.name, inline, options)
                assert a.keys() == b.keys() and a["fast.log"], case
                if "outputs.0.alert-debug.enabled=no" in options:
                    assert "alert-debug.log" not in a, case
                else:
                    debug = a["alert-debug.log"]
                    assert b"ALERT SID [" in debug, case
                    if pcap.name == "limit.pcap":
                        assert len(debug) == 1024 * 1024 - 1, (case, len(debug))
                    records += debug.count(b"+================\n")
                for key, data in a.items():
                    if data != b[key]:
                        offset = next((n for n, (x, y) in enumerate(zip(data, b[key])) if x != y),
                                      min(len(data), len(b[key])))
                        raise AssertionError((case, key, offset, data[offset:offset+72], b[key][offset:offset+72]))
                    size += len(data)
                pairs += 1
        applications(reference, rust, root)
    print(f"Matched {pairs} debug and fast log pairs, {records} debug groups and {size} bytes")


if __name__ == "__main__":
    check(*sys.argv[1:])
