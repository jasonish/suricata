"""Compare EVE sensor identity, startup diagnostics and file-store sidecars."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from audit_records import compare
from check_eve_addresses import capture
from check_file_xff import fixture
from check_packets import VARIABLES
from check_protocol import write_stream
from check_regressions import normalize, stable_counters


BASE = """%YAML 1.1
---
unix-command: {enabled: no}
logging:
  default-log-level: config
  outputs:
    - console: {enabled: yes, level: config}
"""
STORE = """  - file-store:
      enabled: yes
      version: 2
      write-fileinfo: yes
      force-filestore: yes
"""
VALUES = (
    ("0", 0), ("+32", 32), ("007", 7), (" 5", 5), ("-0", 0), ("-1", None),
    ("4294967296", 2**32), (str(2**63 - 1), 2**63 - 1), (str(2**63), None),
    (str(2**64 - 1), None), (str(1 - 2**64), 1),
)
INVALID = ("", "bad", "0x42", "3.0", "7 ", "1x", "1_200", str(2**64), str(-(2**64)))


def logger(index, types, number=None, name=None, prefix="", enabled=True):
    lines = [f"  - eve-log:\n      enabled: {'yes' if enabled else 'no'}",
             f"      filename: eve{index}.json", f"      types: [{types}]"]
    for key, value in (("sensor-id", number), ("sensor-name", name), ("prefix", prefix or None)):
        if value is not None:
            lines.append(f"      {key}: '{value}'")
    if prefix:
        lines.extend(["      pcap-file: yes", "      suricata-version: yes"])
    return "\n".join(lines) + "\n"


def invoke(binary, root, out, source, options):
    out.mkdir()
    mode = ["-r", source] if source else ["-T"]
    result = subprocess.run([binary, "-c", root / "test.yaml", "-l", out, *mode,
                             "-S", root / "test.rules", "-k", "none", "--runmode", "single",
                             "--no-random", *options], capture_output=True, text=True, timeout=30)
    assert result.returncode in (0, 1), (binary, out, result.returncode)
    messages = [line.split(" [", 1)[0] for line in (result.stdout + result.stderr).splitlines()
                if line.startswith(("Error: output-json:", "Warning: output-json:", "Error: byte:",
                                    "Info: output-json: Using prefix", "Config: output-json:",
                                    "Config: runmodes: enabling 'eve-log'"))]
    return result.returncode, messages, sorted(p.name for p in out.glob("eve*.json"))


def records(out, destinations, sensor, sidecar):
    # Compare the full events across all files. Keep the destination as
    # part of each record and check the prefix before decoding the JSON.
    files = [(out / f"eve{i}.json", *dest) for i, dest in enumerate(destinations)]
    if sidecar:
        path, = out.glob("filestore/*/*.json")
        files.append((path, "", None))
    kinds = set()
    combined = out / "combined.json"
    with combined.open("w") as output:
        for index, (path, prefix, host) in enumerate(files):
            lines = path.read_text().splitlines()
            assert lines, path
            for line in lines:
                assert line.startswith(prefix + "{"), (path, prefix)
                row = json.loads(line[len(prefix):])
                kind = row["event_type"]
                kinds.add(kind)
                assert ("pcap_filename" in row) == bool(prefix)
                assert ("suricata_version" in row) == (bool(prefix) and kind != "stats")
                number = None if kind in {"flow", "netflow", "stats"} else sensor
                for key, value in (("host", host), ("sensor_id", number)):
                    if value is None:
                        assert key not in row, (path, kind, key)
                    else:
                        assert type(row[key]) is type(value) and row[key] == value, (path, kind, key, value)
                row["destination"] = index
                output.write(json.dumps(row) + "\n")
    assert {"alert", "stats", "flow", "netflow", "http", "fileinfo"} <= kinds, (out, kinds)
    return combined, kinds


def profiles():
    for value, number in VALUES:
        yield None, [(value, None, "")], number, []
    for first, second, expected in ((7, None, 7), (None, 11, 11), (17, 19, 19), (21, -1, None),
                                    (None, None, None)):
        yield "central", [(first, "edge", "A: "), (second, None, "B: ")], expected, []
    yield "central", [(3, None, ""), (5, "local", "eve ")], 9, [
        "--set", "outputs.1.eve-log.sensor-id=9", "--set", "outputs.0.eve-log.sensor-name=first"]


def common(root, pair, web):
    count = errors = replays = total = 0
    values = ["0", "+9", " 42", "007", "65535", "-0", str(1 - 2**64)]
    invalid = [*INVALID, "-1", "65536", "9223372036854775808"]
    for seed in values + invalid:
        for enabled in ("yes", "no"):
            for active in (True, False):
                body = "outputs:\n" + logger(0, "flow", "5", "test", "name ", active)
                body += f"      community-id: {enabled}\n      community-id-seed: '{seed}'\n"
                body += "      metadata: off\n      ethernet: On\n      ipv6-compress: 1\n"
                body += logger(1, "stats")
                _, (status, _, files) = pair(f"seed-{count}", body, [])
                assert status == int(active and seed in invalid), (seed, enabled, active)
                if status:
                    assert files == ["eve0.json"]
                errors += status
                count += 1

    variables = Path("../../verify/master/tests/alert-drop-pcre-capture/input.pcap")
    data = "alert tcp any any -> any any (flowbits:set,seen; metadata:service sample; sid:1;)\n"
    for source in (web, variables):
        http = source == web
        (root / "test.rules").write_text(data if http else VARIABLES)
        for setting in ("on", "no", "0", "Off", "other"):
            for seed in values:
                body = "outputs:\n" + logger(0, "alert,metadata,flow,netflow,http,files,stats")
                body += f"      community-id: yes\n      community-id-seed: '{seed}'\n      metadata: {setting}\n"
                body += logger(1, "alert,flow")
                if http:
                    body += STORE
                paths, (status, _, _) = pair(f"vars-{replays}", body, [], source)
                assert status == 0
                for i in range(2 + int(http)):
                    left, right = [out / f"eve{i}.json" if i < 2 else next(out.glob("filestore/*/*.json"))
                                   for out in paths]
                    diff, n, _ = compare(left, right, transform=normalize)
                    assert n > 0 and not diff, (source, setting, seed, i, diff)
                    assert stable_counters(left) == stable_counters(right)
                    rows = list(map(json.loads, left.read_text().splitlines()))
                    if i == 0:
                        assert any("community_id" in row for row in rows)
                        assert http or any(row["event_type"] == "metadata" and "metadata" in row for row in rows)
                    else:
                        assert all("community_id" not in row for row in rows)
                    common_fields = any("metadata" in row for row in rows if row["event_type"] != "metadata")
                    assert common_fields == (i == 1 or i == 0 and setting in ("on", "other")), (source, i, setting)
                    if http and i != 2:
                        assert any("metadata" in row.get("alert", {}) for row in rows)
                    total += n
                replays += 1
    print(f"Matched {count} seed settings ({errors} invalid), {replays} metadata replays and {total} records")


def captures(root, pair, web):
    """Compare packet, raw stream and HTTP captures on one connection."""
    packet = 'alert tcp any any -> any any (flow:no_stream; pcre:"/(GET)/, pkt:word"; sid:1;)'
    stream = 'alert tcp any any -> any any (pcre:"/(GET)/, pkt:verb"; sid:2;)'
    uri = 'alert http any any -> any any (http.uri; pcre:"/(sample)/, pkt:path"; sid:3;)'
    first = "alert tcp any any -> any any (pktvar:word,GET; sid:4;)"
    last = "alert tcp any any -> any any (pktvar:word,sample; sid:5;)"
    other = packet.replace("GET", "sample").replace("sid:1", "sid:6")
    profiles = [
        [packet], [stream], [uri], [uri.replace("sid:", "noalert; sid:")],
        [uri.replace("alert ", "pass ")], [uri.replace("alert ", "drop ")],
        [uri.replace("http.uri", "http.stat_code").replace("sample", "200")],
        [uri.replace("(sample)", "(s)(ample)").replace("pkt:path", "pkt:initial,pkt:tail")],
        [packet, uri], [stream, uri], [packet, stream, uri],
        [other, stream, uri], [packet, other, first, last],
        [packet, uri.replace("pkt:path", "pkt:word")],
        [stream, uri.replace("pkt:path", "pkt:verb")],
        [uri, last.replace("word", "path")], [stream, first.replace("word", "verb")],
        [packet.replace("(GET)", "(G)(ET)").replace("pkt:word", "pkt:word,pkt:word")],
        [packet.replace("(GET)", "(G)(ET)").replace("pkt:word", "pkt:initial,pkt:tail")],
    ]
    replays = total = 0
    for rules in profiles:
        (root / "test.rules").write_text("\n".join(rules) + "\n")
        for order in ("alert,metadata", "metadata,alert"):
            for inline in (False, True):
                body = "outputs:\n" + logger(0, order + ",http,flow,netflow,stats")
                options = ["--simulate-ips"] if inline else []
                outputs, (status, _, _) = pair(f"captures-{replays}", body, options, web)
                assert status == 0
                left, right = [out / "eve0.json" for out in outputs]
                diff, count, _ = compare(left, right, transform=normalize)
                assert not diff, (rules, order, inline, diff)
                assert stable_counters(left) == stable_counters(right)
                rows = list(map(json.loads, left.read_text().splitlines()))
                seen = [row["pcap_cnt"] for row in rows if row["event_type"] == "metadata"]
                assert seen and len(seen) == len(set(seen)), (rules, order, inline, seen)
                if first in rules:
                    ids = {row["alert"]["signature_id"] for row in rows if row["event_type"] == "alert"}
                    assert 4 in ids and 5 not in ids, (rules, ids)
                replays += 1
                total += count
    print(f"Matched {replays} packet, stream and transaction capture replays and {total} records")


def requests(path, split, limit=None):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        packets = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
        for name in (b"first", b"other", b"final"):
            request = b"GET /" + name + b".txt HTTP/1.1\r\nHost: example.com\r\n\r\n"
            if split:
                packets.extend([(0, 24, request[:7]), (1, 16, b"")])
                request = request[7:]
            response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
            packets.extend([(0, 24, request), (1, 16, b""), (1, 24, response), (0, 16, b"")])
        packets.extend([(1, 17, b""), (0, 17, b""), (1, 16, b"")])
        write_stream(out, 0, 80, packets[:limit])


def payloads(root, pair, web):
    """Use the matching stream bytes for PCRE captures on a later ACK."""
    raw = 'alert http any any -> any any (pcre:"/(GET)/, pkt:method"; sid:1;)'
    tcp = raw.replace("http ", "tcp ")
    uri = 'alert http any any -> any any (http.uri; pcre:"/(sample)/, pkt:path"; sid:2;)'
    profiles = [
        raw, raw.replace("alert ", "pass "), raw.replace("alert ", "drop "),
        raw.replace("sid:", "noalert; sid:"), raw.replace("sid:", "flowbits:set,seen; sid:"),
        raw.replace("http ", "http1 "), raw.replace("pkt:", "flow:"), raw.replace("pkt:", "alert:"),
        raw.replace("pcre:", "flow:to_client; pcre:").replace("GET", "OK"), raw + "\n" + uri,
        raw.replace("pcre:", 'content:"GET"; pcre:'), tcp.replace("pkt:", "alert:"),
        tcp.replace("(GET)", "(GET) (.*) HTTP").replace("pkt:method", "alert:method, pkt:path"),
    ]
    profiles.extend(raw.replace("pcre:", f"flow:{f}; pcre:") for f in ("to_server", "no_stream", "only_stream"))
    profiles.append(tcp.replace("pcre:", "flow:no_stream; pcre:").replace("pkt:", "alert:"))
    replays = total = 0

    def replay(source, rules, order, inline):
        nonlocal replays, total
        (root / "test.rules").write_text(rules + "\n")
        body = "outputs:\n" + logger(0, order + ",http,flow,netflow,stats")
        outputs, (status, _, _) = pair(f"payload-{replays}", body, ["--simulate-ips"] if inline else [], source)
        assert status == 0, (rules, source)
        left, right = [out / "eve0.json" for out in outputs]
        diff, count, _ = compare(left, right, transform=normalize)
        assert count > 0 and not diff, (rules, order, inline, source, diff)
        assert stable_counters(left) == stable_counters(right)
        total += count
        replays += 1

    for rules in profiles:
        for order in ("alert,metadata", "metadata,alert"):
            for inline in (False, True):
                replay(web, rules, order, inline)
    path = root / "sequence.pcap"
    for split in (False, True):
        requests(path, split)
        for scope in ("alert", "pkt", "flow"):
            for app in ("tcp", "http"):
                rule = f'alert {app} any any -> any any (pcre:"/([a-z]+)[.]txt/, {scope}:name"; sid:1;)'
                for inline in (False, True):
                    replay(path, rule, "alert,metadata", inline)
    # Let the worker finish either or both directions at EOF. No input
    # packet follows the last bytes, even when the stream alert is silent.
    request = 'alert tcp any any -> any any (pcre:"/([a-z]+)[.]txt/, pkt:name"; sid:1;)'
    http = request.replace("tcp ", "http ")
    context = request.replace("pkt:name", "alert:name")
    uri = uri.replace("sample", "first")
    reply = request.replace("([a-z]+)[.]txt", "(OK)")
    status = uri.replace("http.uri", "http.stat_code").replace("first", "200")
    common = [
        [uri], [request], [http], [request, uri], [http, uri],
        [request, request.replace("pkt:name", "pkt:other").replace("sid:1", "sid:2")],
        [http, http.replace("pkt:name", "pkt:other").replace("sid:1", "sid:2")],
        [request.replace("sid:", "noalert; sid:"), uri], [request, context.replace("sid:1", "sid:2")],
        [context, context.replace("alert:name", "alert:other").replace("sid:1", "sid:2")],
    ]
    for limit in (4, 6):
        requests(path, False, limit)
        more = [
            [request.replace("txt", "jpg"), uri.replace("first", "other")],
            [http.replace("sid:1", "sid:3"), uri], [http.replace("alert ", "drop "), uri],
            [http.replace("alert ", "pass "), uri], [context, uri],
        ] if limit == 4 else [[status], [reply], [reply, status], [reply, uri]]
        for rules in common + more:
            for order in ("alert,metadata", "metadata,alert"):
                for inline in (False, True):
                    replay(path, "\n".join(rules), order, inline)
    for rule in ('alert http any any -> any any (http.method; content:"GET"; sid:2;)',
                 'alert tcp any any -> any any (content:"GET"; sid:2;)',
                 'alert http any any -> any any (http.stat_code; content:"200"; sid:2;)'):
        for extra in ("", request.replace("tcp ", "udp "), reply.replace("(OK)", "(never)"),
                      request.replace("-> any any", "-> any 85"),
                      status.replace("200", "204").replace("sid:2", "sid:1")):
            for inline in (False, True):
                replay(path, rule + "\n" + extra, "alert,metadata", inline)
    print(f"Matched {replays} stream capture replays and {total} records")


def check(reference, native):
    failed = startup = pairs = total = 0
    with tempfile.TemporaryDirectory(prefix="eve-identity.") as directory:
        root = Path(directory)
        cfg = root / "test.yaml"
        (root / "test.rules").write_text("alert ip any any -> any any (sid:1;)\n")
        web, mixed = root / "web.pcap", root / "mixed.pcap"
        fixture(web, False)
        capture(mixed)

        def pair(label, body, options, source=None):
            cfg.write_text(BASE + body)
            outputs = [root / f"{label}-{i}" for i in range(2)]
            a, b = [invoke(binary, root, out, source, options)
                    for binary, out in zip((reference, native), outputs)]
            assert a == b, (label, a, b)
            return outputs, a

        for value in [v for v, _ in VALUES] + list(INVALID):
            for enabled in (False, True):
                body = "outputs:\n" + logger(0, "flow", value, "site", "test ", enabled)
                body += logger(1, "stats")
                _, (status, warnings, files) = pair(f"start-{startup}", body, [])
                assert status == int(enabled and value in INVALID), (value, status)
                assert any("deprecated" in message for message in warnings) == enabled
                assert files == (["eve0.json"] if status else
                                 ["eve0.json", "eve1.json"] if enabled else ["eve1.json"])
                failed += status
                startup += 1

        for global_name, writers, number, options in profiles():
            body = f"sensor-name: {global_name}\n" if global_name else ""
            body += "outputs:\n"
            types = ["alert,flow,netflow", "stats,http,files,frame,dns,mdns,llmnr"]
            if len(writers) == 1:
                types = [",".join(types)]
            for i, (value, name, prefix) in enumerate(writers):
                if len(writers) == 2 and not options:
                    # Enabled indices 2 and 10 sort differently as strings.
                    body += logger(9, "alert", "ignored", enabled=False) * (2 if i == 0 else 7)
                body += logger(i, types[i], value, name, prefix)
            body += logger(9, "flow", "invalid", "disabled", enabled=False)
            expected = [(prefix, name if name is not None else global_name) for _, name, prefix in writers]
            if options:
                expected[0] = "", "first"
            for source in (web, mixed):
                sidecar = source == web
                cfg_text = body
                if sidecar:
                    cfg_text = body + STORE if options else body.replace("outputs:\n", "outputs:\n" + STORE)
                for mode in ([], ["--simulate-ips"]):
                    paths, (status, _, _) = pair(pairs, cfg_text, options + mode, source)
                    assert status == 0, (pairs, source)
                    (a, kinds), (b, other) = [records(out, expected, number, sidecar) for out in paths]
                    assert kinds == other and (sidecar or "dns" in kinds), (pairs, kinds, other)
                    diff, count, _ = compare(a, b, transform=normalize)
                    assert not diff, (pairs, diff)
                    assert stable_counters(a) == stable_counters(b), pairs
                    pairs += 1
                    total += count
        common(root, pair, web)
        captures(root, pair, web)
        payloads(root, pair, web)
    print(f"Matched {startup} sensor settings ({failed} invalid), {pairs} replays and {total} non-stats records")


if __name__ == "__main__":
    check(*sys.argv[1:])
