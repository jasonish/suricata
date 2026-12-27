"""Check application protocols inferred from rule keywords and sticky buffers."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile

from check_ftp_channels import fixture


def rule(proto, options, sid):
    return f"alert {proto} any any -> any any ({options}; sid:{sid};)\n"


def run(binary, body, capture=None):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        path = Path(tmp)
        rules = path / "test.rules"
        rules.write_text(body)
        args = ["-T"] if capture is None else ["-k", "none", "--runmode", "single",
                                               "-r", capture, "--init-errors-fatal"]
        result = subprocess.run([binary, "-c", "engine/suricata.yaml", "-l", path,
                                 "-S", rules, "--set", "app-layer.protocols.tls.ja4-fingerprints=yes",
                                 *args], capture_output=True, text=True, timeout=30)
        if capture is None:
            assert result.returncode in (0, 1), (body, result.stderr)
            return result.returncode
        assert result.returncode == 0, (body, result.stderr)
        with (path / "eve.json").open() as f:
            return [(e.get("pcap_cnt"), e.get("tx_id"), e.get("app_proto"), e.get("direction"),
                     e["alert"]["signature_id"]) for e in map(json.loads, f) if e["event_type"] == "alert"]


def declarations():
    for proto in ["ip", "ip4", "ip6", "tcp", "tcp-pkt", "tcp-stream", "udp",
                  "smb", "tls", "quic", "ftp", "ftp-data", "http"]:
        for options in ['ja4.hash; content:"abc"', 'ftpdata_command:stor', 'frame:tls.pdu; content:"abc"']:
            yield rule(proto, options, 1)
    for proto in ["ip", "tcp", "tcp-stream", "udp", "tls", "quic"]:
        for more in ["flow:to_client", "flow:to_server", 'tls.sni; content:"x"', 'quic.version; content:"y"']:
            yield rule(proto, f'ja4.hash; content:"_"; {more}', 1)
    for options in ['ja4.hash; content:"x"; quic.version; content:"y"',
                    'quic.version; content:"y"; ja4.hash; content:"x"',
                    'tls.sni; content:"y"; ja4.hash; content:"x"',
                    'ja4.hash; content:"x"; tls.sni; content:"y"',
                    'ja4.hash; content:"x"; file.data; content:"y"',
                    'file.data; content:"y"; ja4.hash; content:"x"']:
        yield rule("ip", options, 1)
    for proto in ["ip", "tcp", "tcp-stream", "tcp-pkt", "udp"]:
        for field in ['ja4.hash; content:"a"', 'ftpdata_command:stor', 'tls.sni; content:"a"',
                      'frame:tls.pdu; content:"a"', 'tls.cert_chain_len:4', 'quic.version; content:"a"',
                      'tls.version:1.2']:
            yield rule(proto, field, 1)
            yield rule(proto, f"app-layer-protocol:tls; {field}", 1)
            yield rule(proto, f"{field}; app-layer-protocol:tls", 1)
    for command in ["STOR", "StOr", "retr", "nlst", "appe", "list", "mlsd", "stou", "other"]:
        yield rule("ftp-data", f"ftpdata_command:{command}", 1)
    for more in ['absent; content:"x"', 'absent; content:!"x"',
                 'absent; http.user_agent; content:"x"', 'absent; http.uri; content:"x"',
                 'absent:or_else; content:"x"', 'absent:or_else; content:!"x"']:
        yield rule("http", f"http.user_agent; {more}", 1)


def check(reference, native):
    for count, body in enumerate(declarations(), 1):
        a, b = [run(binary, body) for binary in (reference, native)]
        assert a == b, (body, a, b)
    tests = Path("../../verify/master/tests/ja4-rules")
    fingerprints = (tests / "test.rules").read_text().splitlines()[:2]
    body = "".join(rule(proto, row[row.index("ja4.hash;"):row.index("; sid:")], 10 * i + j + 1)
                   for i, proto in enumerate(["ip", "udp", "tcp", "ip4", "ip6"])
                   for j, row in enumerate(fingerprints))
    a, b = [run(binary, body, tests / "input.pcap") for binary in (reference, native)]
    assert a == b and {1, 2, 11, 12, 21, 22} <= {s[-1] for s in a}, (a, b)
    total = len(a)
    for field in ['tls.sni; content:"."', 'quic.version; content:"|00|"',
                  'ja4.hash; content:"_"; tls.sni; content:"."',
                  'ja4.hash; content:"_"; quic.version; content:"|00|"',
                  'app-layer-protocol:tls; tls.sni; content:"."',
                  'app-layer-protocol:quic; quic.version; content:"|00|"',
                  'ja4.hash; content:"_"; app-layer-protocol:quic',
                  'app-layer-protocol:tls; ja4.hash; content:"_"']:
        body = "".join(rule(proto, field, i + 1)
                       for i, proto in enumerate(["ip", "tcp", "tcp-stream", "udp"]))
        a, b = [run(binary, body, tests / "input.pcap") for binary in (reference, native)]
        assert a == b and {s[-1] for s in a} == {1, 2, 3, 4}, (a, b)
        total += len(a)
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        pcap = Path(tmp) / "input.pcap"
        body = "".join(rule(proto, f"ftpdata_command:{name}", 10 * i + j + 1)
                       for i, proto in enumerate(["ip", "ip4", "ip6", "tcp", "ftp-data", "udp", "tcp-stream"])
                       for j, name in enumerate(["stor", "retr"]))
        for dir_, cmd in enumerate([b"STOR", b"RETR"]):
            fixture(pcap, cmd, [(dir_, 24, b"example"), (1 - dir_, 16, b"")])
            a, b = [run(binary, body, pcap) for binary in (reference, native)]
            assert a == b and {s[-1] for s in a} == {base + dir_ for base in [1, 11, 31, 41, 61]}, (cmd, a, b)
            total += len(a)
            directional = "".join(rule("ftp-data", f"{flow}ftpdata_command:{cmd.decode().lower()}", i + 1)
                                  for i, flow in enumerate(["", "flow:to_server; ", "flow:to_client; ",
                                                            "flow:established; ", "flow:established,to_server; ",
                                                            "flow:established,to_client; "]))
            for close in [[], [(dir_, 16, b"")], [(dir_, 20, b"")], [(1 - dir_, 20, b"")],
                          [(dir_, 17, b""), (1 - dir_, 17, b""), (dir_, 16, b"")]]:
                fixture(pcap, cmd, [(dir_, 24, b"example"), (1 - dir_, 16, b""), *close])
                a, b = [run(binary, directional, pcap) for binary in (reference, native)]
                assert a == b and len(a) == 8, (cmd, close, a, b)
                total += len(a)
    print(f"Matched {count} application rule declarations and {total} TLS, QUIC and FTP alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
