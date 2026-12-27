"""Compare EVE, fast and stream addresses on an IPv6 proxy and an overlay."""
from io import BytesIO
from ipaddress import IPv6Address
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from audit_records import compare
from check_protocol import write_stream


def ip(src, dst, proto, data):
    return struct.pack(">IHBB", 6 << 28, len(data), proto, 64) + src + dst + data


def udp(src, dst, data):
    return struct.pack(">HHHH", src, dst, len(data) + 8, 0) + data


def capture(path, tagged=False):
    client, server, relay, edge = [IPv6Address(f"2001:db8::{i}").packed for i in range(1, 5)]
    ethernet = bytes.fromhex("02000000000102000000000286dd")
    request = (b"GET /index.html HTTP/1.1\r\nHost: example.org\r\n"
               b"X-Forwarded-For: 2001:0db8:0000:0000:0000:0000:0000:0005\r\n\r\n")
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPage"
    with path.open("wb") as f:
        f.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))

        def packet(n, data):
            header = bytearray(ethernet)
            header[4] = header[10] = n
            if tagged:
                header[12:12] = bytes.fromhex("81000002")
            frame = header + data
            f.write(struct.pack(">IIII", 100, n, len(frame), len(frame)) + frame)

        def tcp(i, port, first, request, response):
            frames = [(0, 2, b""), (1, 18, b""), (0, 16, b""),
                      (0, 24, request), (1, 24, response), (0, 16, b"")]
            conn = BytesIO()
            write_stream(conn, i, port, frames)
            conn.seek(0)
            for n, (direction, _, _) in enumerate(frames, first):
                length = struct.unpack(">IIII", conn.read(16))[2]
                src, dst = (server, client) if direction else (client, server)
                packet(n, ip(src, dst, 6, conn.read(length)[20:]))

        tcp(0, 80, 1, request, reply)
        inner = ethernet + ip(client, server, 17, udp(4001, 9000, b"sample"))
        vxlan = bytes.fromhex("0800000000000100") + inner
        packet(7, ip(relay, edge, 17, udp(4002, 4789, vxlan)))
        packet(8, ip(server, client, 17, udp(9001, 4003, b"reply")))

        # Exercise both packet and flow directions. Keep reply link
        # addresses distinguishable from those of the queries.
        question = b"\x03www\x07example\x03org\x00\x00\x1c\x00\x01"
        query = struct.pack(">6H", 7, 0x0100, 1, 0, 0, 0) + question
        answer = struct.pack(">HHHIH", 0xc00c, 28, 1, 60, 16) + relay
        response = struct.pack(">6H", 7, 0x8180, 1, 1, 0, 0) + question + answer
        for j, port in enumerate((53, 5353, 5355)):
            packet(9 + j * 2, ip(client, server, 17, udp(5001, port, query)))
            packet(10 + j * 2, ip(server, client, 17, udp(port, 5001, response)))
        request = struct.pack(">H", len(query)) + query
        reply = struct.pack(">H", len(response)) + response
        tcp(1, 53, 15, request, reply)


RULES = """alert http any any -> any any (metadata:service web; http.uri; content:"index"; target:dest_ip; sid:1;)
alert http any any -> any any (metadata:service web; http.stat_code; content:"200"; target:src_ip; sid:2;)
alert udp any any -> any 9000 (target:src_ip; sid:3;)
alert udp any any -> any 4003 (target:dest_ip; sid:4;)
alert udp any any -> any 4003 (sid:5;)
alert tcp any any -> any 80 (flow:no_stream; content:"index"; target:src_ip; sid:6;)
alert tcp any 80 -> any any (flow:no_stream; content:"Page"; target:dest_ip; sid:7;)
"""

CONFIG = """%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      ipv6-compress: {compress}
      ethernet: {ethernet}
      community-id: {ethernet}
      xff: {{enabled: {enabled}, mode: {mode}, deployment: reverse}}
      types: [{alert}, {http}, files, flow, netflow, {{dns: {{version: {dns}}}}}, mdns, llmnr]
  - eve-log:
      enabled: yes
      filename: plain.json
      ipv6-compress: no
      types: [alert, http, files, flow, netflow, {{dns: {{version: 3}}}}, mdns, llmnr]
  - fast:
      enabled: yes
      filename: fast.log
      ipv6-compress: {compress}
  - tcp-data:
      enabled: yes
      type: file
      ipv6-compress: {compress}
  - http-body-data:
      enabled: yes
      type: file
      ipv6-compress: {compress}
"""


def run(binary, root, name, inline):
    out = root / name
    out.mkdir()
    args = [binary, "-c", root / "config.yaml", "-r", root / "input.pcap",
            "-S", root / "test.rules", "-l", out, "-k", "none", "--no-random", "--runmode", "single"]
    if inline:
        args.append("--simulate-ips")
    proc = subprocess.run(args, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, (binary, proc.stderr)
    return out


def check(reference, rust):
    # Exercise the packet logger and the transaction logger on the same
    # connection. Keep a second writer with the defaults to catch settings
    # leaking between outputs. Forwarded header spelling must be preserved.
    variants = {
        "defaults": "",
        "app": "metadata: {app-layer: no}",
        "flow": "metadata: {flow: no}",
        "rule": "metadata: {rule: {metadata: Off, raw: ON}}",
        "off": "metadata: 0",
        "unknown": "metadata: other",
        "nested": "metadata: {app-layer: other, flow: other}",
        "flags": "metadata: {flow: 1, app-layer: on, rule: {metadata: on, raw: 1}}",
        "payload": "payload: on, payload-length: 1, payload-printable: 1, packet: On",
        "body": "verdict: 1, http-body-printable: on, http-body: 1",
        "local": "xff: {enabled: yes, mode: overwrite}",
    }
    pairs = total = 0
    with tempfile.TemporaryDirectory(prefix="eve-addresses.", dir="target") as tmp:
        root = Path(tmp).resolve()
        (root / "test.rules").write_text(RULES)
        for tagged in (False, True):
            capture(root / "input.pcap", tagged)
            for name, options in variants.items():
                modes = ("none", "extra-data", "overwrite") if not options else ("overwrite",)
                for mode in modes:
                    for compress in ("no", "On", "1"):
                        alert = "{alert: {" + options + "}}" if options else "alert"
                        http = "{http: {xff: {enabled: yes, mode: extra-data}}}" if name == "local" else "http"
                        config = CONFIG.format(
                            alert=alert, http=http, compress=compress, ethernet=compress,
                            dns=2 if compress == "On" else 3,
                            enabled="no" if name == "local" or mode == "none" else "yes",
                            mode="extra-data" if mode == "none" else mode)
                        (root / "config.yaml").write_text(config)
                        for inline in (False, True):
                            args = (name, mode, tagged, compress, inline)
                            a = run(reference, root, f"ref-{pairs}", inline)
                            b = run(rust, root, f"rust-{pairs}", inline)
                            for log in ("eve.json", "plain.json"):
                                diff, left, right = compare(a / log, b / log)
                                assert not diff and left == right == 38, (args, log, left, right, diff)
                                total += left
                            for log in ("fast.log", "tcp-data.log", "http-body-data.log"):
                                data = (a / log).read_bytes()
                                assert data and data == (b / log).read_bytes(), (args, log)
                            pairs += 1
    print(f"Matched {pairs} IPv6 output pairs and {total} EVE records with three text logs")


if __name__ == "__main__":
    check(*sys.argv[1:])
