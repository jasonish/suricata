"""Compare local alert syslog in a private Linux namespace, without host logging."""
from itertools import cycle
from pathlib import Path
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile

from check_alert_debug import DECODER, RULES, http, single
from check_eve_addresses import ip, udp
from ipaddress import IPv6Address
from check_transport_modes import datagram


def cases(root):
    path = root / "udp.pcap"
    datagram(path, 19000, b"ABC logging")
    yield path, RULES, "", "datagram", []
    yield path, RULES, ", facility: invalid, level: other", "datagram", []
    yield path, RULES, ", identity: probe", "unavailable", []
    yield path, RULES, ", identity: probe, facility: user, level: debug", "stream", []
    facilities = ("auth authpriv cron daemon ftp kern lpr mail news security syslog user uucp "
                  "local0 local1 local2 local3 local4 local5 local6 local7").split()
    levels = "EMERGENCY alert Critical error Warning Notice Info Debug".split()
    for facility, level in zip(facilities, cycle(levels)):
        yield path, RULES, f", facility: {facility.upper()}, level: {level}, identity: test", "datagram", []
    yield path, RULES, "", "datagram", ["outputs.0.syslog.enabled=no"]
    yield path, RULES, "", "datagram", ["packet-alert-max=1"]
    path = root / "v6.pcap"
    single(path, 101, ip(IPv6Address("2001:db8::10").packed, IPv6Address("2001:db8::20").packed,
                         17, udp(15339, 19000, b"ABC on IPv6\n")))
    yield path, RULES, ", ipv6-compress: yes", "datagram", []
    path = root / "ethernet.pcap"
    single(path, 1, bytes.fromhex("02000000000102000000000288b5") + b"example" + bytes(39))
    yield path, DECODER, "", "datagram", []
    yield path, DECODER.replace("alert pkthdr", "drop pkthdr"), "", "datagram", []
    path = Path("../../verify/master/tests/detect-icmp-id-01/input.pcap")
    yield path, RULES, "", "datagram", []
    for closed in (False, True):
        path = root / f"tcp-{closed}.pcap"
        http(path, False, closed)
        yield path, RULES, ", identity: custom", "datagram", []
        yield path, RULES.replace("alert http", "drop http"), "", "datagram", []


def normalize(data):
    # Require the RFC 3164 timestamp, PID and separator even though
    # wall clock and process IDs are run-specific.
    match = re.fullmatch(rb"(<\d+>)[A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d (.*?)\[\d+\]: (.*)", data)
    assert match, data
    return match.groups()


def receive(sock, kind):
    if kind == "unavailable":
        return []
    sock.setblocking(False)
    if kind == "stream":
        conn, _ = sock.accept()
        with conn:
            conn.settimeout(3)
            buf = b"".join(iter(lambda: conn.recv(65536), b""))
        assert buf.endswith(b"\0")
        return [normalize(packet) for packet in buf[:-1].split(b"\0")]
    messages = []
    while True:
        try:
            messages.append(normalize(sock.recv(65536)))
        except BlockingIOError:
            return messages


def run(binary, outer, sandbox, capture, rules, settings, kind, options, inline):
    with tempfile.TemporaryDirectory(dir=outer) as folder:
        root = Path(folder).resolve()
        log = root / "socket"
        (root / "test.yaml").write_text("""%YAML 1.1
---
unix-command: {enabled: no}
stats: {enabled: no}
outputs:
  - syslog: {enabled: yes""" + settings + "}\n")
        (root / "test.rules").write_text(rules)
        # The child has an empty private /dev. Never invoke either
        # binary without this wrapper, even when testing missing sockets.
        args = sandbox + ["--bind", root, root, "--symlink", log, "/dev/log", "--chdir", os.getcwd(),
                          binary, "-l", root, "-c", root / "test.yaml", "-r", capture, "-k", "none",
                          "--runmode", "single", "--init-errors-fatal", "-S", root / "test.rules", "--no-random"]
        if inline:
            args.append("--simulate-ips")
        for option in options:
            args.extend(("--set", option))
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM if kind == "stream" else socket.SOCK_DGRAM) as sock:
            if kind != "unavailable":
                sock.bind(str(log))
                if kind == "stream":
                    sock.listen()
            result = subprocess.run(args, capture_output=True, timeout=20)
            assert result.returncode == 0, (binary, capture, result.stderr, result.stdout)
            messages = receive(sock, kind)
        notices = sorted(re.sub(rb" \[[^]]+\]$", b"", line)
                         for line in (result.stdout + result.stderr).splitlines() if b"alert-syslog:" in line)
        return notices, messages


def check(reference, rust):
    if sys.platform != "linux" or not shutil.which("bwrap"):
        print("SKIP alert syslog requires Linux and bubblewrap for private /dev/log")
        return
    sandbox = ["bwrap", "--die-with-parent", "--ro-bind", "/", "/", "--dev", "/dev",
               "--proc", "/proc", "--unshare-net", "--unshare-pid"]
    if subprocess.run(sandbox + ["true"], capture_output=True, timeout=10).returncode:
        print("SKIP alert syslog requires an available private network and mount namespace")
        return
    pairs = records = 0
    with tempfile.TemporaryDirectory(prefix="alert-syslog.") as temp:
        root = Path(temp).resolve()
        for case in cases(root):
            capture, _, settings, kind, options = case
            for inline in (False, True):
                a, b = [run(exe, root, sandbox, *case, inline) for exe in (reference, rust)]
                context = capture.name, settings, kind, options, inline
                assert a == b, (context, a, b)
                disabled = "outputs.0.syslog.enabled=no" in options
                assert bool(a[0]) != disabled, (context, a)
                assert bool(a[1]) == (not disabled and kind != "unavailable"), (context, a)
                pairs += 1
                records += len(a[1])
    print(f"Matched {pairs} alert syslog pairs and {records} local socket messages")


if __name__ == "__main__":
    check(*sys.argv[1:])
