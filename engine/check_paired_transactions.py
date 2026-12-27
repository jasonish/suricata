"""Check both directions of a transaction, including pipelined and incomplete replies."""
from collections import Counter
from itertools import product
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_ftp_upgrade import CONFIG as FTP_CONFIG, session
from check_ldap import BIND, NAMED, REPLY
from check_protocol import write_stream
from transaction_replay import compare_replay


CONFIG = FTP_CONFIG.replace("        - ftp\n", "        - ftp\n        - imap\n        - ldap\n")

RULES = """alert ftp any any => any any (ftp.command; content:"AUTH_TLS"; ftp.completion_code; content:"234"; sid:6;)
alert ftp any any => any 21 (ftp.command; content:"NOOP"; ftp.reply; content:"Ready"; sid:7;)
alert ftp any any => any any (ftp.command; content:"HELP"; ftp.reply_received:yes; sid:8;)
alert ftp any any => any 21 (ftp.command_data; content:"sample"; ftp.reply; content:"details"; sid:9;)
alert ftp any any => any 21 (ftp.command; content:"NOOP"; ftp.reply; content:"details"; sid:10;)
alert imap any any => any any (imap.request; content:"NOOP"; imap.response; content:"OK"; sid:11;)
alert imap any any => any 143 (imap.response; content:"Later"; imap.request; content:"A3"; sid:12;)
alert imap any any => any 143 (imap.request; content:"CAPABILITY"; imap.response; content:"IMAP4rev1"; sid:13;)
alert imap any any => any 143 (imap.request; content:"A2"; imap.response; content:"Later"; sid:14;)
alert ldap any any => any any (ldap.request.operation:0; ldap.responses.operation:1; sid:21;)
alert ldap any any => any 389 (ldap.request.dn; content:"dc=example"; ldap.responses.message; content:"ok"; sid:22;)
alert ldap any any => any 389 (ldap.bind_request.version:3; ldap.responses.result_code:0; sid:23;)
alert ldap any any => any 389 (ldap.responses.count:1; ldap.request.dn; content:"dc=example"; sid:24;)
alert ftp any any -> any any (ftp.reply_received:no; sid:45;)
alert ftp any any => any any (ftp.command; content:"HELP"; ftp.reply_received:no; sid:46;)
alert ftp any any -> any any (ftp.completion_code; content:"150"; sid:49;)
alert ftp any any -> any any (ftp.completion_code; content:"200"; sid:50;)
alert ftp any any => any any (ftp.command; content:"HELP"; ftp.completion_code; content:"150"; sid:51;)
alert ftp any any => any 2121 (ftp.command; content:"NOOP"; ftp.reply; content:"Ready"; sid:52;)
"""


def messages():
    greeting = [(1, b"220 FTP ready\r\n"), (0, b"FEAT\r\n"), (1, b"211 OK\r\n")]
    noop, help_cmd = (0, b"NOOP\r\n"), (0, b"HELP sample\r\n")
    ready, details, opening = (1, b"200 Ready\r\n"), (1, b"214 details\r\n"), (1, b"150 Opening\r\n")
    for tail in ([noop, ready], [help_cmd, details], [noop, ready, help_cmd, details],
                 [noop, help_cmd, ready, details], [(0, noop[1] + help_cmd[1]), (1, ready[1] + details[1])],
                 [help_cmd, noop, (1, details[1] + ready[1])], [help_cmd], [noop, ready, help_cmd],
                 [help_cmd, opening], [help_cmd, opening, ready], [help_cmd, opening, opening, ready],
                 [help_cmd, opening, opening]):
        yield 21, greeting + tail

    greeting = (1, b"* OK IMAP ready\r\n")
    capability = (0, b"A1 CAPABILITY\r\n")
    supported = (1, b"* CAPABILITY IMAP4rev1\r\nA1 OK capability\r\n")
    a, b = (0, b"A2 NOOP\r\n"), (0, b"A3 NOOP\r\n")
    ok, later = (1, b"A2 OK Done\r\n"), (1, b"A3 NO Later\r\n")
    commands = [greeting, capability, supported, a, ok, b, later]
    pipeline = [greeting, capability, supported, (0, a[1] + b[1])]
    for data in (commands[:3], [greeting, a, ok], commands, commands[1:], commands[:-1],
                 pipeline + [(1, ok[1] + later[1])], pipeline + [later, ok], [capability]):
        yield 143, data

    # Anonymous LDAP binds with distinct message IDs. Only the second
    # response has a diagnostic message, which belongs to that ID.
    answer = bytes.fromhex("300e02010261090a010004000402") + b"ok"
    empty = REPLY[:4] + b"\x02" + REPLY[5:]
    a, b = (0, BIND), (0, NAMED)
    first, second = (1, REPLY), (1, answer)
    for data in ([a, first], [b, second], [a, first, b, second], [a, b, second, first],
                 [(0, BIND + NAMED), (1, answer + REPLY)], [a, first, b], [b, (1, empty)],
                 [a], [b], [a, b], [a, b, second], [a, b, first], [b, a, first]):
        yield 389, data


def fixture(path):
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, (port, data) in enumerate(messages()):
            frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
            for side, body in data:
                frames.extend([(side, 24, body), (1 - side, 16, b"")])
            frames.extend([(0, 17, b""), (1, 17, b""), (0, 16, b"")])
            write_stream(stream, i, port, frames, start=64 * i)
        write_stream(stream, i + 1, 21, session(after="tls"), start=64 * (i + 1))
    return i + 2


def validation(binary, root):
    count = 0
    for protocol, request, reply in [
            ("ftp", 'ftp.command; content:"NOOP";', "ftp.reply_received:yes;"),
            ("imap", 'imap.request; content:"NOOP";', 'imap.response; content:"OK";'),
            ("ldap", "ldap.request.operation:0;", "ldap.responses.operation:1;"),
            ("dns", 'dns.query; content:"a";', 'dns.response.rrname; content:"a";'),
            ("ssh", 'ssh.hassh.string; content:"a";', 'ssh.hassh.server.string; content:"a";'),
            ("sip", 'sip.method; content:"INVITE";', 'sip.stat_code; content:"200";'),
            ("quic", 'ja3.string; content:",";', 'ja3s.string; content:",";')]:
        pair = f"{request} {reply}"
        for operator, options, valid in [
                ("=>", pair, True), ("=>", f"{reply} {request} flow:established;", True),
                ("=>", request, False), ("=>", reply, False), ("=>", f"flow:to_server; {pair}", False),
                ("->", pair, False), ("->", f"{request} flow:to_client;", False)]:
            rule = f"alert {protocol} any any {operator} any any ({options} sid:1;)\n"
            (root / "test.rules").write_text(rule)
            run = subprocess.run([binary, "-T", "--init-errors-fatal", "-c", root / "check.yaml",
                                  "-l", root, "-S", root / "test.rules"], capture_output=True, timeout=30)
            assert run.returncode == (0 if valid else 1), (binary, rule, run.returncode, run.stderr[-400:])
            count += 1
    return count


def pair(protocol, client, server, sid=101):
    def field(key):
        absent = "0" * 32 if key in ("ssh.hassh", "ssh.hassh.server") else "never.example.invalid"
        return f'{key}; content:!"{absent}"; '

    request, reply = field(client), field(server)
    forms = [("->", request), ("->", reply), ("=>", request + reply), ("=>", reply + request)]
    return "".join(f"alert {protocol} any any {direction} any any ({body}sid:{sid+i};)\n"
                   for i, (direction, body) in enumerate(forms))


def captures(reference, rust, root, total):
    # DNS and SIP use separate transactions for each message. Only the
    # single-direction signatures should match, even on the same flow.
    for protocol, cases, fields, hits in [
            ("dns", ["dns/dns-udp-eve-dig", "dns/dns-tcp-www-google-com"],
             [("dns.query", "dns.response.rrname")], {101, 102}),
            ("sip", ["sip-compact-form", "sip-tcp-method", "sip-tcp-response-line"],
             [("sip.method", "sip.stat_code"), ("sip.request_line", "sip.response_line")],
             {101, 102, 111, 112}),
            ("ssh", ["ssh-hassh", "ssh-hassh-reassembled", "ssh-frames", "ssh-newkeys"],
             [("ssh.hassh.string", "ssh.hassh.server.string"), ("ssh.hassh", "ssh.hassh.server")],
             {101, 102, 103, 104, 111, 112, 113, 114}),
            ("quic", ["quic-ietf-ja3", "quic-v2-ja3"], [("ja3.string", "ja3s.string")],
             {101, 102, 103, 104})]:
        for case, frames, inline in product(cases, (False, True), (False, True)):
            # Run both the named parser and a generic IP header.
            header = "ip" if frames else protocol
            rules = "".join(pair(header, client, server, 101 + i * 10)
                            for i, (client, server) in enumerate(fields))
            (root / "test.rules").write_text(rules)
            config = FTP_CONFIG.replace("        - ftp\n        - tls\n", f"        - {protocol}\n")
            if not frames:
                config = config.replace("        - frame\n", "")
            (root / "check.yaml").write_text(config)
            args = ["--no-random", "--init-errors-fatal", "--set", "stream.midstream=true",
                    "--set", "app-layer.protocols.ssh.hassh=true",
                    "--set", "app-layer.protocols.tls.ja3-fingerprints=true"]
            if inline:
                args.append("--simulate-ips")
            name = f"{case}-{frames}-{inline}"
            counts, events = compare_replay(reference, rust, root, name, args, case)
            ids = {e["alert"]["signature_id"] for e in events if "alert" in e}
            assert ids == ({101, 111} if case == "sip-compact-form" else hits), (name, ids)
            total.update(counts)


def transport_groups(reference, rust, root, total):
    # Only positive literals can enter another transport group through
    # a shared pattern search. A QUIC reply has its own transaction ID,
    # so a request pattern cannot select the reply for paired inspection.
    req = 'ja3.string; content:","; '
    res = 'ja3s.string; content:","; '
    neg_req = 'ja3.string; content:!"absent"; '
    neg_res = 'ja3s.string; content:!"absent"; '
    (root / "check.yaml").write_text(FTP_CONFIG.replace("        - ftp\n", "        - quic\n"))
    for types, mode, inline, paired in product(
            [("tcp",), ("udp",), ("ip", "tcp", "udp")], ("single", "full"), (False, True), (False, True)):
        if paired:
            options = [req + neg_res, neg_req + res, neg_req + neg_res, res + neg_req]
            arrow = "=>"
        else:
            options = [req, neg_req, 'tls.sni; content:"."; ', 'quic.version; content:"|00|"; ']
            arrow = "->"
        rules = "".join(f"alert {proto} any any {arrow} any any ({body}sid:{10*i+j+1};)\n"
                        for i, proto in enumerate(types) for j, body in enumerate(options))
        (root / "test.rules").write_text(rules)
        args = ["--no-random", "--init-errors-fatal", "--set", "stream.midstream=true",
                "--set", "app-layer.protocols.tls.ja3-fingerprints=true",
                "--set", f"detect.sgh-mpm-context={mode}"]
        if inline:
            args.append("--simulate-ips")
        name = f"ja4-{types[0]}-{mode}-{inline}-{paired}"
        counts, events = compare_replay(reference, rust, root, name, args, "ja4-rules")
        for proto in ("tcp", "udp"):
            actual = {e["alert"]["signature_id"] for e in events
                      if "alert" in e and e["proto"].lower() == proto}
            own = ({1, 2, 3, 4} if proto == "tcp" else {2, 3, 4}) if paired else (
                {1, 2, 3} if proto == "tcp" else {1, 2, 4})
            shared = own - ({3} if paired else {2}) if mode == "single" and len(types) > 1 else set()
            expected = {10*i+j for i, header in enumerate(types)
                        for j in (own if header in ("ip", proto) else shared)}
            assert actual == expected, (name, proto, actual, expected)
        total.update(counts)


def check(reference, rust):
    total = Counter()
    with tempfile.TemporaryDirectory(prefix="paired-tx.", dir="target") as temp:
        root = Path(temp).resolve()
        (root / "check.yaml").write_text(CONFIG)
        forms = validation(reference, root)
        assert forms == validation(rust, root)
        (root / "test.yaml").write_text("pcap: input.pcap\n")
        (root / "test.rules").write_text(RULES)
        count = fixture(root / "input.pcap")
        for frames, inline in product((False, True), repeat=2):
            config = CONFIG if frames else CONFIG.replace("        - frame\n", "")
            (root / "check.yaml").write_text(config)
            args = ["--no-random", "--init-errors-fatal", "--set", "stream.midstream=true"]
            if inline:
                args.append("--simulate-ips")
            name = f"{frames}-{inline}"
            expected, events = compare_replay(reference, rust, root, name, args)
            assert expected["flow"] == count and all(expected[key] for key in ("ftp", "imap", "ldap"))
            # SIDs 10 and 14 would join different transactions. SID 52 uses
            # the right command and reply on the wrong server port.
            ids = {e["alert"]["signature_id"] for e in events if "alert" in e}
            assert ids == {6, 7, 8, 9, 11, 12, 13, 21, 22, 23, 24, 45, 46, 49, 50, 51}, (name, ids)
            total.update(expected)
        captures(reference, rust, root, total)
        transport_groups(reference, rust, root, total)
    print(f"Matched {forms} rule forms, {total['flow']} flows, {total['alert']} alerts, "
          f"{total['frame']} frames and shutdown counters across eight protocols")


if __name__ == "__main__":
    check(*sys.argv[1:])
