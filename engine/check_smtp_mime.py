"""Compare SMTP transfer decoding, event placement and decoded file metadata."""
from collections import Counter
from itertools import product
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from audit_records import compare
from check_application_records import counters
from check_protocol_events import write_message
from replay_corpus import SETTINGS, replay


EVENTS = ("mime_parse_failed", "mime_invalid_base64", "mime_long_header_name",
          "mime_invalid_qp", "mime_long_enc_line", "mime_long_line", "mime_long_header_value")
RULES = "".join(f"alert smtp any any -> any any (app-layer-event:smtp.{name}; sid:{sid};)\n"
                for sid, name in enumerate(EVENTS, 100)) + """
alert smtp any any -> any any (file.data; content:"hello"; sid:500;)
alert smtp any any -> any any (filesize:0; sid:501;)
alert smtp any any -> any any (filesize:5; sid:502;)
alert smtp any any -> any any (file.name; content:"note.txt"; sid:503;)
"""


def part(encoding, data, attachment=True):
    headers = b"Content-Type: text/plain\r\nContent-Transfer-Encoding: " + encoding + b"\r\n"
    if attachment:
        headers += b"Content-Disposition: attachment; filename=note.txt\r\n"
    return headers + b"\r\n" + data + b"\r\n"


def mixed(*parts):
    return (b"Content-Type: multipart/mixed; boundary=m\r\n\r\n" +
            b"".join(b"--m\r\n" + item for item in parts) + b"--m--\r\n")


def messages():
    for encoding, values in (
        (b"base64", (b"aGVsbG8=", b"aG\r\nVsbG8=", b"aGVsbG8", b"aGVs", b"aGVs* bG8=",
                     b"=GVs", b"a=Vs", b"aG=s", b"aGVs=G8=", b"aGV=\r\nbG8=",
                     b"aGVs\r\n=G8=\r\nYWJj", b"Y", b"YQ", b"YWE", b"YWJj" * 20)),
        (b"quoted-printable", (b"hello=20there", b"hello=\r\nthere", b"h=zeello", b"hi=a",
                              b"a=bb=9xda", b"hi==", b"hi==\r\nok", b"hello", b"ab" * 40)),
    ):
        for data in values:
            body = part(encoding, data)
            yield body, None
            yield part(encoding, data, False), None
            yield mixed(body), None
            # Split just before the end of the headers, in the first
            # encoded unit, right before CR and between CR and LF.
            offset = body.index(b"\r\n\r\n") + 4
            for split in sorted({offset - 6, offset + 1, min(offset + 3, len(body) - 2),
                                 len(body) - 2, len(body) - 1}):
                yield body, split
    for size in (74, 75, 76, 77, 256):
        yield b"X" * size + b": test\r\nSubject: ok\r\n\r\nText\r\n", None
    for count in (995, 996, 2048):
        yield b"X: " + b"a" * count + b"\r\nSubject: ok\r\n\r\nText\r\n", None
    for encoding in (b"base64", b"quoted-printable", b"7bit"):
        for value in (b"Y" * 1000, b"Y" * 1000 + b"=bb", b"a" * 1000 + b"\r\n" + b"b" * 1000):
            yield part(encoding, value), None
    for attachment in (False, True):
        body = part(b"base64", b"aHR0cDovL2V4\r\nYW1wbGUudGVzdC9hIA==", attachment)
        yield body, None
        yield body, body.index(b"V4\r\n") - 1
    yield part(b"base64", b"aHR0cDovL2V4YW1wbGUudGVzdC9hIA==", False), None
    yield part(b"quoted-printable", b"http://example.test/a=20a ", False), None
    yield mixed(part(b"base64", b"aGVsbG8="), part(b"quoted-printable", b"hello=20there")), None
    yield b"Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n=GVs\r\n", None
    plain = b"Content-Disposition: attachment; filename=note.txt\r\nContent-Type: text/plain\r\n\r\nHello\r\n"
    for split in (None, len(plain) - 4, len(plain) - 1):
        yield plain, split


def profile(name):
    cfg = SETTINGS.replace("threaded: yes", "threaded: no")
    files = "files" if name in ("default", "raw") else "{files: {force-hash: [md5, sha1, sha256]}}"
    cfg = cfg.replace("[flow, stats]", f"[flow, stats, alert, anomaly, smtp, {files}]")
    if name in ("default", "hashes"):
        return cfg
    smtp = cfg + "\napp-layer:\n  protocols:\n    smtp:\n"
    if name == "early":
        return smtp + "      inspected-tracker: {content-inspect-min-size: 1}\n"
    if name.startswith("raw"):
        smtp += "      raw-extraction: yes\n"
        name = "mime"
    return smtp + f"      mime:\n        decode-{name}: no\n"


def pair(reference, rust, directory, settings, capture, rules, inline):
    directory.mkdir()
    cfg = directory / "suricata.yaml"
    cfg.write_text(settings)
    logs = []
    for side, binary in (("reference", reference), ("rust", rust)):
        out = directory / side
        rc = replay(binary, cfg, capture, out, simulate_ips=inline, rules=rules)
        if rc != 0:
            raise AssertionError((rc, out))
        logs.append(out / "eve.json")
    diff, count, _ = compare(*logs)
    if diff or not count:
        raise AssertionError((directory, diff))
    left, right = map(counters, logs)
    if left != right:
        raise AssertionError((directory, {k: (left.get(k), right.get(k))
                                          for k in left.keys() | right.keys() if left.get(k) != right.get(k)}))
    return count, logs[0]


def startup(reference, rust, root):
    rules = root / "startup.rules"
    rules.write_text("alert tcp any any -> any any (sid:101;)\n")
    cfg = root / "startup.yaml"
    base = profile("default") + "\napp-layer:\n  protocols:\n    smtp:\n      "
    invalid = "mime: {header-value-depth: -1}"
    options = [
        ("", 0), ("enabled: no\n      " + invalid, 0),
        ("enabled: detection-only\n      " + invalid, 1),
        (invalid, 1), ("mime: {header-value-depth: 4294967296}", 1),
        ("mime: {header-value-depth: 4294967295}", 0),
        ("mime: {header-value-depth: 999999999999999999999}", 0),
        ("mime: {header-value-depth: invalid}", 0), ("mime: {header-value-depth: 0x80}", 0),
        ("mime: {extract-urls-schemes: [" + "a" * 252 + "]}", 0),
        ("mime: {extract-urls-schemes: [" + "a" * 253 + "]}", 1),
        ("mime: {body-md5: auto}", 0), ("mime: {body-md5: none}", 0),
        ("inspected-tracker: {content-limit: one, content-inspect-window: 2tb, "
         "content-inspect-min-size: bad}", 0),
        ("inspected-tracker: {Content-Limit: invalid}", 0),
        ("max-tx: test", 0), ("max-rcpt-size: test", 0),
    ]
    # Keep severity, module, wording and stream order. Only the source
    # location suffix of each diagnostic depends on the implementation.
    def diagnostics(text):
        return [re.sub(r" \[[^\]]+\.(?:c|rs):\d+\]$", "", line)
                for line in text.splitlines() if line.startswith(("Warning:", "Error:"))]

    for option, expected in options:
        cfg.write_text(base + option + "\n")
        pair = []
        for binary in (reference, rust):
            cmd = [binary, "-c", cfg, "-l", root, "-T", "--init-errors-fatal", "-S", rules]
            result = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
            assert result.returncode == expected, (cmd, option, result)
            pair.append((diagnostics(result.stdout), diagnostics(result.stderr)))
        assert pair[0] == pair[1], (option, pair)
    print(f"Matched {len(options)} SMTP startup statuses, warnings and errors")


def configuration(reference, rust, root):
    capture = root / "config.pcap"
    body = (b"From: Sender <sender@example.test>\r\nSubject: meeting notes for Tuesday\r\n"
            b"Content-Type: text/plain\r\n\r\n"
            b"HTTP://example.test/a HTTPS://example.test/b mail://example.test/c End\r\n")
    with capture.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for index, split in enumerate((None, body.index(b"/a"))):
            write_message(out, index, body, split, start=index * 24)
    rules = root / "packet.rules"
    rules.write_text("alert smtp any any -> any any (sid:111;)\n")
    cfg = profile("default").replace(", smtp,", ", {smtp: {extended: yes, md5: [body, subject]}},")
    cfg += "\napp-layer:\n  protocols:\n    smtp:\n      "
    mime = ("", "extract-urls: yes", "extract-urls-schemes: []", "extract-urls: off",
            "extract-urls-schemes: ['http://', 'https://', mail], log-url-scheme: on",
            "extract-urls-schemes: [http, https, mail], log-url-scheme: 1",
            "extract-urls-schemes: [http, b, c, d, e, f, g, h, i, https, mail]",
            "body-md5: 1", "body-md5: no", "header-value-depth: 0x08",
            "header-value-depth: 010", "header-value-depth: 8")
    profiles = ["mime: {" + option + "}" for option in mime]
    profiles.extend(f"max-tx: {limit}" for limit in ("0", "1", "4gb", "invalid", "2tb"))
    profiles.extend(("max-rcpt: 0", "max-rcpt-size: invalid"))
    total = 0
    for (index, option), inline in product(enumerate(profiles), (False, True)):
        directory = root / f"config-{index}-{int(inline)}"
        count, log = pair(reference, rust, directory, cfg + option + "\n", capture, rules, inline)
        sample = counters(log)
        assert sample["app_layer.flow.smtp"] == 2, directory
        if option in ("max-tx: 0", "max-tx: invalid", "max-tx: 2tb"):
            assert sample["app_layer.error.smtp.parser"] == 2, directory
            with log.open() as stream:
                events = Counter(e["event_type"] for e in map(json.loads, stream))
            assert events["smtp"] == 0 and events["alert"] == (0 if inline else 30), directory
        total += count
    print(f"Matched {2 * len(profiles)} SMTP configuration pairs, {total} records and counters")


def check(reference, rust):
    root = Path(tempfile.mkdtemp(prefix="smtp-mime.", dir="target")).resolve()
    print(root, flush=True)
    startup(reference, rust, root)
    configuration(reference, rust, root)
    rules = root / "check.rules"
    rules.write_text(RULES)
    capture = root / "messages.pcap"
    cases = list(messages())
    with capture.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for index, (body, split) in enumerate(cases):
            write_message(out, index, body, split, start=index * 24)
    profiles = ("default", "hashes", "base64", "quoted-printable", "mime", "raw", "raw-hashes", "early")
    total = 0
    events = Counter()
    for name, inline in product(profiles, (False, True)):
        directory = root / f"{name}-{int(inline)}"
        count, log = pair(reference, rust, directory, profile(name), capture, rules, inline)
        total += count
        with log.open() as stream:
            for event in map(json.loads, stream):
                events[event["event_type"]] += 1
                if event["event_type"] == "alert":
                    events[event["alert"]["signature_id"]] += 1
    assert all(events[k] for k in (101, 102, 103, 104, 105, 106, 500, 501, 502, 503, "fileinfo")), events
    print(f"Matched {total} EVE records for {len(cases)} messages in {2 * len(profiles)} SMTP comparisons, "
          f"{events['alert']} alerts, {events['anomaly']} anomalies and {events['fileinfo']} files")


if __name__ == "__main__":
    check(*sys.argv[1:])
