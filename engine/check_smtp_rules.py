"""Compare SMTP packet, transaction and MIME attachment selection."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from check_packet_rules import check_declarations, replay, signature


def declarations():
    for option in (
            'file.data; content:"abc";', 'file.name; content:"abc";',
            'file.data:to_client; content:"abc";', 'file.name:to_client; content:"abc";',
            'filesize:100;', 'file.data; bsize:10;', 'file.name; bsize:10;',
            'fileext:"exe";', 'filename:"abc";', 'email.subject; content:"hi";',
            'smtp.helo; content:"abc";', 'smtp.mail_from; content:"abc";',
            'smtp.rcpt_to; content:"abc";', 'filesize:to_client,30;',
            'file.name:to_client; content:"abc"; filesize:100;',
            'file.data:to_client; content:"abc"; file.name; content:"z";',
            'filestore;', 'email.body_md5; content:"abc";',
            'file.data:to_client; content:"abc"; file.name:to_client; content:"a";',
            'file.name; content:"abc"; file.data:to_client; content:"z";',
            'file.name:to_server; content:"x";', 'file.data:to_server; content:"x";',
            'filesize:to_server,2;', 'file.name:to_client; content:"a"; flow:established;',
            'email.body_md5; content:"0123456789abcdef0123456789abcdef";',
            'email.body_md5; content:"1234567890123456";', 'email.body_md5; bsize:16;',
            'email.body_md5; content:"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";',
            'file.data:to_client; content:"abc"; email.subject; content:"abc";',
            'filestore:response,file;'):
        for direction in ('', 'flow:to_client; ', 'flow:established; ', 'flow:from_server; '):
            yield signature("smtp", direction + option)
    for proto in ("smtp", "http"):
        for args in ("", " ,file", "to_client,tx,strict", "toclient,tx", "to_server , tx",
                     "request,ssn", "response,FILE", "both,flow", "both,xxx", "both,",
                     "both,tx,more,more", "x" * 32, "x", "abc-123", "to_client,tx,",
                     "other,ssn", "to_client,tx,foo", "to_server,file", "response", "request,flow"):
            yield signature(proto, f"filestore:{args};")


def batches(name):
    yield ("", "flow:to_client;", "flow:to_server;",
           'file.data:to_client; content:"nonexistent fixture";',
           'file.name:to_client; content:"other";', "filesize:to_client,3;",
           'file.data:to_server; content:"nonexistent fixture";',
           'flow:to_client; file.data:to_client; content:"none";',
           'file.data:to_client; content:"a"; flow:established;')
    yield ('fileext:"txt";', 'fileext:"TXT";', 'fileext:"tx";', 'filename:"txt";',
           f'filename:"{name.lower()}";', f'file.name; content:"{name}.txt";',
           'file.data:to_client; content:"a";', 'flow:to_server; fileext:"txt";',
           'file.name:to_client; content:"txt";',
           'email.body_md5; content:"ed00c81b85fa455d60e19f1230977134";',
           'email.body_md5; content:"ED00C81B85FA455D60E19F1230977134";')


def attachments(binary, root, capture):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        out = Path(tmp)
        proc = subprocess.run([binary, "-c", root / "mail.yaml", "-l", out, "-k", "none",
                               "--runmode", "single", "-r", capture, "-S", root / "test.rules",
                               "--init-errors-fatal"], capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, (binary, proc.stderr)
        records = []
        stored = {}
        with (out / "eve.json").open() as log:
            for event in map(json.loads, log):
                if event["event_type"] not in ("alert", "fileinfo"):
                    continue
                records.append((event.get("pcap_cnt"), event.get("tx_id"), event.get("direction"),
                                event.get("alert", {}).get("signature_id"),
                                event.get("files", event.get("fileinfo"))))
                file = event.get("fileinfo", {})
                if file.get("stored"):
                    digest = file["sha256"]
                    data = (out / "filestore" / digest[:2] / digest).read_bytes()
                    assert hashlib.sha256(data).hexdigest() == digest and len(data) == file["size"]
                    stored[digest] = data
        paths = {f.name for f in (out / "filestore").glob("*/*") if f.is_file()}
        assert paths == stored.keys(), (paths, stored.keys())
        assert records
        return records, stored


def check(reference, native):
    binaries = (reference, native)
    alerts = files = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        count = check_declarations(reference, native, root, declarations)
        rules = root / "test.rules"
        for case, name in (("smtp-file-data-01", "J"), ("bug-3616-smtp", "NEWS")):
            capture = Path("../../verify/master/tests") / case / "input.pcap"
            for batch in batches(name):
                rules.write_text("".join(signature("smtp", opts, sid)
                                         for sid, opts in enumerate(batch, 1)))
                for mode in ("single", "autofp"):
                    x, y = (replay(b, root, mode, True, capture=capture) for b in binaries)
                    assert x and x == y, (case, mode, list((x-y).items())[:2], list((y-x).items())[:2])
                    alerts += sum(x.values())
            for enabled in ("yes", "no"):
                (root / "mail.yaml").write_text(f"""%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      types: [files, alert, smtp, flow]
  - file-store:
      version: 2
      enabled: {enabled}
""")
                for option in ("filestore;", "filestore:response,file;", "filestore:response,tx;",
                               "filestore:request,ssn;", "filestore:to_client,flow;",
                               "filestore:both,tx;", 'fileext:"txt"; filestore;',
                               'filename:"txt";', "filesize:>0; filestore;"):
                    rules.write_text(signature("smtp", option))
                    x, y = (attachments(b, root, capture) for b in binaries)
                    assert x == y, (case, enabled, option, x[0], y[0])
                    files += len(x[1])
    assert files
    print(f"Matched {count} SMTP and filestore declarations, {alerts} ordered alerts and {files} stored files")


if __name__ == "__main__":
    check(*sys.argv[1:])
