"""Compare application buffer reports, including direction and pattern selection."""
from itertools import zip_longest
from pathlib import Path
import subprocess
import sys
import tempfile

from check_analysis_files import report
from check_inspection_reports import FIELDS as PROTOCOL_FIELDS, HTTP_FIELDS
from check_rule_groups import entries
from check_shipped_rules import BASE


FIELDS = {
    "mqtt": (
        "subscribe.topic unsubscribe.topic connect.protocol_string publish.topic publish.message "
        "connect.willtopic connect.willmessage connect.username connect.clientid"),
    "ftp": "command command_data completion_code reply",
    "sip": (
        "method uri protocol stat_code stat_msg request_line response_line from to via "
        "user_agent content_type content_length"),
    "ldap": (
        "request.dn responses.dn responses.message request.attribute_type "
        "responses.attribute_type bind_request.sasl.mechanism"),
    "dnp3": "data",
    "rfb": "name",
    "snmp": "community usm trap_oid trap_address",
    "ntp": "reference_id",
    "enip": "product_name service_name",
    "pgsql": "query",
    "imap": "request response",
    "smtp": "helo mail_from rcpt_to",
    "email": "from subject to cc date message_id x_mailer url received",
    "smb": "ntlmssp_user ntlmssp_domain share named_pipe",
    "krb5": "sname cname",
    "ike": "nonce_payload init_spi resp_spi key_exchange_payload vendor",
    "ssh": "software proto hassh.string hassh.server.string",
    "quic": "version sni ua cyu.string",
    "websocket": "payload",
    "sdp": (
        "session_name session_info origin uri email phone_number connection_data bandwidth time "
        "repeat_time timezone encryption_key attribute media.media media.media_info "
        "media.connection_data media.encryption_key"),
}
BUFFERS = [({"email": "smtp", "sdp": "sip"}.get(proto, proto), f"{proto}.{field}")
           for proto, fields in FIELDS.items() for field in fields.split()]
PROFILES = (
    '{k}; content:"abc";',
    '{k}; content:"ABC"; nocase;',
    '{k}; content:!"xyz";',
    '{k}; pcre:"/abc/i";',
    '{k}; content:"test"; startswith;',
    '{k}; content:"foo"; content:"bar"; distance:2; within:12;',
    '{k}; to_lowercase; content:"abc";',
    '{k}; bsize:>2; content:"abc";',
    '{k}; content:"abc"; endswith;',
    '{k}; content:"one"; fast_pattern; content:"abcd";',
    'flow:to_server; {k}; content:"req";',
    'flow:to_client; {k}; content:"resp";',
    '{k}; content:"abc"; fast_pattern:1,2;',
    '{k}; content:"abc"; distance:0; within:6;',
    '{k}; content:"abc"; flowbits:set,Seen;',
    '{k}; content:"GET /";',
)
VALUES = (
    '{k}; entropy: value > 2;',
    '{k}; dataset:isset,Alist,type string;',
    '{k}; dataset:set,Awrite,type string;',
    '{k}; to_lowercase; entropy: value < 3;',
    '{k}; to_lowercase; dataset:isnotset,Blist,type string;',
    '{k}; content:"abc"; entropy: value > 2;',
    '{k}; content:"abc"; dataset:set,Awrite,type string;',
    '{k}; entropy: value > 2; content:"abc";',
    '{k}; dataset:isset,Alist,type string; content:"abc";',
    '{k}; dataset:isnotset,Awrite,type string; dataset:set,Awrite,type string;',
    '{k}; entropy: value > 2; dataset:isset,Alist,type string;',
    '{k}; bsize:>2; entropy: value > 2;',
    '{k}; to_lowercase; content:"abc"; entropy: value > 2; dataset:isset,Alist,type string;',
    '{k}; to_lowercase; dataset:set,Awrite,type string; {k}; content:"abc";',
    'content:"abcd"; {k}; entropy: value > 2;',
    'content:"abcd"; {k}; dataset:set,Awrite,type string;',
)
COMBINATIONS = (
    'content:"wire"; {k}; content:"abc";',
    'content:"raw"; {k}; content:"abcde";',
    '{k}; content:"a"; pkt_data; content:"long";',
    '{k}; content:"t"; {k}; to_lowercase; content:"abc";',
    '{k}; to_lowercase; content:"foo"; {k}; content:"bar";',
    '{k}; content:"foo"; {k}; content:"bar";',
    '{k}; content:"foo"; {k}; pcre:"/bar/";',
    '{k}; content:"foo"; pcre:"/bar/";',
)


def cases():
    yield "fields", 93, BUFFERS, PROFILES[:1]
    yield "patterns", 1435, BUFFERS, PROFILES
    pairs = [(proto, f'{a}; content:"aaa"; {b}') for proto, a in BUFFERS
             for other, b in BUFFERS if proto == other and a != b]
    yield "pairs", 3414, pairs, ('{k}; content:"bbb";', '{k}; content:"eeeeeee";', '{k}; content:"bb";')
    yield "repeated", 465, BUFFERS, COMBINATIONS[3:]
    yield "payload", 279, BUFFERS, COMBINATIONS[:3]
    yield "values", 1488, BUFFERS, VALUES
    files = [(p, f) for p in ("ftp-data", "smtp", "smb", "nfs", "http", "http1", "http2", "tcp")
             for f in ("file.name", "file.data", "file.magic")]
    yield "files", 158, files, (
        '{k}; content:"abc";',
        '{k}; content:"ABC"; nocase;',
        '{k}; content:!"xyz";',
        '{k}; pcre:"/abc/i";',
        '{k}; content:"test"; startswith;',
        'flow:to_server; {k}; content:"req";',
        'flow:to_client; {k}; content:"resp";',
    )
    yield "fileviews", 184, files, (
        '{k}; to_lowercase; content:"name";',
        '{k}; bsize:>2;',
        '{k}; bsize:>2; content:"one";',
        '{k}; content:"abc"; content:"def"; endswith;',
        '{k}; content:"abc"; {k}; content:"def";',
        '{k}; content:"abc"; {k}; to_lowercase; content:"hello";',
        '{k}; content:"open"; fast_pattern;',
        '{k}; content:"open"; fast_pattern:1,2;',
    )
    yield "filepairs", 134, files, (
        '{k}; content:"abc"; file.name; content:"aaa";',
        '{k}; content:"abc"; file.data; content:"aaa";',
        '{k}; content:"abc"; file.magic; content:"aaa";',
        '{k}; content:"abc"; file.name; content:"aaaaa";',
        '{k}; content:"abc"; file.data; content:"aaaaa";',
        '{k}; content:"abc"; file.magic; content:"aaaaa";',
    )
    yield "filewire", 115, files, (
        'content:"raw"; {k}; content:"value";',
        'content:"wire"; {k}; content:"xx";',
        'content:"word"; {k}; bsize:>0;',
        '{k}; content:"open"; filestore;',
        '{k}; content:"open"; flowbits:set,seen;',
    )

    selectors = BUFFERS + [(p, f) for p, fields in PROTOCOL_FIELDS.items() for f in fields]
    selectors += [("http", f"http.{f}") for f in HTTP_FIELDS] + files
    yield "absent", 1807, selectors, tuple(
        f"{{k}}; {transform}{test}" for transform in ("", "to_lowercase; ") for test in (
            'absent;', 'absent:or_else; content:"abc";', 'absent:or_else; bsize:>1;',
            'absent:or_else; pcre:"/abc/";', 'absent:or_else; content:!"abc";'))
    yield "transforms", 16, [("http", "http.uri")] * 2, tuple(
        f'{{k}}; {step}; content:"abc"; content:"abc";' for step in (
            "subslice:1,2", "to_lowercase", 'pcrexform:"(.*)"', "from_base64",
            "from_base64:mode rfc4648", "url_decode", "strip_whitespace", "xor:01"))
    yield "raw", 160, [(p, "http.header.raw") for p in ("http", "http1", "http2", "tcp")], tuple(
        f"{flow}{{k}}; {transform}{test}" for flow in ("", "flow:to_server; ", "flow:to_client; ")
        for transform in ("", "to_lowercase; ", "subslice:1,2; ") for test in
        ('content:"abc";', 'bsize:>1;', 'pcre:"/abc/";', 'entropy:value > 1;', 'absent;'))

    # HTTP/1 frame lists are registered on demand in the order of
    # first use. A frame can appear in either direction's port group.
    frames = [("tcp", "frame:http1." + field) for field in ("request", "response", "stream")]
    yield "httpframes", 18, frames, (
        '{k}; to_lowercase; content:"http";',
        '{k}; content:"http";',
        'flow:to_server; {k}; content:"http";',
        'flow:to_client; {k}; content:"http";',
        'flow:to_server; {k}; to_lowercase; content:"http";',
        'flow:to_client; {k}; to_lowercase; content:"http";',
    )


def generate(binary, path, out):
    out.mkdir()
    args = [binary, "-c", BASE, "-S", path, "-l", out, "--engine-analysis",
            "--set", "engine-analysis.rules=yes"]
    for proto in ("pgsql", "enip", "dnp3", "ntp"):
        args.extend(("--set", f"app-layer.protocols.{proto}.enabled=yes"))
    for option in ("dump-to-disk", "include-rules", "include-mpm-stats"):
        args.extend(("--set", f"detect.profiling.grouping.{option}=yes"))
    with (out / "log").open("wb") as log:
        subprocess.run(args, cwd=out, stdout=log, stderr=log, check=True, timeout=60)
    return {p.name: p for p in out.iterdir() if p.suffix in (".txt", ".json") and p.name != "eve.json"}


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="analysis-buffers.")).resolve()
    print(root, flush=True)
    accepted = attempted = groups = 0
    for label, count, fields, profiles in cases():
        rules = [f"alert {proto} any any -> any any ({profile.format(k=field)} sid:{i};)\n"
                 for i, (proto, field, profile) in enumerate(
                     ((p, f, s) for s in profiles for p, f in fields), 1)]
        path = root / f"{label}.rules"
        path.write_text("".join(rules))
        a, b = [generate(Path(binary).resolve(), path, root / (label + "-" + side))
                for binary, side in ((reference, "c"), (native, "rust"))]
        expected = {"rules.json", "patterns.json", "rules_analysis.txt", "rules_fast_pattern.txt",
                    "rule_group.json"}
        if label in ("patterns", "filewire"):
            expected.add("flowbits.json")
        assert a.keys() == b.keys() == expected, (label, a.keys(), b.keys())
        for name in sorted(a):
            if name == "flowbits.json":
                assert a[name].read_bytes() == b[name].read_bytes(), label
            elif name == "rule_group.json":
                assert entries(a[name]) == entries(b[name]), (label, name)
                groups += 1
            else:
                left, right = report(a[name]), report(b[name])
                for i, (x, y) in enumerate(zip_longest(left, right), 1):
                    assert x == y, (label, name, i, x, y)
                if name == "rules.json":
                    assert len(left) == count, (label, len(left), count)
        accepted += count
        attempted += len(rules)
    print(f"Matched {accepted} of {attempted} application buffer rules and {groups} complete report sets")


if __name__ == "__main__":
    check(*sys.argv[1:])
