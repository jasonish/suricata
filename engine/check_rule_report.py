"""Compare the ordered detection startup log against the release."""
import difflib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from check_flow_report import SETTINGS


MODULES = {"detect", "landlock", "reputation"}
RULES = [
    "", "ip any any -> any any (sid:1;)", "icmp any any -> any any (itype:8; sid:1;)",
    'icmp any any -> any any (content:"hello"; sid:1;)',
    "udp any any -> any any (sid:1;)", "tcp any any -> any 80 (sid:1;)",
    'tcp any any -> any 80 (content:"word"; sid:1;)',
    'tcp any any -> any 80 (flow:to_server; content:"word"; sid:1;)',
    'tcp any any -> any 80 (flow:no_stream; content:"word"; sid:1;)',
    'tcp any any -> any 80 (dsize:>1; content:"word"; sid:1;)',
    'tcp any any -> any 80 (content:"word"; offset:2; sid:1;)',
    'tcp any any -> any 80 (content:"word"; depth:16; sid:1;)',
    'tcp any any <> any 80 (content:"word"; sid:1;)',
    'ip any any -> any any (content:"word"; sid:1;)',
    'udp any any -> any [1,3,5] (content:"word"; sid:1;)',
    'tcp any 443 -> any any (flow:established; sid:1;)',
    'tcp any any -> any any (flow:to_server; sid:1;)',
    'tcp any any -> any any (flags:S; sid:1;)',
    'tcp any any -> any 443 (app-layer-protocol:tls; sid:1;)',
    'ip any any -> any any (ttl:40; sid:1;)',
    'tcp any any -> any 80 (flowbits:set,a; sid:1;)',
    'ip any any -> any any (ip_proto:tcp; sid:1;)',
]
BUFFERS = {
    "http": """http.uri http.uri.raw http.request_body http.header http.host http.host.raw
               http.request_header http.response_header http.method http.cookie http.stat_code
               http.protocol http.user_agent http.referer http.location http.request_line
               http.response_line http.header_names http.connection http.server http.content_type
               http.start http.stat_msg""",
    "dns": "dns.query dns.response.rrname dns.queries.rrname",
    "tls": "tls.sni tls.cert_subject tls.alpn tls.random tls.cert_issuer tls.subjectaltname tls.certs",
    "http1": "http.uri",
    "http2": "http.uri",
}


def run(program, root, name, options):
    out = root / name
    out.mkdir()
    command = [program, "-T", "--no-random", "-c", root / "test.yaml", "-l", out, *options]
    p = subprocess.run(command, text=True, capture_output=True, timeout=30)
    assert p.returncode in (0, 1), (p.returncode, command, p.stderr[:300])
    rows = []
    with (out / "engine.log").open() as f:
        for row in map(json.loads, f):
            e = row["engine"]
            if e["module"] in MODULES:
                rows.append((row["log_level"], e["module"], e["message"]))
    assert rows
    return p.returncode, rows


def check(reference, native):
    with tempfile.TemporaryDirectory(dir="target", prefix="rule-report-") as tmp:
        root = Path(tmp).resolve()
        path = root / "test.rules"
        total = 0

        def pair(rule="", values=(), config="", options=None, fails=False):
            nonlocal total
            path.write_text(rule + "\n")
            (root / "test.yaml").write_text(SETTINGS + config + "\n")
            args = ["-S", path] if options is None else list(options)
            for setting in values:
                args.extend(["--set", setting])
            a, b = [run(binary, root, f"{total}-{i}", args)
                    for i, binary in enumerate((reference, native))]
            assert a[0] == b[0] == int(fails), (total, rule, args, a[0], b[0])
            if a[1] != b[1]:
                diff = difflib.unified_diff(list(map(str, a[1])), list(map(str, b[1])), n=1)
                raise AssertionError((total, rule[:140], args, list(diff)[:10]))
            total += 1

        for rule in RULES:
            pair("alert " + rule if rule else "")
        for proto, buffers in BUFFERS.items():
            for field in buffers.split():
                pair(f'alert {proto} any any -> any any ({field}; content:"test"; sid:1;)')
        for proto, field in (("http", "http.host"), ("dns", "dns.query"), ("tls", "tls.sni")):
            for port in ("any", "53"):
                pair(f'alert {proto} any any -> any any ({field}; content:"first"; sid:1;)\n'
                     f'alert {proto} any any -> any {port} ({field}; content:"second"; sid:2;)')
        combined = ('alert tcp any any -> any any (flow:to_server; content:"first"; sid:1;)\n'
                    'alert tcp any any -> any 80 (flow:to_server; content:"second"; sid:2;)\n'
                    'alert udp any any -> any [53,100,200] (content:"third"; sid:3;)')
        for options in [
            [], ["mpm-algo=ac-ks", "spm-algo=bm"], ["mpm-algo=ac-bs"],
            ["detect.profile=high", "detect.sgh-mpm-context=full"],
            ["detect.profile=custom", "detect.custom-values.toclient-groups=5",
             "detect.custom-values.toserver-groups=42", "detect.prefilter.default=auto"],
            ["detect.grouping.udp-whitelist=53,80", "detect.grouping.tcp-priority-ports=443,80"],
            ["detect.grouping.tcp-priority-ports=80,1000:1005", "detect.grouping.udp-priority-ports=53"],
            ["detect.grouping.tcp-priority-ports=80,bad,53"],
            *[[f"detect.flowbits.max-per-signature={limit}"] for limit in (0, 1, 64, 255, 256, "abc")],
        ]:
            pair(combined, options)
        pair(options=[])
        pair(options=["-S", "/dev/null"])
        (root / "extra.rules").write_text(combined)
        pair(config=f"default-rule-path: {root}\nrule-files: [test.rules, extra.rules]", options=[])
        pair(options=["-S", root / "*.rules"])
        categories = root / "categories"
        categories.write_text("1,category,Test category\n")
        scores = root / "scores"
        scores.write_text("192.0.2.1,1,127\n")
        cat = f"reputation-categories-file: {categories}\n"
        files = f"reputation-files: [{scores}]\n"
        for config in (cat, files, cat + "reputation-files: []", cat + files,
                       f"reputation-categories-file: {root}/missing\n" + files):
            pair(config=config)
        pair(config=cat + f"reputation-files: [{root}/missing]\n", fails=True)
        print(f"Matched {total} detection, rule grouping and reputation startup reports")


if __name__ == "__main__":
    check(*sys.argv[1:])
