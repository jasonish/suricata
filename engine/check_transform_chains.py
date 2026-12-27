"""Check transform ordering, complete alert fields and rule analysis."""
import base64
import gzip
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zlib

from check_dataset_limits import fixture as dns_fixture
from check_host import flow_labels
from check_http_config import fixture


ALERT, MISS, INVALID = range(3)


def http_cases():
    payload = b"Hello World"
    b64 = base64.b64encode

    def gz(value):
        return gzip.compress(value, mtime=0)

    expected = 'content:"hello world"; startswith; endswith;'
    yield ALERT, "to_lowercase", payload, expected
    yield ALERT, "from_base64; to_lowercase", b64(payload), expected
    yield ALERT, "from_base64; to_lowercase; strip_whitespace", b64(payload), 'content:"helloworld"; endswith;'
    yield ALERT, "gunzip; to_lowercase", gz(payload), expected
    yield ALERT, "from_base64; gunzip; to_lowercase", b64(gz(payload)), expected
    yield ALERT, "gunzip; from_base64; to_lowercase", gz(b64(payload)), expected
    yield ALERT, "from_base64; from_base64; to_lowercase", b64(b64(payload)), expected
    yield ALERT, "gunzip; gunzip; to_lowercase", gz(gz(payload)), expected
    yield ALERT, "zlib_deflate; to_lowercase", zlib.compress(payload), expected
    yield ALERT, "url_decode; from_base64; to_lowercase", b64(payload).replace(b'=', b'%3D'), expected
    yield ALERT, "from_base64; to_lowercase; url_decode", b64(b"Hello%20World"), expected
    yield ALERT, 'to_lowercase; pcrexform:"(hello)"', payload, 'content:"hello"; startswith; endswith;'
    yield ALERT, 'from_base64; pcrexform:"(Hello)"; to_lowercase', b64(payload), 'content:"hello"; startswith; endswith;'
    yield ALERT, "to_lowercase; subslice:0,5", payload, 'content:"hello"; startswith; endswith;'
    yield ALERT, "subslice:0,5; to_lowercase", payload, 'content:"hello"; startswith; endswith;'
    yield ALERT, "subslice:0,5; subslice:1,3; to_lowercase", payload, 'content:"ell"; startswith; endswith;'
    yield ALERT, "gunzip; to_lowercase", gz(payload), 'content:"hello"; startswith; content:"world"; distance:1; within:5; endswith;'
    yield ALERT, "gunzip", gz(payload), 'content:"Hello"; startswith; content:"World"; distance:1; within:5; endswith;'
    yield ALERT, "gunzip", gz(payload), 'bsize:11;'
    yield ALERT, "from_base64", b64(payload), 'bsize:11;'
    yield ALERT, "from_base64; to_lowercase", b64(payload), 'bsize:11; content:"hello";'
    yield INVALID, "to_lowercase; to_uppercase", payload, 'content:"HELLO";'
    yield ALERT, "; ".join(["to_lowercase"] * 9), payload, expected
    yield ALERT, "; ".join(["to_lowercase"] * 16), payload, expected
    yield INVALID, "; ".join(["to_lowercase"] * 17), payload, expected
    yield INVALID, "from_base64; to_lowercase", b64(payload), 'content:"HELLO";'
    yield ALERT, 'from_base64; to_lowercase', b64(payload), 'pcre:"/^hello/";'
    yield ALERT, 'from_base64; to_lowercase', b64(payload), 'dataset:isset,set,type string,load key.lst;'
    yield ALERT, "gunzip:max-size 5; to_lowercase", gz(payload), 'content:"hello"; startswith; endswith;'
    yield MISS, "gunzip; from_base64; to_lowercase", gz(b64(payload)), 'content:"goodbye";'
    yield ALERT, 'from_base64; to_lowercase', b64(payload), 'content:"hello"; content:"hello";'
    yield ALERT, 'from_base64; to_lowercase', b64(payload), 'content:"world"; content:"hello";'


def dns_cases():
    p = b"Example.ORG"
    b64 = base64.b64encode
    match = 'content:"example.org"; startswith; endswith;'
    yield ALERT, p, "to_lowercase", match
    yield ALERT, p, "to_lowercase; subslice:0,7", 'content:"example"; startswith; endswith;'
    yield ALERT, p, "subslice:0,7; to_lowercase", 'content:"example"; startswith; endswith;'
    yield ALERT, b64(p), "from_base64; to_lowercase", match
    yield ALERT, b64(gzip.compress(p, mtime=0)), "from_base64; gunzip; to_lowercase", match
    yield ALERT, b64(p), "from_base64", 'bsize:11;'
    yield ALERT, b64(p), "from_base64; to_lowercase", 'bsize:11; ' + match
    yield ALERT, b64(p), "from_base64; to_lowercase", 'dataset:isset,set,type string,load key.lst;'
    yield ALERT, p, "to_lowercase", 'dataset:isset,set,type string,load key.lst;'
    yield ALERT, p, "to_lowercase", 'datarep:set,==,0,type string,load key.lst;'
    yield ALERT, p, 'to_lowercase; pcrexform:"(example)"', 'content:"example"; startswith; endswith;'
    yield ALERT, p, 'to_lowercase; domain', match
    yield ALERT, p, 'to_lowercase; tld', 'content:"org";'
    yield ALERT, p, 'to_lowercase; dotprefix', 'content:".example.org"; startswith;'
    yield ALERT, p, 'to_lowercase; dotprefix', 'bsize:12;'
    yield ALERT, p, 'to_lowercase', 'pcre:"/^example/";'
    yield ALERT, p, 'to_lowercase', 'content:"example"; startswith; content:"org"; distance:1; within:3; endswith;'
    yield ALERT, p, 'to_lowercase', 'content:"example"; bsize:11;'
    yield ALERT, p, 'to_lowercase', 'bsize:11; content:"example";'
    yield MISS, p, 'to_lowercase', 'content:"missing";'
    yield ALERT, b64(p), 'from_base64; to_lowercase', 'content:"example"; content:"org";'
    yield ALERT, b64(b64(p)), 'from_base64; from_base64; to_lowercase', match
    yield ALERT, p, 'to_lowercase', 'content:"example"; bsize:11; content:"org";'
    yield ALERT, p, 'to_lowercase', 'content:"example"; content:"org"; bsize:11;'
    yield ALERT, p, 'to_lowercase', 'content:"example"; dns.query; content:"ORG";'
    yield ALERT, p, 'to_lowercase', 'content:"example"; dns.query; tld; content:"ORG";'
    yield ALERT, p, 'to_lowercase', 'content:"org"; dns.query; content:"Example";'
    yield ALERT, p, 'to_lowercase', 'content:"org"; dns.query; to_uppercase; content:"EXAMPLE";'
    yield ALERT, p, 'to_lowercase', 'bsize:11; dns.query; content:"Example";'
    yield ALERT, p, 'to_lowercase', 'dataset:isset,set,type string,load key.lst; content:"example";'
    yield ALERT, p, 'to_lowercase', 'content:"example"; dataset:isset,set,type string,load key.lst;'
    yield ALERT, p, 'to_lowercase', 'content:"example"; startswith; content:"org"; distance:1; within:4; endswith;'
    yield INVALID, p, 'to_lowercase', 'content:"example"; to_uppercase; content:"ORG";'
    yield INVALID, p, 'to_lowercase', 'content:"example"; subslice:8,3; content:"ORG";'
    yield MISS, b64(p), 'from_base64', 'content:"Example"; endswith;'
    yield MISS, b64(p), 'from_base64', 'content:"Example"; nocase; bsize:12;'
    yield ALERT, b64(p), 'base64_decode; base64_data', 'content:"Example";'
    yield ALERT, p, 'to_lowercase', 'content:"example"; pcre:"/org$/R";'
    yield ALERT, p, 'to_lowercase', 'content:!"unknown";'


def tls_cases():
    yield ALERT, "to_lowercase", 'content:"bukifide";'
    yield ALERT, "to_uppercase", 'content:"BUKIFIDE";'
    yield ALERT, "to_uppercase; subslice:0,8", 'content:"BUKIFIDE"; startswith; endswith;'
    yield ALERT, 'to_uppercase; pcrexform:"(BUKIFIDE)"', 'content:"BUKIFIDE";'
    yield ALERT, "to_uppercase; tld", 'content:"COM";'
    yield ALERT, "to_uppercase; dotprefix", 'content:".BUKIFIDE";'
    yield ALERT, "dotprefix", 'bsize:13;'
    yield ALERT, "to_lowercase", 'bsize:12; content:"bukifide";'
    yield ALERT, "to_lowercase", 'content:"bukifide"; bsize:12;'
    yield ALERT, "to_lowercase", 'content:"bukifide"; startswith; content:"com"; distance:1; within:3; endswith;'
    yield ALERT, "to_lowercase", 'pcre:"/bukifide/";'
    yield ALERT, "to_lowercase", 'dataset:isset,set,type string,load key.lst;'
    yield ALERT, "to_lowercase", 'datarep:set,==,0,type string,load key.lst;'
    yield ALERT, "to_lowercase", 'content:"bukifide"; tls.sni; to_uppercase; content:"COM";'
    yield MISS, "to_lowercase", 'content:"missing";'
    yield ALERT, "subslice:0,8; to_uppercase", 'content:"BUKIFIDE";'
    yield ALERT, "to_lowercase; subslice:8,4", 'bsize:4; content:".com";'
    yield INVALID, "to_lowercase", 'content:"BUKIFIDE";'
    yield MISS, "to_lowercase", 'content:"bukifide"; tls.cert_subject; content:"bukifide";'
    yield MISS, "to_lowercase", 'content:"bukifide"; tls.cert_subject; to_lowercase; content:"bukifide";'
    yield ALERT, "to_lowercase", 'content:"bukifide"; tls.sni; content:"com";'
    yield ALERT, "to_lowercase", 'content:"bukifide"; distance:0; within:8;'


def cases():
    for expected, transforms, body, tests in http_cases():
        yield expected, "http", "http.request_body", b"hello world", transforms, body, tests
    for expected, name, transforms, tests in dns_cases():
        yield expected, "dns", "dns.query", b"example.org", transforms, name, tests
    for expected, transforms, tests in tls_cases():
        yield expected, "tls", "tls.sni", b"bukifide.com", transforms, None, tests


def run(binary, root, side):
    out = root / side
    out.mkdir()
    cmd = [Path(binary).resolve(), "-c", root / "config.yaml", "-l", out, "-S", root / "test.rules",
           "--runmode", "single", "-k", "none", "--init-errors-fatal"]
    with (out / "log").open("wb") as log:
        status = subprocess.run(cmd + ["-r", root / "input.pcap"], stdout=log, stderr=log,
                                timeout=15, cwd=out).returncode
        assert status in (0, 1), (binary, root, status)
        if status:
            return INVALID, [], None
        subprocess.run(cmd + ["--engine-analysis", "--set", "engine-analysis.rules=yes"],
                       stdout=log, stderr=log, timeout=15, cwd=out, check=True)
    events = list(map(json.loads, (out / "eve.json").read_bytes().splitlines()))
    # Preserve capture time and relationships, replacing only the random
    # part of the tuple hash. Compare the other fields without projections.
    labels = {}
    for event in events:
        event.update(dict(flow_labels(event, labels)))
    if events:
        assert len(events) == 1 and events[0]["alert"]["signature_id"] == 1, (out, events)
    report = json.loads((out / "rules.json").read_bytes())
    return ALERT if events else MISS, events, report


def check(reference, native):
    root = Path(tempfile.mkdtemp(dir="target", prefix="transforms.")).resolve()
    print(root, flush=True)
    reports = 0
    for i, (expected, proto, selector, key, transforms, body, tests) in enumerate(cases(), 1):
        out = root / str(i)
        out.mkdir()
        capture = out / "input.pcap"
        if proto == "http":
            request = (b"POST / HTTP/1.1\r\nHost: site.example\r\nContent-Length: %d\r\n\r\n" % len(body)) + body
            fixture(capture, (request,), targets=(0xCB007101,))
        elif proto == "dns":
            dns_fixture(capture, [body])
        else:
            source = Path(__file__).resolve().parents[3] / "verify/master/tests/tls-dual-match-sni-cert/input.pcap"
            capture.write_bytes(source.read_bytes())
        (out / "config.yaml").write_text("""%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      types: [alert]
unix-command:
  enabled: no
""")
        (out / "key.lst").write_bytes(base64.b64encode(key) + b"\n")
        rule = f"alert {proto} any any -> any any ({selector}; {transforms}; {tests} sid:1;)\n"
        (out / "test.rules").write_text(rule)
        left = run(reference, out, "reference")
        right = run(native, out, "rust")
        assert left[0] == right[0] == expected, (out, rule, left[0], right[0], expected)
        assert left[1] == right[1], (out, "alert fields", rule)
        assert left[2] == right[2], (out, "analysis", rule)
        reports += expected != INVALID
    print(f"Matched {i} ordered transform checks including {reports} complete rule reports")


if __name__ == "__main__":
    check(*sys.argv[1:])
