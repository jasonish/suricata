"""Compare complete inspection lists, directions and pattern selection."""
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
import tempfile


NAMES = "queries.rrname answers.rrname authorities.rrname additionals.rrname response.rrname".split()
FIELDS = {
    "tls": ("tls.sni tls.certs tls.cert_subject tls.cert_issuer tls.cert_serial tls.cert_fingerprint "
            "tls.subjectaltname tls.random tls.random_bytes tls.random_time tls.alpn ja3.hash ja3s.hash "
            "ja3.string ja3s.string ja4.hash").split(),
    "dns": ["dns.query", *(f"dns.{name}" for name in NAMES), "dns.query.name", "dns.answer.name"],
    "mdns": [f"mdns.{name}" for name in NAMES],
    "llmnr": [f"llmnr.{name}" for name in NAMES],
    "doh2": ["dns.query", "dns.queries.rrname", "dns.answers.rrname", "dns.response.rrname"],
}


def directions():
    for proto, fields in FIELDS.items():
        for selector, side, test in product(fields, ("", "flow:to_server; ", "flow:to_client; "), (
                'content:"example";', 'to_lowercase; bsize:10;', 'to_lowercase; content:"example";',
                'pcre:"/example/";')):
            yield proto, f"{side}{selector}; {test}"


HTTP_FIELDS = (
    "uri uri.raw request_body header header.raw header_names host host.raw cookie user_agent "
    "method protocol stat_code stat_msg request_line response_line location accept connection "
    "start content_len content_type referer accept_enc accept_lang server request_header response_header"
).split()


def http_fields():
    for proto, field, flow, test in product(
            ("http", "http1", "http2", "tcp"), HTTP_FIELDS,
            ("", "flow:to_server;", "flow:to_client;"),
            ('content:"test";', 'pcre:"/test/";', "bsize:4;", "absent;")):
        yield proto, f"{flow}http.{field}; {test}"


def selection():
    # Load together so equal-strength patterns also exercise the order
    # in which transformed lists are registered across signatures.
    for proto, first, second in (
            ("tls", "tls.sni", "tls.cert_subject"), ("tls", "tls.sni", "tls.random"),
            ("tls", "tls.cert_subject", "tls.sni"), ("dns", "dns.query", "dns.queries.rrname"),
            ("dns", "dns.query", "dns.answers.rrname")):
        lower = "to_lowercase; "
        for a, b in (("", ""), (lower, ""), ("", lower), (lower, lower)):
            for x, y in (("test", "test"), ("example", "test"), ("test", "example")):
                yield proto, f'{first}; {a}content:"{x}"; {second}; {b}content:"{y}";'
    for proto, field in (("tls", "tls.sni"), ("tls", "tls.cert_subject"),
                         ("dns", "dns.query"), ("dns", "dns.queries.rrname")):
        for op in ("to_lowercase", "subslice:0,3", "from_base64", 'pcrexform:"(test)"', "tld"):
            yield proto, f'{field}; content:"test"; {op}; content:"example";'
        yield proto, f'{field}; content:"test"; distance:0; within:6;'


def reports(binary, root, rules, label):
    out = root / label
    out.mkdir()
    args = [binary, "-c", root / "config.yaml", "-S", rules, "-l", out,
            "--engine-analysis", "--set", "engine-analysis.rules=yes"]
    with (out / "log").open("wb") as log:
        subprocess.run(args, stdout=log, stderr=log, timeout=30, check=True)
    records = list(map(json.loads, (out / "rules.json").read_bytes().splitlines()))
    result = {record["id"]: record for record in records}
    assert len(result) == len(records), (out, "duplicate rule IDs")
    return result


def fingerprint_counts(reference, native):
    from check_tls_features import built
    features = built(reference)
    assert features == built(native), (reference, native)
    # The matrix includes directional and transformed uses of each selector.
    # Track accepted declarations and distinct pattern lists separately.
    ja3, ja4 = "ja3" in features, "ja4" in features
    return 28 * ja3 + 8 * ja4, 6 * ja3 + 2 * ja4


def check(reference, native):
    fingerprints, _ = fingerprint_counts(reference, native)
    root = Path(tempfile.mkdtemp(prefix="inspection-reports.", dir="target")).resolve()
    print(root, flush=True)
    (root / "config.yaml").write_text("%YAML 1.1\n---\nunix-command:\n  enabled: no\n")
    checked = accepted = 0
    for group, expected in ((directions, 358 + fingerprints), (selection, 84), (http_fields, 1012)):
        rules = root / f"{group.__name__}.rules"
        rows = [f"alert {proto} any any -> any any ({opts} sid:{i};)\n"
                for i, (proto, opts) in enumerate(group(), 1)]
        rules.write_text("".join(rows))
        left = reports(reference, root, rules, f"{group.__name__}-reference")
        right = reports(native, root, rules, f"{group.__name__}-rust")
        assert len(left) == expected, (rules, len(left), expected)
        assert left.keys() == right.keys(), (rules, sorted(left.keys() ^ right.keys()))
        for sid, row in left.items():
            assert row == right[sid], (rules, sid, rows[sid - 1], row, right[sid])
        checked += len(rows)
        accepted += len(left)
    print(f"Matched {checked} inspection declarations and {accepted} complete rule reports")


if __name__ == "__main__":
    check(*sys.argv[1:])
