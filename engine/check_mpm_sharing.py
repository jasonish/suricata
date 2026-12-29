"""Compare per-buffer pattern sharing across transport groups."""
from collections import Counter
from itertools import product
from pathlib import Path
import sys
import tempfile

from check_directions import fixture
from check_ftp_upgrade import CONFIG as BASE
from transaction_replay import compare_replay


CONFIG = BASE.replace("        - ftp\n", "        - http\n        - quic\n")
OPTIONS = ["--init-errors-fatal", "--no-random", "--set", "stream.midstream=true",
           "--set", "packet-alert-max=255", "--set", "app-layer.protocols.tls.ja3-fingerprints=true"]

# Each row gives the rule option, a literal on this capture and the
# registered buffer name used in detect.mpm.<buffer>.shared.
HTTP = (
    ("http.uri", "upload", "http_uri"),
    ("http.method", "POST", "http_method"),
    ("http.host", "test.example", "http_host"),
    ("http.header", "Content", "http_header"),
    ("http.request_body", "HE", "http_client_body"),
    ("http.uri.raw", "upload", "http_raw_uri"),
    ("http.host.raw", "test.example", "http_raw_host"),
    ("http.protocol", "HTTP", "http_protocol"),
    ("http.connection", "keep-alive", "http_connection"),
    ("http.request_line", "POST", "http_request_line"),
    ("http.request_header", "Content", "http_request_header"),
    ("flow:to_server; http.header.raw", "Content", "http_raw_header"),
    ("http.header_names", "Host", "http_header_names"),
    ("http.stat_code", "200", "http_stat_code"),
    ("http.stat_msg", "OK", "http_stat_msg"),
    ("http.response_line", "OK", "http_response_line"),
    ("http.response_body", "ANS", "file_data"),
    ("http.response_header", "Content", "http_response_header"),
    ("http.start", "POST", "http_start"),
    ("http.content_len", "5", "http_content_len"),
    ("http.content_type", "plain", "http_content_type"),
    ("file.name", "upload", "file.name"),
)
H2 = (
    ("http.uri", "/", "http_uri"),
    ("http.method", "G", "http_method"),
    ("http.header", ":", "http_header"),
    ("http2.header_name", ":", "http2:header_name"),
)
MIXED = (
    ("ja3.string", ",", "ja3.string"),
    ("tls.sni", ".", "tls.sni"),
    ("quic.version", "|00|", "quic_version"),
)


def signatures(fields):
    return "".join(
        f'alert {header} any any -> any any ({field}; content:"{value}"; sid:{100 * i + j};)\n'
        for i, header in enumerate(("tcp", "udp"))
        for j, (field, value, _) in enumerate(fields, 1))


def profiles(fields, shared):
    yield {}, set()
    for _, _, name in fields:
        yield {name: "off" if shared else "on"}, {name}
    # One assignment of each polarity under the same global setting.
    yield {name: str(i % 2) for i, (_, _, name) in enumerate(fields)}, {
        name for i, (_, _, name) in enumerate(fields) if bool(i % 2) != shared}
    first = fields[0][2]
    for value in ("TRUE", "bad", ""):
        yield {first: value}, {first} if (value == "TRUE") != shared else set()
    # A rule keyword or alias can differ from the registered name.
    yield {"http.uri": "no" if shared else "yes", "ja3_string": "no" if shared else "yes",
           "quic.version": "no" if shared else "yes", "http2.header_name": "no" if shared else "yes"}, set()


def yaml_profiles(fields, shared):
    name = fields[3 if fields == H2 else 0][2]
    value = "no" if shared else "yes"
    # The YAML reader replaces underscores in a bare parent key but
    # keeps them in a dotted key. Use the real loader for both forms.
    yield f"{name}.shared: {value}", {}, {name}
    yield f"{name}:\n      shared: {value}", {}, set() if "_" in name else {name}
    yield f"{name}.shared: {value}", {name: "1" if shared else "0"}, set()
    if name == "ja3.string":
        yield f"ja3:\n      string:\n        shared: {value}", {}, {name}


def expected(fields, shared, changes):
    for j, (_, _, name) in enumerate(fields, 1):
        enabled = shared != (name in changes)
        if fields != MIXED or name != "quic_version":
            yield "TCP", j
            if enabled:
                yield "TCP", 100 + j
        if fields == MIXED and name != "tls.sni":
            yield "UDP", 100 + j
            if enabled:
                yield "UDP", j


def check(reference, rust):
    with tempfile.TemporaryDirectory(prefix="mpm-sharing.", dir="target") as tmp:
        root = Path(tmp).resolve()
        (root / "test.yaml").write_text("pcap: input.pcap\n")
        fixture(root / "input.pcap")
        total = Counter()
        number = 0
        for fields, case in ((HTTP, root), (H2, "http2-basic"), (MIXED, "ja4-rules")):
            (root / "test.rules").write_text(signatures(fields))
            for mode, inline in product(("single", "full"), (False, True)):
                shared = mode == "single"
                cases = [("", opts, changed) for opts, changed in profiles(fields, shared)]
                cases.extend(yaml_profiles(fields, shared))
                for yaml, options, changes in cases:
                    config, args = CONFIG, list(OPTIONS)
                    if yaml:
                        config += f"detect:\n  sgh-mpm-context: {mode}\n  mpm:\n    {yaml}\n"
                    else:
                        args.extend(["--set", f"detect.sgh-mpm-context={mode}"])
                    (root / "check.yaml").write_text(config)
                    for key, value in options.items():
                        args.extend(["--set", f"detect.mpm.{key}.shared={value}"])
                    if inline:
                        args.append("--simulate-ips")
                    number += 1
                    counts, events = compare_replay(reference, rust, root, str(number), args, case)
                    hits = {(e["proto"], e["alert"]["signature_id"]) for e in events if "alert" in e}
                    want = set(expected(fields, shared, changes))
                    assert hits == want, (number, case, yaml, args, hits ^ want)
                    total.update(counts)
        print(f"Matched {number} sharing profiles with {total['alert']} ordered alerts, "
              f"{total['flow']} flows and shutdown counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
