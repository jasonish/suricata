"""Compare inspection list registration, including disabled and shared parsers."""
from pathlib import Path
import sys
import tempfile

from check_analysis_buffers import BUFFERS, HTTP_FIELDS, PROTOCOL_FIELDS
from check_analysis_files import compare
from check_tls_features import built


def selectors():
    yield from BUFFERS
    for proto, fields in PROTOCOL_FIELDS.items():
        for field in fields:
            yield proto, field
    for field in HTTP_FIELDS:
        yield "http", f"http.{field}"
    for proto in ("http", "http1", "http2", "ftp-data", "smb", "smtp", "nfs", "tcp"):
        for field in ("file.name", "file.data"):
            yield proto, field
    for proto in ("http", "http1", "http2", "tcp", "ftp-data", "smb", "nfs", "smtp"):
        yield proto, "file.magic"
    for proto in ("http", "http1", "http2"):
        for field in ("http.request_body", "http.response_body", "http.start"):
            yield proto, field
    for proto in ("dcerpc", "smb"):
        yield proto, "dce_stub_data"
    for proto in ("quic", "tls"):
        yield proto, "ja4.hash"


def configurations(fields):
    # A DNP3 detector alone does not enable the inspection engine. This
    # minimal config deliberately omits its detection-ports node.
    base = {"dnp3": "yes", "pgsql": "yes", "modbus": "yes"}
    yield base
    aliases = {"http1": "http", "ftp-data": "ftp"}
    protocols = sorted({aliases.get(p, p) for p, _ in fields if p != "tcp"})
    groups = protocols + ["http http2", "dns doh2", "smb dcerpc", "quic tls",
                          "http http2 smtp smb nfs ftp", " ".join(protocols)]
    for mode in ("detection-only", "no"):
        for group in groups:
            yield {**base, **dict.fromkeys(group.split(), mode)}


def check(reference, native):
    fields = list(selectors())
    matches = ('content:"abc";', 'to_lowercase; content:"abc";', 'content:"abc"; fast_pattern;',
               'to_lowercase; bsize:>1;')
    cases = [(p, f, m) for m in matches for p, f in fields]
    accepted = 0
    with tempfile.TemporaryDirectory(prefix="buffer-registration.") as work:
        root = Path(work)
        rules = root / "selectors.rules"
        rules.write_text("".join(
            f"alert {p} any any -> any any ({f}; {m} sid:{sid};)\n"
            for sid, (p, f, m) in enumerate(cases, 1)))
        for count, config in enumerate(configurations(fields), 1):
            protocols = "".join(f"    {k}: {{enabled: {v}}}\n" for k, v in config.items())
            with tempfile.TemporaryDirectory(dir=root) as dest:
                path = Path(dest)
                (path / "config.yaml").write_text(
                    "%YAML 1.1\n---\nunix-command: {enabled: no}\napp-layer:\n  protocols:\n" + protocols)
                try:
                    reports = compare(reference, native, path, rules, "yes", "yes")
                except AssertionError as error:
                    raise AssertionError((config, *error.args)) from error
                accepted += reports["rules.json"]
    features = built(reference)
    assert features == built(native)
    if "ja3" in features and "ja4" in features:
        assert (count, accepted) == (67, 48052), (count, accepted)
    print(f"Matched {accepted} of {count * len(cases)} declarations across {count} parser configurations")


if __name__ == "__main__":
    check(*sys.argv[1:])
