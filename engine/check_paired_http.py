"""Check HTTP transaction pairs, shared file lists, and request stream lifetime."""
from collections import Counter, defaultdict
from itertools import permutations, product
from pathlib import Path
import shutil
import struct
import sys
import tempfile

from check_analysis_buffers import generate
from check_analysis_files import report
from check_rule_groups import entries
from check_directions import fixture
from check_file_metadata import step_h2
from check_http_ranges import frame
from check_protocol import write_stream
from check_transaction_logging import CONFIG
from transaction_replay import compare_replay


METHOD = 'http.method; content:"POST";'
STATUS = 'http.stat_code; content:"200";'
BODY = 'http.request_body; content:"HELLO";'
HEADERS = ("tcp", "http", "http1", "http2")


def fields():
    request = (METHOD, 'http.uri; content:"upload";', 'http.content_type:to_server; content:"text";',
               BODY, 'file.data:to_server; content:"HELLO";', 'file.name:to_server; content:"upload";',
               'file.magic:to_server; content:"text";', 'filesize:to_server,5;')
    response = (STATUS, 'http.response_body; content:"ANSWER";', 'file.data:to_client; content:"ANSWER";',
                'file.name:to_client; content:"upload";', 'file.magic:to_client; content:"text";',
                'filesize:to_client,6;')
    for left, right in product(request, response):
        for header in ("http", "http2", "tcp"):
            pair = f"{left} {right}"
            valid = not (right.startswith("http.response_body") or
                         header == "http2" and "file.name" in pair or pair.count("filesize") == 2)
            yield header, pair, valid
            if header == "http" and right == STATUS:
                yield header, pair + " fast_pattern;", left != BODY and not left.startswith("file.data")
                for word in ("POST", "200"):
                    yield header, f'content:"{word}"; {pair}', True


def directions():
    # The same selector can be on the left or the right of another
    # list. The first filesize selects the side of the whole files list.
    for option, side in (
        ('http.response_body; content:"ANSWER";', None),
        ('http.response_body:to_client; content:"ANSWER";', None),
        (BODY, "stream"), ('file.data; content:"ANSWER";', None),
        ('file.data:to_client; content:"ANSWER";', "reply"),
        ('file.magic; content:"text";', None), ('file.name; content:"upload";', None),
        ("filesize:5;", None), ("filesize:to_server,5;", "request"),
        ("filesize:to_client,6;", "reply"), ("filesize:to_server,5; filesize:to_client,6;", "request"),
        ('http.header; content:"Content";', None), ('http.content_type; content:"text";', None),
        ("file.data:to_server; bsize:5;", "stream"), ("file.name:to_client; bsize:10;", "reply"),
        ("file.magic:to_server; bsize:>2;", "request"), ("http.request_body; bsize:5;", "stream"),
    ):
        yield "http", f"{METHOD} {option}", side == "reply"
        yield "http", f"{option} {STATUS}", side in ("request", "stream")
        yield "http", f"{METHOD} {STATUS} {option}", side is not None
        for modifier in ("fast_pattern", "prefilter"):
            yield "http", f"{option} {STATUS} {modifier};", side == "request"
        yield "http", f"{STATUS} {option} {METHOD}", side is not None
        yield "http", f"{STATUS} fast_pattern; {option}", side == "request"

    for word, header in product(("HTTP", "POST", "200", "HELLO", "ANSWER", "|0d 0a|",
                                 "Content-Length", "absent"), HEADERS[:3]):
        for flag in ("", " fast_pattern;"):
            yield header, f'content:"{word}";{flag} {METHOD} {STATUS}', True
        yield header, f'{METHOD} {STATUS} pkt_data; content:"{word}";', True

    for field, header in product(("file.data", "file.name", "file.magic", "filesize"), HEADERS):
        left = 'filesize:to_server,5;' if field == "filesize" else f'{field}:to_server; content:"E";'
        right = 'filesize:to_client,6;' if field == "filesize" else f'{field}:to_client; content:"E";'
        valid = field != "file.name" or header != "http2"
        for first, second in ((left, right), (right, left)):
            yield header, f"{first} {second}", valid and field != "filesize"
        for pair in (f"{METHOD} {right}", f"{left} {STATUS}", f"{BODY} {right}"):
            yield header, pair, valid
        yield header, f"{left} {STATUS} fast_pattern;", valid and field != "file.data"
        yield header, f"{METHOD} {right} fast_pattern;", valid


def streams():
    for method in ("POST", "GET"):
        for left in (f'http.method; content:"{method}";', 'http.uri; content:"/";',
                     f'content:"HTTP"; http.method; content:"{method}";'):
            for flag in ("", " fast_pattern;"):
                yield "http", f"{left} {STATUS}{flag}", True
    for side in ("to_server", "to_client"):
        for field in ('file.data:D; content:"E";', 'file.data:D; content:"|00 01 02 03|";',
                      "file.data:D; bsize:>0;", 'file.magic:D; content:"Targa";', "file.magic:D; bsize:>2;",
                      'file.magic:D; content:"text";', "filesize:D,>0;", "filesize:D,38400;",
                      "filesize:D,5;", "filesize:D,6;", "filesize:D,>65535;"):
            test = field.replace(":D", ":" + side)
            for flag in ("", " fast_pattern;"):
                if side == "to_server":
                    if not (flag and test.startswith("file.data")):
                        yield "http", f"{test} {STATUS}{flag}", True
                else:
                    for method in ("POST", "GET"):
                        yield "http", f'http.method; content:"{method}";{flag} {test}', True
    for field, raw in product(
            ('http.request_body; content:"E";', "http.request_body; bsize:>0;",
             'file.data:to_server; content:"E";', 'file.magic:to_server; content:"Targa";',
             "filesize:to_server,>0;", "file.magic:to_server; bsize:>0;"),
            (METHOD, METHOD + " fast_pattern;", 'content:"HTTP";', 'content:"|0d 0a|";',
             'content:"|00 01 02 03|";')):
        yield "http", f"{raw} {field} {STATUS}", True


def signature(header, options, sid):
    return f"alert {header} any any => any any ({options} sid:{sid};)\n"


PROFILES = (fields, directions, streams)


def three_exchanges(path, version, timing, order=(0, 1, 2)):
    """Keep three transactions on one connection with overlapping body literals."""
    requests = []
    responses = []
    wire = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    if version == 2:
        wire.extend([(0, 24, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4)),
                     (1, 24, frame(4) + frame(4, 1)), (0, 24, frame(4, 1)), (1, 16, b"")])
    for index, (name, body, status, reply) in enumerate((
            (b"/first", b"HELLO", b"200", b"APPLE"),
            (b"/other", b"WORLD", b"404", b"BERRY"),
            (b"/again", b"HELLO", b"404", b"CHERRY"))):
        if version == 1:
            head = b"POST " + name + b" HTTP/1.1\r\nHost: test.example\r\nContent-Length: 5\r\n\r\n"
            requests.append((head, body))
            length = str(len(reply)).encode()
            response = b"HTTP/1.1 " + status + b" OK\r\nContent-Length: " + length + b"\r\n\r\n"
            responses.append((response, reply))
        else:
            stream = 1 + index * 2
            headers = b"\x83\x86\x04" + bytes([len(name)]) + name + b"\x01\x0ctest.example"
            requests.append((frame(1, 4, stream, headers), frame(0, 1, stream, body)))
            response = b"\x88" if status == b"200" else b"\x8d"
            responses.append((frame(1, 4, stream, response), frame(0, 1, stream, reply)))

    if timing == "pipeline":
        chunks = [(direction, b"".join(h + b for h, b in messages))
                  for direction, messages in enumerate((requests, responses))]
    elif timing in ("queued", "reverse"):
        replies = responses[::-1] if timing == "reverse" else [responses[i] for i in order]
        chunks = [(0, h + b) for h, b in requests] + [(1, h + b) for h, b in replies]
    else:
        chunks = []
        for exchange in zip(requests, responses):
            for direction, (head, body) in enumerate(exchange):
                if timing == "split":
                    chunks.extend([(direction, head), (direction, body)])
                else:
                    chunks.append((direction, head + body))
    for direction, message in chunks:
        wire.extend([(direction, 24, message), (1 - direction, 16, b"")])
    wire.extend([(1, 17, b""), (0, 17, b""), (1, 16, b"")])
    with path.open("xb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        write_stream(out, 0, 80, wire)


def check_reply_order(root, binaries):
    # Detection and transaction logging can finish in different orders.
    # Keep files, transactions and the two signature groups independent.
    profiles = {
        "both": signature("http", f"{METHOD} {STATUS}", 1),
        "request": f"alert http any any -> any any ({METHOD} sid:2;)\n",
        "response": f"alert http any any -> any any ({STATUS} sid:3;)\n",
        "none": "",
        "tcp": "alert tcp any any -> any any (flow:established; sid:4;)\n",
    }
    flags = ["--no-random", "--init-errors-fatal", "--set", "stream.midstream=true"]
    total = 0
    for order in permutations(range(3)):
        label = "h2-order-" + "".join(map(str, order))
        path = root / f"{label}.pcap"
        three_exchanges(path, 2, "queued", order)
        shutil.copyfile(path, root / "test.pcap")
        for transactions, files in product((0, 1), repeat=2):
            config = CONFIG
            if not transactions:
                config = config.replace(", http2,", ",")
            if not files:
                config = config.replace(", files,", ",")
            (root / "check.yaml").write_text(config)
            for name, rules in profiles.items():
                (root / "test.rules").write_text(rules + "\n")
                for mode, extra in (("passive", []), ("inline", ["--simulate-ips"])):
                    key = f"{label}-{transactions}{files}-{name}-{mode}"
                    compare_replay(*binaries, root, key, [*flags, *extra])
                    total += 1
    print(f"Matched {total} HTTP/2 reply orders, logger and inspection combinations")


def series_cases(root, flags):
    headers = [METHOD] + [f'http.uri; content:"{name}";' for name in ("first", "other", "again")]
    data = [f'{field}; content:"{word}";' for field in ("http.request_body", "file.data:to_server")
            for word in ("HELLO", "WORLD")]
    raw = [f'content:"{word}"; {METHOD}'
           for word in ("HELLO", "WORLD", "APPLE", "BERRY", "CHERRY", "first", "again")]
    responses = [STATUS, 'http.stat_code; content:"404";'] + [
        f'file.data:to_client; content:"{word}";' for word in ("APPLE", "BERRY", "CHERRY")]
    groups = {"headers": headers, "data": data, "raw": raw, "mixed": headers + data + raw}
    # Selecting a stream pattern explicitly requires a match in the
    # current raw window before the full body inspection can run.
    words = ("HELLO", "WORLD", "APPLE", "BERRY", "first")
    groups["negative"] = [f'content:!"{word}"; {METHOD}' for word in (*words, "CHERRY", "again")]
    groups["body"] = [f'content:"{word}"; {field}' for word in words for field in data]
    groups["literal"] = [f'content:"{word}"; fast_pattern; {METHOD}' for word in words]
    groups["method"] = [f'content:"{word}"; {METHOD} fast_pattern;' for word in words]
    timings = ("normal", "split", "queued", "pipeline")
    prefix = "app-layer.protocols.http.libhtp.default-config"
    for version in (1, 2):
        for timing in timings if version == 1 else (*timings, "reverse"):
            label = f"paired-series-http{version}-{timing}"
            path = root / f"{label}.pcap"
            three_exchanges(path, version, timing)
            for group, requests in groups.items():
                options = product(requests, responses[:2] if group == "body" else responses)
                rules = "".join(signature("http", f"{a} {b}", sid)
                                for sid, (a, b) in enumerate(options, 1))
                (root / "test.rules").write_text(rules)
                for mode, extra in (("passive", []), ("inline", ["--simulate-ips"])):
                    yield f"{label}-{group}-{mode}", path, [*flags, *extra]
                    if version != 1 or group != "mixed":
                        continue
                    for size in (1, 5, 6, 32, 53, 70, 95, 140):
                        opts = ["--set", f"{prefix}.request-body-minimal-inspect-size={size}",
                                "--set", f"{prefix}.response-body-minimal-inspect-size={size}"]
                        yield f"{label}-depth-{size}-{mode}", path, [*flags, *extra, *opts]


def cases(root):
    flags = ["--no-random", "--init-errors-fatal", "--set", "stream.midstream=true",
             "--set", "packet-alert-max=128"]
    captures = {}
    for name in ("http1", "upload", "download"):
        path = root / f"paired-{name}.pcap"
        if name == "http1":
            fixture(path)
        else:
            step_h2(path, name == "upload", 512, True, 38400)
        captures[name] = path
    for profile in PROFILES:
        groups = defaultdict(list)
        for sid, (header, opts, valid) in enumerate(profile(), 1):
            if valid:
                groups[header].append(signature(header, opts, sid))
        for header, rules in groups.items():
            (root / "test.rules").write_text("".join(rules))
            for kind, path in captures.items():
                if header == "http2" and kind == "http1":
                    continue
                label = f"paired-{profile.__name__}-{header}-{kind}"
                yield label + "-passive", path, flags
                yield label + "-inline", path, [*flags, "--simulate-ips"]

    # Without another consumer the response can still use a request
    # body. A failed request search also consumes that delivery.
    for name, first in (("alone", ""), ("miss", 'http.request_body; content:"miss";'),
                        ("hit", 'http.request_body; content:"HE";'),
                        ("skipped", 'http.method; content:"GET"; http.request_body; bsize:5;')):
        text = signature("http", f"http.request_body; bsize:5; {STATUS}", 1)
        if first:
            text += f"alert http any any -> any any ({first} sid:2;)\n"
        (root / "test.rules").write_text(text)
        for mode, extra in (("passive", []), ("inline", ["--simulate-ips"])):
            yield f"paired-body-{name}-{mode}", captures["http1"], [*flags, *extra]

    # The first inspection of an upload can occur on either side of
    # opening the response file. Exercise both orders.
    for sequence in ("normal", "split", "early", "delay"):
        path = root / f"paired-{sequence}.pcap"
        fixture(path, sequence)
        for selector, prefix in (("method", METHOD), ("raw", 'content:"POST";')):
            text = signature("http", f"{prefix} filesize:to_server,5; {STATUS}", 1)
            (root / "test.rules").write_text(text)
            for mode, extra in (("passive", []), ("inline", ["--simulate-ips"])):
                yield f"paired-filesize-{sequence}-{selector}-{mode}", path, [*flags, *extra]

    # The stream condition can precede DATA, the initial magic
    # inspection, or the file inspection threshold.
    for chunk, separate, size in ((256, False, 256), (256, True, 1024), (512, True, 38400)):
        path = root / f"paired-chunk-{chunk}-{size}.pcap"
        step_h2(path, True, chunk, separate, size)
        for field, option in (("type", "file.magic:to_server; bsize:>0;"),
                              ("literal", 'file.magic:to_server; content:"Targa";'),
                              ("body", 'http.request_body; content:"E";'),
                              ("data", 'file.data:to_server; content:"E";')):
            text = signature("http", f'content:"HTTP"; {option} {STATUS}', 1)
            (root / "test.rules").write_text(text)
            for mode, extra in (("passive", []), ("inline", ["--simulate-ips"])):
                yield f"paired-window-{field}-{size}-{mode}", path, [*flags, *extra]

    yield from series_cases(root, flags)


def declarations(root, binaries):
    accepted = total = 0
    for profile in PROFILES:
        specs = list(profile())
        path = root / f"{profile.__name__}.rules"
        path.write_text("".join(signature(proto, text, sid)
                                for sid, (proto, text, _) in enumerate(specs, 1)))
        valid = [sid for sid, (_, _, use) in enumerate(specs, 1) if use]
        reports = [generate(binary, path, root / f"{profile.__name__}-{side}")
                   for binary, side in zip(binaries, ("c", "rust"))]
        left, right = reports
        assert left.keys() == right.keys() == {
            "patterns.json", "rules.json", "rule_group.json", "rules_analysis.txt", "rules_fast_pattern.txt",
        }
        for name in left:
            read = entries if name == "rule_group.json" else report
            a, b = read(left[name]), read(right[name])
            assert a == b, (profile.__name__, name, left[name], right[name])
            if name == "rules.json":
                assert sorted(row["id"] for row in a) == valid, profile.__name__
        accepted += len(valid)
        total += len(specs)
    print(f"Matched {accepted} accepted of {total} paired HTTP declarations and all five reports")


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="paired-http.")).resolve()
    print(root, flush=True)
    binaries = Path(reference).resolve(), Path(native).resolve()
    declarations(root, binaries)
    (root / "check.yaml").write_text(CONFIG)
    (root / "test.yaml").write_text("pcap: test.pcap\n")
    totals = Counter()
    for i, (label, capture, args) in enumerate(cases(root), 1):
        shutil.copyfile(capture, root / "test.pcap")
        counts, _ = compare_replay(*binaries, root, label, args)
        totals.update(counts)
    print(f"Matched {i} paired HTTP replays, {totals['alert']} alerts and {totals['fileinfo']} files")
    check_reply_order(root, binaries)


if __name__ == "__main__":
    check(*sys.argv[1:])
