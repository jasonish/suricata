"""Compare multipart file rules and active stores with selective publication."""
from collections import Counter
import hashlib
from pathlib import Path
import struct
import sys
import tempfile

from check_file_metadata import LOGGER, configuration, inputs, replay, rules_for
from check_protocol import write_stream


def multipart(path, split, repeated):
    first = b"sample document\r\n"
    files = (("first.txt", first), ("second.txt", first if repeated else b"example text\n"))
    boundary = b"--example\r\n"
    parts = []
    for name, data in files:
        headers = (f'Content-Disposition: form-data; name="upload"; filename="{name}"\r\n'
                   'Content-Type: text/plain\r\n\r\n').encode()
        parts.append(boundary + headers + data + b"\r\n")
    last = b"--example--\r\n"
    length = sum(map(len, parts)) + len(last)
    request = (b"POST /form HTTP/1.1\r\nHost: sample.local\r\n"
               b"Content-Type: multipart/form-data; boundary=example\r\n" +
               f"Content-Length: {length}\r\n\r\n".encode())
    body = b"".join(parts) + last
    offsets = [len(body)]
    if split == "parts":
        offsets.insert(0, len(parts[0]) + len(boundary))
    elif split == "piece":
        offsets = [len(parts[0]) - 10, len(parts[0]) + len(parts[1]) - 9, len(body)]
    stream = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    start = 0
    for end in offsets:
        stream.extend([(0, 24, (request if not start else b"") + body[start:end]), (1, 16, b"")])
        start = end
    stream.extend([(1, 24, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
                   (0, 16, b""), (1, 17, b""), (0, 17, b""), (1, 16, b"")])
    with path.open("xb") as out:
        out.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        write_stream(out, 0, 80, stream)
    return files


def part_rules(root, files):
    predicates = []
    for name, data in files:
        for algorithm in ("md5", "sha1", "sha256"):
            digest = hashlib.new(algorithm, data).hexdigest()
            (root / f"{name}.{algorithm}").write_text(digest + "\n")
            predicates.append(f"file{algorithm}:{name}.{algorithm};")
    predicates.extend(('file.name; content:"first.txt"; filesha256:first.txt.sha256;',
                       'file.name; content:"second.txt"; filesha256:first.txt.sha256;',
                       f'filesize:{len(files[1][1])}; filemd5:second.txt.md5;', 'filemd5:!first.txt.md5;',
                       'file.data; content:"sample"; filesha1:second.txt.sha1;',
                       'file.data; content:"sample"; filesha1:first.txt.sha1;', 'filesize:>1;'))
    return "".join(f"alert http any any -> any any ({predicate} sid:{sid};)\n"
                   for sid, predicate in enumerate(predicates, 1))


def store_config(root, case):
    return configuration(root, case).replace("force-filestore: yes", "force-filestore: no")


def uploads(root):
    for repeated in (False, True):
        for split in ("whole", "parts", "piece"):
            name = f"form-{split}-{int(repeated)}"
            capture = root / f"{name}.pcap"
            files = multipart(capture, split, repeated)
            checks = part_rules(root, files)
            for case in ("rule", "eve"):
                config = configuration(root, case)
                for inline in (False, True):
                    for rules in (checks, next(rules_for(name)),
                                  'alert http any any -> any any (file.name; content:"txt"; sid:101;)' + "\n",
                                  'alert http any any -> any any (file.data; content:"sample"; sid:102;)' + "\n"):
                        yield name, capture, config, case, inline, rules, ()
            if repeated:
                continue
            # Include limits inside the data, before a part boundary and
            # after the second part has opened.
            key = "app-layer.protocols.http.libhtp.default-config.request-body-limit"
            for limit in (110, 120, 130, 235, 246):
                for case in ("memory", "eve"):
                    yield name, capture, configuration(root, case), case, False, "", (f"{key}={limit}",)
            for predicate in ('file.name; content:"first";', 'file.name; content:"second";',
                              'filesize:13;', 'filesha1:second.txt.sha1;', 'file.data; content:"sample";',
                              'filesha256:first.txt.sha256;', 'file.magic; content:"text"; nocase;'):
                for inline in (False, True):
                    rules = f"alert http any any -> any any ({predicate} filestore; sid:1;)\n"
                    yield name, capture, store_config(root, "plain"), "select", inline, rules, ()


def outputs(root):
    for name, path in inputs(root):
        # A configured store enables SHA256 on complete files even when
        # the rules select no objects for publication.
        for case in ("plain", "store"):
            yield name, path, store_config(root, case), "disabled", False, "", ()
        if name != "upload":
            continue
        for key in ("enabled", "force-filestore", "write-fileinfo", "force-magic"):
            for value in ("yes", "true", "on", "1", "On", "True", "ON", "Yes", "y", "YES",
                          "enabled", "off", "no", "0"):
                head, store = configuration(root, "store").rsplit("  - file-store:", 1)
                old = "true" if key == "force-magic" else "yes"
                config = head + "  - file-store:" + store.replace(f"{key}: {old}", f"{key}: {value}")
                case = "store"
                if value.lower() not in ("yes", "true", "on", "1"):
                    if key in ("enabled", "force-filestore"):
                        case = "disabled"
                    elif key == "write-fileinfo":
                        case = "no-sidecars"
                yield f"{key}-{value}", path, config, case, False, "", ()


def check(reference, native):
    totals = Counter()
    with tempfile.TemporaryDirectory(dir="target", prefix="file-selection-") as temp:
        root = Path(temp).resolve()
        (root / "file.lua").write_text(LOGGER)
        for group in (uploads, outputs):
            for index, (name, capture, config, case, inline, rules, overrides) in enumerate(group(root)):
                (root / "test.yaml").write_text(config)
                (root / "test.rules").write_text(rules)
                try:
                    a, b = (replay(binary, root, capture, root / f"{name}-{index}-{i}", case, inline, overrides)
                            for i, binary in enumerate((reference, native)))
                    for channel, left, right in zip(("eve", "lua", "sidecars", "objects"), a, b):
                        assert left == right, (channel, len(left), len(right))
                        totals[channel] += len(left)
                except AssertionError as error:
                    raise AssertionError((name, case, index, inline, overrides, error.args)) from error
                totals["alerts"] += sum(e["event_type"] == "alert" for e in a[0])
                totals["pairs"] += 1
    assert totals["alerts"] and totals["sidecars"] and totals["objects"], totals
    print(f"Matched {totals['pairs']} file selection pairs, {totals['alerts']} alerts, "
          f"{totals['lua']} Lua callbacks, {totals['sidecars']} sidecars and {totals['objects']} objects")


if __name__ == "__main__":
    check(*sys.argv[1:])
