"""Compare the actual TCP stream and packet rule deliveries for both sensor modes."""
from pathlib import Path
import struct
import sys
import tempfile

from check_protocol import write_stream
from check_reassembly import project, replay, setup, traffic


def sequential(path):
    with path.open("wb") as f:
        f.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        write_stream(f, 0, 9001, [
            (0, 2, b""), (1, 18, b""), (0, 16, b""),
            (0, 24, b"AAAA"), (0, 24, b"BBBB"), (0, 24, b"CCCC"), (1, 16, b""),
            (0, 17, b""), (1, 17, b""), (0, 16, b""),
        ])


def check(reference, rust):
    with tempfile.TemporaryDirectory(prefix="stream-settings-", dir="target") as tmp:
        root = Path(tmp).resolve()
        setup(root)
        (root / "test.rules").write_text("""alert tcp any any -> any any (flow:only_stream; content:"AABB"; sid:10;)
alert tcp any any -> any any (flow:only_stream; content:"AAAA"; sid:11;)
alert tcp any any -> any any (flow:no_stream; content:"AAAA"; sid:12;)
alert tcp any any -> any any (content:"AABB"; sid:13;)
alert tcp any any -> any any (content:"AAAA"; sid:14;)
""")
        count = 0
        for capture in (sequential, traffic):
            capture(root / "test.pcap")
            for inline in (False, True):
                options = [(v, 32) for v in ("no", "off", "0", "false", "invalid", "yEs", "ON", "1", "true")]
                options += [("yes", n) for n in (1, 2, 4, 6, 8, 9, 12, 64, 2560, 4096)]
                for raw, chunk in options:
                    settings = ["randomize-chunk-size=no", "raw=" + raw, f"toserver-chunk-size={chunk}"]
                    a, b = [project(replay(binary, root, f"{count}-{side}", settings, inline))
                            for side, binary in enumerate((reference, rust))]
                    assert a == b, (capture.__name__, inline, raw, chunk, a, b)
                    count += 1
        print(f"Matched {count} stream, packet-only and ordinary TCP rule replays")


if __name__ == "__main__":
    check(*sys.argv[1:])
