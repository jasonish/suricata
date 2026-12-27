"""Compare legacy Base64 option parsing and decoded payload inspection."""
from pathlib import Path
import struct
import sys

from check_packet_rules import check, signature


def declarations():
    for option in ["", ":", ":relative", ": bytes 4", ":offset 3, bytes 4",
                   ":bytes 4 offset 3", ":bytes 4, bytes 2", ":bytes 4,", ":bytes +4",
                   ":bytes 65536", ":offset 4294967296", ":offset 0", ":relative, offset 1",
                   ":bytes 4, relative, offset 3", ":bytes 0", ":offset 2, relative",
                   ":bytes 1, offset 2, relatve", ":byts 1", ":bytes 1, offst 2", ":blah"]:
        yield signature("tcp", f'base64_decode{option}; base64_data; content:"ab";')
    for options in [
            'base64_decode;', 'base64_decode; content:"content";',
            'base64_decode: offset 8;', 'content:"aaaaaaaa"; base64_decode: relative;',
            'base64_decode; base64_data;',
            'base64_decode; msg:"data"; base64_data; content:"ab";',
            'base64_decode; content:"ab"; base64_data; content:"cd";',
            'base64_decode; base64_decode; base64_data; content:"ab";',
            'base64_data; content:"ab";']:
        yield signature("tcp", options)
    yield signature("http", 'http.uri; base64_decode; content:"ab";')
    yield signature("smtp", 'base64_decode; base64_data; content:"content";')
    yield signature("tcp", 'flow:established,from_server; file_data; content:"sometext"; fast_pattern; '
                    'base64_decode:relative; base64_data; content:"foobar"; nocase; tag:session,120,seconds;')


def fixture(path):
    inputs = [b"SGVsbG8gV29ybGQ=", b"aaaaaaaaSGVsbG8gV29ybGQ=", b"SGVsbG8g", b"SGVs",
              b"!SGVsbG8=", b"aaaaaaaa", b"aaaaaaaa!aaaaaaaaSGVsbG8=", b"content", b"", b"!!"]
    with path.open("wb") as f:
        f.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, data in enumerate(inputs):
            length = 28 + len(data)
            ip = struct.pack(">BBHHHBBHII", 0x45, 0, length, i, 0, 64, 17, 0,
                             0xc0000201, 0xc6336401)
            udp = struct.pack(">HHHH", 12345, 9000, length - 20, 0)
            f.write(struct.pack(">IIII", 1700000000 + i, 0, length, length))
            f.write(ip + udp + data)


def rules():
    for sid, option in enumerate([
            'base64_decode;', 'base64_decode; content:"content";',
            'base64_decode; base64_data;', 'base64_decode; base64_data; content:"Hello";',
            'base64_decode: relative; base64_data; content:"Hello";',
            'base64_decode:offset 8; base64_data; content:"Hello World";',
            'base64_decode:bytes 16, offset 32; base64_data; content:"Hello";',
            'content:"aaaaaaaa"; base64_decode:relative; base64_data; content:"Hello";',
            'base64_decode:bytes 4; base64_data; content:"Hel";',
            'base64_decode:bytes 4; base64_data; content:"Hello";',
            'base64_decode; msg:"data"; base64_data; content:"Hello";',
            'base64_decode; base64_data; content:"Hello"; startswith; content:"World"; within:6;',
            'base64_decode; base64_data; content:!"World";',
            'base64_decode; base64_decode; base64_data; content:"Hello";',
    ], 1):
        yield signature("udp", option, sid)


if __name__ == "__main__":
    batch = "".join(rules())
    check(Path(sys.argv[1]), Path(sys.argv[2]), "base64_decode", declarations, fixture,
          [(mode, batch) for mode in ("single", "autofp")])
