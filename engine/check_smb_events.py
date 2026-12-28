"""Check SMB transaction event grouping, inspection direction and logging."""
from itertools import product
from pathlib import Path
import struct
import sys
import tempfile

from audit_records import compare
from check_application_records import counters
from check_protocol import write_stream
from check_shipped_rules import BASE, TESTS
from replay_corpus import replay


def offer(mid):
    # A single NT LM 0.12 dialect in a NetBIOS session message.
    dialect = b"\x02NT LM 0.12\x00"
    header = b"\xffSMB\x72" + bytes(4) + b"\x18\x01\x40" + bytes(18) + struct.pack("<H", mid)
    message = header + struct.pack("<BH", 0, len(dialect)) + dialect
    return len(message).to_bytes(4, "big") + message


def repeated(path):
    client, server = (0, 16, b""), (1, 16, b"")
    handshake = [(0, 2, b""), (1, 18, b""), client]
    finish = [(0, 17, b""), (1, 17, b""), client]
    request = (0, 24, offer(0))
    with path.open("wb") as output:
        output.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        index = 0
        for mid in (0, 1):
            second = (0, 24, offer(mid))
            for start in ([request], [(0, 24, offer(0) + offer(mid))], [request, second],
                          [request, server, second], [request, server, client, second]):
                for end in ([], [server], [server, client], [server, client] + finish):
                    write_stream(output, index, 445, handshake + start + end, start=index * 16)
                    index += 1


def signatures(tests):
    if not tests:
        return 'alert tcp any any -> any 77 (content:"test"; sid:1;)' + "\n"
    rows = []
    for sid, (events, direction) in enumerate(tests, 1):
        flow = f"flow:to_{direction}; " if direction else ""
        options = "".join(f"app-layer-event:smb.{name}; " for name in events)
        rows.append(f"alert smb any any -> any any ({flow}{options}sid:{sid};)\n")
    return "".join(rows)


def profiles(work):
    capture = work / "repeat.pcap"
    repeated(capture)
    duplicate = "duplicate_negotiate"
    for tests in ([([duplicate], side) for side in ("", "server", "client")],
                  [([duplicate], "server")], [([duplicate], "client")],
                  [([duplicate, duplicate], "")], []):
        yield capture, tests, 1024, 1024

    read = "negotiate_max_read_size_too_large"
    write = "negotiate_max_write_size_too_large"
    full = [([read], ""), ([write], ""), ([read, write], ""), ([write, read], ""), ([read, read], ""),
            ([read, write], "server"), ([read, write], "client")]
    full += [([name], side) for name in ("read_request_too_large", "read_response_too_large",
                                         "write_request_too_large") for side in ("", "server", "client")]
    groups = [full, [], None]
    for side in ("server", "client"):
        groups.append([(events, side) for events, direction in full if not direction])
    captures = ["smb2-01/smb2-peter.pcap", "smb-length-5770/input.pcap", "smb-length-5786/input.pcap"]
    limits = [(1024, 0), (0, 200), (32768, 65536), (1024, 1024), (200, 200), (1, 1),
              (4096, 4096), (65536, 0)]
    for name, group, (rd, wr) in product(captures, groups, limits):
        yield TESTS / name, group, rd, wr


def check(reference, rust):
    work = Path(tempfile.mkdtemp(prefix="smb-events.", dir="target")).resolve()
    print(work, flush=True)
    # Keep background flows (including ICMPv6) until shutdown so the
    # synthetic packet positions and retirement timestamps are comparable.
    yaml = BASE.read_text().replace("threaded: yes", "threaded: no") + """
flow-timeouts:
  tcp: {new: 86400, established: 86400, closed: 86400}
  udp: {new: 86400, established: 86400}
  icmp: {new: 86400, established: 86400}
  default: {new: 86400, established: 86400}
"""
    assert "    smb:\n" in yaml
    total = pairs = 0
    for index, (capture, tests, read, write) in enumerate(profiles(work)):
        config = work / f"{index}.yaml"
        config.write_text(yaml.replace("    smb:\n",
                                       f"    smb:\n      max-read-size: {read}\n      max-write-size: {write}\n"))
        rules = None
        if tests is not None:
            rules = work / f"{index}.rules"
            rules.write_text(signatures(tests))
        for inline in (False, True):
            logs = []
            for side, binary in enumerate((reference, rust)):
                out = work / f"{index}-{int(inline)}-{side}"
                rc = replay(binary, config, capture, out, simulate_ips=inline, rules=rules)
                assert not rc, (capture, out, rc)
                logs.append(out / "eve.json")
            diff, count, _ = compare(*logs)
            assert not diff and count, (capture, out, diff)
            left, right = map(counters, logs)
            assert left == right, (capture, out, {k: (left.get(k), right.get(k)) for k in left.keys() | right.keys()
                                                 if left.get(k) != right.get(k)})
            total += count
            pairs += 1
    print(f"Matched {total} records and counters in {pairs} SMB event comparisons")


if __name__ == "__main__":
    check(*[Path(arg).resolve() for arg in sys.argv[1:]])
