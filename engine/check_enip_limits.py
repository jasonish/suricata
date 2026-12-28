"""Check ENIP parser progress, limit events and cleanup on TCP streams."""
from itertools import product
from pathlib import Path
import struct
import sys
import tempfile

from audit_records import compare
from check_application_records import counters
from check_protocol import write_stream
from check_shipped_rules import BASE
from replay_corpus import replay


def exchanges():
    # RegisterSession requests use a zero session handle. Include
    # server-first captures where no request is available to pair.
    def session(side, count=1):
        pdu = struct.pack("<HHIIQIHH", 0x65, 4, side, 0, 0, 0, 1, 0)
        return side, 24, pdu * count

    req, reply = session(0), session(1)
    client, server = (0, 16, b""), (1, 16, b"")
    close = [(0, 17, b""), (1, 17, b""), client]
    # Deliver the same batch together, split or individually ACKed.
    for start in ([session(0, 3)], [session(0, 2), req], [session(0, 2), server, client, req],
                  [req, server, req, server, req], [session(1, 3)]):
        for end in ([], [server], [server, client], [server, client] + close,
                    [server, reply, client], [server, reply, client] + close,
                    [server, req, server, client], [server, client, req, server, reply, client]):
            yield start + end
    # Pending requests and unmatched replies at receive EOF or shutdown.
    for start in ([req], [reply], [req, server], [reply, client], [req, server, reply],
                  [reply, client, req], [reply, client, req, server], [req, server, reply, client],
                  [reply, client, req, server, reply, client], [req, server, req, server, reply, client],
                  [req, server, session(1, 2), client], [session(0, 2), server, session(1, 2), client]):
        for end in ([], [server, client], close, [server, client] + close):
            yield start + end
    # Both peers can send data on the same segment that acknowledges
    # the previous batch. Vary the intervening empty ACKs independently.
    for side, other, ack, peer in [(1, req, server, client), (0, reply, client, server)]:
        for count in (1, 2, 3):
            first = session(side, count)
            for middle in ([], [ack], [peer], [ack, peer]):
                for end in ([], [ack], [ack, peer], [ack, session(side), peer],
                            [ack, peer, other, ack, peer]):
                    yield [first] + middle + [other] + end


def fixture(path):
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        handshake = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
        for index, packets in enumerate(exchanges()):
            write_stream(stream, index, 44818, handshake + packets, start=index * 20)
    return index + 1


def run(programs, work):
    capture = work / "input.pcap"
    flows = fixture(capture)
    config = work / "input.yaml"
    rules = work / "input.rules"
    yaml = BASE.read_text().replace("threaded: yes", "threaded: no")
    yaml = yaml.replace("    enip:\n      enabled: no", "    enip:\n      enabled: yes\n      max-tx: LIMIT")
    assert "max-tx: LIMIT" in yaml
    total = pairs = 0
    for limit, logging in product((1, 2, 3), (False, True)):
        text = yaml.replace("max-tx: LIMIT", f"max-tx: {limit}")
        if logging:
            text = text.replace("        - snmp\n", "        - snmp\n        - enip\n")
            assert "        - enip\n" in text
        config.write_text(text)
        for mode, inline in product(("both", "to_server", "to_client", "other", "off"), (False, True)):
            name = f"{limit}-{int(logging)}-{mode}-{int(inline)}"
            if mode == "other":
                rules.write_text('alert tcp any any -> any 99 (content:"test"; sid:1;)\n')
            elif mode != "off":
                direction = "" if mode == "both" else f"flow:{mode}; "
                rules.write_text(f"alert enip any any -> any any ({direction}"
                                 "app-layer-event:enip.too_many_transactions; sid:1;)\n")
            logs = []
            for index, program in enumerate(programs):
                out = work / f"{name}-{index}"
                result = replay(program, config, capture, out, simulate_ips=inline,
                                rules=None if mode == "off" else rules)
                assert not result, (out, result)
                logs.append(out / "eve.json")
            diff, count, _ = compare(*logs)
            assert not diff and count >= flows, (name, diff)
            left, right = map(counters, logs)
            assert left == right, (name, {k: (left.get(k), right.get(k)) for k in left.keys() | right.keys()
                                           if left.get(k) != right.get(k)})
            total += count
            pairs += 1
    print(f"Matched {total} records and counters across {pairs} ENIP profiles with {flows} flows each")


if __name__ == "__main__":
    root = Path(tempfile.mkdtemp(prefix="enip-limits.", dir="target")).resolve()
    print(root, flush=True)
    run([Path(p).resolve() for p in sys.argv[1:]], root)
