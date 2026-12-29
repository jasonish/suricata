"""Compare LDAP transaction, alert and anomaly delivery at small configured limits."""
from collections import Counter
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_protocol import write_stream
from paired_limits import check_limits


BIND = bytes.fromhex("300c020101600702010304008000")
REPLY = bytes.fromhex("300c02010161070a010004000400")
UNBIND = bytes.fromhex("30050201034200")
NAMED = bytes.fromhex("30160201026011020103040a") + b"dc=example" + b"\x80\x00"
EXCHANGE = [(0, BIND), (1, REPLY)]
EVENTS = ["message_too_large", "request_not_found", "invalid_data", "incomplete_data",
          "too_many_responses", "too_many_transactions"]


def capture(path, messages, close):
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    for direction, data in messages:
        frames.extend([(direction, 24, data), (1 - direction, 16, b"")])
    if close:
        frames.extend([(0, 17, b""), (1, 17, b""), (0, 16, b"")])
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1500, 101))
        write_stream(stream, 1, 389, frames)


def replay(binary, root, out, name):
    out.mkdir()
    args = ["--set", "app-layer.protocols.ldap.max-message-size=16"]
    if name == "queue":
        args += ["--set", "app-layer.protocols.ldap.max-tx=1"]
    if name == "responses":
        args += ["--set", "app-layer.protocols.ldap.max-responses=0"]
    cmd = [binary, "-c", "engine/suricata.yaml", "-l", out, "-r", root / "input.pcap",
           "-S", root / "test.rules", "-k", "none", "--runmode", "single", "--init-errors-fatal"]
    result = subprocess.run(cmd + args, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, (binary, name, result.stderr)
    records, flows, counters = [], set(), []
    for line in (out / "eve.json").read_text().splitlines():
        event = json.loads(line)
        kind = event["event_type"]
        if kind == "stats":
            layer = event["stats"]["app_layer"]
            counters.append((layer["tx"]["ldap_tcp"], layer["error"]["ldap_tcp"]["parser"]))
        if kind in ("alert", "anomaly", "ldap", "flow"):
            flows.add(event.pop("flow_id"))
            if kind == "flow":
                records.append((kind, event.get("app_proto")))
            else:
                records.append(event)
    assert len(flows) == len(counters) == 1, (binary, name, flows, counters)
    return records, counters


def settings(programs, root):
    invalid = ["max-tx=bad", "max-message-size=16 KiB", "max-responses=invalid"]
    modes = [([], 2), (["enabled=no"], 0), (["tcp.enabled=no"], 1), (["udp.enabled=no"], 1),
             (["tcp.enabled=no", "udp.enabled=no"], 0),
             (["tcp.enabled=detection-only", "udp.enabled=no"], 1),
             (["enabled=no", "udp.enabled=yes"], 1)]
    captures = ["ldap-search/ldap.pcap", "ldap-udp/cldap.pcap"]
    cases = [[], invalid, ["max-tx=0"], ["max-tx=1"], ["max-message-size=0"],
             ["max-message-size=16"], ["max-message-size=1024"], ["max-responses=0"],
             ["max-responses=1"], ["max-responses=bad"], ["max-tx=18446744073709551616"],
             ["max-message-size=18446744073709551616"]]
    startup = [(invalid + mode, 3 * count) for mode, count in modes]
    check_limits(programs, root, "ldap", "ldap", startup, list(product(captures, cases)))


def main(reference, rust):
    cases = {
        "timeout": [(0, BIND)],
        "complete": EXCHANGE + [(0, NAMED), (0, UNBIND)],
        "open": [(0, BIND), (0, NAMED), (0, UNBIND)],
        "first": [(0, NAMED), (0, UNBIND)],
        "orphan": EXCHANGE + [(1, REPLY)],
        "after_unbind": EXCHANGE + [(0, UNBIND), (0, NAMED), (0, UNBIND)],
        "split": EXCHANGE + [(0, NAMED[:4]), (0, NAMED[4:] + UNBIND)],
        "combined": EXCHANGE + [(0, NAMED + NAMED)],
        "repeated": [(0, BIND), (0, NAMED), (0, NAMED)],
        "queue": [(0, BIND)] * 4,
        "responses": EXCHANGE,
    }
    totals = Counter()
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp).resolve()
        settings((reference, rust), root)
        (root / "test.rules").write_text("".join(
            f"alert ldap any any -> any any (app-layer-event:ldap.{event}; sid:{i};)\n"
            for i, event in enumerate(EVENTS, 1)))
        for name, messages in cases.items():
            capture(root / "input.pcap", messages, name != "timeout")
            expected = replay(reference, root, root / f"{name}-reference", name)
            actual = replay(rust, root, root / f"{name}-rust", name)
            assert expected == actual, (name, expected, actual)
            totals.update(e["event_type"] for e in expected[0] if isinstance(e, dict))
    assert all(totals[k] for k in ("alert", "anomaly", "ldap"))
    print(f"Matched LDAP message limits in {len(cases)} flows with {dict(totals)}")


if __name__ == "__main__":
    main(*sys.argv[1:])
