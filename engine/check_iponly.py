"""Compare directional IP-only alerts with packet and flow conditions."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from audit_counters import final
from audit_records import compare
from check_workers import fixture


def replay(binary, root, out):
    out.mkdir()
    subprocess.run([binary, "-c", "engine/suricata.yaml", "-l", out, "-S", root / "test.rules",
                    "-r", root / "input.pcap", "-k", "none", "--runmode", "single"],
                   check=True, timeout=30)
    alerts = Counter()
    ids = {}
    for line in (out / "eve.json").read_text().splitlines():
        e = json.loads(line)
        if e["event_type"] == "alert":
            flow = ids.setdefault(e["flow_id"], len(ids))
            alerts[e["pcap_cnt"], e["alert"]["signature_id"], flow, e["direction"]] += 1
    assert len(ids) == 200
    assert Counter(key[1] for key in alerts.elements()) == {1: 200, 2: 400, 3: 400, 4: 1600, 5: 800}
    return alerts


HEADERS = """alert ip any any -> any any (sid:1;)
alert icmp any any -> any any (sid:2;)
alert sctp any any -> any any (sid:3;)
alert ip any any -> any any (flow:to_server; sid:4;)
alert ip any any -> any any (ip_proto:1; sid:5;)
alert ip any any -> any any (ip_proto:58; sid:6;)
alert ip any any -> any any (ip_proto:50; sid:7;)
alert ip any any -> any any (ip_proto:132; sid:8;)
"""

DIRECTIONS = """alert ip any any -> any any (flow:to_server; sid:1;)
alert ip any any -> any any (flow:to_client; sid:2;)
alert ip any any -> any any (flow:not_established; sid:3;)
alert ip any any -> any any (flow:established; sid:4;)
alert ip any any -> any any (flow:stateless; sid:5;)
alert ip any any -> any any (flow:from_server; sid:6;)
alert ip any any -> any any (flow:from_client; sid:7;)
alert ip any any -> any any (flow:no_stream; sid:8;)
"""

CAPTURES = (
    "detect-icmp-id-01", "detect-icmp-id-02", "detect-icmp-seq", "icmp-hdr-02",
    "sctp-keywords", "decode-sctp-01", "eve-flow-esp", "decode-teredo-01",
    "decode-erspan-typeI-02", "icmpv4-error-embedded-addr", "icmpv4-error-embedded-ihl",
    "icmp-error-dcerpc-log", "igmp/igmp-v1-v2-rgmp-01", "igmp/igmp-v3-queries-01",
)


def control_traffic(binaries, root):
    pairs = events = 0
    for case in CAPTURES:
        capture, = (Path("../../verify/master/tests") / case).glob("*.pcap")
        for rules in (HEADERS, DIRECTIONS):
            (root / "test.rules").write_text(rules)
            for inline in (False, True):
                outputs = []
                for side, binary in enumerate(binaries):
                    out = root / f"case-{pairs}-{side}"
                    out.mkdir()
                    args = [binary, "-c", "engine/suricata.yaml", "-l", out, "-S", root / "test.rules",
                            "-r", capture, "-k", "none", "--runmode", "single", "--no-random",
                            "--init-errors-fatal"]
                    if inline:
                        args.append("--simulate-ips")
                    result = subprocess.run(args, capture_output=True, text=True, timeout=30)
                    assert result.returncode == 0, (case, binary, result.stderr)
                    outputs.append(out / "eve.json")
                diff, left, right = compare(*outputs)
                key = (case, "headers" if rules == HEADERS else "directions", inline)
                assert not diff and left == right and left, (key, diff)
                a, b = map(final, outputs)
                assert a["detect.alert"] > 0
                for field in ("detect.alert", "decoder.pkts", "decoder.bytes", "flow.total"):
                    assert a[field] == b[field], (key, field, a[field], b[field])
                pairs += 1
                events += left
    print(f"Matched {pairs} IP-only and flow direction pairs with {events} records and counters")


def main(reference, rust):
    root = Path(tempfile.mkdtemp(prefix="iponly.", dir="target")).resolve()
    print(root, flush=True)
    fixture(root / "input.pcap")
    (root / "test.rules").write_text("""alert udp any any -> any 9000 (sid:1;)
alert udp any any <> any 9000 (sid:2;)
alert ip any any -> any any (sid:3;)
alert udp any any -> any any (dsize:>0; sid:4;)
alert udp any any -> any any (flow:to_server; sid:5;)
""")
    expected = replay(reference, root, root / "reference")
    assert replay(rust, root, root / "rust") == expected
    print(f"Matched {expected.total()} UDP alerts across 200 flows")
    control_traffic((reference, rust), root)


if __name__ == "__main__":
    main(*sys.argv[1:])
