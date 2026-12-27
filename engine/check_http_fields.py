"""Compare complete ordered HTTP/2 field alerts and their delivery packets."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from check_host import flow_labels
from check_inspection_reports import HTTP_FIELDS


CAPTURES = (
    "http2-keywords", "http2-keywords2", "http2-multi-headers", "detect-bidir-http2",
    "http2-continuation", "http2-header-repeated", "http2-host-noauth",
    "http2-range/http2-range.pcap", "http2-userinfo-authority/http2_userinfo_in_authority_1.pcap",
    "http2-auth-continuation", "detect-bidir-http2-repeated-header",
)


def signatures(test):
    # http.start belongs to HTTP/1. Raw headers require an explicit direction.
    fields = [(f"http.{field}", test.replace(" nocase;", "") if field == "host" else test)
              for field in HTTP_FIELDS if field not in ("header.raw", "start")]
    fields.extend((f"flow:to_{side}; http.header.raw", test) for side in ("server", "client"))
    for sid, (field, option) in enumerate(fields, 1):
        yield f"alert http2 any any -> any any ({field}; {option} sid:{sid};)\n"


def replay(binary, out, pcap, rules, inline):
    out.mkdir()
    args = [binary, "-c", out.parent / "test.yaml", "--runmode", "single", "-k", "none",
            "-l", out, "-r", pcap, "-S", rules, "--no-random", "--init-errors-fatal"]
    if inline:
        args.append("--simulate-ips")
    if pcap.parent.name == "http2-keywords2":
        args += ["--set", "stream.midstream=true"]
    with (out / "log").open("wb") as log:
        subprocess.run(args, stdout=log, stderr=log, timeout=30, check=True)
    labels = {}
    alerts = []
    for row in map(json.loads, (out / "eve.json").read_bytes().splitlines()):
        assert row["event_type"] == "alert", (out, row)
        row.update(flow_labels(row, labels))
        alerts.append(row)
    return alerts


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="http-fields.", dir="target")).resolve()
    print(root, flush=True)
    # Concurrent streams can raise more than the default 15 alerts per packet.
    (root / "test.yaml").write_text("""%YAML 1.1
---
packet-alert-max: 250
stats: {enabled: no}
unix-command: {enabled: no}
outputs:
  - eve-log:
      enabled: yes
      types: [alert]
""")
    tests = ('pcre:"/./s";', "absent;", 'absent: or_else; content:"unused";',
             "bsize:>0;", 'content:"a"; nocase;')
    total = pairs = 0
    for index, test in enumerate(tests):
        rules = root / f"{index}.rules"
        rules.write_text("".join(signatures(test)))
        for capture in CAPTURES:
            path = Path("../../verify/master/tests") / capture
            pcap = path if path.suffix == ".pcap" else path / "input.pcap"
            for inline in (False, True):
                name = f"{pcap.parent.name}-{index}-{'ips' if inline else 'ids'}"
                left, right = (replay(binary, root / f"{name}-{side}", pcap, rules, inline)
                               for side, binary in (("reference", reference), ("rust", native)))
                assert len(left) == len(right), (name, len(left), len(right))
                for position, (a, b) in enumerate(zip(left, right)):
                    assert a == b, (name, position, a, b)
                pairs += 1
                total += len(left)
    assert total == 4192, total
    print(f"Matched {total} ordered HTTP/2 alerts in {pairs} passive and simulated IPS replays")


if __name__ == "__main__":
    check(*sys.argv[1:])
