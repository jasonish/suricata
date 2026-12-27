"""Compare directional IP-only alerts with packet and flow conditions."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import tempfile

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


if __name__ == "__main__":
    main(*sys.argv[1:])
