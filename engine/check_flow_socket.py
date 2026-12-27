"""Check flow ID lookups against EVE while the offline workers are active."""
import json
from pathlib import Path
import sys
import tempfile

from check_directory import wait_for
from check_workers import fixture
from control_replay import active


CONFIG = """%YAML 1.1
---
unix-command:
  enabled: yes
outputs:
  - eve-log:
      enabled: yes
      buffer-size: 0
      types: [alert]
"""
RULES = """alert udp any any <> any any (dsize:>0; sid:1;)
alert icmp any any -> any any (itype:8; sid:2;)
"""


def check(binary, root, mode):
    source = root / "udp.pcap"
    fixture(source)
    with active(binary, root, CONFIG, RULES, seed=source, mode=mode) as (command, feed, replies, proc):
        def lookup(key, expected=None):
            answer = command("get-flow-stats-by-id", expected is not None, flow_id=key)
            if expected is None:
                assert answer == ("Not found" if type(key) is int else "flow_id is not an integer"), answer
            else:
                assert answer == expected, (mode, key, expected, answer)
            return answer

        def alerts(total):
            path = root / "eve.json"
            wait_for(proc, lambda: path.read_bytes().count(b"\n") >= total)
            return [json.loads(line) for line in path.read_bytes().splitlines()[:total]]

        for key in [0, -1, "hello", True, None]:
            lookup(key)
        records = alerts(1600)
        ids = {a["flow_id"] for a in records}
        assert len(ids) == 200
        # Every address pair has four 29-byte packets each way, with
        # eight different timestamps. Pick IDs from different flows.
        result = []
        for ident in sorted(ids)[::30]:
            result.append(lookup(ident, {"pkts_toserver": 4, "pkts_toclient": 4,
                                         "bytes_toserver": 116, "bytes_toclient": 116, "age": 7}))
        feed()
        alert = alerts(1601)[-1]
        assert alert["alert"]["signature_id"] == 2
        result.append(lookup(alert["flow_id"], {"pkts_toserver": 1, "pkts_toclient": 0,
                                               "bytes_toserver": 42, "bytes_toclient": 0, "age": 0}))
    return len(replies), result


def main(reference, rust):
    root = Path(tempfile.mkdtemp(prefix="flow-socket.", dir="target")).resolve()
    print(root, flush=True)
    for mode in ["single", "autofp"]:
        samples = []
        for side, binary in [("reference", reference), ("rust", rust)]:
            out = root / f"{mode}-{side}"
            out.mkdir()
            samples.append(check(binary, out, mode))
        assert samples[0] == samples[1]
        print(f"{mode} matched {samples[0][0]} socket replies including {len(samples[0][1])} active flows")


if __name__ == "__main__":
    main(*sys.argv[1:])
