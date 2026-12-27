"""Compare memory commands during active directory replay, including a cap change."""
import json
from pathlib import Path
import sys
import tempfile

from control_replay import active
from check_http_ranges import two_ranges


CONFIG = """%YAML 1.1
---
unix-command:
  enabled: yes
stats:
  enabled: yes
  interval: 1
outputs:
  - eve-log:
      enabled: yes
      types: [files, flow, stats]
"""


def check(binary, root):
    signatures = "alert icmp any any -> any any (sid:1;)\n"
    with active(binary, root, CONFIG, signatures) as (command, replay, replies, _):
        def set_limit(name, value, ok=True):
            return command("memcap-set", ok, config=name, memcap=value)

        def feed(index):
            ready = root / f"ranges-{index}.pcap"
            two_ranges(ready, (1, 0), False, offset=20 * (index - 1))
            replay(ready)

        original = command("memcap-list")
        assert len(original) == 9
        for item in original:
            name, before = item["name"], item["value"]
            assert command("memcap-show", config=name) == {"value": before}
            if name not in ("applayer-proto-http", "ftp"):
                set_limit(name, "1", False)
                assert command("memcap-show", config=name) == {"value": before}
            set_limit(name, "96mb")
            assert command("memcap-show", config=name) == {"value": "96mb"}
            set_limit(name, "0", name in ("stream", "stream-reassembly",
                                          "applayer-proto-http", "applayer-proto-http-byterange"))
            set_limit(name, "128mb")
        command("memcap-show", False, config="unknown")
        command("memcap-show", False, config=1)
        command("memcap-set", False, config=1, memcap="1gb")
        set_limit("unknown", "1gb", False)
        set_limit("host", 500, False)
        set_limit("host", "no", False)
        command("memcap-list")
        set_limit("applayer-proto-http", "1")
        feed(1)
        set_limit("applayer-proto-http", "0")
        # Allow a second connection set without reusing the seed tuples.
        feed(2)
        command("memcap-list")
    events = list(map(json.loads, (root / "eve.json").read_bytes().splitlines()))
    sizes = [e["fileinfo"]["size"] for e in events if e["event_type"] == "fileinfo"]
    assert sizes == [20, 20, 40], sizes
    http = [e["stats"]["http"] for e in events if e["event_type"] == "stats"][-1]
    assert http["memcap"] == 2 and http["byterange"]["memcap"] == 128 << 20, http
    return replies, http


def main(reference, rust):
    root = Path(tempfile.mkdtemp(prefix="memcap-socket.", dir="target")).resolve()
    print(root, flush=True)
    results = []
    for name, path in [("reference", reference), ("rust", rust)]:
        out = root / name
        out.mkdir()
        result = check(path, out)
        (out / "replies.json").write_text(json.dumps(result, indent=2) + "\n")
        results.append(result)
    a, b = results
    assert a[0] == b[0], [(i, left, right) for i, (left, right) in enumerate(zip(a[0], b[0])) if left != right][:3]
    assert a[1] == b[1], (a[1], b[1])
    print(f"Matched {len(a[0])} active socket replies and HTTP file admission before and after resizing")


if __name__ == "__main__":
    main(*sys.argv[1:])
