"""Check IPv6 fragment accounting for existing Suricata-Verify replays."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def replay(binary, mode, index):
    case = Path("../../verify/master/tests/ipv6-evasion") / f"ipv6-malformed-fragments-{index}"
    with tempfile.TemporaryDirectory(dir="target") as root:
        args = [binary, "-c", "engine/suricata.yaml", "-l", root, "-S", case / "test.rules",
                "-r", case / f"frag-{index}.pcap", "--runmode", mode, "--no-random", "-k", "none"]
        p = subprocess.run(args, capture_output=True, text=True, timeout=30)
        assert p.returncode == 0, (binary, mode, index, p.stderr[-300:])
        with (Path(root) / "eve.json").open() as f:
            events = list(map(json.loads, f))
        stats = [e["stats"] for e in events if e["event_type"] == "stats"][-1]
        counters = stats["defrag"]["ipv6"]
        flows = sorted((e["src_ip"], e["dest_ip"], e["proto"],
                        *(e["flow"][k] for k in ("pkts_toserver", "pkts_toclient",
                                                 "bytes_toserver", "bytes_toclient")))
                       for e in events if e["event_type"] == "flow")
        alerts = [(e.get("pcap_cnt"), e["alert"]["signature_id"])
                  for e in events if e["event_type"] == "alert"]
        return counters["fragments"], counters["reassembled"], flows, alerts, stats["decoder"]


def check(reference, native):
    for index, expected in [(29, (3, 0)), (35, (5, 2)), (36, (6, 3))]:
        for mode in ("single", "autofp"):
            a, b = [replay(binary, mode, index) for binary in (reference, native)]
            assert a[:2] == expected and a[2] and a == b, (index, mode, a, b)
    print("Matched decoder and IPv6 reassembly counters, flow totals and alerts on six replays")


if __name__ == "__main__":
    check(*sys.argv[1:])
