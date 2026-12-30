"""RPC stub availability, SMB transaction inspection and server-first pickup."""
from collections import Counter
from pathlib import Path
import sys
import tempfile

from check_frames import TESTS, capture_path
from check_http_ranges import capture_prefixes
from check_transaction_buffers import CONFIG, options, ruleset
from transaction_replay import compare_replay


RPC = ["dcerpc/" + name for name in (
    "dcerpc-dce-iface-02", "dcerpc-udp-scapy", "dcerpc-dce-stub-data-02",
    "dcerpc-dce-iface-many", "dce-gap-handling", "dcerpc-frames",
    "dcerpc-dce-stub-data-05", "dcerpc-ctxids")]
SMB = ["smb2-01", "smb1-01", "smb-named-pipe-ascii", "smb2-named-pipe-unicode",
       "smb2-07-frames", "smb2-03-rule", "smb2-async", "smb-version-keyword"]
STUB = ('content:"|00|";', 'content:!"unlikelytext";', 'bsize:>0;', 'bsize:0;',
        'absent;', 'absent:or_else; content:"|02|";', 'pcre:"/^$/";', 'pcre:"/./s";')


def samples(tests):
    rules = ruleset("dcerpc", (f"dce_stub_data; {check}" for check in STUB))
    for case in RPC + SMB:
        data = capture_path((tests / case).resolve()).read_bytes()
        for mode in ("passive", "inline"):
            args = options() + ["--set", "packet-alert-max=64"]
            if mode == "inline":
                args.append("--simulate-ips")
            yield f"stub-{Path(case).name}-{mode}", data, rules, args

    # Packets 12 and 13 form a separate flow. Keep the original
    # capture header, timestamps, wire sizes and packet contents.
    source = capture_path((tests / "smb2-named-pipe-unicode").resolve())
    prefixes = {i: data for i, data in capture_prefixes(source) if 11 <= i <= 13}
    for length in (1, 2):
        clip = prefixes[11][:24] + prefixes[11 + length][len(prefixes[11]):]
        for kind, text in (
            ("direction", "alert smb any any -> any any (flow:to_server; sid:1;)\n"
                          "alert smb any any -> any any (flow:to_client; sid:2;)\n"
                          "alert tcp any any -> any any (app-layer-protocol:smb; sid:3;)\n"),
            ("empty", "\n"),
            ("app", "alert smb any any -> any any (sid:1;)\n"),
            ("rpc", "alert dcerpc any any -> any any (dce_stub_data; absent; sid:1;)\n"),
        ):
            detect = ["--set", "app-layer.protocols.smb.enabled=detection-only"]
            for mode, args in (
                ("passive", []), ("inline", ["--simulate-ips"]),
                ("async", ["--set", "stream.async-oneside=true"]),
                ("disabled", ["--set", "stream.midstream=false"]),
                ("noraw", ["--set", "stream.reassembly.raw=no"]),
                ("detector", detect), ("detector-inline", ["--simulate-ips", *detect]),
            ):
                yield f"smb-reply-{length}-{kind}-{mode}", clip, text, [*options(), *args]


def fixtures(root, tests):
    (root / "test.yaml").write_text(CONFIG)
    for label, data, rules, args in samples(tests):
        (root / "test.pcap").write_bytes(data)
        (root / "test.rules").write_text(rules)
        yield label, ["-k", "none", *args]


def check(reference, native):
    totals = Counter()
    with tempfile.TemporaryDirectory(prefix="rpc-buffers.") as work:
        for count, (label, data, rules, args) in enumerate(samples(TESTS), 1):
            path = Path(work) / label
            path.mkdir()
            (path / "check.yaml").write_text(CONFIG)
            (path / "test.yaml").write_text("pcap: input.pcap\n")
            (path / "input.pcap").write_bytes(data)
            (path / "test.rules").write_text(rules)
            events, _ = compare_replay(reference, native, path, label, args)
            totals.update(events)
    assert (count, totals["alert"]) == (88, 7797), totals
    print(f"Matched {count} RPC and SMB replays, {sum(totals.values())} records and {totals['alert']} alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
