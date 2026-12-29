"""Check ordered child inspection, reassembly, carrier policies and captured bytes."""
from ipaddress import IPv6Address
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from audit_records import compare
from check_capture_diagnostics import checksum
from check_eve_addresses import ip, udp

CONFIG = """%YAML 1.1
---
stats:
  enabled: yes
outputs:
  - eve-log:
      enabled: yes
      ethernet: yes
      types:
        - alert:
            packet: yes
        - flow
        - drop
        - stats
  - pcap-log:
      enabled: yes
      filename: trace.pcap
"""

RULES = """alert udp any any -> any any (msg:"UDP header"; sid:1;)
alert udp any any -> any any (msg:"UDP body"; content:"sample"; sid:2;)
{action} udp any any -> any 9000 (msg:"UDP application"; sid:3;)
alert udp any any -> any any (msg:"Payload required"; dsize:>5; sid:4;)
alert udp any any -> any any (msg:"Length available"; dsize:<1000; sid:5;)
alert ip any any -> any any (msg:"IP body"; content:"sample"; sid:6;)
"""

MAPPING = """decoder:
  tunnels:
    - id: 17
      type: vxlan
      src: 192.0.2.1
      dst: 198.51.100.1
      session: {vni}
"""


def ethernet(data, index):
    addresses = bytes([2, 0, 0, 0, index, 1, 2, 0, 0, 0, index, 2])
    return addresses + struct.pack(">H", 0x0800 if data[0] >> 4 == 4 else 0x86dd) + data


def network(index, proto, data, v6=False, fragment=0, ident=8):
    if v6:
        src, dst = [IPv6Address(f"2001:db8::{index}:{i}").packed for i in (1, 2)]
        if proto == 17:
            pseudo = src + dst + struct.pack(">II", len(data), proto)
            value = checksum(pseudo + data + bytes(len(data) % 2))
            data = data[:6] + (value if value != b"\0\0" else b"\xff\xff") + data[8:]
        return ip(src, dst, proto, data)
    header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, len(data) + 20, ident, fragment, 64, proto, 0,
                         bytes([192, 0, 2, index]), bytes([198, 51, 100, index]))
    return header[:10] + checksum(header) + header[12:] + data


def encapsulate(kind, index, data):
    v6 = kind.endswith("6")
    kind = kind.removesuffix("6")
    if kind == "ip":
        return network(index, 4 if data[0] >> 4 == 4 else 41, data, v6)
    code = 0x0800 if data[0] >> 4 == 4 else 0x86dd
    if kind in ("vxlan", "geneve-eth"):
        data = ethernet(data, index + 1)
        code = 0x6558
    if kind == "vxlan":
        port, flags, code = 4789, 0x0800, 0
    else:
        assert kind in ("geneve", "geneve-eth")
        port, flags = 6081, 0
    header = struct.pack(">HHI", flags, code, index << 8)
    return network(index, 17, udp(4000 + index, port, header + data), v6)


def capture(path, paths, inner_v6, fragments):
    # Reuse the inner tuple at different depths. Both endpoints have
    # different link addresses at each Ethernet hop.
    body = udp(8080, 9000, b"sample payload")
    parts = [(body[:16], 0x2000), (body[16:], 2)] if fragments else [(body, 0)]
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        n = 0
        for ident, route in enumerate(paths, 1):
            for piece, offset in parts:
                data = network(9, 17, piece, inner_v6, offset, ident)
                for index, kind in reversed(list(enumerate(route.split(), 1))):
                    data = encapsulate(kind, index, data)
                frame = ethernet(data, 1)
                n += 1
                stream.write(struct.pack(">IIII", 1, n, len(frame), len(frame)) + frame)
    return n


def run(binary, root, name, mode, inline, settings):
    # Use identical paths in both runs so capture_file is compared verbatim.
    out = root / "logs"
    out.mkdir()
    args = [binary, "-c", root / "test.yaml", "-r", root / "input.pcap", "-l", out,
            "-S", root / "test.rules", "--runmode", mode, "-k", "none", "--no-random",
            "--set", "threading.detect-thread-ratio=0.1"]
    if inline:
        args.append("--simulate-ips")
    for setting in settings:
        args.extend(["--set", setting])
    proc = subprocess.run(args, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, (binary, proc.stderr[-500:])
    out = out.rename(root / name)
    log = out / "eve.json"
    events = [json.loads(line) for line in log.read_text().splitlines()]
    stats = events[-1]["stats"]
    counters = {key: stats.get(key) for key in ("decoder", "defrag", "app_layer", "ips")}
    counters["flow"] = {key: stats["flow"][key] for key in ("total", "udp")}
    counters["alert"] = stats["detect"]["alert"]
    # The global order of different flows depends on worker scheduling.
    # Check every per-flow sequence with audit_records in both modes.
    ordered = []
    if mode == "single":
        for event in events:
            if event["event_type"] in ("alert", "drop"):
                event.pop("flow_id", None)
                ordered.append(event)
    captures = {p.name: p.read_bytes() for p in out.glob("trace.pcap*")}
    return log, counters, ordered, captures


def check(reference, native):
    pairs = records = packets = 0
    early_samples = 0

    def pair(paths, mode="single", inline=False, inner_v6=False, fragments=False, settings=(),
             config="", all_drops=False):
        nonlocal pairs, records, packets, early_samples
        if fragments:
            settings = (*settings, 'defrag.trackers=16', 'defrag.prealloc=yes')
        case = (paths, mode, inline, inner_v6, fragments, settings, config, all_drops)
        with tempfile.TemporaryDirectory(prefix="overlay.", dir="target") as tmp:
            root = Path(tmp)
            outputs = CONFIG
            if all_drops:
                outputs = outputs.replace("packet: yes", "packet: yes\n            verdict: yes")
                outputs = outputs.replace("- drop", "- drop: {flows: all, alerts: yes, verdict: yes}")
            (root / "test.yaml").write_text(outputs + config)
            (root / "test.rules").write_text(RULES.format(action="drop" if inline else "alert"))
            n = capture(root / "input.pcap", paths, inner_v6, fragments)
            a, first, order, files = run(reference, root, "reference", mode, inline, settings)
            b, second, other, logs = run(native, root, "native", mode, inline, settings)
            diff, left, right = compare(a, b)
            assert not diff and left == right and left, (case, diff)
            assert order == other, (case, "child and carrier order")
            if all_drops:
                # Established inner flows skip rule evaluation on repeats.
                # The intermediate carriers have no reason of their own.
                assert all(e["verdict"]["action"] == "drop" for e in order), case
                drops = [e for e in order if e["event_type"] == "drop"]
                assert len(drops) == sum(1 + len(p.split()) for p in paths), case
                outer = [e for e in drops if e.get("pcap_cnt")]
                assert [e["pcap_cnt"] for e in outer] == list(range(1, n + 1)), case
                assert all(e["drop"]["reason"] == "tunnel packet drop" for e in outer), case
            if fragments:
                # No tuple is reused in this group. C can sample the manager
                # during retirement. Rust sweeps all completed entries at EOF.
                # Preallocation removes the dependence of memory on sweep timing.
                completed = len(paths)
                assert first["defrag"]["ipv4"]["reassembled"] == completed
                observed = first["defrag"]["mgr"].pop("tracker_timeout")
                actual = second["defrag"]["mgr"].pop("tracker_timeout")
                assert 0 <= observed <= completed and actual == completed, (case, observed, actual)
                early_samples += observed != actual
            assert first == second, (case, {k: (v, second[k]) for k, v in first.items() if second[k] != v})
            assert first["decoder"]["pkts"] == n
            assert files and files == logs, (case, "captured bytes", files.keys(), logs.keys())
            pairs += 1
            records += left
            packets += n

    for route in ("vxlan", "geneve", "geneve-eth", "vxlan geneve", "geneve vxlan",
                  "vxlan vxlan", "geneve geneve", "geneve-eth geneve",
                  "geneve6 geneve-eth", "geneve geneve geneve-eth6",
                  "vxlan ip", "ip vxlan", "geneve6 ip", "ip vxlan6",
                  "ip6 geneve vxlan", "vxlan geneve ip"):
        pair([route])
        pair([route], inline=True)
        pair([route], fragments=True)
        pair([route], mode="autofp", inner_v6=True)
    for route in ("vxlan", "geneve", "vxlan geneve", "geneve vxlan", "vxlan ip", "ip vxlan",
                  "geneve geneve vxlan", "ip", "ip ip", "ip6 geneve", "geneve6 vxlan6"):
        for v6 in (False, True):
            pair([route] * 3, inline=True, inner_v6=v6, all_drops=True)
    mixed = ["", "vxlan", "vxlan vxlan", "geneve", "geneve geneve", "vxlan geneve"]
    for setting in ("yes", "no"):
        pair(mixed, settings=[f"decoder.recursion-level.use-for-tracking={setting}"])
    pair(mixed, fragments=True)
    pair(mixed, inline=True)
    for route in ("vxlan", "vxlan geneve", "ip geneve"):
        for limit in (*range(4, 13), 16):
            pair([route], settings=[f"decoder.max-layers={limit}"])
    for vni in (1, 2):
        for route in ("vxlan vxlan", "vxlan geneve", "vxlan ip", "geneve vxlan"):
            pair([route], config=MAPPING.format(vni=vni))
    for setting in ("decoder.vxlan.enabled=no", "decoder.geneve.enabled=no", "decoder.teredo.enabled=no",
                    "decoder.vxlan.ports=4790", "decoder.geneve.ports=6082", "decoder.teredo.ports=3544"):
        pair(["vxlan geneve", "geneve vxlan6"], settings=[setting])
    print(f"C sampled the fragment manager before final retirement on {early_samples} pairs")
    print(f"Matched {pairs} overlay pairs, {records} EVE records, counters and PCAP bytes for {packets} packets")


if __name__ == "__main__":
    check(*sys.argv[1:])
