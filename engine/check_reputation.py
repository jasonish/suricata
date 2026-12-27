"""Compare host scores, CIDR precedence and category selection in packet rules."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from ipaddress import ip_address


def fixtures(root):
    (root / "categories").write_text("1,red,Category A\n2,blue,Category B\n")
    (root / "first.csv").write_text("""# imported network scores
ip,category,value
0.0.0.0/0,1,9
192.0.2.0/24,1,15
192.0.2.0/24,2,22
192.0.2.128/25,1,18
192.0.2.129,1,17
192.0.2.130,2,42
192.0.2.131/32,2,0
::/0,1,10
2001:db8::/32,2,22
2001:db8::/64,1,18
2001:db8::1,1,127
2001:db8::2,2,42
""")
    (root / "second.csv").write_text("""192.0.2.0/24,1,1
192.0.2.129,1,19
192.0.2.130/32,1,12
192.0.2.132,1,0
2001:db8::/64,1,1
2001:db8::1,1,19
2001:db8::2/128,1,12
2001:db8::3,1,0
""")
    (root / "test.yaml").write_text(f"""%YAML 1.1
---
packet-alert-max: 128
default-reputation-path: {root}
reputation-categories-file: {root}/categories
reputation-files:
  - first.csv
  - second.csv
outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      types:
        - alert
        - flow
""")
    rules = [(side, category, check)
             for side in ["src", "dst", "any", "both"]
             for category in ["red", "blue"]
             for check in ["isset", "isnotset", "=,0", "!,0", "<=,9", ">=,18",
                           "=,1", "=,12", "=,15", "=,17", "=,19", "=,42"]]
    (root / "test.rules").write_text("".join(
        f"alert udp any any -> any any (iprep:{side},{cat},{check}; sid:{i};)\n"
        for i, (side, cat, check) in enumerate(rules, 1)))
    cases = [
        ("192.0.2.1", "198.51.100.1"), ("192.0.2.128", "192.0.2.1"),
        ("192.0.2.129", "192.0.2.130"), ("192.0.2.131", "192.0.2.132"),
        ("203.0.113.1", "203.0.113.2"), ("2001:db8::1", "2001:db8::2"),
        ("2001:db8::3", "2001:db8::4"), ("2001:db8:1::1", "fd00::1"),
    ]
    with (root / "test.pcap").open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, (source, dest) in enumerate(cases):
            addresses = ip_address(source).packed + ip_address(dest).packed
            udp = struct.pack(">HHHH", 15000 + i, 16000, 12, 0) + b"data"
            if ":" in source:
                header = struct.pack(">IHBB", 6 << 28, len(udp), 17, 64)
            else:
                header = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0)
            frame = header + addresses + udp
            out.write(struct.pack(">IIII", 100, i, len(frame), len(frame)) + frame)
    return [(ip_address(a).exploded, ip_address(b).exploded) for a, b in cases], rules


def replay(binary, root, name, cases, config='test.yaml'):
    out = root / name
    out.mkdir()
    args = [Path(binary).resolve(), "-r", root / "test.pcap", "-c", root / config, "-S", root / "test.rules",
            "-l", out, "-k", "none", "--runmode=single", "--init-errors-fatal"]
    proc = subprocess.run(args, cwd=root, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, (binary, proc.stderr[-600:])
    with (out / "eve.json").open() as log:
        rows = list(map(json.loads, log))
    flows = {e["flow_id"]: (e["src_ip"], e["dest_ip"]) for e in rows if e["event_type"] == "flow"}
    assert set(flows.values()) == set(cases)
    alerts = []
    for row in rows:
        if row["event_type"] == "alert":
            pair = cases[row["pcap_cnt"] - 1]
            assert pair == flows[row["flow_id"]] == (row["src_ip"], row["dest_ip"])
            alerts.append((row["pcap_cnt"], row["alert"]["signature_id"], row["alert"]["action"]))
    return sorted(alerts)


def check(reference, native):
    with tempfile.TemporaryDirectory(dir="target", prefix="reputation-") as tmp:
        root = Path(tmp).resolve()
        cases, rules = fixtures(root)
        a, b = [replay(binary, root, side, cases) for binary, side in
                [(reference, "reference"), (native, "native")]]
        assert a and a == b, (len(a), len(b), sorted(set(a) ^ set(b))[:12])
        # Category files are relative to cwd, even if the YAML is elsewhere.
        # The score files can use either cwd or an explicit base directory.
        subdir = root / "config"
        subdir.mkdir()
        relative = (root / "test.yaml").read_text().replace(str(root) + "/categories", "categories")
        for index, config in enumerate([relative, relative.replace(f"default-reputation-path: {root}\n", "")]):
            (subdir / "test.yaml").write_text(config)
            for side, binary in [("reference", reference), ("native", native)]:
                assert replay(binary, root, f"{side}-{index}", cases, "config/test.yaml") == a
        print(f"Matched {len(rules)} reputation rules and {len(a)} alerts on {len(cases)} flows with three path layouts")


if __name__ == "__main__":
    check(*sys.argv[1:])
