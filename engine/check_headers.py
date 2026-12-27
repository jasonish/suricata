"""Compare rule header validation, variable expansion and packet delivery."""
from collections import Counter
from ipaddress import ip_address
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


ADDRESSES = [
    "any", "ANY", "Any", "!192.168.1.1", "![!192.168.1.1]", "!!192.168.1.1",
    "[192.168.1.3,!2001::1]", "[192.168.1.3,!10.0.0.0/8]",
    "[10.0.0.0/8,[11.0.0.0/8,!10.1.0.0/16]]", "[!10.0.0.0/8,192.168.0.0/16]",
    "[!2001::1,10.0.0.0/8]", "[any,!10.0.0.0/8]", "[0.0.0.0/0,!::/0]", "[!1.1.1.1,!2.2.2.2]",
    "1.1.1.1,2.2.2.2", "[1.1.1.1,]", "1.2.3.4/00", "0.0.0.0-255.255.255.255",
    "2001::-2001::ffff", "[0.0.0.0/0,::/0,!::/0]", "1.1.1.1/0", "![!1.1.1.1,2.2.2.2]",
    "10.1.1.1-10.1.1.1", "[!1.1.1.1,0.0.0.0]", "![192.168.0.0/16,!192.168.14.0/24]",
    "[!192.168.0.0/16,!10.0.0.0/8]", "[192.168.0.0/16,[10.0.0.0/8,!192.168.1.1]]",
    "![1.1.1.1,[2.2.2.2,3.3.3.3]]", "!2001::1", "![!2001::1]", "[any,!2001::1]",
    "[!1.1.1.1,[2.2.2.2,!2.2.2.3]]", "$HOME_NET", "!$HOME_NET", "[$HOME_NET,!10.0.0.0/8]",
]
INVALID_ADDRESSES = [
    "!any", "!ANY", "!0.0.0.0/0", "!::/0", "[192.168.1.3,!192.168.0.0/16]", "[::/0,!0.0.0.0/0]",
    "[1.1.1.1,!1.1.1.1]", "192.168.0.1/255.0.255.0", "[1.1.1.1,,2.2.2.2]", "[]", "[::1,!::1]",
    "![!0.0.0.0/0]", "[0.0.0.0/0,::/0,!0.0.0.0/0]", "![any]", "[,1.1.1.1]", "! 1.1.1.1",
    "[ 1.1.1.1 ]", "[!1.1.1.1,1.1.1.1]",
]
PORTS = [
    "ANY", "any", "Any", "![!80]", "!!80", "![!80,81]", "[80,!81]", "[1:80,![2,4]]", "[any,!80]",
    "[!80,!90]", "[80:100,!99]", "[80,]", "[0,1,2]", "00", "08", "080", ":", ":0", "65535:",
    "80:80", "0:0", "80,90", "[80, 90]", "[80, [90, !80]]", "[80, [90, !100]]", "[[!80]]",
    "![81,!80]", "![!80,!81]", "[!80,!80]", "!!!80", "0:65535", "[80,!90,0:65535]",
    "[80,!100:110]", "[80,![!80]]", "1:+3", "+1", "00000065535", "000000080", "[[[80]]]",
    "[80, [80, !90]]", "![0:79,81:65535]", "[!80,90]", "!80", "$HTTP_PORTS", "!$HTTP_PORTS",
]
INVALID_PORTS = [
    "!any", "!0:65535", "[80,!80]", "[:80,![1:70, !2]]", "[80,!0:65535]", "[80:!99]", "[80,,22]",
    "0x35", "[[80:90,!81],81]", "[80:100,[70:80,!90]]", "![80:90,!82]", "[80:90,![81:85,!82]]",
    "!ANY", "[80, !80, !81]", "[80,!70:100]", "! 80", "[ 80 ]", "1: 30", "1 :30", "80:80:80",
    "[80, [80:100,!99]]",
]

# Each tuple holds the YAML value and the expected exit codes with the
# variable unused and then referenced from a signature.
ADDRESS_GROUPS = [
    ("!any", 1, 1),
    ("!$BASE", 1, 1),
    ("!$ZERO", 1, 1),
    ("[1.1.1.1,!1.1.1.1]", 0, 1),
    ("[10.0.0.0/8,!10.1.1.1]", 0, 0),
    ("[!10.0.0.0/8]", 0, 0),
    ("[1.1.1.1]", 0, 0),
    ("$UNKNOWN", 1, 1),
    ("$G", 1, 1),
    ("1.2.invalid.1", 1, 1),
    ("!0.0.0.0/0", 1, 1),
    ("!::/0", 0, 1),
    ("!$G", 1, 1),
    ("[$B,$B]", 0, 0),
    ("$B", 0, 0),
    ("!$B", 0, 0),
]
PORT_GROUPS = [
    ("!any", 1, 1),
    ("!$BASE", 1, 1),
    ("!$ZERO", 1, 1),
    ("[80,!80]", 0, 1),
    ("[53, 8000:8080, !8079]", 0, 0),
    ("[30:50, !45]", 0, 0),
    ("[80:90,!81]", 0, 0),
    ("80:90,!81", 0, 0),
    ("[80]", 0, 0),
    ("$UNKNOWN", 1, 1),
    ("$G", 1, 1),
    ("65536", 1, 1),
    ("!0:65535", 1, 1),
    ("!$G", 1, 1),
    ("[$B,$B]", 0, 0),
    ("$B", 0, 0),
    ("!$B", 0, 1),
]

def rule(addr="any", port="any", sid=1):
    return f"alert udp {addr} {port} -> any any (dsize:>0; sid:{sid};)\n"


def validate(binaries, root):
    cases = 0
    config = root / "groups.yaml"
    rules = root / "test.rules"

    def test(text, status, yaml="engine/suricata.yaml"):
        nonlocal cases
        rules.write_text(text)
        for binary in binaries:
            proc = subprocess.run([binary, "-T", "--init-errors-fatal", "-c", yaml, "-l", root,
                                   "-S", rules], capture_output=True, text=True, timeout=30)
            assert proc.returncode == status, (binary, text, status, proc.returncode, proc.stderr)
        cases += 1

    for value in INVALID_ADDRESSES:
        test(rule(addr=value), 1)
    for value in INVALID_PORTS:
        test(rule(port=value), 1)
    for depth in (63, 64, 65):
        test(rule(addr="[" * depth + "1.2.3.4" + "]" * depth), int(depth > 63))
        test(rule(port="[" * depth + "80" + "]" * depth), int(depth > 64))
    for kind, groups, full, example in (
        ("address", ADDRESS_GROUPS, "0.0.0.0/0", "[10.0.0.0/8,!10.1.0.0/16]"),
        ("port", PORT_GROUPS, "0:65535", "[80,90,!80]"),
    ):
        for value, unused, used in groups:
            config.write_text(f"""%YAML 1.1
---
vars:
  {kind}-groups:
    BASE: "any"
    ZERO: "{full}"
    B: "{example}"
    G: "{value}"
""")
            test(rule(), unused, config)
            test(rule(addr="$G") if kind == "address" else rule(port="$G"), used, config)
    return cases


def capture(root):
    ips = ["1.1.1.1", "2.2.2.2", "2.2.2.3", "10.0.0.1", "10.1.1.1", "11.0.0.1",
           "192.168.1.1", "192.168.1.3", "192.168.14.1", "2001::1", "2001::2", "3000::2",
           "0.0.0.0", "255.255.255.255", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]
    ports = [0, 1, 2, 3, 4, 7, 8, 45, 70, 79, 80, 81, 82, 85, 90, 99, 100, 101, 65535]
    pairs = [(ip, 4321) for ip in ips] + [("192.0.2.30", p) for p in ports]
    with (root / "input.pcap").open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for i, (ip, p) in enumerate(pairs):
            src = ip_address(ip)
            udp = struct.pack(">HHHH4s", p, 42310, 12, 0, b"info")
            if src.version == 4:
                head = struct.pack(">BBHHHBBH4s4s", 69, 0, 32, 0, 0, 64, 17, 0,
                                   src.packed, ip_address("198.51.100.2").packed)
            else:
                head = struct.pack(">IHBB16s16s", 6 << 28, 12, 17, 64,
                                   src.packed, ip_address("2001:db8::1").packed)
            packet = head + udp
            out.write(struct.pack(">IIII", 1, i, len(packet), len(packet)) + packet)
    return len(pairs)


def replay(binary, root, label):
    out = root / label
    out.mkdir()
    subprocess.run([binary, "-c", "engine/suricata.yaml", "--init-errors-fatal", "-l", out,
                    "-S", root / "test.rules", "-r", root / "input.pcap", "--runmode", "single",
                    "--set", "packet-alert-max=200", "-k", "none"], check=True, timeout=30)
    events = Counter()
    with (out / "eve.json").open() as log:
        for line in log:
            e = json.loads(line)
            if e["event_type"] == "alert":
                alert = e["alert"]
                events[e["pcap_cnt"], alert["signature_id"], alert["action"], e["direction"],
                       e["src_ip"], e["src_port"], e["dest_ip"], e["dest_port"]] += 1
    return events


def main(reference, rust):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp).resolve()
        tests = validate((reference, rust), root)
        count = capture(root)
        fields = [(a, "any") for a in ADDRESSES] + [("any", p) for p in PORTS]
        text = "".join(rule(a, p, sid) for sid, (a, p) in enumerate(fields, 1))
        (root / "test.rules").write_text(text)
        expected = replay(reference, root, "reference")
        actual = replay(rust, root, "rust")
        assert {key[0] for key in expected} == set(range(1, count + 1))
        assert expected == actual, ((expected - actual).most_common(4), (actual - expected).most_common(4))
        print(f"Matched {tests} configuration checks and {expected.total()} alerts "
              f"from {len(fields)} headers and {count} packets")


if __name__ == "__main__":
    main(*sys.argv[1:])
