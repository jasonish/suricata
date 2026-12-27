"""Exercise fragment tracker allocation and reuse with interleaved UDP datagrams."""
import ipaddress
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def capture(path, ids=(1, 2, -1, -2, 3, -3), *, timed=False, ipv6=False):
    with path.open("wb") as f:
        f.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, number in enumerate(ids, 1):
            first = number > 0
            body = struct.pack(">HHHH", 9010 + number, 9901, 24, 0) + b"12345678" if first else b"abcdefgh"
            if ipv6:
                addresses = [ipaddress.ip_address(a).packed for a in ("2001:db8:1::1", "2001:db8:2::1")]
                ip = struct.pack(">IHBB16s16s", 6 << 28, 8 + len(body), 44, 64, *addresses)
                ip += struct.pack(">BBHI", 17, 0, 1 if first else 16, abs(number))
            else:
                ip = struct.pack(">BBHHHBBHII", 0x45, 0, 20 + len(body), abs(number), 0x2000 if first else 2,
                                 64, 17, 0, 0xc0000201, 0xc6336401)
            size = len(ip) + len(body)
            second = 1700000000 + (3 if timed and i == len(ids) else 0)
            # A per-host timeout is based on whole seconds. The first
            # fragment starts late in its second on these two-part inputs.
            micros = 900000 if timed and len(ids) == 2 and i == 1 else i * 100
            f.write(struct.pack(">IIII", second, micros, size, size) + ip + body)


def run(binary, root, options, *, mode=None, ips=False, config="engine/suricata.yaml"):
    with tempfile.TemporaryDirectory(dir=root) as out:
        cmd = [binary, "-c", config, "-l", out, "-S", root / "test.rules",
               "-k", "none", "--no-random"]
        if mode:
            cmd.extend(["--runmode", mode, "-r", root / "input.pcap",
                        "--set", "threading.detect-thread-ratio=0.02"])
        else:
            cmd.append("-T")
        if ips:
            cmd.append("--simulate-ips")
        for option in options:
            cmd.extend(["--set", option if option.startswith("exception-policy=") else "defrag." + option])
        proc = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
        if mode is None:
            return proc.returncode
        assert proc.returncode == 0, (binary, options, proc.stderr[-220:])
        events = [json.loads(line) for line in (Path(out) / "eve.json").read_text().splitlines()]
        stats = [e["stats"] for e in events if e["event_type"] == "stats"][-1]
        alerts = sorted((e["src_port"], e["alert"]["signature_id"]) for e in events if e["event_type"] == "alert")
        verdict = stats.get("ips", {})
        return (alerts, stats["defrag"], verdict.get("accepted"), verdict.get("blocked"),
                verdict.get("drop_reason", {}).get("defrag_memcap"), stats.get("exception_policy", {}).get("defrag"))


def host_timeouts(binaries, root):
    """Verify a three-second delay against the destination's longest matching prefix."""
    config = root / "host.yaml"
    base = Path("engine/suricata.yaml").read_text()
    profiles = (
        ("timeout: 2, address: [198.51.100.0/24]", False),
        ("timeout: 3, address: [198.51.100.1]", False),
        ("timeout: 4, address: [198.51.100.1]", True),
        ("timeout: 0, address: [198.51.100.1]", True),
        ("timeout: 2, address: [192.0.2.1]", True),
        ("address: [198.51.100.1], timeout: 2", True),
        ("timeout: 2, address: [198.51.100.0/24]", "timeout: 4, address: [198.51.100.1]", True),
        ("timeout: 2, address: [198.51.100.1]", "timeout: 4, address: [198.51.100.0/24]", False),
        ("timeout: 2, address: [198.51.100.1]", "timeout: 4, address: [198.51.100.1]", False),
    )
    for ipv6 in (False, True):
        capture(root / "input.pcap", ids=(1, -1), timed=True, ipv6=ipv6)
        for *entries, complete in profiles:
            text = "\ndefrag:\n  timeout: 60\n  host-config:\n" + "".join(
                f"    - subnet{i}: {{{entry}}}\n" for i, entry in enumerate(entries))
            if ipv6:
                text = text.replace("198.51.100.0/24", '"2001:db8:2::/64"').replace(
                    "198.51.100.1", '"2001:db8:2::1"').replace("192.0.2.1", '"2001:db8:1::1"')
            config.write_text(base + text)
            for mode in ("single", "autofp"):
                left, right = [run(binary, root, [], mode=mode, config=config) for binary in binaries]
                assert left == right, (text, mode, left, right)
                assert bool(left[0]) == complete, (text, mode, left)
    print(f"Matched {4 * len(profiles)} per-destination fragment timeout replays")


def check(*binaries):
    with tempfile.TemporaryDirectory(dir="target", prefix="defrag-") as tmp:
        root = Path(tmp).resolve()
        capture(root / "input.pcap")
        (root / "test.rules").write_text('alert udp any any -> any 9901 (content:"abcdefgh"; sid:34;)\n')
        row = run(binaries[0], root, ["hash-size=1"], mode="single")[1]["memuse"]
        reserved = run(binaries[0], root, ["hash-size=1", "prealloc=yes", "trackers=4"], mode="single")[1]["memuse"]
        # One hash row plus two dynamically allocated trackers versus
        # four reserved. Use differences to isolate the two charges.
        tracker = (reserved - row) // 2
        row -= 2 * tracker
        assert tracker > 0 and row > 0, (row, tracker)
        startup = [
            (["memcap=1"], 1), (["hash-size=1", f"memcap={row - 1}"], 1),
            (["hash-size=1", f"memcap={row}"], 0), (["timeout=0"], 1), (["timeout=86401"], 1),
            (["timeout=86400", "max-frags=0"], 0), (["trackers=bad", "hash-size=bad"], 0),
            (["hash-size=1", "trackers=4", f"memcap={reserved - 1}", "prealloc=yes"], 1),
            (["hash-size=1", "trackers=4", f"memcap={reserved}", "prealloc=yes"], 0),
            (["hash-size=1", "trackers=4", f"memcap={row}", "prealloc=no"], 0),
        ]
        for options, code in startup:
            for binary in binaries:
                assert run(binary, root, options) == code, (binary, options, code)
        cases = [["hash-size=1", f"memcap={row + n}"]
                 for n in (0, tracker - 1, tracker, 2 * tracker, 3 * tracker)]
        cases.extend([["max-frags=1"], ["max-frags=2"], ["prealloc=yes", "trackers=8"]])
        cases.extend(["hash-size=1", f"memcap={row}", f"memcap-policy={policy}"] for policy in
                     ("auto", "pass-packet", "drop-flow", "pass-flow", "bypass", "ignore", "invalid"))
        cases.extend(["hash-size=1", f"memcap={row}", f"exception-policy={policy}"] for policy in
                     ("auto", "pass-packet", "drop-flow", "pass-flow", "bypass", "ignore"))
        cases.extend([f"hash-size={rows}", f"memcap={rows * row + tracker}"] for rows in (2, 8, 127))
        for mode in ("single", "autofp"):
            for ips in (False, True):
                for options in cases:
                    left, right = [run(binary, root, options, mode=mode, ips=ips) for binary in binaries]
                    assert left == right, (mode, ips, options, left, right)
        # A timed-out tracker still consumes a fragment until a manager
        # sweep or a lookup on its hash row. In a one-row table every
        # packet does the latter, including unrelated datagrams.
        for last in (1, 2, 3):
            capture(root / "input.pcap", ids=(1, 2, last), timed=True)
            for rows in (1, 4096):
                options = [f"hash-size={rows}", "timeout=2", "max-frags=1"]
                left, right = [run(binary, root, options, mode="single") for binary in binaries]
                if rows == 4096 and last in (2, 3):
                    # The final packet retires a tracker on fragment
                    # exhaustion. The C manager can sample the row just
                    # before or just after retirement. Rust sweeps at EOF.
                    # Check both counts explicitly, then compare all other
                    # counters, including worker expirations, unchanged.
                    expected = 2 if last == 2 else 3
                    observed = left[1]["mgr"].pop("tracker_timeout")
                    actual = right[1]["mgr"].pop("tracker_timeout")
                    assert observed in (expected - 1, expected), (last, observed)
                    assert actual == expected, (last, actual)
                assert left == right, (last, options, left, right)
        print(f"Matched {len(startup)} defrag startup cases, {4 * len(cases)} tracker and fragment "
              "pool replays and six timed lookups")
        host_timeouts(binaries, root)


if __name__ == "__main__":
    check(*sys.argv[1:])
