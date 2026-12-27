"""Compare external threshold syntax, precedence and packet verdicts."""
from itertools import product, zip_longest
from pathlib import Path
import subprocess
import sys
import tempfile

from check_flow_memory import CASE, events, prefix, replay
from check_packet_rules import signature


EVENT = "event_filter gen_id 1, sig_id 1, type limit, track by_src, count 2, seconds 60"
RATE = ("rate_filter gen_id 1, sig_id 1, track by_src, count 1, seconds 60, "
        "new_action drop, timeout 10")
SUPPRESS = "suppress gen_id 1, sig_id 1"
ADDRESS = SUPPRESS + ", track by_src, ip 10.0.0.0/25"
RULES = (signature("udp", "dsize:6;", 1) +
         signature("udp", "dsize:6; threshold:type limit, track by_src, count 2, seconds 60;", 2) +
         signature("udp", "dsize:6; gid:2;", 3))


def directives():
    for line in (EVENT, RATE, ADDRESS):
        yield line
        yield line.upper()
        yield line.replace(" ", "")
        yield line + " # trailing comment"
        yield "# comment\n" + line
        yield line.replace("gen_id 1, sig_id 1", "sig_id 1, gen_id 1")
        yield line.replace("gen_id 1", "gen_id 0")
        yield line.replace("sig_id 1", "sig_id 0")
        yield line.replace("1, sig_id 1", "0, sig_id 0")
        for space in ("\n", "  \r\n", "\n# comment\n"):
            yield line.replace(", sig_id", ", \\" + space + " sig_id")
        for track in ("by_rule", "by_both", "by_either", "by_flow", "by_dst"):
            yield line.replace("by_src", track)
    for line in (EVENT, RATE):
        for value in ("0", "+60", "1h", "4294967295", "00060"):
            yield line.replace("seconds 60", f"seconds {value}")
        yield line.replace("count 1", "count 0").replace("count 2", "count 0")
    for action in ("sdrop", "log", "alert", "pass"):
        yield RATE.replace("drop", action)
    for kind in ("both", "threshold", "backoff"):
        yield EVENT.replace("limit", kind)
    yield EVENT.replace("count 2, seconds 60", "seconds 60, count 2")
    yield EVENT.replace("event_filter", "threshold")
    yield SUPPRESS
    for ip in ("any", "[10.0.0.0/24, 192.0.2.2]", "10.0.0.0/24,192.0.2.2",
               "!10.0.0.0/24", "[10.0.0.0/24,!10.0.0.1]", "2001:db8::/64", "$HOME_NET"):
        yield ADDRESS.replace("10.0.0.0/25", ip)


def startup(binaries, root):
    config = root / "check.yaml"
    config.write_text('%YAML 1.1\n---\nunix-command: {enabled: no}\n'
                      'vars:\n  address-groups:\n    HOME_NET: "10.0.0.0/24"\n')
    rules = root / "test.rules"
    firewall = root / "firewall.rules"
    firewall.write_text("accept:flow icmp:flow_start any any -> any any (itype:8; alert; sid:1;)\n")
    threshold = root / "threshold.config"
    pairs = failed = 0
    for fw in (False, True):
        rules.write_text(signature("udp", "dsize:6;", 2 if fw else 1))
        extra = ["--simulate-ips", "--firewall-rules-exclusive", firewall] if fw else []
        wildcards = [line.replace("sig_id 1", "sig_id 0") for line in (EVENT, RATE, ADDRESS)]
        for line in ([None, EVENT, RATE, ADDRESS, SUPPRESS, *wildcards] if fw else directives()):
            if line is not None:
                threshold.write_text(line + "\n")
            path = threshold if line is not None else root / "absent"
            args = ["-c", config, "-T", "-S", rules, "-l", root, "--set", f"threshold-file={path}", *extra]
            codes = [subprocess.run([b, *args], capture_output=True, timeout=30).returncode
                     for b in binaries]
            assert codes[0] == codes[1] and codes[0] in (0, 1), (line, fw, codes)
            pairs += 1
            failed += codes[0]
    assert 0 < failed < pairs
    return pairs, failed


def profiles():
    # Keep an existing rule filter in the set when applying a wildcard.
    for line in (EVENT, RATE, ADDRESS):
        for scope in ("1, sig_id 1", "1, sig_id 0", "0, sig_id 0"):
            yield RULES, line.replace("1, sig_id 1", scope)
    for first, second in product((EVENT, RATE, ADDRESS, SUPPRESS), repeat=2):
        yield RULES, first + "\n" + second
    yield RULES, ADDRESS + ",10.0.0.128/26"
    yield RULES, RATE.replace("seconds 60", "seconds 0")
    # A rule-wide suppression clears the alert bit. An address match
    # suppresses the alert before the rate window gets updated.
    for original, action, suppress in product(("alert", "drop", "pass"),
                                              ("alert", "drop", "pass", "sdrop", "log"),
                                              (SUPPRESS, ADDRESS)):
        rule = signature("udp", "dsize:6;").replace("alert udp", f"{original} udp")
        yield rule, suppress + "\n" + RATE.replace("drop", action)
    for flag in ("noalert", "flowbits:noalert", "alert"):
        rule = f"pass udp any any -> any any (dsize:6; {flag}; sid:1;)\n"
        yield rule, EVENT
        yield rule, SUPPRESS


def check(*binaries):
    with tempfile.TemporaryDirectory(prefix="threshold-config.") as tmp:
        root = Path(tmp)
        parsed, failed = startup(binaries, root)
        capture = root / "input.pcap"
        prefix(capture)
        rules, threshold = root / "test.rules", root / "threshold.config"
        pairs = alerts = blocked = 0
        for (text, config), inline in product(profiles(), (False, True)):
            rules.write_text(text)
            threshold.write_text(config + "\n")
            with tempfile.TemporaryDirectory(dir=root) as out:
                paths = [replay(binary, Path(out) / str(i), capture, CASE / "suricata.yaml",
                                [], inline, rules, threshold) for i, binary in enumerate(binaries)]
                for index, (left, right) in enumerate(zip_longest(*map(events, paths))):
                    assert left == right, (pairs, text, config, inline, index, left, right)
                alerts += left["detect.alert"]
                blocked += left.get("ips.blocked", 0)
            pairs += 1
        assert alerts and blocked
        print(f"Matched {parsed} threshold startup cases including {failed} expected failures, "
              f"{pairs} replays, {alerts} counted alerts and {blocked} blocked packets")


if __name__ == "__main__":
    check(*sys.argv[1:])
