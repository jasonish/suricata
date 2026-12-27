"""Check threshold parsing, suppression, and the action of packet filters."""
from itertools import product, permutations
from pathlib import Path
import sys
import tempfile

from check_flow_memory import CASE, check, prefix
from check_packet_rules import check_declarations, signature


def declarations():
    trackers = "by_src by_dst by_flow by_rule by_both by_either".split()
    for kind, by in product(["threshold", "limit", "both", "backoff"], trackers):
        yield signature("tcp", f"threshold:type {kind}, track {by}, count 2, seconds 3;")
        if kind == "backoff":
            yield signature("tcp", f"threshold:type {kind}, track {by}, count 2, multiplier 3;")
    for count, factor in [(0, 2), (1, 0), (1, 1), (1, 65535), (1, 65536), (65535, 2), (65536, 2)]:
        yield signature("udp", f"threshold:type backoff, track by_flow, count {count}, multiplier {factor};")
    for by in trackers:
        yield signature("tcp", f"detection_filter:track {by}, count 2, seconds 3;")
    protocols = "ip tcp tcp-pkt tcp-stream udp icmp sctp ipv4 ipv6 http smtp dns tls ssh".split()
    for proto, port in product(protocols, ["src_port", "dst_port", "bad"]):
        yield signature(proto, f"detection_filter:track by_dst, count 2, seconds 3, unique_on {port};")
    for fields in permutations(["track by_src", "count 10", "seconds 60", "unique_on src_port"]):
        yield signature("udp", "detection_filter:" + ",".join(fields) + ";")
    for count, seconds in [("0", "2"), ("10", "0"), ("0", "0"), ("4294967295", "30"),
                           ("4294967296", "20"), ("+1", "20"), ("1", "+2"), ("1", "-1")]:
        for prefix in ["threshold:type limit, ", "threshold:type threshold, ",
                       "threshold:type both, ", "detection_filter:"]:
            yield signature("udp", f"{prefix}track by_src, count {count}, seconds {seconds};")
    for proto, prefix in product(("ip", "udp", "tcp", "http"), ("", "flow:to_server;")):
        for a, b in product(["threshold:type limit,", "detection_filter:"], repeat=2):
            yield signature(proto, f"{prefix}{a}track by_src,count 1,seconds 2;{b}track by_dst,count 2,seconds 1;")


def main(binaries):
    with tempfile.TemporaryDirectory(prefix="threshold-", dir="target") as tmp:
        root = Path(tmp)
        tested = check_declarations(*binaries, root, declarations)
        capture = root / "input.pcap"
        prefix(capture)
        rules = root / "test.rules"
        config = CASE / "suricata.yaml"
        conditions = [
            "threshold:type limit, track by_src, count 0, seconds 0;",
            "threshold:type both, track by_src, count 0, seconds 0;",
            "threshold:type threshold, track by_src, count 0, seconds 0;",
            "threshold:type threshold, track by_dst, count 3, seconds 0;",
            "threshold:type limit, track by_both, count 2, seconds 1;",
            "threshold:type backoff, track by_flow, count 1, multiplier 2;",
            "detection_filter:track by_dst, count 1, seconds 1, unique_on src_port;",
            "detection_filter:track by_flow, count 1, seconds 1;",
        ]
        rules.write_text("".join(signature("udp", field, sid)
                                 for sid, field in enumerate(conditions, 1)))
        inline = check(root, binaries, "inline-", capture, config, [], rules=rules)
        rules.write_text("".join(signature("udp", "dsize:6;", sid) for sid in range(1, 6)))
        threshold = root / "threshold.config"
        threshold.write_text(
            "event_filter gen_id 1, sig_id 1, type limit, track by_src, count 2, seconds 60\n"
            "threshold gen_id 1, sig_id 2, type both, track by_dst, count 3, seconds 60\n"
            "suppress gen_id 1, sig_id 3, track by_src, ip 10.0.0.0/25\n"
            "rate_filter gen_id 1, sig_id 4, track by_src, count 1, seconds 60, new_action drop, timeout 10\n"
            "rate_filter gen_id 1, sig_id 5, track by_both, count 1, seconds 60, new_action drop, timeout 5\n")
        external = check(root, binaries, "external-", capture, config, [], True, rules, threshold)
        print(f"Matched {tested} threshold declarations, {inline['detect.alert']} inline alerts and "
              f"{external['detect.alert']} external filter alerts")


if __name__ == "__main__":
    main(sys.argv[1:3])
