"""Compare registered decoder and stream event spellings and packet selection."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from audit_records import compare
from check_application_records import counters, final
from check_event_rules import load
from check_shipped_rules import BASE, TESTS
from replay_corpus import replay


HEADERS = ("pkthdr", "ip", "ipv4", "ipv6", "tcp", "udp", "icmp", "tcp-pkt", "tcp-stream",
           "sctp", "http", "dns", "igmp", "arp", "ether")
CASES = [
    ("decode-unknown-1/input.pcap", "ethernet.unknown_ethertype"),
    ("bug-7146/input.pcap", "ipv4.unknown_protocol"),
    ("decode-too-small/test.pcap", "tcp.pkt_too_small"),
    ("decode-too-small/test.pcap", "udp.hlen_too_small"),
    ("bug-3286-02-linux-evasion/with_evasion_linux.pcap", "stream.pkt_invalid_timestamp"),
    ("sctp-max-chunks/sctp-max-chunks.pcap", "sctp.too_many_chunks"),
    ("sctp-pkt-too-small/input.pcap", "sctp.pkt_too_small"),
    ("bug-7414-decoder-event-01/ip_secopt.pcap", "ipv4.opt_invalid_len"),
    ("ipv4-truncated/truncated.pcap", "ipv4.trunc_pkt"),
    ("bug-7964-01/wrong-version-ipv4-ipv6.pcap", "ipv6.ipv4_in_ipv6_wrong_version"),
    ("bug-7964-02/wrong-version-ipv6-ipv6.pcap", "ipv6.ipv6_in_ipv6_wrong_version"),
]
DIAGNOSTICS = (r"(Warning|Error): (detect: (pcre_exec |pcre2_substring_copy_bynumber |"
               r"unknown decode event |decode-event keyword )|detect-parse: (protocol 'pkthdr'|'strict'))")


def short(name):
    namespace, event = name.split(".", 1)
    keyword = "decode-event" if namespace == "decoder" else "stream-event"
    return f"{keyword}:{event}"


def profiles(names):
    for proto in ("ip", "tcp", "udp", "tcp-stream", "ipv4", "ipv6", "sctp", "icmp"):
        yield proto, [(proto, option) for name in names for option in (short(name), "engine-event:" + name)], []
    yield "case", [("ip", option) for name in names for option in
                   (short(name).split(":")[0] + ":" + name.split(".", 1)[1].upper(),
                    "engine-event:" + name.upper())], []
    headers = HEADERS + ("icmpv6", "icmpv4", "ssh", "tls", "http2", "smtp", "ntp", "ftp", "modbus",
                         "smb", "ftp-data", "tftp", "quic", "bittorrent-dht")
    keys = ["decode-event:ipv4.trunc_pkt", "engine-event:decoder.ipv4.trunc_pkt",
            "stream-event:pkt_invalid_timestamp", "engine-event:stream.pkt_invalid_timestamp"]
    yield "headers", [(proto, key) for proto in headers for key in keys], []
    second = keys + ["ttl:42", "flow:to_server", "flowbits:set,seen", 'content:"a"',
                     "threshold:type limit, track by_rule, count 1, seconds 1", "dsize:0", "prefilter"]
    yield "combined", [(h, keys[0] + "; " + k) for h in ("pkthdr", "ip", "tcp") for k in second], []
    errors = [("ip", key) for key in (
        "stream-event:XX", "decode-event:bad", "engine-event:BAD +stuff", "decode-event:ipv4.pkt-too-small",
        "engine-event:decoder.udp.hlen_invalid", "decode-event:udp.hlen_invalid", "decode-event:UDP.HLEN_INVALID",
        "stream-event:est_synack_resend_with_different_ack", "stream-event:3whs_synack_resend_with_different_ack",
        "engine-event:stream.est_synack_resend_with_different_ack", "stream-event:3WHS_SYNACK_RESEND_WITH_DIFFERENT_ACK",
        "engine-event:" + "x" * 130 + ".b", "decode-event:" + "x" * 64)]
    yield "errors", errors, []
    yield "strict", errors, ["--strict-rule-keywords"]
    for key in ("stream-event", "decode-event", "engine-event"):
        yield "strict-" + key, errors, ["--strict-rule-keywords=" + key]


def declarations(programs, work):
    source = programs[0].with_name("decode-events.c").read_text()
    names = sorted(set(re.findall(r'"((?:decoder|stream)\.[^"]+)"', source)))
    assert len(names) >= 225, len(names)
    rules = work / "input.rules"
    total = count = 0
    for label, cases, options in profiles(names):
        rules.write_text("".join(f"alert {proto} any any -> any any ({key}; sid:{i};)\n"
                                 for i, (proto, key) in enumerate(cases, 1)) +
                         "alert ip any any -> any any (sid:50000;)\n")
        ref, native = [load(program, work, rules, options, DIAGNOSTICS) for program in programs]
        if ref != native:
            changed = [cases[i - 1] for i in sorted(ref[2] ^ native[2])[:5]]
            raise AssertionError((label, ref[:2], native[:2], changed,
                                  (ref[3] - native[3]).most_common(3), (native[3] - ref[3]).most_common(3)))
        if label in ("ip", "case"):
            assert ref[1] == (1, len(cases) + 1, 0, 0), ref[1]
        count += 1
        total += len(cases)
    print(f"Matched {total} declarations over {count} profiles and {len(names)} registered packet events", flush=True)
    return names


def analysis(programs, work, names):
    keys = ["decode-event:ipv4.trunc_pkt", "engine-event:decoder.ipv4.trunc_pkt",
            "stream-event:pkt_invalid_timestamp", "engine-event:stream.pkt_invalid_timestamp"]
    headers = HEADERS + ("tls", "smtp", "smb", "ssh", "ftp", "pgsql", "ntp", "ike", "quic")
    cases = [(h, k) for h in headers for k in keys if h != "pkthdr" or k == keys[0]]
    second = keys + ["dsize:0", "ttl:42", "flow:to_server", 'content:"a"',
                     "threshold:type limit,track by_rule,count 1,seconds 1"]
    cases += [("ip", a + "; " + b) for a in keys for b in second]
    cases += [("ip", k) for name in names for k in (short(name), "engine-event:" + name)]
    rules = work / "analysis.rules"
    rules.write_text("".join(f"alert {header} any any -> any any ({option}; sid:{i};)\n"
                             for i, (header, option) in enumerate(cases, 1)))
    reports = []
    for side, prog in enumerate(programs):
        out = work / f"analysis-{side}"
        out.mkdir()
        run = subprocess.run([prog, "--engine-analysis", "-v", "-l", out, "-c", BASE, "-S", rules,
                              "--set", "engine-analysis.rules=yes", "--set", "app-layer.protocols.pgsql.enabled=yes"],
                             cwd=out, text=True,
                             capture_output=True, check=True, timeout=60)
        summary = [line.split(" [", 1)[0] for line in (run.stdout + run.stderr).splitlines()
                   if "signatures processed" in line]
        rows = [json.loads(line) for line in (out / "rules.json").read_text().splitlines()]
        assert len(rows) == len(cases) and len(summary) == 1, (side, len(rows), summary)
        reports.append((summary, rows))
    (ref, a), (native, b) = reports
    assert ref == native, (ref, native)
    for x, y in zip(a, b):
        if x != y:
            raise AssertionError((x["id"], {k: (x.get(k), y.get(k)) for k in x.keys() | y.keys()
                                            if x.get(k) != y.get(k)}))
    print(f"Matched engine analysis and {len(cases)} packet event rules.json records", flush=True)


def packet_rules(name):
    full = name if name.startswith("stream.") else "decoder." + name
    options = (short(full), "engine-event:" + full)
    for proto in HEADERS:
        for option in options:
            if proto != "pkthdr" or option.startswith("decode-event:"):
                yield f"{proto} any any -> any any", option
    yield "ip any any -> any any", options[0] + "; " + options[0]
    yield "ip any any -> any any", options[0] + "; " + options[1]
    yield "ip any any -> any any", options[0] + "; decode-event:udp.hlen_invalid"
    yield "ip 192.0.2.7 any -> any any", options[0]
    yield "tcp any 0 -> any 0", options[0]
    yield "udp any 111 -> any any", options[1]


def event_counters(path):
    result = counters(path)
    result.update((key, value) for key, value in final(path).items() if key.startswith("detect.alert"))
    return result


def packets(programs, work):
    rules = work / "input.rules"
    cfg = work / "input.yaml"
    config = BASE.read_text().replace("threaded: yes", "threaded: no")
    total = pairs = 0
    for capture, name in CASES:
        rules.write_text("".join(f"alert {header} ({option}; sid:{i};)\n"
                                 for i, (header, option) in enumerate(packet_rules(name), 1)))
        for ips, limit in ((False, None), (True, None), (False, 3)):
            cfg.write_text(config + (f"\npacket-alert-max: {limit}\n" if limit else ""))
            paths = []
            for side, prog in enumerate(programs):
                out = work / f"{pairs}.{side}"
                code = replay(prog, cfg, TESTS / capture, out, rules=rules, simulate_ips=ips)
                if code:
                    raise AssertionError((name, ips, side, code, (out / "log").read_text()[-500:]))
                paths.append(out / "eve.json")
            diff, count, _ = compare(*paths)
            a, b = map(event_counters, paths)
            if diff or a != b or not count:
                fields = [(k, a.get(k), b.get(k)) for k in a.keys() | b.keys() if a.get(k) != b.get(k)]
                raise AssertionError((name, ips, limit, count, diff, fields[:5]))
            total += count
            pairs += 1
    print(f"Matched {total} EVE records and counters over {pairs} packet event replays")


if __name__ == "__main__":
    binaries = [Path(s).resolve() for s in sys.argv[1:]]
    assert len(binaries) == 2
    work = Path(tempfile.mkdtemp(prefix="engine-events.", dir="target")).resolve()
    print(work, flush=True)
    registered = declarations(binaries, work)
    analysis(binaries, work, registered)
    packets(binaries, work)
