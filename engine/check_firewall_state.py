"""Check host, address-pair and flow state across firewall tables."""
from collections import defaultdict
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from check_hostbits import fixture
from check_message_hooks import check_declarations, check_profiles, debug_config


OPTIONS = ("--set", "app-layer.protocols.http2.enabled=yes", "--set", "app-layer.protocols.doh2.enabled=yes")
DNS = "dns/dns-eve/input.pcap"
HTTP = "firewall/ruletype-firewall-88-default-accept-tx-pipeline/input.pcap"
H2 = "firewall/ruletype-firewall-245-lte-http2-request-body-segmented/input.pcap"
HOST = "hostbits:{},seen,src"
SOURCE = "xbits:{},seen,track ip_src"
PAIR = "xbits:{},seen,track ip_pair"


def declarations():
    hooks = (
        "ip:pre_flow", "ip:pre_stream", "ip:all", "ip:flow_start", "tcp:all", "udp:all",
        "http1:request_headers", "http:response_complete", "dns:request_complete",
        "tls:client_hello", "http2:stream:request_headers", "ssh:request_banner", "smtp:request_started",
    )
    conditions = (
        "hostbits:set,seen,src", "hostbits:isset,seen,dst", "xbits:set,seen,track ip_src",
        "xbits:isset,seen,track ip_dst", "xbits:unset,seen,track ip_pair", "xbits:isnotset,seen,track ip_pair",
        "flowbits:set,seen", "flowbits:isset,seen", "hostbits:noalert", "xbits:noalert",
        "flowbits:isnotset,seen", "flowbits:unset,seen", "flowbits:toggle,seen",
        "xbits:set,seen,track ip_pair", "xbits:isset,seen,track ip_pair",
    )
    return [f"accept:hook {hook} any any -> any any ({condition}; alert; sid:{sid};)"
            for sid, (hook, condition) in enumerate(((h, c) for h in hooks for c in conditions), 1)]


def hook_declarations():
    transport = ("ip", "ip4", "ip6", "ipv4", "ipv6", "tcp", "tcp-pkt", "tcp-stream",
                 "udp", "icmp", "icmpv4", "icmpv6", "igmp", "sctp", "ether", "arp", "pkthdr")
    selectors = [proto + suffix for proto in transport
                 for suffix in ("", ":all", ":filter", ":unknown", ":filter:late", ":request_started")]
    selectors += [proto + suffix for proto in ("dns", "tls", "ssh", "http1", "http2", "doh2")
                  for suffix in ("", ":pre_stream", ":pre_flow", ":all", ":flow_start", ":filter",
                                 ":request_started", ":stream:request_started", ":other:request_started",
                                 ":request_complete", ":response_started", ":response_complete",
                                 ":<request_started", ":<response_complete", ":<unknown")]
    selectors += [proto + suffix for proto in ("tcp", "tls", "http2", "doh2")
                  for suffix in (":", ":stream:", ":stream:all", ":stream:pre_flow", ":global:flow_start",
                                 ":stream:unknown", ":stream:request_headers", ":global:request_complete")]
    return [f"accept:hook {selector} any any -> any any (sid:{sid};)"
            for sid, selector in enumerate(selectors, 1)]


def packet_rule(proto, hook, condition, sid):
    action = "hook" if hook.startswith("pre") else "packet"
    options = condition + "; " if condition else ""
    return f"accept:{action} {proto}:{hook} any any -> any any ({options}alert; sid:{sid};)\n"


def packet_cases():
    fallback = packet_rule("ip", "all", "", 110)
    for sample in (DNS, HTTP):
        for proto in ("ip", "udp" if sample == DNS else "tcp"):
            for hook in ("flow_start", "pre_stream", "pre_flow", "all"):
                conditions = ("", "xbits:set,one,track ip_src", "hostbits:set,one,src", "flowbits:set,one")
                if hook != "pre_flow":
                    conditions += ("dsize:>0", "flow:to_server")
                for condition in conditions:
                    yield sample, (packet_rule(proto, hook, condition, 101) + fallback, "")

    for sample in (DNS, HTTP, H2):
        for bit in (HOST, SOURCE, PAIR):
            write, clear, flip, test, absent = map(bit.format, ("set", "unset", "toggle", "isset", "isnotset"))
            peer = test.replace("src", "dst")
            groups = [
                [("all", test)], [("all", absent)], [("all", absent + "; " + write)],
                [("all", test), ("all", write)], [("all", peer), ("all", write)],
                [("all", test + "; " + clear), ("all", write)], [("all", write), ("all", test)],
                [("all", absent + "; " + flip), ("all", test + "; " + flip)],
                [("flow_start", write), ("all", test)], [("flow_start", write), ("all", peer)],
            ]
            for hook in ("pre_stream", "pre_flow"):
                groups.extend([
                    [(hook, write), ("all", test)], [(hook, test), ("all", write)],
                    [(hook, absent + "; " + write), ("all", test)], [(hook, flip), ("all", test)],
                ])
            groups.extend([
                [("pre_flow", test), ("pre_stream", write), ("all", test)],
                [("pre_flow", absent + "; " + write), ("pre_stream", test), ("all", test)],
            ])
            for group in groups:
                source = "".join(packet_rule("ip", hook, condition, sid)
                                 for sid, (hook, condition) in enumerate(group, 101))
                yield sample, (source + fallback, "")


def transaction_cases():
    default = '\nfirewall:\n  policies:\n    app:\n      default-policy: ["accept:hook", "alert"]\n'
    header = "accept:hook ip:all any any -> any any (alert; sid:100;)\n"
    samples = (
        ("dns", DNS, "request_started", "request_complete", "response_complete"),
        ("http1", HTTP, "request_started", "request_complete", "response_complete"),
        ("http2:stream", H2, "request_started", "request_headers", "response_complete"),
        ("doh2:stream", "dns-over-http2/dns_over_https.pcap", "request_headers", "request_closed", "response_closed"),
        ("ssh", "ssh-hassh/input.pcap", "request_banner", "request_kex", "response_kex"),
        ("tls", "firewall/ruletype-firewall-151-tls-fragmented-hello-sni/input.pcap",
         "client_started", "client_hello", "server_hello"),
        ("imap", "imap-pipelined-responses/input.pcap", "request_started", "request_complete", "response_complete"),
        ("smtp", "smtp-ehlo-reset/input.pcap", "request_started", "request_complete", "response_complete"),
    )
    for app, sample, start, request, response in samples:
        # Generic bounds refer to the first and last progress values.
        # TLS, SSH and IMAP also expose parser-specific names.
        if app in ("tls", "ssh", "imap", "http1"):
            for bound in ("", "<"):
                for phase in ("request_started", "request_complete", "response_started", "response_complete"):
                    source = header + f"accept:hook {app}:{bound}{phase} any any -> any any (alert; sid:201;)\n"
                    yield sample, (source, default)

        for bit in (HOST, PAIR):
            write, flip, test, absent = map(bit.format, ("set", "toggle", "isset", "isnotset"))
            peer = test.replace("src", "dst")
            for group in (
                [(request, test)], [(request, absent)], [(start, write), (request, test)],
                [(request, write), (response, peer)], [(request, write), (response, test)],
                [(start, flip), (request, test)], [(request, test), (request, write)],
                [(request, absent + "; " + write), (request, test)],
                [(start, write), (response, peer + "; " + flip)],
            ):
                rules = "".join(f"accept:hook {app}:{stage} any any -> any any ({key}; alert; sid:{sid};)\n"
                                for sid, (stage, key) in enumerate(group, 101))
                yield sample, (header + rules, default)

        # Only the last candidate at a hook can run later defaults.
        # Check the effect of skipping a second candidate, including
        # one with an address that would have failed inspection.
        for hook in (start, request, response):
            first = header + f"accept:hook {app}:{hook} any any -> any any (alert; sid:101;)\n"
            yield sample, (first, default)
            for dst in ("any", "192.0.2.213"):
                for flag in ("", "hostbits:set,seen,src; "):
                    second = f"accept:hook {app}:{hook} any any -> {dst} any ({flag}alert; sid:102;)\n"
                    yield sample, (first + second, default)


def shared_state(native, root):
    # Native invariant only. The reference aborted during a combined
    # UDP firewall and detection run. Keep this out of the paired set.
    fixture(root / "hosts.pcap")
    config = root / "shared.yaml"
    config.write_text(debug_config())
    count = 0
    # The second exchange repeats the first 13 packets on IPv6. The
    # 2-second bit is present at its expiry and absent 1 us later.
    for bit, expected in (
        (HOST, [2, 5, 6, 11]),
        (SOURCE, [2, 5]),
        (PAIR, [2, 4, 5]),
        ("flowbits:{},seen", [2, 4, 5, 6, 7, 9, 11, 13]),
    ):
        write = bit.format("set")
        if bit.startswith("xbits"):
            write += ",expire 2"
        read = bit.format("isset").replace("src", "dst")
        for firewall_writes in (True, False):
            directory = root / f"shared{count}"
            directory.mkdir()
            add = f'content:"add"; {write};'
            check = f'content:"check"; {read};'
            fw, td = directory / "policy.rules", directory / "detection.rules"
            rules = f"accept:packet udp:all any any -> any any ({add} alert; sid:101;)\n" if firewall_writes else ""
            fw.write_text(rules + f"accept:packet udp:all any any -> any any ({check} alert; sid:102;)\n" +
                          packet_rule("ip", "all", "", 110))
            rules = "" if firewall_writes else f"alert udp any any -> any any ({add} sid:301;)\n"
            td.write_text(rules + f"alert udp any any -> any any ({check} sid:302;)\n")
            args = [native, "-c", config, "-l", directory, "--runmode=single", "--no-random",
                    "--init-errors-fatal", "-k", "none", "--simulate-ips", "--firewall-rules-exclusive", fw,
                    "-S", td, "-r", root / "hosts.pcap"]
            with (directory / "log").open("wb") as log:
                subprocess.run(args, cwd=directory, stdout=log, stderr=subprocess.STDOUT, timeout=60, check=True)
            alerts = defaultdict(list)
            with (directory / "eve.json").open() as lines:
                for event in map(json.loads, lines):
                    if event["event_type"] == "alert":
                        alerts[event["alert"]["signature_id"]].append(event["pcap_cnt"])
            assert alerts[101 if firewall_writes else 301] == [1, 3, 14, 16], (directory, alerts)
            assert alerts[102] == alerts[302] == expected + [i + 13 for i in expected], (directory, alerts)
            count += 1
    print(f"Checked {count} Rust firewall and detection state exchanges on IPv4 and IPv6", flush=True)


def check(programs):
    root = Path(tempfile.mkdtemp(prefix="firewall-state.", dir="target")).resolve()
    print(root, flush=True)
    check_declarations(programs, root, declarations(), options=OPTIONS)
    check_declarations(programs, root, hook_declarations(), options=OPTIONS)
    shared_state(programs[1], root)
    for name, cases in (("packet", packet_cases), ("transaction", transaction_cases)):
        directory = root / name
        directory.mkdir()
        check_profiles(programs, directory, cases(), f"{name} state", options=OPTIONS)


if __name__ == "__main__":
    check([Path(path).resolve() for path in sys.argv[1:]])
