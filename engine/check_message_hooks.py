"""Compare offline message firewall hooks, inherited policies and diagnostics."""
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from audit_records import compare
from check_application_records import counters, final
from check_shipped_rules import BASE, TESTS
from check_transport_modes import prepare


STATES = ("request_started", "request_complete", "response_started", "response_complete")
SAMPLES = [
    ("krb5", "krb5-probing/krb.pcap"),
    ("krb5", "krb5-krb5_msg_type/input.pcap"),
    ("krb5", "krb5-request-frag-log/krb5-frag.pcap"),
    ("sip", "sip-body-frames/public-cloudshark-sip-s0.pcap"),
    ("sip", "sip-tcp-method/sip-tcp.pcap"),
    ("sip", "sip-tcp-options-update/input.pcap"),
    ("sip", "sip-tcp-trickled-headers/input.pcap"),
    ("ike", "ikev1-rules/ikev1-isakmp-main-mode.pcap"),
    *(("quic", f"quic-{name}/input.pcap") for name in ("v2", "cyu", "ack3", "alerts", "frag-unordered")),
    *(("dhcp", f"dhcp-{name}/input.pcap") for name in (
        "eve-extended", "pad-leasetime", "malformed-options", "option-52-overload")),
    ("tftp", "output-eve-tftp-01/input.pcap"),
    ("tftp", "tftp-tx-handling-wrq/input.pcap"),
    ("dns", "dns/dns-eve/input.pcap"),
    ("mdns", "ipv6-evasion/ipv6-malformed-fragments-9/frag-9.pcap"),
    ("bittorrent-dht", "bittorrent-dht/input.pcap"),
    *(("llmnr", f"llmnr/llmnr-{name}/input.pcap") for name in (
        "udp", "tcp", "tcp-reassembly", "authority-additional", "hostname-match", "sticky-buffers")),
]


def declarations(programs, root):
    fields = {
        "krb5": ["flow:to_server", "flow:to_client", "krb5_msg_type:10", "krb5_err_code:0",
                 "krb5.cname; bsize:>0", "krb5.sname; bsize:>0", "krb5.ticket_encryption:18",
                 "app-layer-event:krb5.malformed_data", "app-layer-event:krb5.weak_encryption"],
        "sip": [*(f"sip.{field}; bsize:>0" for field in (
            "method", "uri", "protocol", "request_line", "response_line", "stat_code", "stat_msg",
            "to", "from", "user_agent", "via", "content_length", "content_type")),
            "sdp.media.media; bsize:>0", "app-layer-event:sip.invalid_data", "flow:to_server",
            "app-layer-state:request_started"],
        "ike": ["ike.exchtype:2", "ike.vendor; bsize:>0", "app-layer-event:ike.malformed_data",
                "flow:to_server", "app-layer-state:request_started"],
        "quic": [*(f"quic.{field}; bsize:>0" for field in ("version", "ua", "sni", "cyu.hash", "cyu.string")),
                 "app-layer-event:quic.error_on_data", "flow:to_client", "app-layer-state:response_complete"],
        "dns": ["dns.query; bsize:>0", "dns.opcode:0", "dns.query.name; bsize:>0",
                "dns.answer.name; bsize:>0", "dns.rrtype:1", "dns.rcode:0", "app-layer-event:dns.malformed_data"],
        "dhcp": ["dhcp.leasetime:20", "dhcp.renewal_time:10", "dhcp.rebinding_time:>5",
                 "app-layer-event:dhcp.malformed_options", "app-layer-event:dhcp.truncated_options"],
        "tftp": ['content:"test"'],
        "mdns": ["app-layer-event:mdns.malformed_data"],
        "llmnr": ["app-layer-event:llmnr.invalid_opcode"],
        "bittorrent-dht": ["app-layer-event:bittorrent-dht.malformed_packet"],
        "snmp": ["snmp.version:1", "snmp.pdu_type:0", "snmp.usm; bsize:>0", "snmp.community; bsize:>0",
                 "app-layer-event:snmp.malformed_data"],
        "ntp": ["ntp.version:3", "app-layer-event:ntp.malformed_data"],
    }
    for name in ("dns", "mdns", "llmnr"):
        fields[name].extend(f"{name}.{section}.rrname; bsize:>0" for section in ("queries", "answers", "response"))
    for name in ("dhcp", "tftp"):
        fields[name].extend(["flow:to_server", "flow:to_client", "dsize:10"])
    for name in ("dns", "bittorrent-dht", "dhcp", "tftp"):
        fields[name].extend(f"app-layer-state:{state}" for state in ("request_started", "request_complete"))
    rows = [f"{name}:{state} any any -> any any ({key}; alert; sid:{i};)"
            for i, (name, state, key) in enumerate(
                ((name, s, k) for name, keys in fields.items() for k in keys for s in STATES), 1)]
    check_declarations(programs, root, [f"accept:hook {row}" for row in rows])


def check_declarations(programs, root, rows, *, firewall=True, options=()):
    rules = root / "input.rules"
    first = "accept:hook ip:all" if firewall else "alert ip"
    rules.write_text(f"{first} any any -> any any (sid:50000;)\n" + "".join(f"{row}\n" for row in rows))
    selector = ["--simulate-ips", "--firewall-rules-exclusive"] if firewall else ["-S"]
    results = []
    for prog in programs:
        run = subprocess.run([prog, "-T", "-v", "-c", BASE, "-l", root, "--runmode=single", *options,
                              *selector, rules], cwd=root, text=True, capture_output=True, timeout=60)
        log = run.stdout + run.stderr
        rejected = set(map(int, re.findall(r"error parsing signature .*?sid:(\d+);", log)))
        # Line one is the known valid control. Each following row uses
        # its one-based index in the matrix as the signature ID.
        rejected.update(int(n) - 1 for n in re.findall(r"error parsing signature at .*?input\.rules:(\d+):", log))
        assert all(1 <= sid <= len(rows) for sid in rejected), rejected
        messages = Counter(line.split(" [", 1)[0] for line in log.splitlines()
                           if re.match(r"(Warning|Error): detect-(parse|flow|flowbits):", line))
        assert run.returncode == 1 and 0 < len(rejected) < len(rows), (prog, run.returncode, len(rejected))
        results.append((rejected, messages))
    (a, left), (b, right) = results
    assert a == b, [rows[i - 1] for i in sorted(a ^ b)[:5]]
    assert left == right, (left - right, right - left)
    kind = "firewall" if firewall else "detection"
    print(f"Matched {len(rows)} {kind} declarations, including {len(a)} rejections and diagnostics", flush=True)


def policy(app, actions="accept:hook", phases=range(4), options=None):
    rules = "accept:hook ip:all any any -> any any (sid:100;)\n"
    for i in phases:
        action = actions if isinstance(actions, str) else actions[i]
        fields = options[i] + "; " if options and i in options else ""
        rules += f"{action} {app}:{STATES[i]} any any -> any any ({fields}alert; sid:{101 + i};)\n"
    return rules


def profiles(app, *, tests=None, packet=True):
    for action, hook in (("accept:hook", "all"), ("drop:packet", "all"), ("drop:packet", "pre_flow")):
        yield f"{action} ip:{hook} any any -> any any (alert; sid:100;)\n", ""
    for action in ("accept:hook", "accept:tx", "accept:packet", "accept:flow", "drop:flow", "drop:packet"):
        if packet or not action.endswith(":packet"):
            yield policy(app, action), ""
    for phases in ((), (0, 2), (1, 3)):
        yield policy(app, phases=phases), ""
    for actions in (("accept:hook", "accept:tx", "accept:hook", "drop:flow"),
                    ("accept:hook", "drop:packet", "accept:hook", "accept:tx")):
        if packet or "drop:packet" not in actions:
            yield policy(app, actions), ""
    yield policy(app, phases=(1, 3)).replace(":request_complete", ":<request_complete").replace(
        ":response_complete", ":<response_complete"), ""
    if tests is not None:
        for options in tests:
            yield policy(app, options=options), ""
    elif app == "krb5":
        for options in ({1: "krb5_msg_type:10", 3: "krb5_msg_type:11"},
                        {1: "krb5_err_code:0", 3: "krb5_err_code:>0"},
                        {3: "krb5.cname; bsize:>0"}, {3: "krb5.sname; bsize:>0"},
                        {0: "app-layer-event:krb5.malformed_data", 2: "app-layer-event:krb5.weak_encryption"}):
            yield policy(app, options=options), ""
    elif app == "sip":
        for request, response in (("sip.method; bsize:>0", "sip.stat_code; bsize:>0"),
                                  ('sip.method; content:"OPTIONS"', "sip.stat_msg; bsize:>0"),
                                  ("sip.uri; bsize:>0", "sdp.media.media; bsize:>0")):
            yield policy(app, options={0: request, 2: response}), ""
    elif app == "ike":
        yield policy(app, options={0: "ike.vendor; bsize:>0"}), ""
        yield policy(app, options={1: "ike.exchtype:2", 3: "ike.exchtype:2"}), ""
    elif app == "quic":
        for field in ("version", "ua", "sni", "cyu.hash", "cyu.string"):
            yield policy(app, options={0: f"quic.{field}; bsize:>0"}), ""
    elif app == "dhcp":
        for event in ("malformed_options", "truncated_options"):
            yield policy(app, options={0: f"app-layer-event:dhcp.{event}"}), ""
        for field in ("leasetime", "renewal_time", "rebinding_time"):
            yield policy(app, options={3: f"dhcp.{field}:>0"}), ""
    elif app == "tftp":
        for key in ('content:"|00|"; startswith', 'content:"missing.invalid"'):
            yield policy(app, options={0: key}), ""
    elif app == "bittorrent-dht":
        yield policy(app, options={0: "app-layer-event:bittorrent-dht.malformed_packet"}), ""
    else:
        for test in ("bsize:>0", 'pcre:"/^./"', 'content:"never.invalid"'):
            yield policy(app, options={1: f"{app}.queries.rrname; {test}"}), ""
    if app in ("krb5", "dns", "dhcp", "sip"):
        # A completion default that alerts can retire a start match
        # before the explicit alert is delivered to the packet logger.
        for phases in ((0,), (2,), (0, 2), (1, 3)):
            yield policy(app, phases=phases), '\nfirewall:\n  policies:\n    app:\n      default-policy: ["accept:hook", "alert"]\n'
    for settings in ('default-policy: ["accept:hook", "alert"]',
                     f'{app}:\n        default-policy: ["accept:hook", "alert"]',
                     f'{app}:\n        request-started: ["accept:hook"]\n'
                     '        request-complete: ["accept:tx", "alert"]\n'
                     '        response-started: ["accept:flow", "alert"]'):
        yield policy(app, phases=()), f"\nfirewall:\n  policies:\n    app:\n      {settings}\n"


def statistics(path):
    result = counters(path)
    result.update((key, value) for key, value in final(path).items()
                  if key.startswith(("detect.alert", "firewall.")))
    return result


def normalize(path, event):
    # The shared IKEv1 logger iterates a HashSet. IKEv2 uses an ordered vector.
    ike = event.get("ike", {})
    if ike.get("version_major") == 1 and "payload" in ike:
        ike["payload"].sort()


def replay(programs, root, config, rules, capture, index, options=()):
    paths = []
    for side, prog in enumerate(programs):
        out = root / f"case{index}.{side}"
        out.mkdir()
        args = [prog, "-c", config, "-l", out, "--runmode=single", "--no-random", "--init-errors-fatal",
                "-k", "none", "--simulate-ips", "--firewall-rules-exclusive", rules, "-r", TESTS / capture, *options]
        with (out / "log").open("wb") as log:
            subprocess.run(args, cwd=out, stdout=log, stderr=subprocess.STDOUT, timeout=60, check=True)
        paths.append(out)
    a, b = paths
    # A defaults-only policy has no loaded signatures to report.
    if rules.stat().st_size:
        assert json.loads((a / "firewall.json").read_text()) == json.loads((b / "firewall.json").read_text()), (
            capture, index, "firewall.json")
    else:
        assert not any((out / "firewall.json").exists() for out in paths), (capture, index, "firewall.json")
    return compare_logs(paths, capture, index)


def compare_logs(paths, capture, index):
    left, right = (out / "eve.json" for out in paths)

    def expected(path, event):
        normalize(path, event)
        if event.get("event_type") != "alert" or "pgsql" not in event:
            return
        # The reference alert logger can ignore the password setting.
        # Require the native redaction marker, without reading or printing
        # the value. Leave transaction logs and every other field strict.
        request = event["pgsql"].get("request", {})
        if "password" in request:
            assert path == left, (capture, index, "unredacted PostgreSQL alert")
            del request["password"]
            request["password_redacted"] = True

    diff, records, _ = compare(left, right, transform=expected)
    assert records and not diff, (capture, index, diff)
    x, y = statistics(left), statistics(right)
    assert x == y, (capture, index, [(k, x.get(k), y.get(k)) for k in x.keys() | y.keys() if x.get(k) != y.get(k)][:8])
    size = 0
    for log in ("fast.log", "alert-debug.log"):
        c, rust = ((out / log).read_bytes() for out in paths)
        assert c == rust, (capture, index, log, len(c), len(rust))
        size += len(c)
    return records, size


def check(programs):
    root = Path(tempfile.mkdtemp(prefix="message-hooks.", dir="target")).resolve()
    print(root, flush=True)
    declarations(programs, root)
    prepare(root)
    samples = [*SAMPLES, ("krb5", root / "kdc-request.pcap")]
    cases = ((capture, profile) for app, capture in samples for profile in profiles(app))
    check_profiles(programs, root, cases, "firewall")


def debug_config():
    base = BASE.read_text().replace("threaded: yes", "threaded: no")
    return base.replace("- alert-debug:\n      enabled: no", "- alert-debug:\n      enabled: yes")


def check_profiles(programs, root, cases, name, *, options=(), logger=None):
    base = debug_config()
    if logger:
        base = base.replace("        - flow\n", f"        - {logger}\n        - flow\n")
    count = total = size = 0
    for capture, (source, settings) in cases:
        rules = root / f"{count}.rules"
        rules.write_text(source)
        config = root / f"{count}.yaml"
        config.write_text(base + settings)
        records, length = replay(programs, root, config, rules, capture, count, options)
        total += records
        size += length
        count += 1
    print(f"Matched {count} {name} policies, {total} EVE records, counters and {size} text log bytes")


if __name__ == "__main__":
    check([Path(path).resolve() for path in sys.argv[1:]])
