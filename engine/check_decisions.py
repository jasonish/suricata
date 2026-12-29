"""Compare rule decisions, alert delivery and final packet counters."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import subprocess
import sys
import tempfile

from check_app_protocol import web
from check_application_actions import CONFIG, replay
from check_protocol_packets import compare_order
from replay_corpus import SETTINGS


# Single-worker runs keep the tunnel root and its children in order.
FW = "firewall/ruletype-firewall-"
IPS = "--simulate-ips -k none"
PICKUP = "--set stream.midstream=true"
BROWSER = "../eve-metadata-01-alert/80000000-037-PTP_Example_IPv4_HTTP_Session-PUBLIC-tp-01-TEST1.pcap"
CASES = [
    ("alert-max/alert-max-default", "input.pcap", ""),
    ("cond-log-dns-dig", "input.pcap", ""),
    # In AutoFP either of the first two independently scheduled
    # flows can cross the distinct port threshold. With one worker
    # the exact packet and the number of alerts must agree.
    ("detection_filter-distinct-dstport", "input.pcap", ""),
    ("detection_filter-distinct-dstport-no-dups", "input.pcap", ""),
    ("detection_filter-distinct-srcport", "input.pcap", ""),
    ("detection_filter-distinct-srcport-no-dups", "input.pcap", ""),
    ("cond-log-http-testmyids", "../flowbit-oring/input.pcap", ""),
    ("eve-metadata", "testmyids.pcap", ""),
    ("eve-metadata-02-pass", BROWSER, PICKUP),
    ("eve-metadata-03-noalert", BROWSER, PICKUP),
    ("flowint-add-overflow", "../tls/tls-subjectaltname/input.pcap", "-k none"),
    ("transform-base64-7296", "input.pcap", "-k none"),
    ("tls/tls-fingerprint-alert", "input.pcap", ""),
    ("tls-extra-alert", "input.pcap", IPS),
    ("bug-2576-02-ips", "temp1.pcap", "--simulate-ips"),
    ("bug-8336-04-ips-bypass", "../bug-8336-01-default-track-only/input.pcap",
        IPS + " --set app-layer.protocols.tls.encryption-handling=bypass"),
    ("ssh-bypass-flush", "../ssh-ips-drop-flush/input.pcap", IPS),
    ("ssh-ips-drop-flush", "input.pcap", IPS),
    ("ssh-pre-stream-drop-flush", "../ssh-ips-drop-flush/input.pcap", IPS),
    (FW + "39-pre-stream", "../../tls/tls-random/input.pcap", "--simulate-ips"),
    (FW + "40-pre-stream-wscale", "../../tls/tls-random/input.pcap", "--simulate-ips"),
    (FW + "202-bypass-keyword-app-filter-pipelined-td-earlier-tx", "input.pcap", IPS),
    (FW + "203-bypass-keyword-gre-stats", "input.pcap", IPS),
    ("bug-9342", "../nfs3-lookup-overclaim-skip/input.pcap", "-k none"),
]


def run(binary, out, config, case):
    name, capture, settings = case
    source = Path("../../verify/master/tests", name).resolve()
    out.mkdir()
    if name == "bug-9342":
        config = source / "suricata.yaml"
    args = [Path(binary).resolve(), "-c", config, "-l", out, "--runmode", "single",
            "--no-random", "--init-errors-fatal", "-r", source / capture, *settings.split()]
    if name.startswith(FW):
        args.extend(["--firewall-rules-exclusive", source / "firewall.rules"])
        if (source / "td.rules").exists():
            args.extend(["-S", source / "td.rules"])
    elif name == "bug-9342":
        args.append("--disable-detection")
    else:
        args.extend(["-S", source / ("1.rules" if capture == BROWSER else "test.rules")])
    with (out / "log").open("wb") as log:
        subprocess.run(args, cwd=source, stdout=log, stderr=subprocess.STDOUT, timeout=60, check=True)
    events = []
    stats = None
    for row in (out / "eve.json").open():
        event = json.loads(row)
        kind = event["event_type"]
        if kind == "stats":
            stats = event["stats"]
        elif kind in ("alert", "anomaly", "drop"):
            alert = event.get("alert", {})
            events.append((kind, event.get("pcap_cnt"), event.get("tx_id"), event.get("direction"),
                           alert.get("signature_id"), alert.get("action"), event.get("anomaly"),
                           event.get("drop", {}).get("reason")))
    assert stats, (name, out)
    counters = {k: stats.get(k) for k in ("ips", "firewall", "flow_bypassed", "pcap_log")}
    counters.update({k: v for k, v in stats.get("detect", {}).items() if k.startswith("alert")})
    return counters, events


def filestore(root, binaries):
    # Valid stores create their entire directory layout at startup,
    # even in config test mode. An unretained file is still writable.
    dirs = {"tmp"} | {f"{n:02x}" for n in range(256)}
    cases = [(None, "1", 1), ("1", "1", 1), ("2", "0", 0), ("2", "1", 0),
             ("2", "12KiB", 0), ("2", "4GiB", 1), ("2", "bad", 1), ("3", "1", 0)]
    for i, (version, limit, status) in enumerate(cases):
        config = root / f"store-{i}.yaml"
        config.write_text("%YAML 1.1\n---\noutputs:\n  - file-store:\n      enabled: yes\n"
                          + (f"      version: {version}\n" if version else "")
                          + f"      max-open-files: {limit}\n      dir: nested/store\n")
        for j, binary in enumerate(binaries):
            out = root / f"store-{i}-{j}"
            out.mkdir()
            args = [binary, "-T", "-c", config, "-l", out, "--init-errors-fatal"]
            p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
            assert p.returncode == status, (args, p.stdout[-400:])
            if status:
                message = "File-store v1 has been removed" if version in (None, "1") else "file-store.max-open-files"
                assert message in p.stdout, (args, p.stdout[-400:])
            else:
                assert {d.name for d in (out / "nested/store").iterdir() if d.is_dir()} == dirs
    print(f"Matched {len(cases)} file-store versions, descriptor limits and startup layouts")


def tls_legacy_settings(binaries, root, config):
    # The legacy aliases apply only when the newer mode is absent.
    protocol = "app-layer.protocols.tls."
    obsolete = "tls.no-reassemble=yes"
    direct = protocol + "no-reassemble="
    handling = protocol + "encryption-handling="
    modes = [
        (), (handling + "bypass",), (obsolete,), (direct + "yes",),
        (obsolete, direct + "no"), (direct + "yes", handling + "track-only"),
        (direct + "yes", handling + "default"), (handling + "full",),
        (obsolete, handling + "full"),
    ]
    results = []
    for i, options in enumerate(modes):
        settings = IPS + "".join(f" --set {v}" for v in options)
        case = ("bug-8336-04-ips-bypass", "../bug-8336-01-default-track-only/input.pcap", settings)
        a, b = [run(binary, root / f"tls-{i}-{j}", config, case) for j, binary in enumerate(binaries)]
        assert a == b, (options, a, b)
        results.append(a)
    assert results[1] == results[2] == results[3] and results[0] != results[1]
    assert results[0] == results[4] == results[5] == results[6]
    assert results[7] == results[8]
    print(f"Matched {len(modes)} TLS handling settings including legacy aliases")


def packet_cases(transport):
    basic = ("dsize:>0;", "ttl:>0;")
    udp = ("flow:to_client; dsize:>0;", *basic, "")
    tcp = (*udp, "dsize:>0; noalert;", "flow:established; dsize:0;", "tcp.flags:S;", "flow:to_server;")
    scoped = ("drop:flow", "pass:flow", "drop", "pass")
    early = (*scoped, "alert")
    packets = (*early, "pass:packet", "drop:packet")
    request = "flow:to_server; dsize:>0;"
    if transport == "tcp":
        yield "tcp", scoped, tcp
        yield "ip", scoped, (*basic, "")
    else:
        yield "ip", scoped, udp
        yield "udp", scoped, udp
    for hook in ("pre_flow", "pre_stream"):
        if transport == "tcp":
            yield f"tcp:{hook}", packets, (request, "tcp.flags:S;", "ttl:>0;", "flow:established; dsize:0;")
            yield f"tcp:{hook}", early, (udp[0], "dsize:>0; noalert;", "dsize:>0;", "flow:to_server;", "")
            yield f"ip:{hook}", packets, (request,)
            yield f"ip:{hook}", early, (*basic, "")
            yield f"udp:{hook}", early, basic
        else:
            for proto in ("ip", "tcp", "udp"):
                yield f"{proto}:{hook}", early, udp
        for proto in ("ip", "tcp", "udp"):
            yield f"{proto}:{hook}", ("reject", "reject:flow", "reject:packet", "rejectboth:flow"), basic
    if transport == "tcp":
        # A plain content uses the stream path. Adding dsize selects
        # packet inspection. Thresholds apply independently at each pass.
        fields = ('content:"GET";', 'dsize:>0; content:"GET";', "tcp.flags:PA;",
                  "window:>0;", "ack:0;", "tos:0;",
                  "ttl:>0; threshold:type limit, track by_src, count 1, seconds 60;",
                  "ttl:>0; detection_filter:track by_src, count 1, seconds 60;",
                  "flow:stateless; dsize:>0;", "flow:to_client; tcp.flags:SA;",
                  "flow:not_established;", 'tcp.hdr; content:"|00|";',
                  'flow:to_server; content:"GET";', "flags:S;")
        for header in ("tcp:pre_stream", "tcp:pre_flow", "tcp:all", "tcp"):
            rules = fields
            if header != "tcp:pre_flow":
                rules += ("flow:established; flow.pkts:toserver,>2;", "flowbits:set,foo; dsize:>0;")
            yield header, ("alert", "drop:flow", "pass:packet"), rules
            # Other direction and action combinations appear above.
            extra = {"tcp": ("alert", "pass:packet"), "tcp:all": ("alert", "drop:flow", "pass:packet")}
            yield header, extra.get(header, ("pass:packet",)), ("flow:to_client; dsize:>0;",)


def packet_rules(transport):
    for hook, actions, predicates in packet_cases(transport):
        for action in actions:
            for i, options in enumerate(predicates):
                yield f"{hook}-{action}-{i}", [
                    f"{action} {hook} any any -> any any ({options} sid:1;)",
                    f"alert {transport} any any -> any any (dsize:>0; sid:2;)"]
    if transport != "tcp":
        return
    # The normal packet pass can read or update the same state used
    # by earlier hooks. Only the pre-stream hook has a flow.
    host_bits = (
        ("ttl:>0; hostbits:set,foo;", "hostbits:isset,foo;"),
        ("dsize:>0; hostbits:toggle,foo;", "hostbits:isset,foo;"),
        ("ttl:>0; hostbits:isnotset,foo; hostbits:set,foo; noalert;", "hostbits:isset,foo;"),
        ("dsize:>0; xbits:set,foo,track ip_pair;", "xbits:isset,foo,track ip_pair;"),
        ("ttl:>0; xbits:toggle,foo,track ip_dst; noalert;", "xbits:isset,foo,track ip_src;"),
        ("flow:to_server; hostbits:set,foo; noalert;", "hostbits:isset,foo;"),
        ("ttl:>0; hostbits:isnotset,foo;", "hostbits:set,foo;"),
    )
    flow_vars = (
        ("dsize:>0; flowbits:set,foo;", "flowbits:isset,foo;"),
        ("dsize:>0; flowint:it,+,1;", "flowint:it,>,0;"),
        ("ttl:>0; flowint:it,+,1; noalert;", "flowint:it,>,1;"),
        ("ttl:>0; flowbits:isnotset,foo; flowbits:set,foo;", "flowbits:isset,foo;"),
        ("dsize:>0; flowbits:isnotset,foo;", "flowbits:set,foo;"),
        ("ttl:>0; flowint:it,>,1;", "flowint:it,+,1;"),
    )
    for header in ("tcp:pre_stream", "tcp:pre_flow", "tcp:all", "tcp"):
        checks = host_bits if header == "tcp:pre_flow" else host_bits + flow_vars
        for action in ("alert", "drop:flow", "pass:packet"):
            for i, (options, follow) in enumerate(checks):
                yield f"state-{header}-{action}-{i}", [
                    f"{action} {header} any any -> any any ({options} sid:1;)",
                    f"alert tcp any any -> any any (ttl:>0; {follow} sid:2;)"]
    pairs = (("alert", "alert"), ("alert", "pass"), ("alert", "pass:flow"),
             ("alert", "drop"), ("alert", "drop:flow"), ("alert", "reject"),
             ("pass", "alert"), ("pass:flow", "alert"), ("drop", "alert"),
             ("drop:flow", "drop:flow"), ("reject", "drop"), ("pass", "drop"))
    for proto in ("tcp", "ip"):
        for first, second in pairs:
            for i, options in enumerate(("dsize:>0;", "flow:to_server; dsize:>0;", "ttl:>0;", "dsize:>0; noalert;")):
                yield f"{proto}-{first}-{second}-{i}", [
                    f"{first} {proto}:pre_flow any any -> any any ({options} sid:1;)",
                    f"{second} {proto}:pre_stream any any -> any any ({options} sid:2;)",
                    "alert tcp any any -> any any (dsize:>0; sid:3;)"]


def packet_hooks(root, reference, rust):
    # Check the current packet and later deliveries on the same flow.
    # The early tables are shared across transport groups. The normal
    # packet pass still checks the rule's configured header protocol.
    http = root / "web.pcap"
    web(http)
    dns = Path("../../verify/master/tests/dns/dns-udp-double-request-response/dns-udp-double-request-response.pcap")
    jobs = []
    for transport, pcap in (("tcp", http), ("udp", dns)):
        for name, signatures in packet_rules(transport):
            directory = root / f"{len(jobs)}-{transport}-{name}".replace(":", "-")
            directory.mkdir()
            (directory / "test.yaml").write_text(CONFIG.replace("VERDICT", "yes"))
            rules = directory / "test.rules"
            rules.write_text("\n".join(signatures) + "\n")
            for inline in (False, True):
                jobs.append((pcap, rules, inline, len(signatures)))

    def compare(job):
        pcap, rules, inline, loaded = job
        directory = rules.parent
        label = f"{directory.name}-{'ips' if inline else 'ids'}"
        a, b = (replay(binary, directory / f"{int(inline)}-{side}", pcap, rules, inline, loaded=loaded)
                for side, binary in (("reference", reference), ("rust", rust)))
        compare_order(label, a[0], b[0])
        assert a[1:] == b[1:], (label, a[1:], b[1:])
        return a[3]

    cases = len(jobs)
    with ThreadPoolExecutor(max_workers=3) as pool:
        records = sum(pool.map(compare, jobs))
    assert (cases, records) == (1778, 12486), (cases, records)
    print(f"Matched {cases} packet decisions, {records} ordered records and detection and IPS counters")


def check(reference, rust):
    root = Path(tempfile.mkdtemp(dir="target", prefix="decisions.")).resolve()
    print(root, flush=True)
    packet_hooks(root, reference, rust)
    filestore(root, (reference, rust))
    config = root / "detection.yaml"
    config.write_text(SETTINGS.replace("threaded: yes", "threaded: no").replace(
        "[flow, stats]", "[alert, anomaly, stats, {drop: {flows: all}}]"))
    tls_legacy_settings((reference, rust), root, config)
    total = 0
    for case in CASES:
        name = Path(case[0]).name
        left, a = run(reference, root / (name + "-reference"), config, case)
        right, b = run(rust, root / (name + "-rust"), config, case)
        assert left == right, (name, {k: (left.get(k), right.get(k)) for k in left.keys() | right.keys()
                                      if left.get(k) != right.get(k)})
        assert len(a) == len(b), (name, len(a), len(b))
        for i, (first, second) in enumerate(zip(a, b)):
            assert first == second, (name, i, first, second)
        total += len(a)
    print(f"Matched decision counters and {total} ordered alerts, anomalies and drops in {len(CASES)} cases")


if __name__ == "__main__":
    check(*sys.argv[1:])
