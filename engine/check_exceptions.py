"""Compare application and stream exception decisions using offline input only."""
from concurrent.futures import ThreadPoolExecutor
import itertools
import json
from pathlib import Path
import ctypes
import subprocess
import sys
import tempfile

from audit_records import compare as compare_records


TESTS = Path("../../verify/master/tests").resolve()
CASES = {
    # Include error-free streams. The presence of zero-valued counters
    # depends on the configured policies, even when they never fire.
    "rfb": "rfb-protocol-3.8/04-vnc-openwall-3.8.pcap",
    "tls": "tls/tls-cert-issuer/tls.pcap",
    "dcerpc": "dcerpc/dce-gap-handling/input.pcap",
    "smtp": "smtp-errors/smtperr.pcap",
    "ldap": "ldap-filter-recursion/input.pcap",
    "smb": "bug-8629/input.pcap",
    "mid": "alert-testmyids-midstream5/input.pcap",
    "snmp": ("firewall/ruletype-firewall-54-snmp-v1-trap/"
             "public-wiresharkwiki-c06-snmpv1-trap-app-r1-1-12.pcap"),
}
# Existing SV inputs that reach the parser error path with the
# standalone configuration. Keep the complete memory matrix above.
PARSER_CASES = {
    **CASES,
    "dht": "bittorrent-dht/input.pcap",
    "ssh": "ssh-eve-invalid-banner/input.pcap",
    "http": "bug-8224-01/example-s0.pcap",
    "http2": "issue-9104-http2-max-streams-default/input.pcap",
    "nfs": "issue-9190-nfs-partial-reply-error/input.pcap",
    "ike": "issue-8961-ike-app-layer-result/input.pcap",
    "sip": "sip-body-frames/public-cloudshark-sip-s0.pcap",
    "smtp-alt": "smtp-bug-6053/input.pcap",
    "dce-http": "dcerpc-request-http-response/input.pcap",
    "tls-smtp": "smtp-tls-protodetect/input.pcap",
    "tls-quic": "http-sticky-location/http-sticky-location.pcap",
}
POLICIES = ("auto", "ignore", "pass-flow", "bypass", "drop-flow", "pass-packet",
            "drop-packet", "reject", "rejectboth", "reject-both")
SETTINGS = """%YAML 1.1
---
stats:
  enabled: yes
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            verdict: yes
        - flow
        - drop:
            flows: all
            verdict: yes
        - stats:
            totals: yes
            threads: no
app-layer:
  protocols:
    rfb:
      enabled: yes
    smb:
      enabled: yes
      max-tx: 3
"""


def replay(binary, work, directory, name, ips, options, fatal=True, *, rules="empty.rules",
           config="config.yaml", no_random=False):
    directory.mkdir()
    pcap = name if isinstance(name, Path) else PARSER_CASES[name]
    args = [binary, "-l", directory, "--runmode=single", "-k", "none",
            "-S", work / rules, "-r", TESTS / pcap,
            "-c", work / config]
    if no_random:
        args.append("--no-random")
    if fatal:
        args.append("--init-errors-fatal")
    if ips:
        args.append("--simulate-ips")
    for value in options:
        args.extend(["--set", value])
    result = subprocess.run(args, capture_output=True, text=True, timeout=60, cwd=directory)
    if result.returncode == 1:
        return None
    if result.returncode:
        raise AssertionError((args, result.returncode, result.stderr[-1000:]))
    with (directory / "eve.json").open() as stream:
        return list(map(json.loads, stream))


def decisions(events):
    # Flow ids and worker expiry order vary. Relate each drop to the
    # tuple and first timestamp of the actual flow which owns it.
    owners = {}
    flows = []
    for event in events:
        if event["event_type"] != "flow":
            continue
        row = {k: event.get(k) for k in ("src_ip", "src_port", "dest_ip", "dest_port",
                                         "proto", "app_proto", "app_proto_ts", "app_proto_tc")}
        flow = event["flow"].copy()
        # The flow manager may expire a flow just before worker shutdown.
        # Compare its TCP and policy states independently of that race.
        if flow.get("reason") in ("timeout", "shutdown"):
            del flow["reason"]
        owner = (*row.values(), flow["start"])
        assert event["flow_id"] not in owners, event
        owners[event["flow_id"]] = owner
        flows.append(json.dumps([row, flow, event.get("tcp")], sort_keys=True))
    drops = [(e["pcap_cnt"], owners[e["flow_id"]], e["drop"]["reason"], e.get("verdict"))
             for e in events if e["event_type"] == "drop"]
    stats = next(e["stats"] for e in reversed(events) if e["event_type"] == "stats")
    assert flows
    tcp = {k: stats["tcp"][k] for k in ("sessions", "active_sessions", "ssn_memcap_drop",
                                      "syn", "synack", "rst", "midstream_pickups", "memuse",
                                      "segment_memcap_drop", "stream_depth_reached",
                                      "insert_data_normal_fail", "reassembly_memuse")}
    return {"flows": sorted(flows), "drops": drops, "tcp": tcp, "app_layer": stats["app_layer"],
            "exception_policy": stats.get("exception_policy"), "ips": stats.get("ips")}


def cases():
    for name, ips, policy in itertools.product(PARSER_CASES, (False, True), POLICIES):
        key = "stream.midstream-policy" if name == "mid" else "app-layer.error-policy"
        options = [key + "=" + policy, "stats.exception-policy.per-app-proto-errors=yes"]
        if name == "tls-quic":
            # Keep all 633 connections until shutdown. The C flow pool
            # can otherwise recycle a policy onto an unrelated connection.
            options.extend(f"flow-timeouts.{proto}.{state}=315360000"
                           for proto in ("tcp", "udp", "icmp", "default")
                           for state in ("new", "established", "closed", "bypassed"))
        yield name, ips, options
        if name in ("dce-http", "tls-smtp"):
            # With acknowledged delivery the conflicting reply may
            # first reach the parser at EOF, after the final reset.
            yield name, ips, [*options, "stream.inline=" + ("no" if ips else "yes")]
            yield name, ips, ["exception-policy=" + policy, options[1]]
    for name, ips, policy in itertools.product(("mid", "snmp", "dcerpc"), (False, True), POLICIES):
        yield name, ips, ["exception-policy=" + policy]
    # Inherited policies are checked before allocating a midstream session.
    # A directly configured policy has different validation rules.
    for ips, policy in itertools.product((False, True), POLICIES):
        yield "mid", ips, ["stream.midstream=yes", "exception-policy=" + policy]
        yield "mid", ips, ["stream.async-oneside=yes", "stream.midstream-policy=" + policy]
    # A normal handshake and an enabled midstream pickup can both hit
    # the session cap. Exercise the policy independently of reassembly.
    for name, ips, policy in itertools.product(("dcerpc", "mid"), (False, True), POLICIES):
        options = ["stream.prealloc-sessions=0", "stream.memcap=1",
                   "stream.memcap-policy=" + policy]
        if name == "mid":
            options.append("stream.midstream=yes")
        yield name, ips, options
        # A failed stream allocation is a separate inline error unless
        # configured otherwise. Explicit drop policies take precedence.
        if ips:
            for option in ("stream.drop-invalid=no", "stream.inline=no"):
                yield name, ips, [*options, option]
    slot = 304 if sys.maxsize > 2**32 else (288 if ctypes.alignment(ctypes.c_uint64) == 8 else 260)
    for prealloc in (0, 1, 2):
        for size in (0, slot - 1, slot, 2 * slot - 1, 2 * slot):
            yield "dcerpc", False, [f"stream.prealloc-sessions={prealloc}", f"stream.memcap={size}"]


    # Inheritance and per-resource overrides are independent. A session
    # can hit the slot limit after a midstream decision, and a refused
    # reassembly segment must not advance application probes.
    policies = ("auto", "ignore", "pass-flow", "bypass", "drop-flow", "pass-packet", "drop-packet")
    for name, ips, policy in itertools.product(CASES, (False, True), policies):
        base = ["exception-policy=" + policy, "stats.exception-policy.per-app-proto-errors=yes"]
        yield name, ips, base
        if name in ("rfb", "smtp", "ldap", "smb", "dcerpc", "mid"):
            yield name, ips, [*base, "app-layer.error-policy=ignore", "stream.midstream=yes"]
            yield name, ips, [*base, "stream.midstream-policy=ignore", "app-layer.error-policy=auto"]
        if name in ("dcerpc", "rfb", "mid"):
            slots = [*base, "stream.prealloc-sessions=0", "stream.memcap=1"]
            if name == "mid":
                slots.append("stream.midstream=yes")
            yield name, ips, slots
            yield name, ips, [*slots, "stream.memcap-policy=auto"]
            yield name, ips, [*slots, "stream.memcap-policy=ignore"]
        if name in ("rfb", "ldap", "mid", "dcerpc"):
            pool = [*base, "stream.reassembly.segment-prealloc=0", "stream.reassembly.memcap=1"]
            yield name, ips, pool
            yield name, ips, [*pool, "stream.reassembly.memcap-policy=ignore"]


def inherited_cases():
    # Keep the master policy set when overriding both the midstream
    # and parser policies. In IDS mode drop-flow is invalid here.
    overrides = (None, "pass-flow", "ignore", "auto", "drop-flow", "rejectboth")
    for name, ips, policy, override in itertools.product(
            CASES, (False, True), ("reject", "rejectboth"), overrides):
        options = ["exception-policy=" + policy, "stats.exception-policy.per-app-proto-errors=yes"]
        if override:
            options += ["stream.midstream-policy=" + override, "app-layer.error-policy=" + override]
        yield name, ips, options, True, ips or override != "drop-flow"

    # Nonfatal startup accepts invalid scalar values. Check the resulting
    # counter registration and packet decisions with pickup on and off.
    for name, ips, policy, pickup in itertools.product(
            ("mid", "snmp", "dcerpc", "ldap"), (False, True), POLICIES, ("yes", "no")):
        options = ["exception-policy=" + policy, "stream.midstream=" + pickup,
                   "stats.exception-policy.per-app-proto-errors=yes"]
        yield name, ips, options, False, True


def check(programs):
    with tempfile.TemporaryDirectory(prefix="exceptions-", dir="target") as tmp:
        root = Path(tmp).resolve()
        (root / "config.yaml").write_text(SETTINGS)
        (root / "mismatch.yaml").write_text(SETTINGS.replace(
            "        - flow", "        - anomaly\n        - dcerpc\n        - flow"))
        (root / "empty.rules").touch()

        def compare(item):
            index, (name, ips, options, fatal, expected) = item
            paths = [root / f"{index}-{side}" for side in range(2)]
            mismatch = name in ("dce-http", "tls-smtp")
            config = "mismatch.yaml" if mismatch else "config.yaml"
            a, b = [replay(program, root, dest, name, ips, options, fatal, config=config)
                    for program, dest in zip(programs, paths)]
            if expected is not None:
                assert (a is not None) == expected, (name, ips, options, fatal, "startup", expected)
            if a is None or b is None:
                assert a is b, (name, ips, options, "startup", a is None, b is None)
                return False
            left, right = decisions(a), decisions(b)
            for key in left:
                if left[key] != right[key]:
                    raise AssertionError((name, ips, options, key, left[key], right[key]))
            if mismatch or name == "tls-quic":
                # Catch duplicated diagnostics and changes to delivery
                # order even when the counters and verdicts still agree.
                delta, total, _ = compare_records(*(dest / "eve.json" for dest in paths))
                assert not delta and total, (name, ips, options, delta)
            return True

        jobs = [(name, ips, options, True, None) for name, ips, options in cases()]
        jobs.extend(inherited_cases())
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(compare, enumerate(jobs)))
        passed = outcomes.count(True)
        rejected = outcomes.count(False)

        # Without fatal initialization errors, an invalid scalar becomes
        # ignore. Unsupported packet choices still affect each packet.
        warned = 0
        for key, enabled, ips, value in itertools.product(
                ("stream.midstream-policy", "exception-policy"), ("yes", "no"), (True, False),
                ("drop-packet", "pass-packet", "drop-flow", "bypass", "ignore", "pass-flow", "invalid")):
            options = [f"stream.midstream={enabled}", f"{key}={value}"]
            a, b = [replay(program, root, root / f"ordinary-{warned}-{side}", "mid", ips, options, False)
                    for side, program in enumerate(programs)]
            assert a and b, (ips, options)
            left, right = decisions(a), decisions(b)
            for key in left:
                if left[key] != right[key]:
                    raise AssertionError(("mid", ips, options, key, left[key], right[key]))
            warned += 1

        # The unsupported pass-packet value suppresses detection when
        # fatal initialization errors are off. It cannot override a TCP
        # stream error. Check the wire verdict and the absence of alerts.
        (root / "empty.rules").write_text("alert tcp any any -> any any (ttl:>0; sid:1;)\n")
        options = ["stream.midstream=yes", "stream.midstream-policy=pass-packet"]
        runs = [replay(program, root, root / f"header-{side}", "mid", True, options, False)
                for side, program in enumerate(programs)]
        assert decisions(runs[0]) == decisions(runs[1])
        for events in runs:
            assert not any(e["event_type"] == "alert" for e in events)
            assert [e["pcap_cnt"] for e in events if e["event_type"] == "drop"] == [7, 8]
        warned += 1
    assert passed and rejected
    print(f"Exception policies matched {passed + warned} replays and {rejected} startup rejections")


if __name__ == "__main__":
    check([Path(arg).resolve() for arg in sys.argv[1:]])
