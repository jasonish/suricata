"""Compare application protocol labels and detection notifications on the wire."""
from itertools import zip_longest
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from check_packet_rules import signature
from check_transport_modes import CASES, SV, prepare


# Keep both orders of first data after the switch, compressed frames
# and control messages, plus SMB family rules and a partial TCP reply.
ADDITIONAL = """\
websocket tcp websocket/basic_websockets.pcap
websocket tcp websocket-compressed/example_websocket.pcap
websocket tcp websocket-ping/input.pcap
dcerpc tcp smb-named-pipe-ascii/input.pcap
llmnr tcp llmnr/llmnr-tcp-reassembly/input.pcap
http tcp http2-range/http2-range.pcap
http2 tcp http2-range/http2-range.pcap
http tcp http2-keywords2/input.pcap
http2 tcp http2-keywords2/input.pcap
http tcp http2-keywords/input.pcap
http2 tcp http2-keywords/input.pcap
http tcp http2-continuation/input.pcap
http2 tcp http2-continuation/input.pcap
http tcp websocket-ping/input.pcap
http tcp websocket-compressed/example_websocket.pcap
http tcp websocket-control-frag/input.pcap
http tcp websocket/basic_websockets.pcap
smtp tcp smtp-startssl/input.pcap
tls tcp smtp-startssl/input.pcap
pgsql tcp pgsql/pgsql-upgrade-tls/input.pcap
tls tcp pgsql/pgsql-upgrade-tls/input.pcap
imap tcp imap-starttls/input.pcap
ldap tcp ldap-starttls/input.pcap
tls tcp ldap-starttls/input.pcap
ldap tcp ldap-extended/ldap.pcap
tls tcp ldap-extended/ldap.pcap
"""


def declarations(app, transport):
    # Every packet should see the protocol known at that point.
    # A detection rule can run on a different packet in either direction.
    fields = [app + suffix for suffix in ("", ",either", ",to_server", ",to_client", ",final", ",original")]
    fields += ["unknown", "failed", "!" + app, "!" + app + ",either"]
    packet = signature(transport, "dsize:0;", 1) + signature(transport, "dsize:>0;", 2)
    return packet + "".join(signature(transport, f"app-layer-protocol:{value};", sid)
                            for sid, value in enumerate(fields, 3))


def upgrade_rules():
    rules = declarations("http2", "tcp")
    for sid, prefilter in enumerate(("", "prefilter; "), 13):
        rules += signature("tcp", f"app-layer-protocol:http1,original; {prefilter}"
                          "app-layer-protocol:http2,final;", sid)
    # Unlike detection-only rules, packet rules observe the directional
    # labels on every payload, even between two probe notifications.
    fields = ("http2,to_server", "http2,to_client", "http2,final", "http1,original",
              "http1,final", "http1,to_server", "http1,to_client", "unknown")
    return rules + "".join(signature("tcp", f"app-layer-protocol:{field}; dsize:>0;", sid)
                           for sid, field in enumerate(fields, 15))


def replay(binary, root, spec, mode, inline):
    app, transport, path = spec
    capture = root / path
    if not capture.is_file():
        capture = SV / path
    config = root / ("template.yaml" if app == "template" else "config.yaml")
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        rules = Path(tmp) / "test.rules"
        rules.write_text(declarations(app, transport))
        cmd = [binary, "-c", config, "-r", capture, "-l", tmp, "-k", "none",
               "--init-errors-fatal", "--no-random", "--runmode", "single", "-S", rules,
               "--set", f"app-layer.protocols.{app}.enabled={mode}"]
        if inline:
            cmd.append("--simulate-ips")
        p = subprocess.run(cmd, capture_output=True, timeout=45)
        assert p.returncode == 0, (spec, mode, inline, binary, p.stderr[-300:])
        with (Path(tmp) / "eve.json").open() as log:
            return [(e.get("pcap_cnt"), e["alert"]["signature_id"], e["direction"],
                     *(e.get("app_proto" + suffix) for suffix in ("", "_ts", "_tc", "_orig", "_expected")))
                    for e in map(json.loads, log) if e["event_type"] == "alert"]


def check(reference, native):
    count = alerts = 0
    with tempfile.TemporaryDirectory(prefix="probes.") as folder:
        root = Path(folder)
        prepare(root)
        for line in (CASES + ADDITIONAL).splitlines():
            spec = line.split()
            for mode in ("yes", "detection-only"):
                for inline in (False, True):
                    a, b = (replay(binary, root, spec, mode, inline) for binary in (reference, native))
                    if a != b:
                        x, y = next((x, y) for x, y in zip_longest(a, b) if x != y)
                        raise AssertionError((spec, mode, inline, len(a), len(b), x, y))
                    count += 1
                    alerts += len(a)
    print(f"Matched {count} application protocol notification pairs with {alerts} alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
