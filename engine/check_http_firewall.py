"""Compare generic HTTP and HTTP/1 policy registration and transaction hooks."""
from pathlib import Path
import sys
import tempfile

from check_message_hooks import check_declarations, check_profiles


STATES = ("started", "line", "headers", "body", "trailer", "complete")
SAMPLES = (
    "firewall/ruletype-firewall-239-lte-http1-raw-header-definitive/input.pcap",
    "firewall/ruletype-firewall-233-lte-http1-request-line-split/input.pcap",
    "firewall/ruletype-firewall-234-lte-http1-request-header-late/input.pcap",
    "firewall/ruletype-firewall-236-lte-http1-response-line-split/input.pcap",
    "firewall/ruletype-firewall-237-lte-http1-response-header-late/input.pcap",
)


def declarations():
    for app in ("http", "http1", "http_any"):
        for side in ("request", "response"):
            for phase in STATES:
                for action in ("accept:hook", "accept:packet", "drop:packet"):
                    yield f"{action} {app}:{side}_{phase}"
    for hook in ("dns:request_started", "sip:request_started", "ssh:request_banner", "tls:client_hello",
                 "imap:request_in_progress", "smtp:request_started", "ftp:request_started",
                 "ftp-data:request_started", "http2:stream:request_started"):
        for action in ("accept:packet", "drop:packet"):
            yield f"{action} {hook}"


def policy(indices, selector="http1", key="http1", side="request", action="accept:hook",
           default="accept:hook", alert=True):
    rules = "accept:hook ip:all any any -> any any (sid:100;)\n"
    for i in indices:
        rules += f"{action} {selector}:{side}_{STATES[i]} any any -> any any (alert; sid:{101+i};)\n"
    values = f'"{default}", "alert"' if alert else f'"{default}"'
    config = f"""firewall:
  policies:
    app:
      {key}:
        default-policy: [{values}]
"""
    return rules, config


PIPELINE = (
    "firewall/ruletype-firewall-88-default-accept-tx-pipeline/input.pcap",
    "firewall/ruletype-firewall-202-bypass-keyword-app-filter-pipelined-td-earlier-tx/input.pcap",
    "firewall/ruletype-firewall-164-http-sweep-bound-default-policy/input.pcap",
)
BODIES = (
    ("request", "firewall/ruletype-firewall-235-lte-http1-request-body-segmented/input.pcap"),
    ("response", "firewall/ruletype-firewall-238-lte-http1-response-body-segmented/input.pcap"),
    ("request", "firewall/ruletype-firewall-559-http1-filedata-trailer-request-8.0x/input.pcap"),
    ("response", "firewall/ruletype-firewall-560-http1-filedata-trailer-response-8.0x/input.pcap"),
    ("request", "firewall/ruletype-firewall-151-http1-multipart-filedata/input.pcap"),
)
ALL = tuple(range(len(STATES)))
SUBSETS = ((), (0,), (1,), (2,), (0, 1), (0, 1, 2), ALL, (5,), (3,), (0, 5),
           (1, 3, 5), (1, 2, 3), (2, 4), (1, 2, 5))


def teardown():
    # Defaulting the packet filter allows the synthetic timeout packet
    # to reach HTTP. A header rule alone only accepts the real packets.
    for indices in ((), (0,), (5,), ALL):
        for name in STATES:
            rules, settings = policy(indices, side="response")
            settings += f'        response-{name}: ["drop:flow", "alert"]\n'
            yield rules, settings
            if indices in ((), (0,)):
                for packet in ("accept:hook", "drop:packet"):
                    prefix = f'    packet:\n      filter: ["{packet}"]\n    app:'
                    yield rules.partition("\n")[2], settings.replace("    app:", prefix)
    for i in ALL:
        for side in ("request", "response"):
            yield policy((i,), side=side, action="drop:flow")


def profiles():
    for capture in SAMPLES[:3]:
        for key in ("http", "http1"):
            for indices in ((), (0,), (5,)):
                yield capture, policy(indices, "http", key)
            yield capture, policy((5,), "http1", key)
    for i, capture in enumerate(SAMPLES):
        side = "request" if i < 3 else "response"
        for alert in (False, True):
            for indices in SUBSETS:
                yield capture, policy(indices, side=side, alert=alert)
        for scope in ("drop:flow", "accept:tx", "accept:flow"):
            for indices in ((), (0,), (1,), (2,), (0, 5), ALL):
                yield capture, policy(indices, side=side, default=scope)
                yield capture, policy(indices, side=side, action=scope)
    for side, capture in (*BODIES, *(("request", c) for c in PIPELINE)):
        for indices in SUBSETS:
            yield capture, policy(indices, side=side)
        for indices in ((0,), (5,), (0, 1, 2, 5)):
            for scope in ("drop:flow", "accept:tx"):
                yield capture, policy(indices, side=side, default=scope)
                yield capture, policy(indices, side=side, action=scope)
            yield capture, policy(indices, side=side, action="accept:flow")
    for capture in PIPELINE:
        for alert in (False, True):
            for indices in SUBSETS:
                yield capture, policy(indices, side="response", alert=alert)
        for indices in ((0,), (1,), (2,), (5,), (0, 5)):
            for scope in ("drop:flow", "accept:tx"):
                yield capture, policy(indices, side="response", default=scope)
                yield capture, policy(indices, side="response", action=scope)
    for profile in teardown():
        yield PIPELINE[-1], profile


def check(programs):
    root = Path(tempfile.mkdtemp(prefix="http-firewall.", dir="target")).resolve()
    print(root, flush=True)
    rows = [f"{head} any any -> any any (alert; sid:{i};)" for i, head in enumerate(declarations(), 1)]
    check_declarations(programs, root, rows)
    check_profiles(programs, root, dict.fromkeys(profiles()), "HTTP")


if __name__ == "__main__":
    check([Path(path).resolve() for path in sys.argv[1:]])
