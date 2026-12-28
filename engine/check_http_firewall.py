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


def profiles():
    for capture in SAMPLES[:3]:
        for key in ("http", "http1"):
            for indices in ((), (0,), (5,)):
                yield capture, policy(indices, "http", key)
            if key == "http" or capture == SAMPLES[0]:
                yield capture, policy((5,), "http1", key)


def check(programs):
    root = Path(tempfile.mkdtemp(prefix="http-firewall.", dir="target")).resolve()
    print(root, flush=True)
    rows = [f"{head} any any -> any any (alert; sid:{i};)" for i, head in enumerate(declarations(), 1)]
    check_declarations(programs, root, rows)
    check_profiles(programs, root, dict.fromkeys(profiles()), "HTTP")


if __name__ == "__main__":
    check([Path(path).resolve() for path in sys.argv[1:]])
