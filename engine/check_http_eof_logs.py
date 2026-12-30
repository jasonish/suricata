"""Exercise HTTP packet variables with stream and frame loggers at EOF."""
from itertools import permutations

from check_app_protocol import web
from check_http_shutdown import COUNTERS
from check_transaction_logging import CONFIG


def cases(root):
    request = 'alert tcp any any -> any any (pcre:"/(GET)/, pkt:method"; sid:1;)\n'
    uri = 'alert http any any -> any any (http.uri; pcre:"/(hello)/, pkt:path"; sid:2;)\n'
    response = 'alert http any any -> any any (pcre:"/(OK)/, pkt:reason"; sid:3;)\n'
    status = 'alert http any any -> any any (http.stat_code; pcre:"/(200)/, pkt:code"; sid:4;)\n'
    protocol = "alert http any any -> any any (sid:5;)\n"
    profiles = (request + uri + response + status, uri + response,
                protocol + request + response, protocol)
    # Close before the request ACK, before the response ACK and after both.
    for packets in (4, 6, 7):
        web(root / "test.pcap", packets=packets)
        for group, rules in enumerate(profiles):
            (root / "test.rules").write_text(rules)
            for index, loggers in enumerate(permutations(("alert", "metadata", "{stream: {all: yes}}"))):
                for frames in (False, True):
                    order = ", ".join(loggers) + (", frame" if frames else "")
                    config = CONFIG.replace("alert, flow, stats,", order + ", flow, stats,")
                    assert config != CONFIG
                    (root / "test.yaml").write_text(config)
                    for inline in (False, True):
                        flags = ["--simulate-ips"] if inline else []
                        name = f"http-eof-logs-{packets}-{group}-{index}-{int(frames)}-{int(inline)}"
                        yield name, ["--no-random", "--init-errors-fatal", "-k", "none", *flags], *COUNTERS
