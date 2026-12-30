"""Exercise HTTP packet variables with stream and frame loggers at EOF."""
from itertools import permutations
import shutil

from check_app_protocol import web
from check_http_shutdown import COUNTERS
from check_transaction_logging import CONFIG


def cases(root, *, actions=False, capture=True, header=True):
    def pattern(value, name):
        if capture:
            return f'pcre:"/({value})/, pkt:{name}"'
        return f'content:"{value}"'

    request = f'alert tcp any any -> any any ({pattern("GET", "method")}; sid:1;)\n'
    uri = f'alert http any any -> any any (http.uri; {pattern("hello", "path")}; sid:2;)\n'
    response = f'alert http any any -> any any ({pattern("OK", "reason")}; sid:3;)\n'
    status = f'alert http any any -> any any (http.stat_code; {pattern("200", "code")}; sid:4;)\n'
    protocol = "alert http any any -> any any (sid:5;)\n"
    if not header:
        protocol = ""
    profiles = (request + uri + response + status, uri + response,
                protocol + request + response, protocol)
    loggers = ("alert", "metadata", "{stream: {all: yes}}")
    orders = tuple(permutations(loggers))
    prefix = "http-eof-logs"
    if actions:
        # Put the flow decision on the header, on either half of the
        # stream, or on a field of the request or response. A pass can
        # hide an alert without hiding captures on the same packet.
        groups = [protocol + request + response + uri + status]
        for group, start in (((protocol, request, response), 0 if header else 1),
                             ((protocol, uri, status), 1)):
            for index in range(start, len(group)):
                for action in ("pass", "drop"):
                    groups.append("".join(rule.replace("alert", action) if i == index else rule
                                          for i, rule in enumerate(group)))
        profiles = tuple(groups)
        orders = (loggers, loggers[:2])
        prefix = "http-eof-actions" if capture else "http-eof-content"
        if not header:
            prefix = "http-eof-payload"
    # Close before the request ACK, before the response ACK and after both.
    for packets in (4, 6, 7):
        web(root / "test.pcap", packets=packets)
        for group, rules in enumerate(profiles):
            (root / "test.rules").write_text(rules)
            for index, loggers in enumerate(orders):
                for frames in (False, True):
                    order = ", ".join(loggers) + (", frame" if frames else "")
                    config = CONFIG.replace("alert, flow, stats,", order + ", flow, stats,")
                    assert config != CONFIG
                    (root / "test.yaml").write_text(config)
                    for inline in (False, True):
                        flags = ["--simulate-ips"] if inline else []
                        name = f"{prefix}-{packets}-{group}-{index}-{int(frames)}-{int(inline)}"
                        yield name, ["--no-random", "--init-errors-fatal", "-k", "none", *flags], *COUNTERS


def combined_buffers(root, tests):
    # Keep the original mixed-buffer SV rules. At shutdown the raw
    # inspector consumes its window before HTP has logged the request.
    for name, path, options in (("bug-28", "bug-28", ["-k", "none"]),
                                ("pcre-03", "detect-pcre/detect-pcre-03", ["--set", "stream.midstream=true"])):
        case = tests / path
        shutil.copyfile(case / "input.pcap", root / "test.pcap")
        shutil.copyfile(case / "test.rules", root / "test.rules")
        config = case / "suricata.yaml"
        (root / "test.yaml").write_text(config.read_text() if config.exists() else CONFIG)
        for runmode in ("single", "autofp"):
            args = ["--runmode", runmode, "--no-random", "--init-errors-fatal", *options]
            yield f"http-mixed-eof-{name}-{runmode}", args, *COUNTERS

    # Exercise the same rule with and without frame delivery. Inline
    # inspection sees this packet before the peer sends its ACK.
    for packets in (4, 5, 6, 7, 10):
        web(root / "test.pcap", packets=packets)
        for i, conditions in enumerate((
            ('uricontent:"/hello"; content:"GET";','content:"example"; http.uri; content:"/hello";',
             'uricontent:"/hello"; content:"absent";', 'uricontent:"/hello"; content:!"absent";'),
            ('pcre:"/^GET/"; pcre:"/hello/U";', 'pcre:"/hello/U"; pcre:"/example/";',
             'pcre:"/absent/"; pcre:"/hello/U";', 'pcre:"/hello/U"; pcre:!"/absent/";'),
            ('content:"200"; http_stat_code; content:"hello";', 'content:"hello"; http.stat_code; content:"200";',
             'content:"200"; http_stat_code; content:"absent";', 'content:"200"; http_stat_code; content:!"absent";'),
        )):
            direction = "to_client" if i == 2 else "to_server"
            rules = "".join(f'alert tcp any any -> any any (flow:established,{direction}; {test} sid:{sid};)\n'
                            for sid,test in enumerate(conditions, 1))
            (root / "test.rules").write_text(rules)
            for frames in (False, True):
                config = CONFIG.replace("alert, flow,", "alert, frame, flow,") if frames else CONFIG
                (root / "test.yaml").write_text(config)
                for inline in (False, True):
                    args = ["-k", "none", "--no-random", "--init-errors-fatal"]
                    if inline:
                        args.append("--simulate-ips")
                    yield f"http-mixed-eof-{packets}-{i}-{int(frames)}-{int(inline)}", args, *COUNTERS
