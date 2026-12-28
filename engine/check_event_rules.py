"""Compare event declarations, keyword diagnostics and transport selection."""
from collections import Counter
import re
from pathlib import Path
import subprocess
import sys
import tempfile

from audit_records import compare
from check_application_records import counters
from check_protocol_events import fixture
from check_shipped_rules import BASE, ROOT, SUMMARY


# Additional event names from the parser registrations at 1699232e2e.
# Include events reserved in the registry even without a producer.
EXTRA = {
    "dnp3": """flooded len_too_small bad_link_crc bad_transport_crc malformed unknown_object
               too_many_points too_many_objects too_long_reassembly""",
    "http": """response_body_unexpected request_too_many_lzma_layers response_too_many_lzma_layers
              protocol_contains_extra_data content_length_extra_data_start content_length_extra_data_end
              switching_proto_with_content_length deformed_eol parser_state_error
              missing_outbound_transaction_data missing_inbound_transaction_data zero_length_data_chunks
              request_line_unknown_method request_line_unknown_method_no_protocol
              request_line_unknown_method_invalid_protocol response_line_invalid_protocol
              response_line_invalid_response_status response_body_internal_error
              request_body_data_callback_error response_invalid_empty_name request_invalid_empty_name
              response_invalid_lws_after_name response_header_name_not_token request_invalid_lws_after_name
              lzma_decompression_disabled connection_already_open compression_bomb_double_lzma
              invalid_content_encoding invalid_gap""",
    "ike": "payload_extra_data",
    "ldap": "incomplete_data",
    "llmnr": """malformed_data not_request not_response z_flag_set invalid_opcode name_too_long
                infinite_loop too_many_labels invalid_additionals invalid_authorities""",
    "nfs": """non_existing_version unsupported_version read_queue_size_exceeded read_queue_cnt_exceeded
             write_queue_size_exceeded write_queue_cnt_exceeded write_request_too_large
             read_response_too_large truncated_file_data""",
    "ntp": "unsolicited_response",
    "quic": "error_on_header",
    "smb": """record_overflow malformed_ntlmssp_response duplicate_negotiate unusual_ntlmssp_order
              truncated_file_data""",
    "smtp": "truncated_line",
    "ssh": "long_kex_record",
    "template": "too_many_transactions",
    "tls": "invalid_record_length",
}

OPTIONAL = ("dnp3", "enip", "modbus", "pgsql", "template")


def registrations():
    shipped = dict.fromkeys(
        (header, value)
        for path in sorted((ROOT / "rules").glob("*.rules"))
        for header, value in re.findall(r"(?m)^#?\s*alert (\S+) [^\n]*?app-layer-event:\s*([^; ]+);",
                                        path.read_text()) if "." in value)
    del shipped["smtp", "smtp.mime_malformed_msg"]
    for name, extra in EXTRA.items():
        for event in extra.split():
            shipped[name, f"{name}.{event}"] = None
    return list(shipped)


DIAGNOSTICS = (r"(Warning|Error): (detect-app-layer-event:|app-layer-events:|"
               r"detect-parse: 'strict')")


def load(program, work, rules, options, diagnostic=DIAGNOSTICS):
    args = [program, "-T", "-v", "-c", BASE, "-l", work, "--runmode", "single",
            "--set", "unix-command.enabled=no", "-S", rules]
    for name in OPTIONAL:
        args.extend(["--set", f"app-layer.protocols.{name}.enabled=yes"])
    result = subprocess.run([*args, *options], cwd=work, capture_output=True, text=True, timeout=60)
    log = result.stdout + result.stderr
    summary = SUMMARY.search(log)
    if summary is None or result.returncode not in (0, 1):
        raise AssertionError((program, result.returncode, log[-600:]))
    # Source path and line annotations differ. Compare the rule number
    # for every rejection and the complete event and strict diagnostics.
    rejected = {int(i) for i in re.findall(r'error parsing signature ".*?sid:(\d+);', log)}
    rejected.update(int(i) for i in re.findall(r"error parsing signature at .*?input\.rules:(\d+):", log))
    diagnostics = Counter(line.split(" [", 1)[0] for line in log.splitlines()
                          if re.match(diagnostic, line))
    counts = tuple(map(int, summary.groups()))
    assert counts[2] == len(rejected), (program, counts, len(rejected))
    return result.returncode, counts, rejected, diagnostics


def profiles(names):
    strict = ["--strict-rule-keywords"]
    yield "declared", names, strict
    for key in ("tcp", "udp", "ip", "ip4", "ip6", "tcp-stream", "tcp-pkt"):
        yield key, [(key, event) for _, event in names], strict
    yield "uppercase", [(h, h + "." + e.split(".")[1].upper()) for h, e in names], strict
    yield "prefix", [(h, e.upper()) for h, e in names], strict
    yield "aliases", [(h, e.replace("http.", "http1.").replace("ike.", "ikev2."))
                      for h, e in names if h in ("ike", "http")], strict
    errors = [(h, f"{h}.not_registered") for h in sorted({h for h, _ in names})]
    errors += [("dnp3", "dnp3.max_points_per_object"),
               ("smtp", "smtp.mime_malformed_msg"), ("tcp", "tls.certificate_invalid_string"),
               ("tcp", "tls.certificate_missing_element"), ("tls", "tls.certificate_unknown_element"),
               ("ip", "dhcp.malformed_options"), ("udp", "smtp.invalid_reply"),
               ("tcp", "file.unknown"), ("ip", "dns.malformed_data")]
    for mode in ("APP-LAYER-EVENT", "unknown,reference", "reference,app-layer-event", "all", "ALL"):
        yield mode, errors, ["--strict-rule-keywords=" + mode]
    yield "warnings", errors, []
    yield "fatal", errors, ["--init-errors-fatal"]
    more = [
        ("tcp", "applayer_unknown"), ("udp", "no_event"), ("tcp", "applayer_no_tls_after_starttls"),
        ("ip", "applayer_DETECT_PROTOCOL_only_one_direction"), ("ip", "APPLAYER_WRONG_DIRECTION_FIRST_DATA"),
        ("ip", "applayer_proto_detection_skipped"), ("tcp", "applayer_mismatch_protocol_both_directions"),
        ("udp", "applayer_unexpected_protocol"), ("tcp", "smtp.invalid_reply; app-layer-event:smtp.invalid_reply"),
        ("udp", "dns.malformed_data; flow:to_server; app-layer-event:dns.not_request"),
        ("tcp", "smtp.invalid_reply; app-layer-event:dns.malformed_data"),
        ("tcp", "dns.malformed_data; app-layer-event:applayer_no_tls_after_starttls"),
        ("smb", "smb.file_overlap; app-layer-event:smb.truncated_file_data"),
        ("ip", "smb.malformed_data; app-layer-event:smb.malformed_data"),
        ("ip", ".."), ("ip", "."), ("udp", "dns."),
    ]
    yield "packet", more, []
    yield "strict-packet", more, strict
    yield "conflicts", [("http", "smtp.invalid_reply"), ("http2", "http.unknown_error"),
                        ("http", "http2.invalid_frame_header"), ("udp", "unknown.event"),
                        ("tcp", "file.no_memory"), ("icmp", "dns.malformed_data"),
                        ("ip", "smtp." + "x" * 46)], []
    for mode in ("no", "detection-only"):
        yield mode, [("tcp", "smtp.invalid_reply"), ("ip", "smtp.invalid_reply"),
                     ("udp", "dns.malformed_data")], ["--set", "app-layer.protocols.smtp.enabled=" + mode]


def declarations(programs, work):
    rules = work / "input.rules"
    total = count = 0
    names = registrations()
    for label, cases, options in profiles(names):
        # A valid last signature keeps the load summary visible when
        # every application event in the batch is rejected.
        rules.write_text("".join(f"alert {proto} any any -> any any (app-layer-event:{event}; sid:{i};)\n"
                                 for i, (proto, event) in enumerate(cases, 1)) +
                         "alert ip any any -> any any (sid:50000;)\n")
        ref, native = [load(p, work, rules, options) for p in programs]
        if ref != native:
            changed = [cases[i - 1] for i in sorted(ref[2] ^ native[2])[:5]]
            raise AssertionError((label, ref[:2], native[:2], changed,
                                  (ref[3] - native[3]).most_common(3), (native[3] - ref[3]).most_common(3)))
        if label == "declared":
            assert ref[1] == (1, len(cases) + 1, 0, 0), ref[1]
        total += len(cases)
        count += 1
    print(f"Matched {total} declarations across {count} profiles and {len(names)} registered events", flush=True)


def packets(programs, work):
    capture = work / "mixed.pcap"
    fixture(capture)
    config = work / "input.yaml"
    config.write_text(BASE.read_text().replace("        - snmp\n", "        - snmp\n        - enip\n")
                      .replace("threaded: yes", "threaded: no"))
    names = ("snmp", "ntp", "ftp", "smtp", "bittorrent", "sip", "enip")
    source = "\n".join((ROOT / f"rules/{name}-events.rules").read_text() for name in names)
    rules = work / "events.rules"
    total = 0
    for header in ("ip", "ip4", "ip6", "tcp", "tcp-stream"):
        def select(match):
            if match[1] in ("ntp", "snmp", "bittorrent-dht", "sip"):
                return "alert udp "
            # ENIP runs on both transports in this capture.
            return "alert ip " if match[1] == "enip" else f"alert {header} "

        rules.write_text(re.sub(r"(?m)^alert ([\w-]+) ", select, source))
        for inline in (False, True):
            logs = []
            for i, program in enumerate(programs):
                folder = work / f"{header}-{int(inline)}-{i}"
                folder.mkdir()
                args = [program, "-c", config, "--runmode", "single", "-k", "none", "-l", folder,
                        "--set", "app-layer.protocols.enip.enabled=yes",
                        "--set", "app-layer.protocols.enip.max-tx=2", "-r", capture, "-S", rules,
                        "--init-errors-fatal"]
                with (folder / "log").open("wb") as log:
                    subprocess.run(args + (["--simulate-ips"] if inline else []), stdout=log,
                                   stderr=subprocess.STDOUT, timeout=60, check=True)
                logs.append(folder / "eve.json")
            diff, count, _ = compare(*logs)
            assert not diff and count, (header, inline, diff)
            assert counters(logs[0]) == counters(logs[1]), (header, inline, "counters")
            total += count
    print(f"Matched {total} records and application counters in 10 transport event comparisons")


if __name__ == "__main__":
    root = Path(tempfile.mkdtemp(prefix="event-rules.", dir="target")).resolve()
    print(root, flush=True)
    binaries = [Path(p).resolve() for p in sys.argv[1:]]
    declarations(binaries, root)
    packets(binaries, root)
