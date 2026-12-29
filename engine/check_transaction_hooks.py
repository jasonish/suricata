"""Compare transaction policies, alert metadata and parser registration."""
from pathlib import Path
import subprocess
import sys
import tempfile

from check_message_hooks import STATES, check_declarations, check_profiles, compare_logs, debug_config, policy, profiles
from check_shipped_rules import TESTS
from check_smtp_windows import captures as smtp_captures
from check_transport_modes import prepare


def exercise(programs, root, app, fields, samples, tests, *, packet=True, logger=None, isolated=False):
    root = root / app
    root.mkdir()
    options = ("--set", f"app-layer.protocols.{app}.enabled=yes")
    common = ("flow:to_server", "flow:to_client", "dsize:>0", "app-layer-state:request_started")
    rows = [f"accept:hook {app}:{state} any any -> any any ({key}; alert; sid:{i};)"
            for i, (state, key) in enumerate(
                ((s, k) for k in (*common, *fields) for s in STATES), 1)]
    check_declarations(programs, root, rows, options=options)

    def cases():
        for capture in samples:
            for profile in profiles(app, packet=packet, tests=tests):
                yield capture, profile
            if isolated:
                # Keep inspecting after a field misses on an early transaction.
                # Later packets can update a file or finish a pending response.
                defaults = '\nfirewall:\n  policies:\n    app:\n      default-policy: ["accept:hook"]\n'
                for phases in ((0,), (1,), (2,), (3,), (0, 1), (2, 3), ()):
                    yield capture, (policy(app, phases=phases), defaults)
                for fields in tests:
                    yield capture, (policy(app, phases=fields, options=fields), defaults)
    check_profiles(programs, root, cases(), app, options=options, logger=logger)


def enip(programs, root):
    fields = [
        "enip_command:99", "enip.status:0", "cip_service:1",
        *(f"enip.{field}:1" for field in (
            "cip_status", "cip_extendedstatus", "cip_class", "cip_instance", "cip_attribute",
            "protocol_version", "capabilities", "device_type", "identity_status", "product_code",
            "revision", "vendor_id", "state", "serial")),
        'enip.product_name; content:"a"', 'enip.service_name; content:"a"',
        "app-layer-event:enip.invalid_pdu", "app-layer-event:enip.too_many_transactions",
    ]
    samples = ("enip-alert/enip_test1.pcap", "enip-keywords/enip_cip_example.pcap",
               root / "list-identity.pcap", root / "list-identity-replies.pcap")
    tests = [{0: "enip_command:99", 2: "enip_command:99"},
             {0: "enip.status:0", 2: "enip.status:0"},
             {0: "cip_service:1", 2: "enip.cip_status:0"},
             {0: "app-layer-event:enip.invalid_pdu", 2: "app-layer-event:enip.too_many_transactions"},
             {2: 'enip.product_name; content:"a"'}]
    exercise(programs, root, "enip", fields, samples, tests, logger="enip")


def mqtt(programs, root):
    fields = [
        "mqtt.type:CONNECT", "mqtt.reason_code:0", "mqtt.protocol_version:4", "mqtt.flags:dup",
        "mqtt.connect.flags:!clean_session", "mqtt.connack.session_present:0", "mqtt.qos:1",
        *(f"mqtt.{buffer}; bsize:>0" for buffer in (
            "connect.protocol_string", "connect.clientid", "connect.willtopic", "connect.willmessage",
            "publish.topic", "publish.message", "subscribe.topic", "unsubscribe.topic")),
        "app-layer-event:mqtt.invalid_qos_level",
    ]
    samples = (
        "mqtt311-pub-qos1/input.pcap", "mqtt5-pub-qos2/input.pcap", "mqtt311-unsub-qos1/input.pcap",
        "mqtt-ping/input.pcap", "mqtt311-pub-qos2/input.pcap", "mqtt5-unsub-qos2/input.pcap",
        "mqtt-pub-rules/mqtt5_pub_jpeg.pcap", "mqtt-midstream-split/mqtt-midstream-split.pcap",
    )
    tests = [{0: "mqtt.type:CONNECT", 2: "mqtt.type:CONNACK"},
             {0: "mqtt.type:PUBLISH", 2: "mqtt.type:PUBACK"}, {0: "mqtt.qos:1"},
             {0: "mqtt.publish.topic; bsize:>0"}, {0: "mqtt.protocol_version:5"},
             {0: "mqtt.connect.clientid; bsize:>0"}, {0: "app-layer-event:mqtt.invalid_qos_level"}]
    exercise(programs, root, "mqtt", fields, samples, tests, packet=False)


def detection(programs, root, app, samples, fields, *, logger=None):
    # Compare the same transaction buffers in ordinary detection,
    # including alerts deferred until the final stream packet.
    source = "".join(f"alert {app} any any -> any any ({field}; sid:{i};)\n"
                     for i, field in enumerate(fields, 1))
    options = ("--set", f"app-layer.protocols.{app}.enabled=yes")
    detection_cases(programs, root, app, ((sample, source) for sample in samples), options, logger)


def detection_cases(programs, root, app, cases, options, logger=None):
    config = root / "detection.yaml"
    base = debug_config()
    if logger:
        base = base.replace("        - flow\n", f"        - {logger}\n        - flow\n")
    config.write_text(base)
    total = size = count = 0
    for index, (capture, source) in enumerate(cases):
        rules = root / f"detection{index}.rules"
        rules.write_text(source)
        for inline in (False, True):
            paths = []
            for side, prog in enumerate(programs):
                out = root / f"det{index}.{int(inline)}.{side}"
                out.mkdir()
                args = [prog, "-c", config, "-l", out, "--runmode=single", "-k", "none", "--no-random",
                        "--init-errors-fatal", "-r", TESTS / capture, "-S", rules, *options]
                if inline:
                    args.append("--simulate-ips")
                with (out / "log").open("wb") as log:
                    subprocess.run(args, cwd=out, stdout=log, stderr=subprocess.STDOUT, timeout=60, check=True)
                paths.append(out)
            records, length = compare_logs(paths, capture, index)
            total += records
            size += length
            count += 1
    print(f"Matched {count} {app} detection profiles, {total} EVE records, counters and "
          f"{size} text log bytes", flush=True)


def dcerpc(programs, root):
    fields = ["dcerpc.opnum:0", "dce_opnum:1", "dcerpc.iface:12345678-1234-1234-1234-123456789abc",
              "dce_iface:12345678-1234-1234-1234-123456789abc", "dcerpc.stub_data; bsize:>0",
              "dce_stub_data; bsize:>0"]
    samples = [f"dcerpc/{name}/input.pcap" for name in (
        "dcerpc-dce-iface-02", "dcerpc-udp-scapy", "dcerpc-dce-stub-data-02",
        "dcerpc-dce-iface-many", "dce-gap-handling")]
    tests = [{0: "dcerpc.opnum:0", 2: "dce_opnum:0"},
             {0: "dcerpc.opnum:0-65535", 2: "dcerpc.opnum:0-65535"},
             {0: "dcerpc.stub_data; bsize:>0", 2: "dcerpc.stub_data; bsize:>0"},
             {0: "dce_iface:12345678-1234-1234-1234-123456789abc"}]
    exercise(programs, root, "dcerpc", fields, samples, tests)
    detection(programs, root / "dcerpc", "dcerpc", samples,
              ["dcerpc.opnum:0-65535", "dce_opnum:0", "dcerpc.stub_data; bsize:>0"])


def smb(programs, root):
    fields = ["smb.version:1", "smb.version:2", "smb.share; bsize:>0", "smb.named_pipe; bsize:>0",
              "smb_share; bsize:>0", "smb_named_pipe; bsize:>0",
              "app-layer-event:smb.too_many_transactions", "file.name; bsize:>0",
              "file.data; bsize:>0", "dcerpc.opnum:1"]
    samples = [f"{name}/input.pcap" for name in (
        "smb2-max-tx", "smb-version-keyword", "smb2-async", "smb2-file-overlap",
        "smb2-named-pipe-unicode", "smb-named-pipe-ascii", "smb2-ooo-write-queue-cnt")]
    samples.append("smb1-01/smb1.pcap")
    tests = [{0: "smb.version:2", 2: "smb.version:2"},
             {0: "smb.version:1", 2: "smb.version:1"},
             {0: "smb.share; bsize:>0"}, {0: "smb.named_pipe; bsize:>0"},
             {0: "app-layer-event:smb.too_many_transactions"},
             {0: "file.name; bsize:>0", 2: "file.name; bsize:>0"},
             {0: "file.data; bsize:>0", 2: "file.data; bsize:>0"}]
    exercise(programs, root, "smb", fields, samples, tests, packet=False, isolated=True)
    # The capture also includes unrelated RPC flows whose expiry
    # depends on worker timing. Select only the SMB session that
    # reuses a call ID across BIND and WRITE.
    pipes = root / "smb" / "pipes"
    pipes.mkdir()
    capture = "dcerpc/dcerpc-ctxids/input.pcap"
    cases = ((capture, profile) for profile in profiles("smb", packet=False, tests=tests))
    check_profiles(programs, pipes, cases, "SMB pipe", options=("tcp port 445",))


def nfs(programs, root):
    fields = ["nfs_version:3", "nfs.version:3", "nfs_procedure:17", "nfs.procedure:17",
              "app-layer-event:nfs.unsupported_version", "file.name; bsize:>0", "file.data; bsize:>0"]
    samples = [f"{name}/input.pcap" for name in (
        "nfs3-read-attr-follows-0", "nfs3-readdirplus", "nfs4-gss-none-write",
        "nfs3-01", "nfs3-create-segmented", "nfs4-01")]
    samples.append("nfs-bug-5140/nfsv2.pcap")
    tests = [{0: "nfs.version:3"}, {0: "nfs_procedure:17"},
             {0: "file.name; bsize:>0", 2: "file.name; bsize:>0"},
             {0: "file.data; bsize:>0", 2: "file.data; bsize:>0"},
             {0: "app-layer-event:nfs.unsupported_version"}]
    exercise(programs, root, "nfs", fields, samples, tests, isolated=True)


def template(programs, root):
    fields = ["template.buffer; bsize:>0", "template:>0", "app-layer-event:template.too_many_transactions"]
    samples = ["app-layer-template/input.pcap"]
    tests = [{0: "template.buffer; bsize:>0", 2: "template.buffer; bsize:>0"},
             {0: 'template.buffer; content:"Hello"'}, {0: "app-layer-event:template.too_many_transactions"}]
    exercise(programs, root, "template", fields, samples, tests, packet=False, logger="template",
             isolated=True)
    detection(programs, root / "template", "template", samples, ["template.buffer; bsize:>0"],
              logger="template")


def modbus(programs, root):
    fields = ["modbus:function 3", "modbus.function:3", "modbus.unit_id:1",
              "modbus.protocol_id:0", "modbus.transaction_id:1", "modbus.exception_code:1",
              "modbus.subfunction:1", "app-layer-event:modbus.invalid_length",
              "modbus.read.address:>0", "modbus.read.quantity:>0", "modbus.write.address:>0",
              "modbus.write.quantity:>0", "modbus.write.value:>0"]
    samples = ["modbus-keywords-write/input.pcap", "modbus-read-registers-length/input.pcap"]
    tests = [{0: "modbus:function 3"}, *({0: key, 2: key} for key in fields[1:])]
    exercise(programs, root, "modbus", fields, samples, tests, packet=False, logger="modbus",
             isolated=True)
    detection(programs, root / "modbus", "modbus", samples, fields, logger="modbus")


def pgsql(programs, root):
    fields = ["pgsql.query; bsize:>0", 'pgsql.query; content:"SELECT"',
              "app-layer-event:pgsql.malformed_request", "app-layer-event:pgsql.malformed_response",
              "app-layer-event:pgsql.invalid_length", "app-layer-event:pgsql.too_many_transactions",
              "app-layer-event:pgsql.too_many_responses"]
    samples = [f"pgsql/pgsql-{name}/input.pcap" for name in (
        "query-keyword-01", "5524", "simple-query-rollback", "copy-data-out", "upgrade-tls")]
    samples.append("pgsql/pgsql-events/UnknownMessage.pcap")
    tests = [{0: "pgsql.query; bsize:>0"}, {0: 'pgsql.query; content:"SELECT"'},
             {0: "app-layer-event:pgsql.malformed_request", 2: "app-layer-event:pgsql.malformed_response"}]
    exercise(programs, root, "pgsql", fields, samples, tests, packet=False, logger="pgsql",
             isolated=True)

    # Received has no named hook. Check coverage of that state in
    # each direction, including a connection with a different protocol.
    prior = root / "pgsql" / "prior"
    prior.mkdir()
    def cases():
        for capture in ("pgsql/pgsql-5524/input.pcap", "app-layer-template/input.pcap"):
            for phases in ((1,), (3,), (1, 3), (0, 1, 2, 3), (1, 2), (0, 3)):
                rules = policy("pgsql", phases=phases).replace(":request_complete", ":<request_complete")
                yield capture, (rules.replace(":response_complete", ":<response_complete"), "")
    check_profiles(programs, prior, cases(), "PostgreSQL prior hook",
                   options=("--set", "app-layer.protocols.pgsql.enabled=yes"), logger="pgsql")


def rdp(programs, root):
    fields = ["flow:established", "flow:not_established"]
    samples = ["rdp-protocol/RDP-003.pcap", "rdp-inner-incomplete/rdp-inner-incomplete.pcap"]
    tests = [{0: "flow:to_server", 2: "flow:to_client"}, {0: fields[0], 2: fields[0]}]
    exercise(programs, root, "rdp", fields, samples, tests, packet=False, isolated=True)


def telnet(programs, root):
    # Telnet exposes hook names but emits frames only. Application
    # policies must not manufacture transactions or transaction alerts.
    fields = ["flow:established", "flow:not_established"]
    samples = ["telnet/telnet-01/telnet.pcap"]
    tests = [{0: "flow:to_server", 2: "flow:to_client"}, {0: fields[0], 2: fields[0]}]
    exercise(programs, root, "telnet", fields, samples, tests, packet=False, isolated=True)


def pop3(programs, root):
    fields = [f"app-layer-event:pop3.{event}" for event in (
        "unknown_command", "incorrect_argument_count", "request_too_long",
        "response_too_long", "too_many_transactions")]
    samples = ["pop3/input.pcap", "pop3-02-bug-7709/input.pcap", "pop3-03-bug-7709/input.pcap"]
    tests = [{0: "flow:to_server", 2: "flow:to_client"}, {0: fields[2], 2: fields[3]}]
    exercise(programs, root, "pop3", fields, samples, tests, packet=False, isolated=True)


def rfb(programs, root):
    fields = ["rfb.name; bsize:>0", "rfb.sectype:2", "rfb.secresult:ok", "rfb.secresult:0",
              "app-layer-event:rfb.too_long_string", "app-layer-event:rfb.malformed_message"]
    samples = ["rfb-parser/input.pcap", "rfb-failure/rfb_failure_16.pcap",
               "rfb-rules/00-vnc-openwall-3.7.pcap"]
    tests = [{0: fields[1], 2: fields[2]}, {0: "rfb.sectype:>0", 2: fields[0]},
             {0: fields[5], 2: fields[4]}]
    exercise(programs, root, "rfb", fields, samples, tests, packet=False, isolated=True)


def websocket(programs, root):
    fields = ["websocket.payload; bsize:>0", "websocket.opcode:text", "websocket.flags:fin",
              "websocket.mask:>0", "app-layer-event:websocket.skip_end_of_payload",
              "app-layer-event:websocket.reassembly_limit_reached"]
    samples = ["websocket/basic_websockets.pcap", "websocket-compressed/example_websocket.pcap",
               "websocket-control-frag/input.pcap", "websocket-ping/input.pcap"]
    tests = [{1: fields[1], 3: fields[1]}, {1: fields[2], 3: fields[2]},
             {1: fields[3]}, {0: fields[0], 2: fields[0]}]
    exercise(programs, root, "websocket", fields, samples, tests, packet=False, isolated=True)

    def upgrades():
        # A normal HTTP request can already end inspection under the
        # default policy. Explicitly let it proceed to the upgrade.
        allow_http = '\nfirewall:\n  policies:\n    app:\n      http1:\n        default-policy: ["accept:hook"]\n'
        for capture in samples:
            for rules, defaults in profiles("websocket", packet=False, tests=tests):
                if not defaults and "websocket:" in rules:
                    yield capture, (rules, allow_http)
        allow = '\nfirewall:\n  policies:\n    app:\n      default-policy: ["accept:hook"]\n'
        for capture in samples:
            for phase in ("response_started", "response_line", "response_headers", "response_complete"):
                for action in ("accept:hook", "accept:tx", "accept:flow", "drop:flow"):
                    rules = policy("websocket") + f"{action} http1:{phase} any any -> any any (alert; sid:200;)\n"
                    yield capture, (rules, allow)
    directory = root / "websocket-upgrade"
    directory.mkdir()
    check_profiles(programs, directory, upgrades(), "HTTP/1 upgrade",
                   options=("--set", "app-layer.protocols.websocket.enabled=yes"))


def ldap(programs, root):
    fields = [
        "ldap.request.operation:3", "ldap.bind_request.version:3",
        "ldap.bind_request.authentication:0", "ldap.responses.operation:4",
        "ldap.responses.result_code:0", "ldap.responses.count:>0",
        "ldap.request.dn; bsize:>0", "ldap.responses.dn; bsize:>0",
        "ldap.responses.message; bsize:>0", "app-layer-event:ldap.invalid_data",
    ]
    samples = [
        "ldap-search/ldap.pcap", "ldap-extended/ldap.pcap", "ldap-compare/ldap.pcap",
        "ldap-udp/cldap.pcap", "ldap-add/ldap.pcap", "ldap-abandon/ldap.pcap",
        "ldap-unbind/ldap.pcap", "ldap-unsolicited/ldap.pcap", "ldap-starttls/input.pcap",
        "ldap-modify/ldap.pcap", "ldap-delete/ldap.pcap",
    ]
    tests = [{0: fields[0], 2: fields[5]}, {0: fields[6], 2: fields[4]},
             {0: "ldap.request.operation:extended_request", 2: fields[8]},
             {0: fields[9], 2: fields[9]}]
    exercise(programs, root, "ldap", fields, samples, tests, isolated=True)


def tls(programs, root):
    samples = (
        "firewall/ruletype-firewall-151-tls-fragmented-hello-sni/input.pcap",
        "firewall/ruletype-firewall-157-tls-future-state-default-policy/input.pcap",
        "firewall/ruletype-firewall-163-tls-ssl-v2-states/input.pcap",
        "ldap-starttls/input.pcap",
    )
    states = ("started", "hello", "cert", "data", "finished")
    both = ("client", "server")
    all_states = tuple(range(len(states)))
    app = '\nfirewall:\n  policies:\n    app:\n      default-policy: ["accept:hook", "alert"]\n'

    def cases():
        for capture in samples:
            for levels in ((), (0,), (1,), (2,), (3,), (4,), all_states, (0, 2), (1, 3), (0, 1), (2, 3)):
                for sides in (both, ("client",)):
                    if not levels and sides != both:
                        continue
                    rules = "accept:hook ip:all any any -> any any (sid:100;)\n"
                    for direction, side in enumerate(sides):
                        for level in levels:
                            sid = 101 + direction * len(states) + level
                            hook = f"tls:{side}_{states[level]}"
                            rules += f"accept:hook {hook} any any -> any any (alert; sid:{sid};)\n"
                    yield capture, (rules, app)
                    if sides == both and len(levels) == 1:
                        for action in ("accept:tx", "accept:flow", "drop:flow"):
                            changed = rules.replace("accept:hook tls:", action + " tls:")
                            yield capture, (changed, app)
                            yield capture, (changed, app.replace(', "alert"', ""))
                    if sides != both or levels not in ((), (1,), (3,), (4,), all_states, (0, 2)):
                        continue
                    # The synthetic EOF packet uses the packet default.
                    # Only an accept at hook scope continues to the TLS table.
                    for action in ('"accept:hook"', '"accept:hook", "alert"',
                                   '"drop:packet", "alert"', '"accept:packet", "alert"'):
                        packet = f"    packet:\n      filter: [{action}]\n    app:"
                        yield capture, (rules, app.replace("    app:", packet))
                    yield capture, (rules, app.replace(', "alert"', ""))

    directory = root / "tls"
    directory.mkdir()
    check_profiles(programs, directory, cases(), "TLS", options=("--set", "app-layer.protocols.tls.enabled=yes"))


def progress_policies(programs, root, app, samples, states, options=()):
    # Interleave explicit rules and defaults. A server response can
    # update a command that already had one policy pass on the request.
    default = '\nfirewall:\n  policies:\n    app:\n      default-policy: ["accept:hook"]\n'
    header = "accept:hook ip:all any any -> any any (sid:100;)\n"

    def cases():
        indices = tuple(range(len(states)))
        for sample in samples:
            for phases in (*[(i,) for i in indices], indices, ()):
                source = header + "".join(
                    f"accept:hook {app}:{states[i]} any any -> any any (alert; sid:{101 + i};)\n"
                    for i in phases)
                for config in (default, default.replace('hook"]', 'hook", "alert"]')):
                    yield sample, (source, config)
            for action in ("accept:tx", "accept:flow", "drop:flow"):
                for i in (0, len(states) // 2):
                    rule = f"{action} {app}:{states[i]} any any -> any any (alert; sid:{101 + i};)\n"
                    yield sample, (header + rule, default)

    directory = root / app.replace(":", "-")
    directory.mkdir()
    parser = "ftp" if app == "ftp-data" else app.partition(":")[0]
    check_profiles(programs, directory, cases(), app, options=(*options, "--set", f"app-layer.protocols.{parser}.enabled=yes"))


def imap(programs, root):
    samples = [
        "imap-starttls/input.pcap", "imap-compress/input.pcap", "imap-pipelined-responses/input.pcap",
        "imap-command-grammar/input.pcap", "imap-literals/input.pcap",
        "firewall/ruletype-firewall-imap-progress/input.pcap",
    ]
    states = ("request_in_progress", "request_complete", "response_in_progress", "response_complete")
    progress_policies(programs, root, "imap", samples, states)


def starttls(programs, root):
    samples = (
        "imap-starttls/input.pcap", "smtp-startssl/input.pcap",
        "smtp-rset-starttls/input.pcap", "smtp-tls-protodetect/input.pcap",
        "pgsql/pgsql-upgrade-tls/input.pcap",
    )
    starttls_policies(programs, root, samples)


def starttls_policies(programs, root, samples, extra=()):
    default = '\nfirewall:\n  policies:\n    app:\n      default-policy: ["accept:hook"]\n'

    def cases():
        for sample in samples:
            for config in (default, default.replace('hook"]', 'hook", "alert"]')):
                # Packet-only alerts expose the expected protocol on
                # the old parser and the original protocol on the new one.
                yield sample, ("accept:hook ip:all any any -> any any (alert; sid:100;)\n", config)
                for phase in ("started", "hello", "cert", "data", "finished"):
                    rules = "accept:hook ip:all any any -> any any (sid:100;)\n"
                    for sid, direction in enumerate(("client", "server"), 101):
                        rules += f"accept:hook tls:{direction}_{phase} any any -> any any (alert; sid:{sid};)\n"
                    yield sample, (rules, config)

    options = tuple(arg for app in ("tls", "imap", "pgsql", "smtp", "pop3", "ftp")
                    for arg in ("--set", f"app-layer.protocols.{app}.enabled=yes"))
    directory = root / "starttls"
    directory.mkdir()
    check_profiles(programs, directory, cases(), "StartTLS", options=(*extra, *options))


def smtp_decisions(captures):
    # Keep the long gap in smtp-errors independent of the manager clock.
    settings = """
firewall:
  policies:
    app:
      default-policy: ["accept:hook"]
flow-timeouts:
  tcp: {new: 1261440000, established: 1261440000, closed: 1261440000}
"""
    for capture in captures:
        for phase in ("request_started", "response_started"):
            rules = ("accept:hook ip:all any any -> any any (sid:100;)\n"
                     f"drop:flow smtp:{phase} any any -> any any (alert; sid:101;)\n")
            yield capture, (rules, settings)


def smtp_flow_policies(programs, root):
    directory = root / "smtp-flow"
    directory.mkdir()
    check_profiles(programs, directory, smtp_decisions(smtp_captures()), "smtp flow",
                   options=("--set", "app-layer.protocols.smtp.enabled=yes"))


def smtp(programs, root):
    samples = (
        "smtp-startssl/input.pcap", "smtp-rset-starttls/input.pcap",
        "smtp-no-helo-rset-helo-mail/input.pcap", "smtp-ehlo-reset/input.pcap",
        "smtp-bdat-last-next-mail/input.pcap", "smtp-quit/input.pcap",
    )
    states = ("request_started", "request_data", "request_complete",
              "response_started", "response_data", "response_complete")
    progress_policies(programs, root, "smtp", samples, states)


def parser_errors(programs, root):
    # One packet can carry both a parser exception and a firewall
    # verdict. Compare the flow action and the two sets of counters.
    samples = (
        ("smtp-tls-protodetect/input.pcap", "tls:server_started"),
        ("dcerpc/dce-gap-handling/input.pcap", "dcerpc:request_started"),
    )
    header = "accept:hook ip:all any any -> any any (alert; sid:100;)\n"
    default = '\nfirewall:\n  policies:\n    app:\n      default-policy: ["accept:hook"]\n'

    def cases():
        for sample, hook in samples:
            yield sample, (header, default)
            yield sample, (header, default.replace('hook"]', 'hook", "alert"]'))
            for action in ("accept:hook", "accept:flow", "drop:flow"):
                yield sample, (header + f"{action} {hook} any any -> any any (alert; sid:101;)\n", default)
            if hook.startswith("dcerpc:"):
                yield sample, (header + f"drop:packet {hook} any any -> any any (alert; sid:101;)\n", default)

    for policy in ("ignore", "drop-flow", "pass-flow", "bypass", "drop-packet", "pass-packet"):
        directory = root / f"exception-{policy}"
        directory.mkdir()
        options = ("--set", f"app-layer.error-policy={policy}")
        check_profiles(programs, directory, cases(), f"{policy} exception", options=options)


def ftp(programs, root):
    transfers = (
        "ftp-epsv/input.pcap",
        "ftp/ftp-download-active/input.pcap", "ftp/ftp-download-passive/input.pcap",
        "ftp/ftp-upload-active/input.pcap", "ftp/ftp-upload-passive/input.pcap",
    )
    control = ("ftp-quit/input.pcap", "ftp/ftp-reply-code-no-message/input.pcap", *transfers)
    progress_policies(programs, root, "ftp", control, STATES)
    progress_policies(programs, root, "ftp-data", transfers, STATES)


def tls_streams(root):
    from check_ftp_upgrade import session
    from check_protocol import write_stream
    import struct

    def save(name, port, frames):
        path = root / f"{name}.pcap"
        with path.open("wb") as stream:
            stream.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
            write_stream(stream, 0, port, frames)
        return path

    for ack in (True, False):
        frames = session(ack=ack, after="tls")
        yield "ftp", save(f"ftp-tls-{int(ack)}", 21, frames)
        pop = [(0, 2, b""), (1, 18, b""), (0, 16, b""), (1, 24, b"+OK ready\r\n"),
               (0, 16, b""), (0, 24, b"STLS\r\n"), (1, 16, b""), (1, 24, b"+OK ready\r\n")]
        # Use the same optional ACK, close_notify exchange and FINs.
        yield "pop3", save(f"pop3-tls-{int(ack)}", 110, pop + frames[11:])


def upgrade_alerts(programs, root):
    samples = list(tls_streams(root))
    for pickup in ("yes", "no"):
        directory = root / f"upgrade-alerts-{pickup}"
        directory.mkdir()
        extra = ("--set", f"stream.midstream={pickup}")
        starttls_policies(programs, directory, [path for _, path in samples], extra)
        for app in ("ftp", "pop3"):
            captures = [path for parser, path in samples if parser == app]
            progress_policies(programs, directory, app, captures, STATES, extra)


def ssh(programs, root):
    samples = (
        "ssh-banner-only/input.pcap", "ssh-hassh/input.pcap", "ssh-newkeys/input.pcap",
        "ssh-hassh-reassembled/input.pcap", "ssh-hassh-incomplete/input.pcap",
        "ssh-long-banner-event/input.pcap",
    )
    states = ("request_banner", "request_kex", "request_session",
              "response_banner", "response_kex", "response_session")
    progress_policies(programs, root, "ssh", samples, states)
    default = '\nfirewall:\n  policies:\n    app:\n      default-policy: ["accept:hook"]\n'
    header = "accept:hook ip:all any any -> any any (alert; sid:100;)\n"

    # NEWKEYS in both directions causes two synthetic packets before
    # the wire packet. Exercise each session hook independently, then
    # vary whether inspection stored a match during key exchange.
    def cases():
        for sample in samples[1:4]:
            for config in (default, default.replace('hook"]', 'hook", "alert"]')):
                for action in ("accept:hook", "accept:tx", "accept:flow", "drop:flow"):
                    for phases in ((1, 4), (2, 5), (2,), (5,)):
                        source = header + "".join(
                            f"{action} ssh:{states[i]} any any -> any any (alert; sid:{101 + i};)\n"
                            for i in phases)
                        yield sample, (source, config)
                for size in (">0", "0"):
                    for phases in ((), (0, 3), (2, 5), (0, 2, 3, 5)):
                        source = header
                        for i in sorted((1, 4, *phases)):
                            condition = f"ssh.software; bsize:{size}; " if i in (1, 4) else ""
                            source += f"accept:hook ssh:{states[i]} any any -> any any ({condition}alert; sid:{101 + i};)\n"
                        yield sample, (source, config)

    directory = root / "ssh-session"
    directory.mkdir()
    check_profiles(programs, directory, cases(), "SSH session",
                   options=("--set", "app-layer.protocols.ssh.enabled=yes"))


    def timeout():
        for sample in samples:
            # Timeout packets have no wire header, so the packet
            # default can close the table before either application pass.
            for action in ("drop:packet", "accept:packet", "drop:flow", "accept:hook"):
                config = (f'\nfirewall:\n  policies:\n    packet:\n      filter: ["{action}", "alert"]\n'
                          '    app:\n      default-policy: ["accept:hook", "alert"]\n')
                yield sample, (header, config)
                if action == "accept:hook":
                    for phases in ((0, 3), (1, 4), (2, 5), range(6)):
                        source = header + "".join(
                            f"accept:hook ssh:{states[i]} any any -> any any (alert; sid:{101 + i};)\n"
                            for i in phases)
                        yield sample, (source, config)
                    source = header + "".join(
                        f"accept:hook ssh:{states[i]} any any -> any any (ssh.software; bsize:>0; alert; sid:{101 + i};)\n"
                        for i in (1, 4))
                    yield sample, (source, config)

    directory = root / "ssh-timeout"
    directory.mkdir()
    check_profiles(programs, directory, timeout(), "SSH timeout",
                   options=("--set", "app-layer.protocols.ssh.enabled=yes"))


def dnp3(programs, root):
    fields = ["dnp3_func:read", "dnp3_obj:1,1", "dnp3.ind:device_restart", 'dnp3_data; content:"|01|"']
    samples = (
        "dnp3/dnp3-eve/input.pcap", "dnp3/dnp3-toclient-start/dnp3_toclient_start.pcap",
        "dnp3/dnp3-lua-points-pairs/test.pcap", "dnp3/dnp3-lua-cursor-same-flow/test.pcap",
    )
    tests = ({0: fields[0], 2: "dnp3_func:response"}, {0: fields[1], 2: fields[2]},
             {0: fields[3], 2: 'dnp3_data; content:"|81|"'})
    exercise(programs, root, "dnp3", fields, samples, tests, packet=False,
             logger="dnp3", isolated=True)
    detection(programs, root / "dnp3", "dnp3", samples, fields, logger="dnp3")

    # A default policy can finish a transaction without marking
    # inspection complete. Check where the outstanding count exceeds
    # the configured limit, including a miss in the data prefilter.
    def cases():
        defaults = '\nfirewall:\n  policies:\n    app:\n      default-policy: ["accept:hook"]\n'
        miss = 'dnp3_data; content:"never.invalid"'
        for sample in samples[:3]:
            for options in (None, *tests, {0: miss, 2: miss}):
                for phases in ((0, 2), (0,), (2,), range(4)):
                    yield sample, (policy("dnp3", phases=phases, options=options), defaults)
            yield sample, (policy("dnp3", phases=()), defaults)

    directory = root / "dnp3-retirement"
    directory.mkdir()
    check_profiles(programs, directory, cases(), "DNP3 retirement", logger="dnp3",
                   options=("--set", "app-layer.protocols.dnp3.enabled=yes",
                            "--set", "app-layer.protocols.dnp3.max-tx=4"))



def http2(programs, root):
    samples = (
        "http2-keywords/input.pcap", "http2-multi-headers/input.pcap",
        "firewall/ruletype-firewall-245-lte-http2-request-body-segmented/input.pcap",
        "http2-padded-continuation/input.pcap", "http2-push-promise-padding/control.pcap",
        "http2-continuation/input.pcap",
    )
    dns = ("dns-over-http2/dns_over_https.pcap", "dns-over-http2-post/dns_over_https_POST.pcap")
    stream = tuple(f"{side}_{state}" for side in ("request", "response")
                   for state in ("started", "headers", "data", "closed", "complete"))
    for sub, states in (("stream", stream), ("global", STATES)):
        progress_policies(programs, root, f"http2:{sub}", samples, states)

    # DoH2 retains the outer HTTP/2 parser and also exposes the
    # DNS message on stream hooks, separately in each direction.
    directory = root / "over-http2"
    directory.mkdir()
    for app, other in (("http2", "doh2"), ("doh2", "http2")):
        for sub, states in (("stream", stream), ("global", STATES)):
            progress_policies(programs, directory, f"{app}:{sub}", dns, states,
                              options=("--set", f"app-layer.protocols.{other}.enabled=yes"))

    default = '\nfirewall:\n  policies:\n    app:\n      default-policy: ["accept:hook"]\n'
    header = "accept:hook ip:all any any -> any any (alert; sid:100;)\n"
    hooks = [f"global:{s}" for s in STATES] + [f"stream:{s}" for s in stream]

    def cases(limited):
        # Connection and stream hooks can tie on progress. Vary
        # declaration order and queue size on multiplexed streams.
        for sample in samples[:2]:
            for phases in ((0, 1), (2, 3), (0, 2), range(4), range(4, 14), range(14), ()):
                for reverse in (False, True):
                    source = header + "".join(
                        f"accept:hook http2:{hooks[i]} any any -> any any (alert; sid:{101 + i};)\n"
                        for i in sorted(phases, reverse=reverse))
                    yield sample, (source, default.replace('hook"]', 'hook", "alert"]'))
        if limited:
            return
        # Retiring later transactions must preserve any earlier
        # pending stream, even after accepting a flow or transaction.
        for phases in ((0,), (1,), (0, 2, 4, 9), (1, 8, 13), (1, 3, 8, 13), range(14)):
            for scope in ("hook", "tx", "flow"):
                source = header + "".join(
                    f"accept:{scope} http2:{hooks[i]} any any -> any any (alert; sid:{101 + i};)\n"
                    for i in phases)
                yield samples[0], (source, default)

    for limited in (False, True):
        directory = root / ("http2-limit" if limited else "http2-order")
        directory.mkdir()
        options = ["--set", "app-layer.protocols.http2.enabled=yes"]
        if limited:
            options.extend(("--set", "packet-alert-max=3"))
        check_profiles(programs, directory, cases(limited), directory.name, options=options)


def http2_early(programs, root):
    # Auto-accept rules can begin at earlier stages. A partial match
    # on a segmented body can survive several subsequent deliveries.
    path = root / "http2-early"
    path.mkdir()
    stream = tuple(f"{side}_{state}" for side in ("request", "response")
                   for state in ("started", "headers", "data", "closed", "complete"))
    dns = ("dns-over-http2/dns_over_https.pcap", "dns-over-http2-post/dns_over_https_POST.pcap")
    default = '\nfirewall:\n  policies:\n    app:\n      default-policy: ["accept:hook", "alert"]\n'
    header = "accept:hook ip:all any any -> any any (alert; sid:100;)\n"

    def cases():
        samples = ("http2-keywords/input.pcap",
                   "firewall/ruletype-firewall-245-lte-http2-request-body-segmented/input.pcap", *dns)
        for sample in samples:
            groups = [("http2",)]
            if sample in dns:
                groups.extend([("doh2",), ("http2", "doh2")])
            for apps in groups:
                for phases in ((1,), (2,), (3,), (6,), (7,), (3, 4, 8, 9), (1, 2, 3, 4, 6, 7, 8, 9)):
                    source = header + "".join(
                        f"accept:hook {app}:stream:<{stream[i]} any any -> any any (alert; sid:{101 + j * 10 + i};)\n"
                        for j, app in enumerate(apps) for i in phases)
                    yield sample, (source, default)

        # The SV rules include two response_started rules at the
        # same global hook. Only the final candidate can invoke a
        # later default. Check packet fallback and both input orders.
        base = TESTS / "firewall/ruletype-firewall-128-doh2"
        settings = "\nfirewall:" + (base / "suricata.yaml").read_text().split("\nfirewall:", 1)[1]
        rules = [row for row in (base / "firewall.rules").read_text().splitlines() if row.startswith("accept:")]
        for sample in dns:
            for scope in ("tx", "hook", "flow"):
                for app_rules in (rules[1:], rules[:0:-1]):
                    source = "\n".join([rules[0], *app_rules]) + "\n"
                    source = source.replace("accept:tx", f"accept:{scope}")
                    for variant in (source, source.replace("<", "")):
                        yield sample, (variant, settings)

    options = ("--set", "app-layer.protocols.http2.enabled=yes", "--set", "app-layer.protocols.doh2.enabled=yes")
    check_profiles(programs, path, cases(), "HTTP/2 early and mixed DoH2", options=options)


def http2_declarations(programs, root):
    states = [f"stream:{side}_{stage}" for side in ("request", "response")
              for stage in ("started", "headers", "data", "closed", "complete")]
    states.extend(f"global:{name}" for name in STATES)
    common = ("flow:to_server", "flow:to_client", "dsize:>0", "app-layer-state:request_started")
    http2 = (
        "http.method; bsize:>0", 'http.uri; content:"/"', "http.stat_code; bsize:3",
        'http.request_body; content:"q"', 'file.data; content:"abc"', "http2.frametype:headers",
        "http2.errorcode:0", 'http2.header_name; content:"name"', 'http.host; content:"host"',
        "http.protocol; bsize:>0", 'http.method; content:"GET"', 'http.protocol; content:"HTTP"',
        'http.host; content:"svc"', 'http.user_agent; content:"test"',
        'http.request_header; content:"test"', 'http.response_header; content:"ok"',
        'http.response_body; content:"hello"', "http2.priority:1", "http2.window:0",
        'http.uri.raw; content:"/"', 'http.header; content:"test"',
        'http.header_names; content:"test"', 'file.name; content:"abc"', "filesize:>2", "urilen:1",
        'http.stat_msg; content:"OK"', 'http.request_line; content:"GET"',
        'http.response_line; content:"HTTP"', 'http.cookie; content:"a"',
        'http.accept; content:"json"', 'http.content_type; content:"json"',
        'http.connection; content:"a"', 'http.host.raw; content:"test"',
        'http.header.raw; content:"test"', 'http.start; content:"HTTP"',
        'http.location; content:"test"', 'http.server; content:"test"',
        'http.referer; content:"test"', 'http.accept_lang; content:"x"',
        'http.accept_enc; content:"x"', "http.request_body; bsize:>2", "file.data; bsize:>0",
        "http2.size_update:1", "app-layer-event:http2.too_many_streams",
        "app-layer-state:response_closed", "flow:established", "http2.header_name; bsize:>0",
        "http2.settings:SETTINGS_HEADER_TABLE_SIZE>1000", 'http.content_len; content:"0"',
        "http.header.raw; bsize:>0",
    )
    doh2 = (
        'dns.query; content:"example"', "dns.opcode:0", "dns.rrtype:1", "dns.rcode:0",
        'dns.response.rrname; content:"example"', "http.method; bsize:>0", 'http.uri; content:"/"',
        "http2.frametype:headers", 'http2.header_name; content:"name"', "http.protocol; bsize:>0",
        'file.data; content:"abc"', 'dns.query.name; content:"example"',
        'dns.answer.name; content:"example"', 'dns.queries.rrname; content:"example"',
        'dns.answers.rrname; content:"example"', 'dns.authorities.rrname; content:"example"',
        'dns.additionals.rrname; content:"example"', "app-layer-event:dns.malformed_data",
    )
    for app, fields in (("http2", http2), ("doh2", doh2)):
        options = ["--set", "app-layer.protocols.http2.enabled=yes"]
        if app == "doh2":
            options.extend(("--set", "app-layer.protocols.doh2.enabled=yes"))
        for firewall in (True, False):
            action = "accept:hook" if firewall else "alert"
            alert = "alert; " if firewall else ""
            rows = [
                f"{action} {app}:{stage} any any -> any any ({field}; {alert}sid:{i};)"
                for i, (field, stage) in enumerate(
                    ((field, stage) for field in (*common, *fields) for stage in states), 1)
            ]
            check_declarations(programs, root, rows, firewall=firewall, options=options)


def http2_conditions(programs, root):
    # Try both selectors on the carrier and on the DNS flows. A
    # request field may be available before the DNS body is parsed.
    path = root / "http2-conditions"
    path.mkdir()
    default = '\nfirewall:\n  policies:\n    app:\n      default-policy: ["accept:hook", "alert"]\n'
    header = "accept:hook ip:all any any -> any any (alert; sid:100;)\n"
    ordinary = ("http2-keywords/input.pcap",
                "firewall/ruletype-firewall-245-lte-http2-request-body-segmented/input.pcap")
    dns = ("dns-over-http2/dns_over_https.pcap", "dns-over-http2-post/dns_over_https_POST.pcap")
    fields = (
        ("stream:request_headers", "http.method; bsize:>0"),
        ("stream:request_headers", 'http.method; content:"PUT"'),
        ("stream:request_headers", 'http2.header_name; content:":method"'),
        ("stream:request_headers", 'http.uri; content:"/"'),
        ("stream:request_headers", 'http.uri; content:"unused/path"'),
        ("stream:request_headers", "http.host; bsize:>0"),
        ("stream:response_headers", "http.stat_code; bsize:3"),
        ("stream:response_headers", 'http2.header_name; content:"x-test-header"'),
        ("stream:response_headers", 'http2.header_name; content:":status"'),
        ("stream:request_started", "http.protocol; bsize:>0"),
        ("stream:response_started", "http.protocol; bsize:>0"),
        ("global:request_complete", "http2.frametype:settings"),
        ("global:response_complete", "http2.frametype:settings"),
        ("stream:response_complete", "http2.frametype:headers"),
        ("stream:request_complete", "http2.frametype:headers"),
        ("global:response_started", "http2.settings:SETTINGS_HEADER_TABLE_SIZE>1000"),
        ("stream:request_data", 'http.request_body; content:"HTTP2MARKERABCD1"'),
        ("stream:request_data", 'http.request_body; content:"no-such-marker"'),
        ("stream:request_data", "file.data; bsize:>0"),
        ("stream:response_data", "file.data; bsize:>0"),
        ("stream:response_data", "http.response_body; bsize:>0"),
        ("stream:request_data", "http.response_body; bsize:>0"),
        ("stream:response_data", "filesize:>1"),
    )
    messages = (
        ("stream:request_closed", 'dns.query; content:"."'),
        ("stream:request_closed", "dns.opcode:0"),
        ("stream:request_closed", "dns.rrtype:1"),
        ("stream:response_closed", "dns.rcode:0"),
        ("stream:response_closed", "dns.rcode:4"),
    )
    shared = (
        ("http2.frametype:settings", "complete"),
        ("http2.frametype:headers", "complete"),
        ("http2.errorcode:0", "complete"),
        ("http2.settings:SETTINGS_HEADER_TABLE_SIZE>1000", "started"),
        ("app-layer-event:http2.too_many_streams", "started"),
    )

    def policies(sample, app, hook, condition, sid=101):
        for op in ("", "<"):
            state = hook.replace(":", ":" + op)
            rule = f"accept:hook {app}:{state} any any -> any any ({condition}; alert; sid:{sid};)\n"
            yield sample, (header + rule, default)

    def cases():
        for sample in ordinary + dns:
            for app in ("http2", "doh2"):
                tests = fields + messages if sample in dns and app == "doh2" else fields
                for sid, (hook, condition) in enumerate(tests, 101):
                    yield from policies(sample, app, hook, condition, sid)
        # Both global and stream transactions register these lists.
        for sample in (*ordinary, "http2-multi-headers/input.pcap", dns[0]):
            app = "doh2" if sample in dns else "http2"
            for condition, stage in shared:
                for kind in ("global", "stream"):
                    for side in ("request", "response"):
                        yield from policies(sample, app, f"{kind}:{side}_{stage}", condition)

    options = ("--set", "app-layer.protocols.http2.enabled=yes", "--set", "app-layer.protocols.doh2.enabled=yes")
    def alerts():
        for sample in ordinary + dns:
            for app in ("http2", "doh2"):
                tests = fields + messages if sample in dns and app == "doh2" else fields
                yield sample, "".join(
                    f"alert {app}:{hook} any any -> any any ({field}; sid:{sid};)\n"
                    for sid, (hook, field) in enumerate(tests, 101)
                )

        # The two request-side lists share a file cursor. Exercise
        # pattern hits and misses, scalar inspection, and opposite
        # signature orders on segmented bodies and DoH2 POSTs.
        for sample in (ordinary[1], dns[1]):
            for left, right in (
                ("bsize:>0", "bsize:>0"),
                ('content:"no-such-marker"', "bsize:>0"),
                ("bsize:>0", 'content:"HTTP2MARKERABCD1"'),
                ('content:"HTTP2MARKERABCD1"', 'content:"no-such-marker"'),
            ):
                for first, second in ((101, 102), (102, 101)):
                    rule = "alert http2:stream:request_data any any -> any any"
                    yield sample, (f"{rule} (http.request_body; {left}; sid:{first};)\n"
                                   f"{rule} (file.data; {right}; sid:{second};)\n")

    detection_cases(programs, path, "HTTP/2 and DoH2", alerts(), options)
    check_profiles(programs, path, cases(), "HTTP/2 and DoH2 conditions", options=options)


def check(programs):
    root = Path(tempfile.mkdtemp(prefix="transaction-hooks.", dir="target")).resolve()
    print(root, flush=True)
    prepare(root)
    http2_conditions(programs, root)
    http2_declarations(programs, root)
    http2_early(programs, root)
    http2(programs, root)
    dnp3(programs, root)
    ssh(programs, root)
    upgrade_alerts(programs, root)
    ftp(programs, root)
    parser_errors(programs, root)
    smtp(programs, root)
    smtp_flow_policies(programs, root)
    imap(programs, root)
    starttls(programs, root)
    tls(programs, root)
    ldap(programs, root)
    websocket(programs, root)
    rfb(programs, root)
    pop3(programs, root)
    telnet(programs, root)
    rdp(programs, root)
    pgsql(programs, root)
    modbus(programs, root)
    template(programs, root)
    nfs(programs, root)
    smb(programs, root)
    dcerpc(programs, root)
    enip(programs, root)
    mqtt(programs, root)


if __name__ == "__main__":
    check([Path(path).resolve() for path in sys.argv[1:]])
