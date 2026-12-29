"""Pair transaction decisions with packet and application alerts on the same traffic."""
from pathlib import Path
import sys
import tempfile

from check_protocol_packets import capture_paths, compare_order, ordered, run_capture


CONFIG = """%YAML 1.1
---
stats: {enabled: yes}
app-layer:
  protocols:
    pgsql: {enabled: yes}
packet-alert-max: 250
unix-command: {enabled: no}
flow-timeouts:
  tcp: {new: 500, closed: 500}
outputs:
  - eve-log:
      enabled: yes
      types:
        - alert:
            verdict: VERDICT
        - flow
        - stats
        - drop: {alerts: yes, flows: all, verdict: yes}
"""

# Exercise both the versioned protocol and HTTP's shared buffers.
HTTP = (
    ("http2", "http2-keywords", ('http.uri; content:"/doc/manual/html/index.html";',
                                  'http.method; content:"GET";', 'http.stat_code; content:"200";')),
    ("http2", "http2-keywords2", ('http.uri; content:"/robots.txt";', 'http.method; content:"GET";')),
    ("http2", "http2-range", ('http.method; content:"GET";',)),
    ("http", "http2-keywords", ('http.method; content:"GET";', 'http.stat_code; content:"200";')),
    ("http", "web", ('http.method; content:"GET";', 'http.stat_code; content:"200";')),
)

# The same four fixtures carry directory listings as well as files.
# A filename can match before EOF while length and data wait for it.
FTP_DATA = tuple(
    ("ftp-data", f"ftp-{operation}-{mode}", (
        f"flow:established,{direction}; ftpdata_command:{command};",
        'file.data; content:"root";', "file.name; bsize:>0;", "filesize:>0;"))
    for operation, direction, command in (("download", "to_client", "retr"), ("upload", "to_server", "stor"))
    for mode in ("active", "passive")
)


def smb_fields(version):
    return (f"smb.version:{version};", f"flow:to_server; smb.version:{version};",
            f"flow:to_client; smb.version:{version};", 'smb_named_pipe; content:"IPC$";')


APPLICATIONS = (
    ("ftp", "ftp-quit", ('ftp.command; content:"QUIT";',)),
    ("ftp", "ftp-epsv", ('ftp.command; content:"EPSV";',)),
    ("imap", "imap", ('imap.request; content:"CAPABILITY"; nocase;', 'imap.response; content:"OK IMAP"; nocase;')),
    ("smtp", "smtp-attachment-md5", ('smtp.mail_from; content:"@";', 'smtp.helo; bsize:>0;')),
    ("mqtt", "mqtt-connect-rules", ('mqtt.connect.protocol_string; content:"MQTT";',
                                      'mqtt.type:CONNECT;', 'mqtt.type:PUBLISH;')),
    ("pgsql", "pgsql-query-keyword-01", ('pgsql.query; content:"SELECT";',)),
    ("smb", "smb-named-pipe-ascii", smb_fields(1)),
    ("smb", "smb2-named-pipe-unicode", smb_fields(2)),
    ("smb", "smb3-01", smb_fields(2)),
    ("sip", "sip-options-method", ('sip.method; content:"OPTIONS";',)),
    ("sip", "sip-tcp-method", ('sip.method; content:"REGISTER";',)),
    ("ldap", "ldap-extended", ('ldap.request.operation:extended_request;',)),
    ("rfb", "rfb-rules", ('rfb.sectype:2;',)),
    ("websocket", "websocket-control-frag", ('websocket.opcode:text;',)),
    ("enip", "enip-keywords", ('enip_command:99;', 'enip_command:112;')),
    ("modbus", "modbus-read-registers-length", ('modbus: function 3;',)),
    ("dhcp", "dhcp-pad-leasetime", ('dhcp.leasetime:>0;',)),
    ("nfs", "nfs3-create-segmented", ('nfs.version:3;', 'nfs_procedure:8;')),
    ("krb5", "krb5-krb5_msg_type", ('krb5_msg_type:10;', 'krb5_msg_type:12;')),
    ("dnp3", "dnp3-eve", ('dnp3_func:read;',)),
    ("quic", "quic-v2-ja3", ('quic.version; content:"|6b 33 43 cf|";',)),
)


HOOKS = (
    ("ntp", "ntp-keywords", ("ntp.version:4;",)),
    ("snmp", "snmp-v2c-get", ("snmp.version:2;",)),
    ("ike", "ikev1-duplicate-proposals", ("ike.exchtype:>0;",)),
    ("template", "app-layer-template", ('template.buffer; content:"Hello";', 'template.buffer; content:"Bye";')),
    ("dcerpc", "dcerpc-dce-stub-data-05", ('dce_stub_data; content:"|00 02|";',)),
    ("telnet", "telnet-01", ('flow:to_server; frame:data; content:"www";',
                             'flow:to_server; frame:pdu; content:"www";',
                             'flow:to_server; frame:ctl; content:"|ff|";')),
    *((f"{proto}:request_complete", label, ("",)) for proto, label in (
        ("ntp", "ntp-keywords"), ("snmp", "snmp-v2c-get"), ("tftp", "output-eve-tftp-01"),
        ("ike", "ikev1-duplicate-proposals"), ("dcerpc", "dcerpc-dce-stub-data-05"))),
    *((f"{proto}:{direction}_complete", label, ("",))
      for proto, label in (("rdp", "rdp-protocol"), ("bittorrent-dht", "bittorrent-dht"))
      for direction in ("request", "response")),
    *((f"{proto}:{direction}_{phase}", label, ("",))
      for proto, label in (("template", "app-layer-template"), ("pop3", "pop3"))
      for direction in ("request", "response") for phase in ("started", "complete")),
)


FRAMES = (
    ("dcerpc", "dcerpc-dce-stub-data-05", ('frame:dcerpc.hdr; content:"|05 00|";',)),
    ("tls", "tls-random-6989", ('frame:tls.pdu; content:"|16 03|";',)),
    ("ssh", "ssh-hassh", ('frame:ssh.record.pdu; content:"|00|";',)),
    ("smtp", "smtp-attachment-md5", ('frame:smtp.command_line; content:"MAIL"; nocase;',)),
    ("mqtt", "mqtt-connect-rules", ('frame:mqtt.pdu; content:"MQTT";',)),
    ("imap", "imap", ('frame:imap.pdu; content:"CAPABILITY"; nocase;',)),
    ("nfs", "nfs3-create-segmented", ('frame:nfs.rpc.pdu; content:"|00 01 86 a3|";',)),
    ("smb", "smb2-named-pipe-unicode", ('frame:smb2.hdr; content:"SMB";',)),
    ("ldap", "ldap-search", ('frame:ldap.pdu; content:"|30|";',)),
    ("rfb", "rfb-rules", ('frame:rfb.pdu; content:"|00|";',)),
    ("enip", "enip-keywords", ('frame:enip.hdr; content:"|63 00|";',)),
    ("websocket", "websocket-control-frag", ('frame:websocket.header; content:"|01|";',)),
    ("dns", "dns-frames", ('frame:dns.pdu; content:"|00|";',)),
    ("sip", "sip-options-method", ('frame:sip.pdu; content:"OPTIONS";',)),
    ("http2", "http2-keywords", ('frame:http2.hdr; content:"|00|";',)),
)


def signatures(proto, predicate, companion, actions=None):
    action_options = (("alert", ""), ("pass", ""), ("drop", ""), ("drop:packet", ""), ("pass:packet", ""))
    if companion == "transaction":
        # Give both signatures the same predicate. Silent drops, explicit
        # pass alerts and matches on several transactions exercise ordering.
        action_options = (("pass", "alert;"), ("drop", "noalert;"), ("drop", ""),
                          ("pass", ""), ("drop:packet", ""))
        extra = f"alert {proto} any any -> any any ({predicate} sid:1000;)"
    elif companion == "tcp":
        extra = "alert tcp any any -> any any (dsize:>0; sid:1000;)"
    else:
        extra = "alert ip any any -> any any (sid:1000;)"
    if companion == "frames":
        action_options = (("alert", ""),)
    if actions is not None:
        action_options = actions
    for action, options in action_options:
        label = action.replace(":", "-") + options.rstrip(";")
        yield label, f"{action} {proto} any any -> any any ({predicate} {options} sid:1;)\n{extra}\n"


def replay(binary, out, pcap, rules, inline, *, loaded=2):
    rows = run_capture(binary, out, pcap, rules, inline)
    stats = [e["stats"] for e in rows if e["event_type"] == "stats"][-1]
    events = [e for e in rows if e["event_type"] != "stats"]
    assert all(e["event_type"] in ("alert", "drop", "flow", "frame") for e in events), out
    detect = stats["detect"]
    engine, = detect["engines"]
    assert (engine["rules_loaded"], engine["rules_failed"], engine["rules_skipped"]) == (loaded, 0, 0), out
    del engine["last_reload"]
    return ordered(events), detect, stats.get("ips"), len(events)


def check_cases(reference, native, root, captures, cases, companions, *, actions=None):
    count = total = 0
    for companion in companions:
        verdict = "yes" if companion in ("verdict", "transaction", "frames") else "no"
        config = CONFIG.replace("VERDICT", verdict)
        if companion == "frames":
            config = config.replace("        - flow", "        - frame\n        - flow")
        for proto, label, predicates in cases:
            for i, predicate in enumerate(predicates):
                for action, text in signatures(proto, predicate, companion, actions):
                    case = f"{proto}-{label}-{i}-{companion}-{action}".replace(":", "-")
                    directory = root / case
                    directory.mkdir(parents=True)
                    # The ENIP fixture joins flows captured from 2008 to
                    # 2020. Keep expiry outside the action comparison.
                    settings = config if proto != "enip" else config.replace("new: 500, closed: 500",
                        "new: 410000000, established: 410000000, closed: 410000000")
                    (directory / "test.yaml").write_text(settings)
                    rules = directory / f"{proto.partition(':')[0]}.rules"
                    rules.write_text(text)
                    for inline in (False, True):
                        name = f"{case}-{'ips' if inline else 'ids'}"
                        a, b = (replay(binary, directory / f"{int(inline)}-{side}", captures[label], rules, inline)
                                for side, binary in (("reference", reference), ("rust", native)))
                        compare_order(name, a[0], b[0])
                        assert a[1:] == b[1:], (name, a[1:], b[1:])
                        total += a[3]
                        count += 1
    return count, total


def check_rejects(reference, native, root, captures):
    # Offline verdicts only. A packet and a transaction alert on the
    # same delivery must both see the selected response, including
    # when the rule choosing the response is silent.
    count = total = 0
    targets = (("reject", ""), ("rejectsrc", ""), ("rejectdst", ""),
               ("rejectboth", ""), ("rejectboth", "noalert;"))
    packets = {}
    for group, cases in (("http", HTTP), ("app", APPLICATIONS), ("hooks", HOOKS),
                         ("frames", FRAMES), ("data", FTP_DATA)):
        probes = [(proto, label, fields[:1]) for proto, label, fields in cases]
        for proto, label, _ in cases:
            if ":" not in proto:
                packets[proto, label] = ("dsize:>0;",)
        n, records = check_cases(reference, native, root / group, captures, probes,
                                 ("transaction", "verdict"), actions=targets)
        count += n
        total += records
    assert (count, total) == (1360, 48901), (count, total)
    print(f"Matched {count} offline application reject decisions and {total} ordered records")
    # Packet predicates on an application header must remain packet
    # rules. Compare the corresponding ordinary drop on each input.
    cases = [(proto, label, fields) for (proto, label), fields in packets.items()]
    count, total = check_cases(reference, native, root / "packet", captures, cases,
                               ("transaction", "verdict"), actions=(("reject", ""), ("drop", "")))
    assert (count, total) == (320, 10464), (count, total)
    print(f"Matched {count} protocol packet decisions and {total} ordered records")


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="application-actions.", dir="target")).resolve()
    print(root, flush=True)
    captures = capture_paths(root)
    count, total = check_cases(reference, native, root, captures, HTTP, ("ip", "tcp", "verdict", "transaction"))
    assert (count, total) == (400, 5394), (count, total)
    for label in ("smb2-named-pipe-unicode", "smb3-01"):
        captures[label] = Path("../../verify/master/tests") / label / "input.pcap"
    extra, records = check_cases(reference, native, root, captures, APPLICATIONS, ("verdict", "transaction"))
    assert (extra, records) == (740, 14810), (extra, records)
    hooks, events = check_cases(reference, native, root, captures, HOOKS, ("verdict", "transaction"))
    assert (hooks, events) == (520, 13671), (hooks, events)
    frames, matched = check_cases(reference, native, root / "frames", captures, FRAMES, ("verdict", "transaction"))
    assert (frames, matched) == (300, 7284), (frames, matched)
    logged, logs = check_cases(reference, native, root / "logged", captures, FRAMES, ("frames",))
    assert (logged, logs) == (30, 2489), (logged, logs)
    for _, label, _ in FTP_DATA:
        captures[label] = Path("../../verify/master/tests/ftp") / label / "input.pcap"
    transfers, files = check_cases(reference, native, root / "ftp", captures, FTP_DATA, ("verdict", "transaction"))
    assert (transfers, files) == (320, 2990), (transfers, files)
    check_rejects(reference, native, root / "rejects", captures)
    count += extra + hooks + frames + logged + transfers
    total += records + events + matched + logs + files
    print(f"Matched {count} application action comparisons, {total} ordered records and detection and IPS counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
