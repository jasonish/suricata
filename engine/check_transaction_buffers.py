"""Replay mixed application and raw signatures on both TCP paths and UDP."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import tempfile

import check_frames as frames
from check_transaction_logging import CONFIG, OPTIONS
from transaction_replay import compare_replay


CASES = [
    ("imap", "imap", "imap.request"),
    ("ftp", "ftp-quit", "ftp.command"),
    ("ssh", "ssh-frames", "ssh.software"),
    ("smtp", "smtp-eve", "email.subject"),
    ("smtp", "smtp-eve", "smtp.helo"),
    ("sip", "sip-options-method", "sip.request_line"),
    ("sip", "sip-tcp-method", "sip.method"),
    ("mqtt", "mqtt-connect-rules", "mqtt.connect.protocol_string"),
    ("smb", "smb2-01", "smb.share"),
    ("pgsql", "pgsql/pgsql-5524", "pgsql.query"),
    ("ldap", "detect-ldap-dn", "ldap.request.dn"),
    ("quic", "quic-v2", "quic.sni"),
    ("ntp", "ntp-keywords", "ntp.reference_id"),
    ("snmp", "snmp-trap-oid", "snmp.trap_oid"),
    ("dnp3", "dnp3/dnp3-eve", "dnp3.data"),
    ("websocket", "websocket", "websocket.payload"),
    ("krb5", "krb5-krb5_msg_type", "krb5.sname"),
    ("ike", "ikev1-rules", "ike.init_spi"),
    ("enip", "enip-log-identity", "enip.product_name"),
    ("rfb", "rfb-rules", "rfb.name"),
]
CASES += [(p, case, name) for p, name, names in (
    ("ssh", "ssh.software", "ssh-newkeys ssh-hassh ssh-hassh-reassembled"),
    ("ssh", "ssh.proto", "ssh-frames ssh-newkeys ssh-hassh ssh-hassh-reassembled"),
    ("krb5", "krb5.sname", "krb5-probing krb5-request-frag-log"),
    ("ike", "ike.init_spi", "ikev1"),
    ("ftp", "ftp.command", "ftp-epsv detect-ftp/ftp-command-01 output-eve-ftp-data"),
    ("rfb", "rfb.name", "rfb-parser"),
    ("smtp", "smtp.helo", "smtp-quit smtp-rset smtp-file-data-01"),
) for case in names.split()]


def fields(field):
    yield f'{field}; bsize:>0;'
    yield f'{field}; pcre:"/./s";'
    yield f'content:"|00|"; {field}; bsize:>0;'
    yield f'content:"|ff 01 04 09 0a|"; {field}; bsize:>0;'
    yield f'content:!"|ff 01 04 09 0a|"; {field}; bsize:>0;'
    yield f'content:"|00|"; {field}; pcre:"/./s";'
    yield f'content:"|00|"; {field}; content:!"|ff 01 04 09 0a|";'


def ssh_fields(field):
    yield f'{field}; bsize:>0;'
    yield f'{field}; pcre:"/./s";'
    for value in ('|00|', 'SSH-', '|ff 01 04 09 0a|'):
        for check in ('bsize:>0;', 'content:"SSH"; nocase;', 'content:!"|fe fd fe|";'):
            yield f'content:"{value}"; {field}; {check}'
    for value in ('|00|', 'SSH-', '|ff 01 04 09 0a|'):
        yield f'content:!"{value}"; {field}; bsize:>0;'


# The original PostgreSQL and QUIC cases exercise missing fields.
# Include transactions that provide these values in both run modes.
VALUE_CASES = [
    ("pgsql", "pgsql/pgsql-query-keyword-01", "pgsql.query"),
    ("pgsql", "pgsql/pgsql-query-keyword-02", "pgsql.query"),
    ("quic", "quic-ietf", "quic.sni"),
    ("quic", "quic-alerts", "quic.sni"),
]


def entropy(field):
    yield f'{field}; entropy: value < 8;'
    yield f'{field}; entropy: value > 3;'
    yield f'{field}; to_lowercase; entropy: value < 8;'



def sets(field):
    yield f'{field}; dataset:isnotset,before,type string;'
    yield f'{field}; dataset:set,seen,type string;'
    yield f'{field}; dataset:isset,seen,type string;'
    yield f'{field}; dataset:set,seen,type string;'
    yield f'{field}; to_lowercase; dataset:set,casefold,type string;'
    yield f'{field}; to_lowercase; dataset:isset,casefold,type string;'



def mixed(field):
    yield f'{field}; bsize:>0;'
    yield f'{field}; to_lowercase; entropy: value < 8;'
    yield f'{field}; dataset:set,distinct_values,type string;'
    yield f'{field}; dataset:isset,distinct_values,type string;'
    yield f'{field}; entropy: value > 0;'
    yield f'{field}; to_lowercase; entropy: value > 4;'
    yield f'{field}; to_lowercase; dataset:set,normalized,type string;'
    yield f'{field}; to_lowercase; dataset:isset,normalized,type string;'



FRAME_CASES = [
    ("sip", "sip-tcp-invalid-header-value", "sip.method", "sip.pdu", "20"),
    ("sip", "sip-tcp-method", "sip.method", "sip.pdu", "20"),
    ("sip", "sip-options-method", "sip.method", "sip.pdu", "20"),
    ("enip", "enip-log-identity", "enip.product_name", "enip.pdu", "00"),
    ("rfb", "rfb-rules", "rfb.name", "rfb.pdu", "00"),
    ("rfb", "rfb-parser", "rfb.name", "rfb.pdu", "00"),
    ("websocket", "websocket", "websocket.payload", "websocket.pdu", "81"),
    ("krb5", "krb5-krb5_msg_type", "krb5.sname", "", "00"),
    ("krb5", "krb5-request-frag-log", "krb5.sname", "", "00"),
    ("imap", "imap", "imap.request", "imap.pdu", "20"),
    ("ssh", "ssh-frames", "ssh.software", "ssh.record.pdu", "00"),
    ("mqtt", "mqtt-connect-rules", "mqtt.connect.protocol_string", "mqtt.pdu", "00"),
    ("ldap", "detect-ldap-dn", "ldap.request.dn", "ldap.pdu", "00"),
    ("smb", "smb2-01", "smb.share", "smb2.pdu", "00"),
    ("smtp", "smtp-eve", "smtp.helo", "smtp.command_line", "20"),
]


def mixtures(proto, key, part, byte):
    prefix = f'alert {proto} any any -> any any ('
    content = f'content:"|{byte}|";'
    pdu = f'{prefix}frame:{part}; {content} sid:1;)\n' if part else ""
    stream = f'alert tcp any any -> any any (frame:{proto}.stream; {content} sid:2;)\n'
    field = f'{prefix}{key}; bsize:>0; sid:3;)\n'
    score = f'{prefix}{key}; entropy: value < 8; sid:4;)\n'
    for name, rules in (("frames", pdu + stream), ("first", field + pdu + stream),
                        ("last", stream + pdu + field), ("transaction", field + score + pdu + stream),
                        ("stream", stream + field + score + pdu), ("pdu", pdu + stream + field + score)):
        yield name, rules, True, []
        if "entropy" in rules:
            yield name + "-limit", rules, True, ["--set", "packet-alert-max=1"]


def profiles(proto, field, values_only):
    yield "entropy", entropy(field)
    yield "sets", sets(field)
    yield "mixed", mixed(field)
    if values_only:
        return
    yield "combined", fields(field)
    if proto == "ssh":
        yield "windows", ssh_fields(field)
    if proto in ("ftp", "smtp", "rfb"):
        for direction in ("to_server", "to_client"):
            yield direction, [f'flow:{direction}; content:"|00|";']


def ruleset(proto, predicates):
    return "".join(f"alert {proto} any any -> any any ({opt} sid:{sid};)\n"
                   for sid, opt in enumerate(predicates, 1))


def options():
    options = list(OPTIONS)
    for proto in ("dnp3", "enip", "ntp", "pgsql"):
        options.extend(["--set", f"app-layer.protocols.{proto}.enabled=yes"])
    return options


def check_frame_metadata(reference, native, root):
    def by_flow(rows):
        # AutoFP may interleave SMTP sessions. Keep numeric IDs and
        # require the full ordered sequence within each session.
        flows = defaultdict(list)
        for row in rows:
            flows[row["flow_id"]].append(row)
        return flows

    runs = total = 0
    scored = Counter()
    for proto, case, key, part, byte in FRAME_CASES:
        if proto not in ("mqtt", "ldap", "smtp"):
            continue
        config = frames.CONFIG.replace("        - dcerpc\n", f"        - {proto}\n")
        (root / "check.yaml").write_text(config)
        for name, signatures, _, settings in mixtures(proto, key, part, byte):
            (root / "test.rules").write_text(signatures)
            for mode, metadata in (("single", "no"), ("autofp", "yes"), ("autofp", "no")):
                opts = ["--init-errors-fatal", "--no-random", "--set", "threading.detect-thread-ratio=0.1",
                        "--set", f"outputs.0.eve-log.metadata={metadata}", *settings]
                for inline in (False, True):
                    args = opts + (["--simulate-ips"] if inline else [])
                    out = root / f"{proto}-{name}-{mode}-{metadata}-{inline}"
                    a, b = [list(frames.records(binary, root, case, out / side, args, mode=mode))
                            for binary, side in ((reference, "c"), (native, "rust"))]
                    if mode == "single":
                        assert a == b, out
                    else:
                        assert by_flow(a) == by_flow(b), out
                    for row in a:
                        if "entropy" in row.get("metadata", {}):
                            assert metadata == "yes", out
                            scored[row["event_type"]] += 1
                    total += len(a)
                    runs += 1
    assert (runs, total) == (162, 5436), (runs, total)
    assert scored == {"frame": 624, "alert": 441, "mqtt": 36, "ldap": 12, "smtp": 12}, scored
    print(f"Matched {runs} frame metadata pairs with {total} records and {sum(scored.values())} scores")


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="transaction-buffers.")).resolve()
    print(root, flush=True)
    config = root / "check.yaml"
    config.write_text(CONFIG)
    totals = {}
    for i, (proto, case, field) in enumerate(CASES + VALUE_CASES):
        for name, predicates in profiles(proto, field, i >= len(CASES)):
            rules = ruleset(proto, predicates)
            folder = root / f"{i}-{proto}-{name}"
            folder.mkdir()
            (folder / "check.yaml").symlink_to(config)
            (folder / "test.rules").write_text(rules)
            for mode in ("passive", "inline"):
                flags = options() + (["--simulate-ips"] if mode == "inline" else [])
                try:
                    counts, _ = compare_replay(reference, native, folder, mode, flags, case)
                except AssertionError as error:
                    raise AssertionError((i, case, field, name, mode, str(error))) from error
                group = name if name in ("entropy", "sets", "mixed") else "raw"
                total, records, alerts = totals.get(group, (0, 0, 0))
                totals[group] = (total + 1, records + sum(counts.values()), alerts + counts["alert"])
    assert totals == {"raw": (134, 6749, 2469), "entropy": (82, 3062, 971),
                      "sets": (82, 3994, 1903), "mixed": (82, 4830, 2739)}, totals
    total, records, alerts = map(sum, zip(*totals.values()))
    print(f"Matched {total} application buffer comparisons, {records} ordered records and {alerts} alerts")
    for proto, case, key, part, byte in FRAME_CASES:
        # Preserve every EVE field including the final scores on earlier
        # frame and stream hits and on the standalone frame records.
        frames.paired_frames(reference, native, root, proto, [case], mixtures(proto, key, part, byte))
    check_frame_metadata(reference, native, root)


if __name__ == "__main__":
    check(*sys.argv[1:])
