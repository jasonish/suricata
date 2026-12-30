"""Replay mixed application and raw signatures on both TCP paths and UDP."""
from pathlib import Path
import sys
import tempfile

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


def profiles(proto, field):
    yield "combined", fields(field)
    if proto == "ssh":
        yield "windows", ssh_fields(field)
    if proto in ("ftp", "smtp", "rfb"):
        for direction in ("to_server", "to_client"):
            yield direction, [f'flow:{direction}; content:"|00|";']


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="transaction-buffers.")).resolve()
    print(root, flush=True)
    config = root / "check.yaml"
    config.write_text(CONFIG)
    options = list(OPTIONS)
    for proto in ("dnp3", "enip", "ntp", "pgsql"):
        options.extend(["--set", f"app-layer.protocols.{proto}.enabled=yes"])
    total = records = alerts = 0
    for i, (proto, case, field) in enumerate(CASES):
        for name, predicates in profiles(proto, field):
            rules = "".join(f"alert {proto} any any -> any any ({opt} sid:{sid};)\n"
                            for sid, opt in enumerate(predicates, 1))
            folder = root / f"{i}-{proto}-{name}"
            folder.mkdir()
            (folder / "check.yaml").symlink_to(config)
            (folder / "test.rules").write_text(rules)
            for mode in ("passive", "inline"):
                flags = options + (["--simulate-ips"] if mode == "inline" else [])
                try:
                    counts, _ = compare_replay(reference, native, folder, mode, flags, case)
                except AssertionError as error:
                    raise AssertionError((i, case, field, name, mode, str(error))) from error
                total += 1
                records += sum(counts.values())
                alerts += counts["alert"]
    assert (total, records, alerts) == (134, 6749, 2469), (total, records, alerts)
    print(f"Matched {total} application buffer comparisons, {records} ordered records and {alerts} alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
