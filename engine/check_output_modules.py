"""Compare output registration, diagnostics and validation of YAML lists."""
from pathlib import Path
import subprocess
import sys
import tempfile


BUILTINS = """alert anomaly arp dcerpc dhcp dnp3 dns doh2 drop enip files flow
frame ftp http http2 ike ikev2 imap krb5 ldap llmnr mdns metadata modbus mqtt
netflow nfs ntp pop3 quic rdp rfb sip smb smtp snmp ssh stats stream template
tftp tls vars websocket""".split()
BASE = """%YAML 1.1
---
unix-command: {enabled: no}
outputs:
"""


def eve(types):
    return f"  - eve-log: {{enabled: yes, types: {types}}}\n"


def cases():
    for name in BUILTINS:
        yield name, eve(f"[{name}]"), [], True
    for name in ("pgsql", "bittorrent-dht"):
        spec = eve(f"[{name}]")
        yield name, spec, [], False
        for node in ("", "{}", "{enabled: no}", "{enabled: yes}"):
            config = spec + f"app-layer:\n  protocols:\n    {name}: {node}\n"
            yield f"{name}-{node}", config, [], True
    for name in ("ntp", "snmp"):
        for mode in ("no", "detection-only", "yes"):
            settings = ["--set", f"app-layer.protocols.{name}.udp.enabled={mode}"]
            yield f"{name}-{mode}", eve(f"[{name}]"), settings, mode != "no"
            yield f"disabled-{name}-{mode}", eve(f"[{{{name}: {{enabled: no}}}}]"), settings, True
    for name in ("file-log", "dns-log", "unified-log", "unified2-alert", "tls-log", "unknown"):
        yield name, f"  - {name}: {{enabled: yes}}\n", [], name not in ("tls-log", "unknown")
    for name in ("fast", "eve-log"):
        yield f"missing-{name}", f"  - {name}\n", [], False
    for types in ("alert", "no", "", "{}", "{alert: {enabled: yes}}", "[]"):
        yield f"shape-{types}", eve(types), [], types == "[]"
    for name in ("unknown", "fileinfo", "ftp-data", "telnet"):
        yield f"missing-{name}", eve(f"[{name}]"), [], False
    yield "inactive", "  - eve-log: {enabled: no, types: wrong}\n", [], True
    yield "skipped", eve("[alert, {unknown: {enabled: no}}]"), [], True
    yield "override", eve("[alert]"), ["--set", "outputs.0.eve-log.types.0=flow"], True
    yield "no-list", "  - eve-log: {enabled: yes}\n", ["--set", "outputs.0.eve-log.types.0=flow"], False


def run(binary, root, args):
    result = subprocess.run([binary, "-T", "-c", root / "test.yaml", "-l", root,
                             "-S", root / "test.rules", "--runmode", "single", *args],
                            capture_output=True, text=True, timeout=30)
    # Keep severity, component and message. Source locations differ.
    notices = [line.split(" [", 1)[0] for line in (result.stdout + result.stderr).splitlines()
               if line.startswith(("Warning: runmodes:", "Error: runmodes:"))]
    return result.returncode, notices


def check(reference, rust):
    pairs = errors = 0
    with tempfile.TemporaryDirectory(prefix="output-modules.") as directory:
        root = Path(directory)
        (root / "test.rules").touch()
        for name, body, args, valid in cases():
            (root / "test.yaml").write_text(BASE + body)
            for strict in (True, False):
                options = args + (["--init-errors-fatal"] if strict else
                                  ["--set", "engine.init-failure-fatal=no"])
                a, b = [run(exe, root, options) for exe in (reference, rust)]
                assert a == b, (name, strict, a, b)
                assert a[0] in (0, 1), (name, strict, a)
                if strict:
                    assert (a[0] == 0) == valid, (name, a)
                errors += a[0]
                pairs += 1
    print(f"Matched {pairs} output registration checks, {errors} startup failures and runmode diagnostics")


if __name__ == "__main__":
    check(*sys.argv[1:])
