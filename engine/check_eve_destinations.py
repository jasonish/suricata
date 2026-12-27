"""Check EVE logger registration, event contents and cross-file flow IDs."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from replay_corpus import APPLICATIONS


# Each capture includes at least one parser anomaly for the named protocol.
SAMPLES = {
    "bittorrent-dht": "bittorrent-dht/input.pcap",
    "dhcp": "dhcp-time-option-length/input.pcap",
    "dnp3": "firewall/ruletype-firewall-257-aborted-flow-failclosed/input.pcap",
    "dns": "dns/dns-z-bit/input.pcap",
    "doh2": "http2-h2c-doh2-force-proto-change/input.pcap",
    "enip": "enip-cip-multiple-service-dos/input.pcap",
    "ftp": "bug-8884/bug-8884-04/bug-8884-04.pcap",
    "http": "protocol-change-failed-event/input.pcap",
    "http2": "http2-userinfo-authority/http2_userinfo_in_authority_1.pcap",
    "ike": "ikev2-weak-dh/IKEv2_SA_INIT_2-8-weak.pcap",
    "imap": "imap-max-tx-exact/input.pcap",
    "krb5": "bug-8278-krb5-03/baseline.2.flows.pcap",
    "ldap": "detect-ldap-result/ldap.pcap",
    "llmnr": "llmnr/llmnr-invalid-opcode/input.pcap",
    "modbus": "modbus-read-registers-length/input.pcap",
    "mqtt": "mqtt-events-unintroduced/input.pcap",
    "nfs": "nfs3-udp-malformed/input.pcap",
    "pgsql": "pgsql/pgsql-events/UnknownMessage.pcap",
    "rfb": "rfb-max-8731-longname-span/rfb_longname_span.pcap",
    "sip": "sip-tcp-invalid-header-value/input.pcap",
    "smb": "smb2-file-overlap/input.pcap",
    "smtp": "smtp-quit/input.pcap",
    "ssh": "ssh-lua-state-invalid-banner/input.pcap",
    "tls": "issue-8853-sslv2-client-hello-underflow/input.pcap",
}
START = APPLICATIONS.split("outputs:", 1)[0] + "outputs:\n"
END = "app-layer:" + APPLICATIONS.split("app-layer:", 1)[1]


def eve(name, types, enabled="yes"):
    return f"""  - eve-log:
      enabled: {enabled}
      filename: {name}.json
      types: [{types}]
"""


def profiles(proto, root):
    event = eve("event", "anomaly")
    second = eve("second", proto)
    yield "plain", event
    yield "joined", eve("event", "anomaly," + proto)
    yield "split", event + second
    yield "reversed", second + event
    yield "files", event + eve("second", "files")
    yield "disabled", event + eve("second", proto, "no")
    yield "unrelated", event + eve("second", "flow")
    yield "disabled-type", event + eve("second", "{" + proto + ": {enabled: no}}")
    if proto in {"tls", "smtp", "http", "http2", "doh2", "dns", "smb", "nfs", "enip", "ssh"}:
        yield "files-off", event + eve("second", "{files: {enabled: no}}")
        yield "store", event + "  - file-store: {enabled: yes, version: 2}\n"
        yield "implicit", event + second.replace("      enabled: yes\n", "")
        yield "certs", event + "  - tls-store: {enabled: yes}\n"
        for name in ("alert", "http", "http2", "doh2", "dns"):
            yield "with-" + name, event + eve("second", name)
    if proto in {"http", "tls", "smtp", "dns", "ssh", "ike"}:
        legacy = "  - tls-log: {enabled: yes}\n"
        yield "legacy", event + legacy
        yield "legacy-off", event + legacy + "  - tls-store: {enabled: no}\n"
        yield "invalid-inactive", event + eve("second",
            "{files: {enabled: no, force-hash: [invalid]}}, "
            "{mqtt: {enabled: false, string-log-limit: bogus}}, {anomaly: {enabled: 0}}")
        yield "duplicate", eve("event", "anomaly,{" + proto + ": {enabled: no}}," + proto)
        yield "explicit", event + eve("second", "{" + proto + ": {enabled: On}}", "TRUE")
        yield "alias", event + eve("second", "ikev2")
        for name in ("protocol", "first", "file", "flow", "http-flow", "stream"):
            script = root / f"{name}.lua"
            protocol = "tls" if proto == "ike" else proto
            selection = {
                "file": 'type="file"', "flow": 'type="flow"', "stream": 'streaming="http"',
                "http-flow": 'type="flow", protocol="http"', "first": 'protocol="http"',
            }.get(name, f'protocol="{protocol}"')
            script.write_text("function init(args) return {" + selection + "} end\n"
                              "function setup(args) end\nfunction log(args) end\n"
                              "function deinit(args) end\n")
            lua = f"  - lua:\n      enabled: yes\n      scripts-dir: {root}\n      scripts: [{script.name}]\n"
            yield "lua-" + name, lua + event if name == "first" else event + lua


def run(binary, capture, config, out):
    out.mkdir()
    with (out / "log").open("w") as log:
        subprocess.run([binary, "-c", config, "-l", out, "--runmode", "single",
                        "-r", capture, "-k", "none", "--no-random", "-S", "/dev/null"],
                       stdout=log, stderr=subprocess.STDOUT, timeout=30, check=True)
    files = {}
    ids = {}
    for path in sorted(out.glob("*.json")):
        with path.open() as src:
            rows = [json.loads(line) for line in src]
        # Independent connections may retire in different order. Keep
        # transaction and anomaly order and one ID map for both files.
        if rows and all(row["event_type"] == "flow" for row in rows):
            rows.sort(key=lambda r: (r["src_ip"], r.get("src_port"), r["dest_ip"],
                                     r.get("dest_port"), r["flow"]["start"]))
        for row in rows:
            if "flow_id" in row:
                row["flow_id"] = ids.setdefault(row["flow_id"], len(ids))
        files[path.name] = rows
    assert "event.json" in files, out
    return files


def check(reference, native):
    root = Path(tempfile.mkdtemp(dir="target", prefix="eve-destinations.")).resolve()
    print(root, flush=True)

    def protocol(proto):
        work = root / proto
        work.mkdir()
        capture = Path("../../verify/master/tests") / SAMPLES[proto]
        pairs = 0
        for name, outputs in profiles(proto, work):
            case = work / name
            case.mkdir()
            config = case / "suricata.yaml"
            config.write_text(START + outputs + END)
            expected = run(reference, capture, config, case / "reference")
            actual = run(native, capture, config, case / "rust")
            assert expected == actual, (case, "EVE destinations or records differ")
            tx = [e for e in expected["event.json"] if e["event_type"] == "anomaly" and "tx_id" in e]
            if name in ("joined", "split", "reversed"):
                assert tx, case
            if name in ("plain", "disabled", "disabled-type", "unrelated", "implicit"):
                assert not tx, case
            pairs += 1
        return pairs

    with ThreadPoolExecutor(max_workers=4) as pool:
        pairs = sum(pool.map(protocol, SAMPLES))
    print(f"Matched EVE records across {pairs} configurations for {len(SAMPLES)} protocols")


if __name__ == "__main__":
    check(*sys.argv[1:])
