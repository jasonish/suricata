"""Compare packet decisions and timeout alerts with SV's ET Open rules."""
from datetime import datetime
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from check_host import flow_labels
from check_transport_modes import SV


# Keep the files in replay order. Several inputs share a TCP tuple across
# capture boundaries. Starting a new engine for every file misses that case.
INPUTS = """
eve-metadata/testmyids.pcap
bug-8278-krb5-03/baseline.2.flows.pcap
firewall/ruletype-firewall-54-snmp-v1-trap/public-wiresharkwiki-c06-snmpv1-trap-app-r1-1-12.pcap
bug-5633-gre-02/gre-sample.pcap
irc/input.pcap
alert-distance-within-1/input.pcap
firewall/ruletype-firewall-17-http-txbits-multi-tx/http-sticky-server-s8.pcap
arp/detect-arp-04-vxlan/vxlan-arp.pcap
dns/bug-1158/input.pcap
bug-2158/public-ex1_section8_Sofacy.pcap
pcap-file-delete-non-alerts-only-flow-timeout-alert/input.pcap
lua-output-http/input.pcap
output-eve-fileinfo/input.pcap
datajson/datajson-01-ip/input.pcap
alert-testmyids-async/input.pcap
alert-testmyids-midstream3/input.pcap
alert-testmyids-midstream/input.pcap
bug-8629/input.pcap
bug-5392/TPWhite-carved-out-7787-s1.pcap
http-xff-eve-reverse-overwrite/test.pcap
filemd5/target.pcap
http-missing-protocol/input.pcap
alert-no-3whs-established/no-3whs.pcap
tcp-rst-unacked-stream-11/TLPW1-tcp-47.32.209.86-10.11.23.101-tcp-80-49470.pcap
tcp-rst-unacked-stream-09/TLPW1-tcp-110.37.219.134-10.12.14.101-tcp-990-49230.pcap
tcp-rst-unacked-stream-10/TLPW1-tcp-174.56.47.59-10.3.11.101-tcp-80-49309.pcap
detect-pcrexform-01/input.pcap
bug-3616-urldecode/input.pcap
http-raw-header/input.pcap
filestore-ftp-active-mode/ftp-active-mode.pcap
filestore-ftp-passive-mode/ftp-passive-mode.pcap
http2-bugfixes/input.pcap
http-protocol-nodup/input.pcap
dcerpc/dcerpc-dce-iface-many/input.pcap
bug-4810/pppoe-session-http.pcap
ftp/ftp-too-long-command/ftp-too-long-command.pcap
ips-state-1/input.pcap
tls/tls-cert-noissuer/tls.pcap
http2-compression-bug/input.pcap
bug-5929-02/http2_multiple_headers.pcap
filestore-issue-5868/bidi-logo.pcap
dcerpc/dcerpc-smb-ctxid/input.pcap
http-encoding-gzip-uncompressed/input.pcap
tls-extra-alert/input.pcap
bug-7199/TLPW-curl-http-suricata.pcap
pgsql/pgsql-copy-data-out/input.pcap
bug-7657-01/input.pcap
lua/lua-flowintlib/rootx5.pcap
bug-7842-01/base64_0x27_detptr_bug.pcap
bug-8224-01/example-s0.pcap
firewall/ruletype-firewall-88-default-accept-tx-pipeline/input.pcap
firewall/ruletype-firewall-89-defaults-over-drop/input.pcap
ftp/ftp-download-passive/input.pcap
ftp/ftp-download-active/input.pcap
ftp/ftp-upload-active/input.pcap
ftp/ftp-upload-passive/input.pcap
firewall/ruletype-firewall-116-ftp-all-data-ipv4/input.pcap
firewall/ruletype-firewall-117-ftp-all-data-ipv6/input.pcap
stream-depth-ack-tracking/upload.pcap
streamsize-keyword-04-no-alert/input.pcap
sip-tcp-utf8-quoted-pair/input.pcap
""".strip().splitlines()


def command(binary, reference, source, out, inline):
    defaults = SV / "test-ruleparse-etopen-01"
    args = [
        binary, "--runmode=single", "-c", reference / "suricata.yaml", "-l", out,
        "-S", defaults / "emerging-all.rules", "-r", source, "-k", "none", "--no-random",
        "--set", f"classification-file={defaults}/classification.config",
        "--set", f"reference-config-file={reference}/etc/reference.config",
        "--set", f"threshold-file={defaults}/threshold.config",
        "--set", "stream.reassembly.randomize-chunk-size=no",
        "--set", "unix-command.enabled=no", "--set", "outputs.1.eve-log.pcap-file=yes",
    ]
    if inline:
        args.append("--simulate-ips")
    return args


def replay(binary, reference, source, out, inline):
    out.mkdir()
    args = command(binary, reference, source, out, inline)
    with (out / "log").open("wb") as log:
        subprocess.run(args, stdout=log, stderr=subprocess.STDOUT, check=True,
                       env={**os.environ, "TZ": "UTC"}, timeout=240)
    counters, rows = results(out)
    assert rows, out
    return counters, rows


def results(out):
    stats, rows = None, []
    with (out / "eve.json").open("rb") as events:
        for row in map(json.loads, events):
            if row["event_type"] == "alert":
                rows.append(row)
            if row["event_type"] == "stats":
                stats = row["stats"]
    assert stats, out
    engines = stats["detect"]["engines"]
    assert len(engines) == 1 and engines[0]["rules_loaded"] > 0, out
    assert engines[0]["rules_failed"] == engines[0]["rules_skipped"] == 0, out
    assert stats["detect"]["alert"] == len(rows), out
    packets = stats["decoder"]["pkts"]
    counters = (engines[0]["rules_loaded"], packets, stats["decoder"]["bytes"], stats.get("ips"))
    return counters, rows


def normalized(rows, source, packets):
    # Separate timer-driven flushes from wire and tunnel delivery. Even
    # two reference runs can retire a flow in different input files or
    # at shutdown. Keep those coordinates for reporting. Preserve order
    # on the wire and within each expiring flow, including its links to
    # earlier packet alerts and the timestamp prefix of the flow ID.
    alerts, expired, labels = [], [], {}
    for row in rows:
        if row.get("pkt_src") == "stream (flow timeout)":
            expired.append(row)
        else:
            row.update(flow_labels(row, labels))
            alerts.append(row)
    expired.sort(key=lambda r: (r["flow"]["start"], r["proto"], r["src_ip"],
                                r.get("src_port"), r["dest_ip"], r.get("dest_port")))
    coordinates = []
    for row in expired:
        row.update(flow_labels(row, labels))
        timestamp = row.pop("timestamp")
        assert datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%S.%f%z").utcoffset().total_seconds() == 0
        path = Path(row.pop("pcap_filename"))
        assert path.is_file() and (path == source if source.is_file() else path.parent == source), path
        count = row.pop("pcap_cnt", None)
        assert count is None or 0 < count <= packets
        coordinates.append((timestamp, path.name, count))
    return alerts, expired, coordinates


def main(reference, native):
    root = Path(tempfile.mkdtemp(prefix="et-open.", dir="target")).resolve()
    print(root, flush=True)
    source = root / "pcaps"
    source.mkdir()
    for index, path in enumerate(INPUTS):
        target = source / f"{index:04}.pcap"
        shutil.copyfile(SV / path, target)
        os.utime(target, (index + 1, index + 1))
    config = Path(reference).resolve().parents[1]
    for inline in (False, True):
        (baseline, left), (counters, right) = [
            replay(binary, config, source, root / f"{int(inline)}-{index}", inline)
            for index, binary in enumerate((reference, native))
        ]
        assert baseline == counters, (root, inline, baseline, counters)
        rules, packets = baseline[:2]
        wire, expired, times = normalized(left, source, packets)
        actual, flushed, other = normalized(right, source, packets)
        for expected, got in ((wire, actual), (expired, flushed)):
            assert len(expected) == len(got), (root, inline, len(expected), len(got))
            for n, (a, b) in enumerate(zip(expected, got)):
                assert a == b, (root, inline, n, a.get("pcap_filename"), a["alert"]["signature_id"],
                                sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k)))
        changed = sum(a != b for a, b in zip(times, other))
        print(f"Matched {rules} rules, {packets} packets, {len(wire)} packet alerts and "
              f"{len(expired)} timeout alerts, inline={inline}, {changed} timer positions differed")


if __name__ == "__main__":
    main(*sys.argv[1:])
