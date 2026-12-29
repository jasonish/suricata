"""Replay the unique file inputs from a completed SV survey under one shared profile.

Only the input filename is taken from a passing case. Never rerun a
recorded command, a test hook or a rule. Keep the original numbered
EVE logs for the worker comparison. The application profile instead
uses one log so transaction, anomaly and flow order can be checked.
"""
import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import tempfile

from audit_events import outputs


SETTINGS = """%YAML 1.1
---
unix-command:
  enabled: no
stats:
  enabled: yes
  decoder-events: yes
  stream-events: yes
outputs:
  - eve-log:
      enabled: yes
      threaded: yes
      filename: eve.json
      types: [flow, stats]
"""


# Keep the worker test independent of the transaction loggers. Explicitly
# enable the optional parsers so --init-errors-fatal checks registration.
APPLICATIONS = SETTINGS.replace("threaded: yes", "threaded: no").replace("[flow, stats]", """[
        flow, stats, http, http2, doh2, dns, tls, files, smtp, ftp, imap,
        pop3, ssh, smb, tftp, rdp, nfs, dcerpc, krb5, mqtt, ldap, sip, quic,
        websocket, ike, pgsql, dhcp, llmnr, snmp, rfb, bittorrent-dht,
        dnp3, enip, modbus, ntp, anomaly, {drop: {flows: all, verdict: yes}}
      ]""") + """
app-layer:
  protocols:
    pgsql:
      enabled: yes
    dnp3:
      enabled: yes
      detection-ports:
        dp: 20000
    enip:
      enabled: yes
      detection-ports:
        dp: 44818
        sp: 44818
    modbus:
      enabled: yes
      detection-ports:
        dp: 502
    bittorrent-dht:
      enabled: yes
    ntp:
      enabled: yes
"""


def window_config(cap, *, retain_non_tcp=False, hold_flows=False, hold_closed=False):
    # A separate control run can keep flows across multi-year clock
    # jumps. Preserve the original one-day TCP survey by default.
    settings = APPLICATIONS + "\nflow-timeouts:\n"
    if hold_flows:
        # The longest saved input spans 1,167,091,958 seconds.
        timeout = 40 * 365 * 86400
        timers = ", ".join(f"{state}: {timeout}" for state in ("new", "established", "closed", "bypassed"))
        for protocol in ("tcp", "udp", "icmp", "default"):
            settings += f"  {protocol}: {{{timers}}}\n"
    else:
        closed = 40 * 365 * 86400 if hold_closed else 86400
        settings += f"  tcp: {{new: 86400, established: 86400, closed: {closed}}}\n"
        if retain_non_tcp:
            for protocol in ("udp", "icmp", "default"):
                settings += f"  {protocol}: {{new: 86400, established: 86400}}\n"
    if cap != "default":
        settings += "\nstream:\n  reassembly:\n    segment-prealloc: 0\n"
        if cap != "auto":
            settings += f"    memcap: {cap}\n"
    return settings


def source(survey, path):
    command = path.with_name("cmdline")
    if not command.is_file():
        return None
    try:
        args = shlex.split(command.read_text())
    except ValueError:
        return None
    for index, arg in enumerate(args[:-1]):
        if arg == "-r":
            candidate = Path(args[index + 1]).resolve()
            if candidate.is_file() and any(candidate.is_relative_to(survey / folder)
                                           for folder in ("tests", "pcaps")):
                return candidate
    return None


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(128 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def inventory(survey):
    captures = {}
    for case, path in sorted(outputs(survey)[1].items()):
        capture = source(survey, path)
        if capture:
            captures.setdefault(capture, []).append(case)
    unique = {}
    for capture, cases in sorted(captures.items()):
        checksum = digest(capture)
        row = unique.setdefault(checksum, {"input": str(capture.relative_to(survey)), "cases": []})
        row["cases"].extend(cases)
    return [{"sha256": key, **row} for key, row in unique.items()]


def replay(binary, cfg, capture, out, *, inline=False, simulate_ips=False, rules=None):
    out.mkdir()
    args = [binary, "-c", cfg, "-l", out, "--runmode=single", "--no-random",
            "--init-errors-fatal", "-k", "none", "-r", capture]
    args.extend(["--disable-detection"] if rules is None else ["-S", rules])
    if simulate_ips:
        args.append("--simulate-ips")
    if inline:
        args.extend(["--set", "stream.inline=yes"])
    with (out / "log").open("wb") as stream:
        try:
            result = subprocess.run(args, stdout=stream, stderr=subprocess.STDOUT, timeout=150)
            return result.returncode
        except subprocess.TimeoutExpired:
            return "timeout"


def empty_input(capture, status):
    # Both engines exit 1 when a classic pcap has only its global header.
    # Keep the individual statuses in the report even for this expected exit.
    if status != {"reference": 1, "rust": 1} or capture.stat().st_size != 24:
        return False
    header = capture.read_bytes()
    return header[:8] in (bytes.fromhex("d4c3b2a102000400"), bytes.fromhex("a1b2c3d400020004"),
                          bytes.fromhex("4d3cb2a102000400"), bytes.fromhex("a1b23c4d00020004"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("survey", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("rust", type=Path)
    parser.add_argument("-j", type=int, default=4)
    parser.add_argument("--simulate-ips", action="store_true", help="use the offline IPS path on both engines")
    parser.add_argument("--applications", action="store_true",
                        help="log application transactions and decisions for audit_records.py")
    parser.add_argument("--hold-flows", action="store_true",
                        help="keep flows through capture clock jumps in the application control run")
    parser.add_argument("--focus", type=Path, help="exact input paths, one per line")
    args = parser.parse_args()
    if args.hold_flows and not args.applications:
        parser.error("--hold-flows requires --applications")
    survey = args.survey.resolve()
    entries = inventory(survey)
    if args.focus:
        selected = set(args.focus.read_text().splitlines())
        entries = [row for row in entries if row["input"] in selected]
        if len(entries) != len(selected):
            parser.error("some requested captures are absent from the inventory")
    if not entries:
        parser.error("no captures found, check the original survey paths")
    folder = Path(tempfile.mkdtemp(prefix="flows.", dir="target")).resolve()
    print(folder, flush=True)
    cfg = folder / "suricata.yaml"
    settings = APPLICATIONS if args.applications else SETTINGS
    if args.hold_flows:
        settings = window_config("default", hold_flows=True)
    cfg.write_text(settings)
    profile = {"simulate_ips": args.simulate_ips, "applications": args.applications, "no_random": True}
    if args.hold_flows:
        profile["hold_flows"] = True
    (folder / "profile.json").write_text(json.dumps(profile) + "\n")
    builds = {}
    for name, binary in (("reference", args.reference), ("rust", args.rust)):
        binary = binary.resolve(strict=True)
        builds[name] = binary
        version = subprocess.check_output([binary, "--build-info"])
        (folder / f"{name}.txt").write_bytes(f"{binary} {digest(binary)}\n".encode() + version)
    (folder / "survey.txt").write_text(f"{survey}\n" + (survey / "versions.txt").read_text())
    (folder / "inputs.json").write_text(json.dumps(entries, indent=2) + "\n")

    def execute(item):
        index, entry = item
        out = folder / str(index)
        out.mkdir()
        capture = survey / entry["input"]
        status = {name: replay(path, cfg, capture, out / name, simulate_ips=args.simulate_ips)
                  for name, path in builds.items()}
        (out / "status.json").write_text(json.dumps(status) + "\n")
        return status

    failed = empty = 0
    with concurrent.futures.ThreadPoolExecutor(args.j) as pool:
        for i, status in enumerate(pool.map(execute, enumerate(entries))):
            if any(status.values()):
                if empty_input(survey / entries[i]["input"], status):
                    empty += 1
                else:
                    failed += 1
                print(i, entries[i]["input"], status, flush=True)
            if (i + 1) % 200 == 0:
                print(f"Replayed {i + 1}/{len(entries)}", flush=True)
    print(f"Replayed {len(entries)} distinct captures. {empty} empty, {failed} unexpected exits.")
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
