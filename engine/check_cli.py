"""Exercise paired CLI cases and save a reference option and YAML inventory."""
import json
import os
import signal
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import check_arguments
import check_settings
import config_source


def dump_text(text):
    # The original pre-configuration log identifies a C function and
    # line. Check the interface name and MTU, allowing Rust source paths.
    return re.sub(r"^(Info: ioctl: .+: MTU [0-9]+) \[(?:GetIfaceMTU:util-ioctl\.c|ioctl:engine/pcap\.rs):\d+\]$",
                  r"\1", text, flags=re.MULTILINE)


def run(binary, args):
    return subprocess.run([binary, *args], capture_output=True, text=True, timeout=60)


def closed_pipe(programs, cfg, root):
    if not sys.platform.startswith("linux"):
        return
    flags = ("--build-info", "--list-keywords=csv", "--dump-config", "--list-runmodes", "--help",
             "-V", "--dump-features", "--list-app-layer-hooks", "--list-rule-protos", "--list-app-layer-frames")
    for program in programs:
        for flag in flags:
            reader, writer = os.pipe()
            os.close(reader)
            with os.fdopen(writer, "wb") as pipe:
                result = subprocess.run([program, "-c", cfg, "-l", root, flag], stdout=pipe,
                                        stderr=subprocess.PIPE, timeout=30)
            assert result.returncode == -signal.SIGPIPE, (program, flag, result.returncode, result.stderr)
    print(f"Matched {len(flags)} CLI reports with a closed pipe")


def inventory(reference, rust, out, dump):
    source = (reference / "src/suricata.c").read_text()
    table = source.split("struct option long_opts[] = {", 1)[1].split("};", 1)[0]
    options = {"--" + k: v for k, v in re.findall(r'\{\s*"([^"]+)",\s*(\w+)', table)}
    short = re.search(r'char short_opts\[\] = "([^"]+)"', source).group(1)
    for name, arg in re.findall(r"(\w)(:*)", short):
        options["-" + name] = "required_argument" if arg else "0"
    help_text = run(rust, ["--help"]).stdout
    exposed = set(re.findall(r"(?<!\S)--?[\w-]+", help_text))
    rows = ["option\targument\tshown_in_rust_help"]
    for option, kind in sorted(options.items()):
        rows.append(f"{option}\t{kind}\t{option in exposed}")
    (out / "options.tsv").write_text("\n".join(rows) + "\n")
    (out / "reference-config.txt").write_text(dump)
    index = check_settings.inventory(dump, out)
    config_source.inventory(reference / "src", index, out)
    check_arguments.check([reference / "src/suricata", rust], options, out)
    print(f"Reference inventory: {len(options)} option forms, {len(dump.splitlines())} configuration nodes")


def check(reference, out, rust=Path("target/debug/suricata")):
    rust = rust.resolve()
    binaries = [reference / "src/suricata", rust]

    def pair(name, args, success=True, dump=False):
        results = [run(binary, args) for binary in binaries]
        for label, result in zip(["reference", "rust"], results):
            (out / f"{name}-{label}.log").write_text(result.stdout + result.stderr)
        codes = [result.returncode for result in results]
        if codes[0] != codes[1] or (codes[0] == 0) != success:
            sys.exit(f"{name}: reference and Rust exit codes {codes}")
        # The debug build prints include diagnostics on stdout before the dump.
        expected = re.sub(r"^Info: conf-yaml-loader: Including configuration file .*\n",
                          "", results[0].stdout, flags=re.MULTILINE)
        if dump and dump_text(expected) != dump_text(results[1].stdout):
            sys.exit(f"{name}: configuration dumps differ")
        print(f"{name}: matched exit {codes[0]}")
        return results[0].stdout

    stock = pair("stock", ["-c", reference / "suricata.yaml", "--dump-config"], dump=True)
    inventory(reference, rust, out, stock)
    verification = pair("verification", ["-c", "engine/suricata.yaml", "--dump-config"], dump=True)
    (out / "verification").mkdir(exist_ok=True)
    check_settings.inventory(verification, out / "verification")
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        root = Path(tmp).resolve()
        rules = root / "rules"
        rules.mkdir()
        (rules / "base.rules").write_text("alert icmp any any -> any any (itype:8; sid:12;)\n")
        extra = root / "extra.rules"
        extra.write_text("alert icmp any any -> any any (itype:8; sid:34;)\n")
        config = root / "base.yaml"
        config.write_text(Path("engine/suricata.yaml").read_text() +
                          "include: [settings.yaml]\nrule-files: [base.rules]\n")
        (root / "settings.yaml").write_text(f"%YAML 1.1\n---\ndefault-rule-path: {rules}\n")
        overlay = root / "overlay.yaml"
        overlay.write_text("%YAML 1.1\n---\nflow:\n  memcap: 4 MiB\n")
        base = ["-c", config, "-l", root]
        closed_pipe(binaries, config, root)
        check_arguments.settings(binaries, root, pair)
        check_arguments.rule_startup(binaries, root, pair)
        pair("includes", [*base, "--include", overlay, "--set", "flow.memcap=1MiB",
                          "--set", "flow.memcap=2MiB", "--dump-config"], dump=True)
        for name, flags, expected in [
            ("yaml", [], [12]), ("additional", ["-s", extra], [12, 34]),
            ("exclusive", ["-S", extra], [34]), ("disabled", ["--disable-detection"], []),
            ("repeated-disable", ["--disable-detection", "--disable-detection"], []),
            ("repeated-options", ["-c", config, "-l", root, "-k", "all", "-k", "none",
                                  "--no-random", "--no-random", "--runmode", "single",
                                  "--runmode", "single", "--disable-hashing", "--disable-hashing"], [12]),
        ]:
            pair(name, [*base, "-T", *flags])
            for binary in binaries:
                eve = root / "eve.json"
                eve.write_text("")
                capture = "../../verify/master/tests/detect-icmp-id-01/input.pcap"
                result = run(binary, [*base, "-r", capture, *flags])
                if result.returncode:
                    sys.exit(f"{name}: {binary} failed: {result.stderr[-400:]}")
                records = [json.loads(line) for line in eve.read_text().splitlines()]
                sids = [e["alert"]["signature_id"] for e in records if e["event_type"] == "alert"]
                if sids != expected:
                    sys.exit(f"{name}: {binary} produced {sids}, expected {expected}")
        pair("repeated-test", [*base, "-T", "-T"])
        if sys.platform.startswith("linux"):
            # Validation only. These names may be absent on the test host.
            for name, options, valid in [
                ("queues", ["-q", "2:4", "-q", "0", "-q7"], True),
                ("queues-repeat", ["-q", "3", "-q3"], True),
                ("queues-reversed", ["-q", "4:1"], False),
                ("queues-invalid", ["-q", "invalid"], False),
                ("queues-mixed", ["-q", "1", "-i", "test0"], False),
                ("af-packet-first", ["--af-packet=test0", "-i", "test1"], True),
                ("interface-first", ["-i", "test0", "--af-packet"], True),
                ("packet-bare", ["--af-packet", "-i", "test0"], False),
                ("pcap-bare", ["--pcap"], False),
                ("pcap-first-bare", ["--pcap", "--pcap=test0"], True),
                ("pcap-last-bare", ["--pcap=test0", "--pcap"], False),
                ("pcap-select", ["--pcap=test0", "--set", "pcap.single-pcap-dev=test1"], True),
                ("packet-last-bare", ["--af-packet=test0", "--af-packet"], True),
                ("xdp-bare", ["--af-xdp"], False),
                ("xdp-mixed", ["--af-xdp=test0", "--af-packet=test1"], False),
            ]:
                pair(name, [*base, *options, "-T"], success=valid)
            for name, options in [("queues-config", ["-q1:2", "-q3"]),
                                  ("xdp-config", ["--af-xdp=test0", "--af-xdp=test1"]),
                                  ("packet-config", ["-i", "test0", "--af-packet=test1"])]:
                pair(name, [*base, *options, "--dump-config"], dump=True)
            if re.search(r"AF_XDP support:\s+yes", run(rust, ["--build-info"]).stdout):
                pair("xdp-explicit", [*base, "--af-xdp=test0", "--af-xdp=test1", "-T"])
        for name, flags in [("exclusive", ["-S", extra]), ("additional", ["-s", extra]),
                            ("input", ["-r", capture])]:
            pair(f"repeated-{name}", [*base, "-T", *flags, *flags], success=False)
        fw = root / "firewall.yaml"
        counters = root / "counters.rules"
        for name, proto, option, ok in [
            ("packet-max", "tcp", "flow.pkts:both,4294967295", True),
            ("packet-overflow", "tcp", "flow.pkts:toserver,4294967296", False),
            ("packet-dir-overflow", "tcp", "flow.pkts_toclient:4294967296", False),
            ("byte-width", "tcp", "flow.bytes:both,4GiB", True),
            ("uri-mask", "http", "urilen:&0x3=1,raw", True),
            ("uri-width", "http", "urilen:65536", False),
            ("buffer-width", "http", "http.host; bsize:>4GiB", True),
            ("dsize-empty", "tcp", "dsize:3<>4", False),
            ("test-string", "tcp", "byte_test:4,!^,5,0,little,string,relative,hex", True),
            ("test-literal", "tcp", "byte_test:23,=,0xffffffffffffffffULL,0,string,oct", True),
            ("test-offset-over", "tcp", "byte_test:4,=,0,2147483648", False),
            ("test-offset-min", "tcp", "byte_test:4,=,0,-2147483648", True),
            ("test-mask-zero", "tcp", "byte_test:4,=,0,8,bitmask 0x0", True),
            ("jump-hex", "tcp", "byte_jump:4,0xff", False),
            ("jump-multiplier", "tcp", "byte_jump:1,0,multiplier 0", False),
            ("jump-post-offset", "tcp", "byte_jump:1,0,post_offset -65536", False),
            ("jump-mask-over", "tcp", "byte_jump:1,0,bitmask 0x100000000", False),
            ("jump-string", "tcp", "byte_jump:23,0,string", True),
            ("math-relative", "tcp", "byte_math:bytes 4, offset 2, oper +, rvalue 39, result bar, relative", True),
            ("math-width", "tcp", "byte_math:bytes 5, offset 2, oper +, rvalue 39, result bar", False),
            ("data-raw", "tcp", "isdataat:1,rawbytes", False),
            ("data-rel-raw", "tcp", "isdataat:1,relative,rawbytes", True),
            ("extract-name", "tcp", "byte_extract:1,0,foo-bar", True),
            ("extract-zero", "tcp", "byte_extract:0,0,zero", True),
            ("extract-offset", "tcp", "byte_extract:1,32768,a", False),
            ("extract-reuse", "tcp", "byte_extract:1,0,n;byte_extract:1,1,n", True),
        ]:
            counters.write_text(f"alert {proto} any any -> any any ({option}; sid:100;)\n")
            pair(name, [*base, "-T", "-S", counters], success=ok)

        first = rules / "first.rules"
        second = root / "second.rules"
        first.write_text("accept:flow icmp:flow_start any any -> any any (itype:8; alert; sid:101;)\n")
        second.write_text("drop:flow icmp:flow_start any any -> any any (alert; sid:102;)\n")
        fw.write_text(f"%YAML 1.1\n---\nfirewall:\n  rule-path: {rules}\n"
                      f"  rule-files: [first.rules, {second}]\n")
        hooks = [*base, "--include", fw, "--simulate-ips"]
        for name, flags, expected in [
            ("firewall-command", ["--firewall"], [101, 12]),
            ("firewall-config", ["--set", "firewall.enabled=on"], [101, 12]),
            ("firewall-exclusive", ["--firewall-rules-exclusive", second], [102]),
        ]:
            pair(name, [*hooks, "-T", *flags])
            reports = []
            for binary in binaries:
                eve.write_text("")
                report = root / "firewall.json"
                report.unlink(missing_ok=True)
                result = run(binary, [*hooks, "-r", capture, *flags])
                if result.returncode:
                    sys.exit(f"{name}: {binary} failed: {result.stderr[-400:]}")
                rows = map(json.loads, eve.read_text().splitlines())
                sids = [row["alert"]["signature_id"] for row in rows if row["event_type"] == "alert"]
                if sids != expected:
                    sys.exit(f"{name}: {binary} produced {sids}, expected {expected}")
                reports.append(json.loads(report.read_text()))
            if reports[0] != reports[1]:
                sys.exit(f"{name}: firewall reports differ")
        for name, flags in [("command", ["--firewall"]), ("exclusive", ["--firewall-rules-exclusive", first])]:
            pair(f"disabled-firewall-{name}", [*hooks, "-T", "--set", "firewall.enabled=no", *flags],
                 success=False)
        bpf = root / "input.bpf"
        bpf.write_text("# test filter\nicmp\n")
        for name, flags, count in [("filter-pass", ["icmp"], 1),
                                   ("filter-drop", ["udp", "port", "53"], 0),
                                   ("filter-mixed", ["udp", "port", "53", "-k", "none"], 0),
                                   ("filter-file", ["-F", bpf], 1)]:
            for binary in binaries:
                eve = root / "eve.json"
                eve.write_text("")
                result = run(binary, [*base, "-r", capture, *flags])
                if result.returncode:
                    sys.exit(f"{name}: {binary} failed: {result.stderr[-400:]}")
                rows = map(json.loads, eve.read_text().splitlines())
                if sum(row["event_type"] == "alert" for row in rows) != count:
                    sys.exit(f"{name}: unexpected alert count from {binary}")
            print(f"{name}: matched {count} alerts")
        pair("daemon-offline", [*base, "-D", "-r", capture], success=False)
        pair("conflicting", [*base, "-T", "-s", extra, "-S", extra], success=False)
        pair("invalid-checksums", [*base, "-T", "-k", "bad"], success=False)
        pair("missing-file", [*base, "-T", "-S", root / "missing.rules"], success=False)


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]), *map(Path, sys.argv[3:]))
