"""Compare ordered protocol, frame, hook and keyword inventories and supported run modes."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile

from check_features import check as check_features


def check(reference, rust, out):
    with tempfile.TemporaryDirectory(dir=out) as directory:
        root = Path(directory).resolve()
        config = root / "test.yaml"
        config.write_text("%YAML 1.1\n---\ndefault-log-dir: .\nrule-files: []\n")

        def pair(name, args, success=True):
            lines = []
            for side, binary in (("reference", reference), ("rust", rust)):
                result = subprocess.run([binary, "-c", config, "-l", root, *args],
                                        text=True, capture_output=True, timeout=60)
                (out / f"{name}-{side}.log").write_text(result.stdout + result.stderr)
                if result.returncode != int(not success):
                    sys.exit(f"{name}: unexpected {side} exit {result.returncode}")
                if name.startswith("keywords"):
                    if side == "reference":
                        expected = result.stdout
                    elif result.stdout != expected:
                        sys.exit(f"{name}: keyword bytes differ")
                lines.append([s for s in result.stdout.splitlines()
                              if not s.startswith(("Notice:", "Info:", "Warning:"))])
            return lines

        # The registry depends on both protocol and transport switches.
        # A detector without a parser has no frames or named parser states.
        variants = {
            "default": [],
            "industrial": ["dnp3.enabled=yes", "pgsql.enabled=yes", "modbus.enabled=yes",
                           "enip.enabled=yes", "template.enabled=yes"],
            "minimal": ["http.enabled=no", "ftp.enabled=no", "ssh.enabled=no",
                        "imap.enabled=no", "tls.enabled=no", "enip.enabled=no"],
            "carriers": ["http2.enabled=no", "dns.enabled=no", "ftp-data.enabled=no"],
            "detection": ["http.enabled=detection-only", "tls.enabled=detection-only",
                          "ssh.enabled=detection-only", "sip.enabled=detection-only",
                          "http2.enabled=detection-only"],
            "transports": ["dns.udp.enabled=no", "sip.tcp.enabled=no",
                           "dcerpc.udp.enabled=no", "ldap.tcp.enabled=detection-only"],
        }
        declarations = {}
        protocols = set()
        for mode in ("list-app-layer-protos", "list-rule-protos", "list-app-layer-hooks",
                     "list-app-layer-frames"):
            for name, options in variants.items():
                args = [a for o in options for a in ("--set", "app-layer.protocols." + o)]
                full, native = pair(f"{mode}-{name}", [*args, "--" + mode])
                if len(full) < 2 or native != full:
                    sys.exit(f"{mode}-{name}: ordered inventory differs")
                if mode == "list-app-layer-protos":
                    protocols.update(full[1:])
                if name == "industrial":
                    if mode == "list-app-layer-hooks":
                        for hook in full[1:]:
                            declarations[hook, ""] = None
                    elif mode == "list-app-layer-frames":
                        for line in full[1:]:
                            wire, frame = line.split(": ")
                            for header in (wire, frame.split(".")[0]):
                                declarations[header, f'flow:to_server; frame:{frame}; content:"abc"; '] = None
            print(f"{mode} matched {len(variants)} configurations")

        check_features(protocols)
        # Every advertised parser hook and qualified frame must be usable.
        # Check both app and transport headers with a nonempty frame matcher.
        rules = root / "registrations.rules"
        rules.write_text("".join(f"alert {header} any any -> any any ({body}sid:{i};)\n"
                                 for i, (header, body) in enumerate(declarations, 1)))
        args = [a for o in variants["industrial"] for a in ("--set", "app-layer.protocols." + o)]
        pair("registrations", [*args, "-v", "-T", "--init-errors-fatal", "-S", rules])
        for side in ("reference", "rust"):
            report = (out / f"registrations-{side}.log").read_text()
            expected = f"{len(declarations)} rules successfully loaded, 0 rules failed, 0 rules skipped"
            if expected not in report:
                sys.exit(f"{side}: frame or hook declaration was skipped")
        print(f"Loaded all {len(declarations)} frame and hook declarations")

        full, native = pair("list-runmodes", ["--list-runmodes"])
        if len(native) < 2 or native != full:
            sys.exit("list-runmodes: ordered inventory differs")
        print(f"list-runmodes matched all {len(full)} reference lines")

        full, native = pair("build-info", ["--build-info"])
        for side, lines in (("reference", full), ("rust", native)):
            tokens = set(next(s for s in lines if s.startswith("Features: ")).split()[1:])
            settings = {k.strip(): v.strip() for s in lines for k, _, v in [s.partition(":")]
                        if s.startswith("  ") and v.strip() in {"yes", "no"}}
            required = {"RUST", "HAVE_JA3", "HAVE_JA4", "HAVE_LUA", "HTTP2_DECOMPRESSION"}
            if sys.platform.startswith("linux"):
                required.update({"NFQ", "AF_PACKET", "PCAP_SET_BUFF", "HAVE_PACKET_FANOUT"})
            if not tokens.issuperset(required):
                sys.exit(f"{side}: missing feature tokens {sorted(required - tokens)}")
            for token, label in [("UNIX_SOCKET", "Unix socket enabled"), ("PCRE_JIT", "PCRE jit"),
                                 ("MAGIC", "Libmagic support"), ("EBPF", "eBPF support"),
                                 ("AF_PACKET", "AF_PACKET support"), ("NFQ", "NFQueue support")]:
                if settings.get(label) != ("yes" if token in tokens else "no"):
                    sys.exit(f"{side}: inconsistent feature {token}")
            if "AF_XDP support" not in settings or "liblz4 support" not in settings:
                sys.exit(f"{side}: missing capture or compression settings")
        print("Verified build feature tokens and support labels")

        full, native = pair("keywords-json", ["--list-keywords=json"])
        reference_keywords, keywords = json.loads(full[-1]), json.loads(native[-1])
        if not keywords or keywords != reference_keywords:
            sys.exit("keyword definitions differ")
        print(f"list-keywords matched {len(keywords)} of {len(reference_keywords)} definitions")
        for suffix in ("", "=csv", "=all"):
            full, native = pair("keywords" + suffix, ["--list-keywords" + suffix])
            if not full or native != full:
                sys.exit(f"keyword format {suffix} differs")
        full, native = pair("missing-keyword", ["--list-keywords=nonexistent"], False)
        if native != full:
            sys.exit("unknown keyword diagnostic differs")
        for name, args in [
            ("show-keyword", ["--list-keywords=http.uri"]),
            ("show-template", ["--list-keywords=template"]),
            ("data-dir", ["--no-random", "--data-dir", str(root) + "/", "--dump-config"]),
            ("dump-features", ["--dump-features"]),
        ]:
            full, native = pair(name, args)
            if not full or full != native:
                sys.exit(f"{name}: output differs")
            print(f"{name} matched {len(native)} lines")
        if any(pair("disabled-features", ["--disable-hashing", "--dump-features"])):
            sys.exit("unexpected features with hashing disabled")
        pair("invalid-data-dir", ["--data-dir", root / "missing", "--dump-config"], False)


if __name__ == "__main__":
    check(*(Path(p).resolve() for p in sys.argv[1:]))
