"""Compare optional hashing and hashes required for matching across two builds."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def replay(binary, root, config, capture, args, expected):
    root.mkdir()
    result = subprocess.run([binary, "-l", root, "-c", config, "-r", capture, "-k", "none",
                             "--set", "app-layer.protocols.tls.ja3-fingerprints=yes",
                             "--set", "app-layer.protocols.tls.ja4-fingerprints=yes", *args],
                            text=True, capture_output=True, timeout=60)
    (root / "stderr").write_text(result.stderr)
    if result.returncode != expected:
        sys.exit(f"{root}: exit {result.returncode}, expected {expected}")
    if expected:
        if "ja3 support is not enabled" not in result.stderr:
            sys.exit(f"{root}: missing JA3 diagnostic")
        return []
    events = []
    flows = {}
    for line in (root / "eve.json").read_text().splitlines():
        event = json.loads(line)
        if event["event_type"] == "stats":
            continue
        key = event["flow_id"]
        event["flow_id"] = flows.setdefault(key, len(flows))
        events.append(event)
    if not events:
        sys.exit(f"{root}: no events")
    return events


def main(reference, rust):
    out = Path(tempfile.mkdtemp(dir="target", prefix="hashing.")).resolve()
    print(out, flush=True)
    tests = Path("../../verify/master/tests").resolve()
    tls = tests / "tls/tls-json-output-ids/suricata.yaml"
    hello = tests / "tls/tls-fingerprint-alert/input.pcap"
    files = tests / "filemd5"
    config = out / "files.yaml"
    config.write_text((files / "suricata.yaml").read_text().rstrip() +
                      "\n        - files:\n            force-hash: [md5, sha1, sha256]\n")
    (out / "target.sha1").write_text("6476df3aac780622368173fe6e768a2edc3932c8\n")
    (out / "other.sha1").write_text("0" * 40 + "\n")
    lists = out / "lists.rules"
    lists.write_text("""alert http any any -> any any (filesha1:target.sha1; sid:10;)
alert http any any -> any any (filesha1:!target.sha1; sid:11;)
alert http any any -> any any (filesha1:!other.sha1; sid:12;)
alert smtp any any -> any any (filesha1:!other.sha1; sid:13;)
""")
    for case, capture, count in [
            ("filemd5", "target.pcap", 2), ("smtp-attachment-md5", "input.pcap", 1),
            ("http2-keywords", "input.pcap", 12)]:
        flags = ["-S", lists, "--runmode", "single"]
        runs = [replay(binary, out / f"lists-{case}-{side}", files / "suricata.yaml",
                       tests / case / capture, flags, 0)
                for side, binary in [("reference", reference), ("rust", rust)]]
        if runs[0] != runs[1] or len(runs[0]) != count:
            sys.exit(f"{case} file list alerts differ or count changed")
        print(case, "matched", count, "file list alerts")
    ja3 = out / "check.rules"
    ja3.write_text('alert tls any any -> any any (ja3.hash; content:"0"; sid:101;)\n')
    for name, conf, capture, rules in [
            ("tls", tls, hello, None),
            ("email", tests / "smtp-md5/suricata.yaml", tests / "bug-3616-smtp/input.pcap", None),
            ("files", config, files / "target.pcap", None),
            ("required", config, files / "target.pcap", files / "test.rules"),
            ("ja3", tls, hello, ja3)]:
        for disabled in (False, True):
            flags = ["-S", rules] if rules else ["--disable-detection"]
            if disabled:
                flags.append("--disable-hashing")
            runs = [replay(binary, out / f"{name}-{int(disabled)}-{side}", conf, capture, flags, 0)
                    for side, binary in [("reference", reference), ("rust", rust)]]
            if runs[0] != runs[1]:
                sys.exit(f"{name}: EVE differs with {flags}")
            if name == "ja3" and disabled:
                for side, binary in [("reference", reference), ("rust", rust)]:
                    replay(binary, out / f"fatal-{side}", conf, capture, [*flags, "--init-errors-fatal"], 1)
        print(name, "matched with and without --disable-hashing")


if __name__ == "__main__":
    main(*sys.argv[1:])
