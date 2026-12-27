"""Reconcile the release manifest and test harnesses with a bare Cargo run."""
from collections import Counter
import json
import re
import subprocess
from pathlib import Path
import sys

from package import MANIFEST


def check(logs):
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"]))
    if set(metadata["workspace_members"]) != set(metadata["workspace_default_members"]):
        sys.exit("bare Cargo commands omit workspace members")
    targets = [t for p in metadata["packages"] for t in p["targets"]]
    bins = sorted(t["name"] for t in targets if "bin" in t["kind"])
    if bins != sorted(MANIFEST["binaries"]):
        sys.exit(f"release binary list differs from Cargo targets {bins}")
    build = (logs / "build.log").read_text()
    tests = (logs / "test.log").read_text()
    for name in bins:
        artifact = Path("target/debug") / name
        crate = name.replace("-", "_")
        if not any(f"--crate-name {crate} " in line and "--crate-type bin " in line
                   and "-C opt-level=3" in line for line in build.splitlines()):
            sys.exit(f"no optimized binary build found for {name}")
        (logs / f"{name}-help.txt").write_bytes(subprocess.check_output([artifact, "--help"]))
    suricata = Path("target/debug/suricata")
    version = next(p["version"] for p in metadata["packages"] if p["name"] == "suricata")
    commit, date = Path("SOURCE-REVISION").read_text().split()
    stamp = f"({commit[:10]} {date})" if "-dev" in version else "RELEASE"
    actual = subprocess.check_output([suricata, "-V"], text=True).strip()
    if actual != f"This is Suricata version {version} {stamp}":
        sys.exit(f"archive version mismatch: {actual}")
    info = subprocess.check_output([suricata, "--build-info"], text=True)
    (logs / "build-info.txt").write_text(info)
    if not info.startswith(actual + "\n") or not re.search(r"^  Application engine: +Rust$", info, re.M):
        sys.exit("missing version or engine identification")
    expected = Counter(t["name"].replace("-", "_") for t in targets if t["test"])
    seen = Counter()
    for section in tests.split("     Running `")[1:]:
        command, _, result = section.partition("\n")
        match = re.search(r"/([\w_]+)-[0-9a-f]+(?:\.exe)?`$", command)
        if not match:
            continue
        count = re.search(r"^running (\d+) tests?$", result, re.M)
        if count:
            name = match[1]
            seen[name] += 1
            print(f"{name} ran {count[1]} tests")
    if expected != seen:
        sys.exit(f"Cargo test harness mismatch, missing {expected - seen}, additional {seen - expected}")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
