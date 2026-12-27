#!/bin/sh
# Package the working tree using a new, empty output directory.
set -eu
cd "$(dirname "$0")/.."
out=${1:?output directory required}
test -d "$out"
test ! -e "$out/source.tar" && test ! -e "$out/paths" && test ! -e "$out/SOURCE-REVISION" || exit 1
python3 - "$out/paths" <<'PYTHON'
import os
import subprocess
import sys
paths = subprocess.check_output(["git", "ls-files", "--cached", "--others",
                                 "--exclude-standard", "--deduplicate", "-z"])
# These scripts and templates belong to the retired Autotools/C build.
legacy = {
    b"config.rpath", b"python/suricata/config/defaults.py.in",
    b"qa/travis.sh", b"qa/wirefuzz.pl", b"scripts/check-setup.sh",
    b"scripts/setup-app-layer.py", b"scripts/setup-decoder.sh",
    b"scripts/setup-simple-detect.sh",
}
with open(sys.argv[1], "wb") as f:
    for path in paths.split(b"\0"):
        # Include edits and new files, exclude local deletions and the
        # historical C application and generated Rust build templates.
        if not path or not os.path.lexists(path) or path in legacy:
            continue
        if path.startswith((b"src/", b".clusterfuzzlite/", b".oss-scanner/")):
            continue
        if path.startswith(b"rust/") and path.endswith(b".in"):
            continue
        f.write(path + b"\0")
PYTHON
# The release must report the same source revision without Git installed.
git log -1 --no-show-signature --format='%H %cs' HEAD >"$out/SOURCE-REVISION"
tar --null -T "$out/paths" -cf "$out/source.tar" -C "$out" SOURCE-REVISION
