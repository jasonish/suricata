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
with open(sys.argv[1], "wb") as f:
    for path in paths.split(b"\0"):
        # Include edits and new files, exclude local deletions.
        if not path or not os.path.lexists(path):
            continue
        if path == b"qa/wirefuzz.pl" or path.startswith((b".clusterfuzzlite/", b".oss-scanner/")):
            continue
        f.write(path + b"\0")
PYTHON
# The release must report the same source revision without Git installed.
git log -1 --no-show-signature --format='%H %cs' HEAD >"$out/SOURCE-REVISION"
tar --null -T "$out/paths" -cf "$out/source.tar" -C "$out" SOURCE-REVISION
