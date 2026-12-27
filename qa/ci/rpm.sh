#!/bin/sh
# Run in the build distribution, using its own native libraries.
set -eu
python=${PYTHON:-python3}
cargo build --locked
out=$(mktemp -d "$PWD/target/rpm.XXXXXXXX")
mkdir -p "$out/SOURCES"
"$python" -B engine/package.py --prefix /usr --destdir "$out/image" \
    --archive "$out/SOURCES/suricata-root.tar.gz"
version=$("$python" -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"].split("-")[0])')
rpmbuild -bb --define "_topdir $out" --define "suricata_version $version" qa/ci/suricata.spec
rpm -qpl "$out"/RPMS/*/suricata-*.rpm
