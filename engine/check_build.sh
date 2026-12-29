#!/bin/sh
# Check the uncommitted port without relying on generated files in this tree.
set -eu
cd "$(dirname "$0")/.."
repository=$PWD
mkdir -p target
out=$(mktemp -d "$PWD/target/source.XXXXXXXX")
echo "$out"
sh engine/source_archive.sh "$out"
mkdir "$out/source"
cd "$out/source"
tar -xf ../source.tar
for file in autogen.sh configure configure.ac config.status config.rpath Makefile.am src \
    python/suricata/config/defaults.py.in rust/.cargo/config.toml.in rust/Cargo.toml.in \
    rust/Cargo.lock.in rust/*/Cargo.toml.in rust/sys rust/ffi/src/lib.rs \
    qa/travis.sh scripts/check-setup.sh scripts/setup-app-layer.py \
    scripts/setup-decoder.sh scripts/setup-simple-detect.sh; do
    test ! -e "$file" || { echo "unexpected legacy input $file" >&2; exit 1; }
done
test ! -e rust/Cargo.toml
export CARGO_TERM_VERBOSE=true
cargo build >../build.log 2>&1
cargo test >../test.log 2>&1
unset CARGO_TERM_VERBOSE
python3 -B engine/check_manifest.py ..
python3 -B engine/check_legacy_tests.py --repository "$repository" --results ../test.log
if [ "$(uname -s)" = Linux ]; then
    python3 -B engine/check_native.py
    printf '%s\n' SCIPv6Compress SCParseTimeDuration \
        sc_file_hash_close_v1 sc_file_hash_open_v1 sc_file_hash_update_v1 \
        sc_run_v1 sc_worker_close_v1 sc_worker_open_v1 sc_worker_packet_v1 >../expected.exports
    nm -D --defined-only target/debug/libsuricata_embed.so | awk '{print $3}' | LC_ALL=C sort >../actual.exports
    diff -u ../expected.exports ../actual.exports
fi
grep 'test result:' ../test.log
