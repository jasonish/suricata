#!/usr/bin/env bash
#
# Build the Rust workspace with ASAN.

set -eux
set -o pipefail

# This script and its package list currently only target Fedora.
if [ ! -e /etc/fedora-release ]; then
    echo "ERROR: this script is only supported on Fedora" >&2
    exit 1
fi

# Pin to a specific nightly, should be updated from time to time.
NIGHTLY="2026-09-18"

# A cargo build target other than the default is required for Rust ASAN builds
# as we don't want proc-macros built with address sanitization.
export CARGO_BUILD_TARGET="${CARGO_BUILD_TARGET:=x86_64-unknown-linux-gnu}"

# Default to all CPUs unless already set.
: "${CPUS:=$(nproc --all)}"

flags=(
    -Zsanitizer=address
    -Cforce-frame-pointers=yes
)

sh qa/ci/cargo-deps.sh binutils libasan file-libs lz4 jq python3-pyyaml
tar xzf prep/suricata-verify.tar.gz
curl -fLsS https://sh.rustup.rs -o rustup.sh
sh rustup.sh -y --default-toolchain "nightly-${NIGHTLY}" --profile minimal
. "$HOME/.cargo/env"

export RUSTFLAGS="${flags[*]}"
cargo build --locked --features debug -j "$CPUS"
binary="target/$CARGO_BUILD_TARGET/debug/suricata"
nm -C "$binary" > rust-asan-symbols.txt
grep -q __asan_report_load1 rust-asan-symbols.txt
"$binary" --build-info
# Retain the historical unit-test-only leak exception.
ASAN_OPTIONS=detect_leaks=0 cargo test --locked --workspace --all-targets -j "$CPUS"
python3 -B engine/survey.py --verify suricata-verify --binary "$binary" --strict --private-tmp
