#!/bin/sh
#
# Build and test on OpenBSD.

set -eux

if [ "$(uname -s)" != "OpenBSD" ]; then
    echo "ERROR: this script is only supported on OpenBSD" >&2
    exit 1
fi

: "${CPUS:=$(sysctl -n hw.ncpuonline)}"

prepare()
{
    pkg_add -I git jq libmagic lz4 pcre2 py3-yaml python%3 rust
}

run()
{
    cargo build --locked -j "$CPUS"
    cargo test --locked -j "$CPUS"
    tar xzf prep/suricata-verify.tar.gz
    python3 -B engine/survey.py --verify suricata-verify --binary target/debug/suricata \
        --strict -j "$CPUS" "$@"
}

if [ "$#" -eq 0 ]; then
    prepare
    run
elif [ "$#" -eq 1 ] && [ "$1" = "prepare" ]; then
    prepare
elif [ "$1" = "run" ]; then
    shift
    run "$@"
else
    echo "Usage: $0 [prepare|run [--private-tmp]]" >&2
    exit 1
fi
