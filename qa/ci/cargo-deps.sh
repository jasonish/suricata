#!/bin/sh
# Native inputs for the Cargo workspace, in disposable Linux CI images.
set -eu

if command -v apt-get >/dev/null; then
    apt-get update
    apt-get install -y --no-install-recommends ca-certificates build-essential git curl \
        pkg-config libpcap-dev libpcre2-dev zlib1g-dev "$@"
elif command -v dnf >/dev/null; then
    . /etc/os-release
    case "$ID" in
        almalinux|centos)
            repo=crb
            if [ "${VERSION_ID%%.*}" = 8 ]; then repo=powertools; fi
            set -- "--enablerepo=$repo" "$@"
            ;;
    esac
    dnf install -y gcc gcc-c++ make git-core tar gzip diffutils pkgconf-pkg-config \
        libpcap-devel pcre2-devel zlib-devel "$@"
    if ! command -v curl >/dev/null; then
        dnf install -y curl
    fi
else
    echo "unknown CI distribution" >&2
    exit 1
fi
