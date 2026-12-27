#!/bin/sh
# Run only inside new, loopback-only network namespaces. The individual
# checks enforce this too, before bringing up lo or installing test rules.
set -eu
ORIGINAL_NET_NS=$(readlink /proc/self/ns/net)
export ORIGINAL_NET_NS
export PARENT_NETNS="$ORIGINAL_NET_NS"
for check in live affinity multidevice packet_ring packet_recovery nfq packet_copy offload; do
    unshare --user --map-root-user --net python3 -B "engine/check_$check.py"
done
