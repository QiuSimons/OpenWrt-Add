#!/bin/sh
# Run privileged tests only inside a disposable network/mount namespace.
set -eu
if [ "${1:-}" != --isolated ]; then
    [ "$#" -eq 1 ] || { echo "usage: $0 TEST_BINARY" >&2; exit 2; }
    exec unshare -nm --propagation private sh "$0" --isolated "$(realpath "$1")"
fi
shift
binary=$1
mount -t sysfs sysfs /sys
ip link set lo up
ip link add fc-test type dummy
ip link set fc-test up
FLOWCONE_TEST_IFACE=fc-test "$binary" --ignored --test-threads=1 --nocapture --skip cost_benchmark --skip long_ipv6_extension_offsets --skip udp_socket_checksum_roundtrip
