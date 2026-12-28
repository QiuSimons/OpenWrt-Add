#!/bin/sh
# Run privileged tests only inside a disposable network/mount namespace.
set -eu
if [ "${1:-}" != --isolated ]; then
    [ "$#" -eq 1 ] || { echo "usage: $0 TEST_BINARY" >&2; exit 2; }
    binary=$(realpath -- "$1")
    sh "$(dirname "$0")/check-ignored.sh" "$binary" \
        data_plane::game_gc_tests::embedded_bpf_game_udp_gc_regressions \
        firewall::netlink::tests::test_refresh_liveness_atomic_reset \
        firewall::netlink::tests::test_liveness_interval_expiry_kernel_lookup
    exec unshare -nm --propagation private sh "$0" --isolated "$binary"
fi
shift
binary=$1
mount -t sysfs sysfs /sys
ip link set lo up
ip link add fc-test type dummy
ip link set fc-test up
FLOWCONE_TEST_IFACE=fc-test "$binary" --ignored --test-threads=1 --nocapture --skip cost_benchmark --skip long_ipv6_extension_offsets --skip udp_socket_checksum_roundtrip \
    --skip dump_live_many_addresses
