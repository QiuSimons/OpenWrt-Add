#!/bin/sh
# Run only a trusted, locally built daemon test binary in a disposable VM.
set -eu
[ "$#" -eq 1 ] || { echo "usage: $0 TEST_BINARY" >&2; exit 2; }
binary=$(realpath -- "$1")
set -- kernel_probe::tests::ipv6_checksum_helper_probe \
    data_plane::game_gc_tests::ipv6_checksum_cache_tracks_address_and_slot_generation \
    data_plane::game_gc_tests::preserved_ports_remain_endpoint_independent \
    data_plane::game_gc_tests::embedded_bpf_game_udp_gc_regressions \
    data_plane::game_gc_tests::packet_paths::marks_and_bypass_preserve_packet_ownership

sh "$(dirname "$0")/check-ignored.sh" "$binary" "$@"

exec unshare -nm --propagation private sh -eu -s -- "$binary" "$@" <<'ISOLATED'
binary=$1
shift
mount -t sysfs sysfs /sys
ip link set lo up
for name do
    "$binary" "$name" --exact --ignored --test-threads=1 --nocapture
done
ISOLATED
