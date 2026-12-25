#!/bin/sh
# Build the release test binary as your normal user first, then run this script
# as root with: scripts/measure-costs.sh TEST_BINARY BPF_ELF OUTPUT_DIRECTORY
set -eu
if [ "$#" -ne 3 ]; then
    echo "usage: $0 TEST_BINARY BPF_ELF OUTPUT_DIRECTORY" >&2
    exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "root is required for isolated BPF measurements" >&2
    exit 2
fi
binary=$(realpath "$1")
elf=$(realpath "$2")
output=$3
cpu=${FLOWCONE_BENCH_CPU:-2}
samples=${FLOWCONE_ALLOC_BENCH_SAMPLES:-1024}
gc=data_plane::game_gc_tests
packet=$gc::packet_kernel_cost_benchmark
allocation=$gc::allocation_kernel_cost_benchmark
batch=$gc::gc_batch_control_cost_benchmark
lifecycle=$gc::gc_lifecycle_cost_benchmark
set -- "$gc::packet_paths::protocol_path_cost_benchmark" \
    tests::recovery_scan_cost_benchmark tests::port_reconcile_cost_benchmark \
    session::port_parser_tests::udp_scanner_cost_benchmark \
    session::gc_work_tests::gc_enqueue_cost_benchmark
sh "$(dirname "$0")/check-ignored.sh" "$binary" "$packet" "$allocation" "$batch" "$lifecycle" "$@"
elf_hash=$(sha256sum < "$elf")
mkdir -p "$output"
{
    echo "environment=isolated-linux"
    echo "elf_sha256=${elf_hash%% *}"
    echo "cpu=$cpu samples=$samples"
} > "$output/environment.txt"

# Only the packet and allocator fixtures use the external ELF.
unshare -n env FLOWCONE_BENCH_BPF="$elf" taskset -c "$cpu" "$binary" \
    "$packet" --exact --ignored --nocapture > "$output/packet.txt" 2>&1
unshare -n env FLOWCONE_ALLOC_BENCH_BPF="$elf" FLOWCONE_ALLOC_BENCH_SAMPLES="$samples" \
    taskset -c "$cpu" "$binary" "$allocation" --exact --ignored --nocapture > "$output/allocation.txt" 2>&1
unshare -n taskset -c "$cpu" "$binary" "$batch" --exact --ignored --nocapture > "$output/gc-check.txt" 2>&1
unshare -n taskset -c "$cpu" "$binary" "$lifecycle" --exact --ignored --nocapture > "$output/gc-lifecycle.txt" 2>&1
for benchmark do
    # INET_DIAG fixtures bind both loopback families; fresh netns starts lo down.
    # shellcheck disable=SC2016 # Positional arguments belong to the child shell.
    unshare -n sh -c 'ip link set lo up && exec taskset -c "$1" "$2" "$3" --exact --ignored --nocapture' \
        sh "$cpu" "$binary" "$benchmark" > "$output/${benchmark##*::}.txt" 2>&1
done
