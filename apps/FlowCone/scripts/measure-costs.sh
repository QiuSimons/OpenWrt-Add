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
mkdir -p "$output"
{
    # Keep host identity and absolute build paths out of shareable reports.
    echo "environment=isolated-linux"
    printf "elf_sha256="
    sha256sum < "$elf" | cut -d " " -f 1
    echo "cpu=$cpu samples=$samples"
} > "$output/environment.txt"
# Each run receives a disposable network namespace. Do not attach to host WAN.
unshare -n env FLOWCONE_BENCH_BPF="$elf" taskset -c "$cpu" "$binary"     packet_kernel_cost_benchmark --ignored --nocapture > "$output/packet.txt" 2>&1
unshare -n env FLOWCONE_ALLOC_BENCH_BPF="$elf" FLOWCONE_ALLOC_BENCH_SAMPLES="$samples"     taskset -c "$cpu" "$binary" allocation_kernel_cost_benchmark --ignored --nocapture     > "$output/allocation.txt" 2>&1
# These two use the ELF embedded when the test binary was built.
unshare -n taskset -c "$cpu" "$binary" gc_batch_control_cost_benchmark --ignored --nocapture     > "$output/gc-check.txt" 2>&1
unshare -n taskset -c "$cpu" "$binary" gc_lifecycle_cost_benchmark --ignored --nocapture     > "$output/gc-lifecycle.txt" 2>&1
for benchmark in protocol_path_cost_benchmark recovery_scan_cost_benchmark port_reconcile_cost_benchmark udp_scanner_cost_benchmark gc_enqueue_cost_benchmark; do
    # INET_DIAG fixtures bind both loopback families; fresh netns starts lo down.
    # shellcheck disable=SC2016 # Positional arguments belong to the child shell.
    unshare -n sh -c 'ip link set lo up && exec taskset -c "$1" "$2" "$3" --ignored --nocapture' sh "$cpu" "$binary" "$benchmark" > "$output/$benchmark.txt" 2>&1
done
