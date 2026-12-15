#!/bin/sh
# Compare release test binaries with their embedded BPF objects, as root.
set -eu
if [ "$#" -ne 3 ]; then
    echo "usage: $0 BEFORE_TEST_BINARY AFTER_TEST_BINARY OUTPUT_FILE" >&2
    exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "root is required for isolated BPF measurements" >&2
    exit 2
fi
before=$(realpath "$1")
after=$(realpath "$2")
output=$3
cpu=${FLOWCONE_BENCH_CPU:-2}
rounds=${FLOWCONE_BENCH_ROUNDS:-5}
{
    for round in $(seq 1 "$rounds"); do
        if [ "$((round % 2))" = 1 ]; then versions="before after"; else versions="after before"; fi
        for version in $versions; do
            binary=$before
            [ "$version" != after ] || binary=$after
            printf "variant=%s round=%s\n" "$version" "$round"
            unshare -nm --propagation private taskset -c "$cpu" "$binary" --exact tests::recovery_scan_cost_benchmark --ignored --nocapture
        done
    done
} > "$output" 2>&1
