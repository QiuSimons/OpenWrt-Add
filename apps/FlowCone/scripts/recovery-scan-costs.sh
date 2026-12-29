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
if ! [ "$rounds" -gt 0 ]; then
    echo "expected positive FLOWCONE_BENCH_ROUNDS" >&2
    exit 2
fi
benchmark=tests::recovery_scan_cost_benchmark
for binary in "$before" "$after"; do
    sh "$(dirname "$0")/check-ignored.sh" "$binary" "$benchmark"
done
{
    round=1
    while [ "$round" -le "$rounds" ]; do
        if [ "$((round % 2))" = 1 ]; then versions="before after"; else versions="after before"; fi
        for version in $versions; do
            binary=$before
            [ "$version" != after ] || binary=$after
            printf "variant=%s round=%s\n" "$version" "$round"
            unshare -nm --propagation private taskset -c "$cpu" "$binary" --exact "$benchmark" --ignored --nocapture
        done
        round=$((round + 1))
    done
} > "$output" 2>&1
