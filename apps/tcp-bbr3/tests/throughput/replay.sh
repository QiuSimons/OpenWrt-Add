#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source "$here/../common.sh"

group=${1:-smoke}
case "$group" in
    smoke|vWan|vLow|vLan|vDom|vGeo) cases=("$here/$group.cases");;
    all) cases=("$here"/v*.cases);;
    *) echo "Usage: $0 [smoke|vWan|vLow|vLan|vDom|vGeo|all]" >&2; exit 2;;
esac

prepare normal /usr/bin/nsenter /usr/sbin/tc
build_module stock "$fixtures/restore-accessor.diff"
build_module r5 "$fixtures/r5.diff"
build_module r6 "$fixtures/r6.diff"
build_module u1 "$fixtures/r5.diff" "$fixtures/u1.diff"
build_module u2 "$fixtures/r5.diff" "$fixtures/u1.diff" "$fixtures/u2.diff"
build_module current

gcc -O2 -Wall -Werror -static -o fs/bin/bench "$here/meter.c"
python3 "$fixtures/pack.py" bench.gz "$here/boot"
for manifest in "${cases[@]}"; do
    python3 "$here/run.py" "$manifest" "${JOBS:-2}" "$kernel/linux"
done
python3 "$here/analyze.py" "${cases[@]}"
if [[ $group != smoke ]]; then python3 "$here/rank.py"; fi
echo "Results: $work"
