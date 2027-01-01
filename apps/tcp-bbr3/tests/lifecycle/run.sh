#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mode=${1:?normal, kasan or smp}
source "$here/../common.sh"
case $mode in normal|kasan|smp) ;; *) exit 2;; esac
prepare "$mode"
build_module old "$fixtures/r5.diff"
build_module current
gcc -Wall -Werror -O2 -static -pthread "$here/churn.c" -o fs/bin/churn
gcc -Wall -Werror -O2 -static "$here/loader.c" -o fs/bin/loader
python3 "$fixtures/pack.py" initramfs.gz "$here/guest-init"

if [[ $mode == kasan ]]; then nm -u current/tcp_bbr3.ko | grep __asan >/dev/null; fi
if [[ $mode == smp ]]; then
    timeout -k 5 260 qemu-system-x86_64 -no-reboot -machine q35 -accel tcg,thread=multi -cpu max -smp 4 -m 768 -display none -monitor none -serial stdio -nic none -kernel "$kernel/arch/x86/boot/bzImage" -initrd initramfs.gz -append "console=ttyS0 panic=1 panic_on_warn=1" </dev/null > run.log 2>&1
    grep -F "CPUs:0-3" run.log
else
    TMPDIR=$PWD timeout -k 3 200 "$kernel/linux" mem=768M initrd="$PWD/initramfs.gz" con0=fd:0,fd:1 con=null ssl=null panic_on_warn=1 panic=1 time-travel=inf-cpu </dev/null > run.log 2>&1
fi
if grep -E "BUG:|WARNING:|Kernel panic|Call Trace:" run.log; then exit 1; fi
grep -F R5_OK run.log; grep -F NEW_OK:3 run.log; grep -F ROLLBACK_OK run.log; grep -F FINISH:0 run.log
echo "Results: $work/run.log"
