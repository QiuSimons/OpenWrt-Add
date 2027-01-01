#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
image=$(realpath "${IMAGE:?official OpenWrt 25.12.6 x86-64 generic ext4 combined .img.gz}")
old=$(realpath "${R5_APK:?baseline APK}")
new=$(realpath "${NEW_APK:?candidate APK}")
work=$(mktemp -d); echo "$work"; cd "$work"
echo "f8538784d0288b4133a99ac2a68443e4922ffde6343e80df56a5882364b9d499  $image" | sha256sum -c -
gzip -dc "$image" > disk.raw
dd if=disk.raw of=boot.raw bs=512 skip=512 count=32768 status=none
dd if=disk.raw of=root.raw bs=512 skip=33792 status=none
debugfs -R "dump /boot/vmlinuz kernel.bin" boot.raw
cp "$here/rc-test" rc-test
cp "$old" kmod-tcp-bbr3-r5.apk; cp "$new" kmod-tcp-bbr3-new.apk
gcc -O2 -static -Wall -Werror -pthread "$here/../lifecycle/churn.c" -o churn
cp root.raw root-test.raw
inject() { debugfs -w -R "$1" root-test.raw; }
inject "rm /etc/rc.local"
inject "write rc-test /etc/rc.local"
inject "set_inode_field /etc/rc.local mode 0100755"
inject "write churn /root/churn"
inject "set_inode_field /root/churn mode 0100755"
for p in kmod-tcp-bbr3-*.apk; do inject "write $p /root/$p"; done
cp disk.raw test.raw
dd if=root-test.raw of=test.raw bs=512 seek=33792 conv=notrunc status=none
for stage in $(seq 0 5); do
    log="stage-$stage.log"
    echo "boot $stage"
    timeout --foreground -k 4 180 qemu-system-x86_64 -no-reboot -accel tcg,thread=multi -cpu max -smp 4 -m 768 -display none -monitor none -serial stdio -nic none -kernel kernel.bin -append "root=/dev/sda2 rootwait console=ttyS0,115200n8 noinitrd" -drive file=test.raw,format=raw,if=ide </dev/null > "$log" 2>&1
    grep -q "TEST: stage=$stage " "$log"
    if grep -qE "TEST: failed|BUG:|WARNING: CPU:|Kernel panic" "$log"; then exit 1; fi
    if ((stage<5)); then
        grep -q "reboot: Restarting system" "$log"
    else
        grep -q "TEST: complete" "$log"
    fi
done
