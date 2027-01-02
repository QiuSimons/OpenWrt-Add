#!/bin/sh
set -e

# Linux host test: use real bind mounts, never the host resolver or network.
init="$(dirname "$0")/../luci-app-daeuniverse/root/etc/init.d/daeuniverse"
set -- --mount --propagation private
if [ "$(id -u)" -ne 0 ]; then
    set -- --user --map-root-user "$@"
fi
exec unshare "$@" "${TEST_SHELL:-sh}" -e -s -- "$init" <<'TEST'
extra_command() { :; }
IPKG_INSTROOT=$(cd "$(dirname "$1")/../.." && pwd)
. "$1"
get_wan_dns() { printf '%s\n' "$wan"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

mount -t tmpfs -o mode=1777 tmpfs /tmp
umask 0077
system_dns=/tmp/resolv.conf
jail=/tmp/jail-dns
echo "nameserver 127.0.0.1" > "$system_dns"
chmod 644 "$system_dns"

check_snapshot() {
    [ "$RESOLV_FILE" -ef "$jail" ] || fail "jail lost its snapshot after $1"
    [ "$(stat -c %a "$jail")" = 644 ] || fail "wrong mode after $1"
    grep -Fxq "nameserver $2" "$jail" || fail "stale DNS after $1"
    cmp -s "$system_dns" "$jail" || fail "resolvers differ after $1"
}

wan=192.0.2.1
hijack_resolv_conf
touch "$jail"
mount --bind "$system_dns" "$jail"
mount -o remount,ro,bind "$jail"
check_snapshot start "$wan"

chmod 600 "$RESOLV_FILE"
wan=192.0.2.2
hijack_resolv_conf
check_snapshot hot_reload "$wan"
chmod 600 "$RESOLV_FILE"
wan=
hijack_resolv_conf
check_snapshot empty_WAN 192.0.2.2

chmod 600 "$RESOLV_FILE"
restore_resolv_conf
[ ! "$system_dns" -ef "$jail" ] || fail "system resolver still mounted"
check_snapshot stop 127.0.0.1

chmod 600 "$RESOLV_FILE"
wan=192.0.2.3
hijack_resolv_conf
check_snapshot restart "$wan"
[ "$system_dns" -ef "$jail" ] || fail "snapshot not remounted"
awk '$2 == "/tmp/resolv.conf" && $4 ~ /^ro,/ { ok=1 } END { exit !ok }' /proc/mounts || fail "resolver is writable"

# Fail the first verification after the write and require in-place rollback.
cmp() {
    if [ "$3" = "$RESOLV_FILE" ] && [ -f /tmp/fail-once ] && command cmp "$@"; then
        rm /tmp/fail-once
        return 1
    fi
    command cmp "$@"
}
touch /tmp/fail-once
wan=192.0.2.4
if hijack_resolv_conf; then fail "write verification failure ignored"; fi
check_snapshot rollback 192.0.2.3
restore_resolv_conf
check_snapshot second_stop 127.0.0.1

# Replace sleep only inside the isolated namespace. Absolute targets are
# observed through the shell function's local offset, not wall-clock time.
IPKG_INSTROOT=/tmp
mkdir -p /tmp/var/lock
hijack_resolv_conf startup
[ ! -e "$RESOLV_FILE.retry" ] || fail "scheduled a retry with WAN already available"
restore_resolv_conf

# Simulate the extra pipe descriptor rcS passes alongside stdout/stderr.
mkfifo /tmp/boot-pipe
exec 7<>/tmp/boot-pipe
sleep() {
    [ ! -p /proc/self/fd/7 ] || exit 1
    echo "$offset" >> /tmp/probes
    if [ "$offset" = "$ready_at" ]; then wan=192.0.2.40; fi
}
wan=
ready_at=15
hijack_resolv_conf startup
exec 7>&-
wait "$!"
check_snapshot delayed_WAN 192.0.2.40
[ "$(xargs < /tmp/probes)" = "5 15" ] || fail "did not stop after successful retry"
restore_resolv_conf

for ready_at in 60 never; do
    : > /tmp/probes
    hijack_resolv_conf startup
    wait "$!"
    [ "$(xargs < /tmp/probes)" = "5 15 35 60" ] || fail "wrong retry schedule"
    if [ "$ready_at" = 60 ]; then
        check_snapshot final_retry 192.0.2.40
    else
        check_snapshot timeout 119.29.29.29
        grep -Fxq "nameserver 223.5.5.5" "$jail" || fail "lost secondary fallback"
    fi
    restore_resolv_conf
done

# Simulate the final deadline without waiting a minute. The bounded probe
# may legitimately return after crossing the next second.
hijack_resolv_conf
echo late > "$RESOLV_FILE.retry"
(
    dns_uptime() { cat /tmp/uptime; }
    echo 100 > /tmp/uptime
    sleep() { echo $((100 + offset)) > /tmp/uptime; }
    get_wan_dns() {
        [ "$(dns_uptime)" = 160 ] || return 0
        echo 161 > /tmp/uptime
        echo 192.0.2.60
    }
    retry_wan_dns late 100 "$(cat "$RESOLV_FILE")"
)
check_snapshot late_result 192.0.2.60
restore_resolv_conf

# A restart can reuse both the inode and the kernel mount ID. The first
# worker must not replace a later start's identical fallback snapshot.
ready_at=never
hijack_resolv_conf startup
wait "$!"
old_generation=$(cat "$RESOLV_FILE.retry")
old_snapshot=$(cat "$RESOLV_FILE")
restore_resolv_conf
hijack_resolv_conf startup
wait "$!"
read -r now rest < /proc/uptime
ready_at=5
( retry_wan_dns "$old_generation" "${now%%.*}" "$old_snapshot" )
check_snapshot stale_worker 119.29.29.29
restore_resolv_conf
[ ! -e "$RESOLV_FILE.retry" ] || fail "retry generation survived stop"
unset -f sleep

# A failed bind or read-only remount must not leave jailed readers on WAN DNS.
mount() {
    [ "$1" != "$reject" ] || return 1
    command mount "$@"
}
for reject in --bind -o; do
    if hijack_resolv_conf; then fail "mount failure ignored ($reject)"; fi
    check_snapshot mount_failure 127.0.0.1
    [ ! "$system_dns" -ef "$jail" ] || fail "failed mount left in place"
done
unset -f mount

# An unrelated resolver mount must be left alone.
echo "nameserver 192.0.2.5" > /tmp/foreign
mount --bind /tmp/foreign "$system_dns"
if hijack_resolv_conf; then fail "replaced a foreign mount"; fi
restore_resolv_conf
[ "$system_dns" -ef /tmp/foreign ] || fail "removed a foreign mount"
[ "$(stat -c %a /tmp/foreign)" = 600 ] || fail "changed foreign permissions"
umount "$system_dns"

# Refuse to chmod or overwrite another file via the retained source path.
RESOLV_FILE=/tmp/test-link
ln -s /tmp/foreign "$RESOLV_FILE"
if hijack_resolv_conf; then fail "accepted a symlink"; fi
[ "$(stat -c %a /tmp/foreign)" = 600 ] || fail "changed linked permissions"
grep -Fxq "nameserver 192.0.2.5" /tmp/foreign || fail "changed linked DNS"

echo "DNS snapshot lifecycle tests passed"
TEST
