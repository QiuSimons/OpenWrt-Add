#!/bin/sh
set -e

# Linux host test: use real bind mounts, never the host resolver or network.
init="$(dirname "$0")/../luci-app-daeuniverse/root/etc/init.d/daeuniverse"
exec unshare --user --map-root-user --mount --propagation private "${TEST_SHELL:-sh}" -e -s -- "$init" <<'TEST'
extra_command() { :; }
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
