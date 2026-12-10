#!/bin/sh
# Run as root with the release daemon as the only argument.
set -eu
if [ "${1:-}" != --isolated ]; then
    exec unshare -nm --propagation private sh "$0" --isolated "$@"
fi
shift
mount -t sysfs sysfs /sys
binary=${1:?daemon path required}
mode=${2:-offload}
case "$mode" in routed|offload) ;; *) exit 2 ;; esac
work=$(mktemp -d)
lan_pid='' wan_pid='' daemon_pid='' echo_pid=''
cleanup() {
    for pid in "$echo_pid" "$daemon_pid" "$lan_pid" "$wan_pid"; do
        [ -z "$pid" ] || kill "$pid" 2>/dev/null || true
    done
    wait || true
    rm -rf "$work"
}
trap cleanup EXIT
for side in lan wan; do
    # shellcheck disable=SC2016 # $1 belongs to the child shell.
    unshare -n sh -c 'ip link set lo up && touch "$1" && exec sleep 120' sh "$work/$side" &
    pid=$!
    if [ "$side" = lan ]; then lan_pid=$pid; else wan_pid=$pid; fi
    until [ -f "$work/$side" ]; do kill -0 "$pid"; sleep 0.05; done
    ip link add "$side" type veth peer name peer netns "$pid"
    ip link set "$side" up
    nsenter -t "$pid" -n ip link set peer up
done
ip addr add 10.20.0.1/24 dev lan
ip addr add 198.51.100.1/24 dev wan
nsenter -t "$lan_pid" -n ip addr add 10.20.0.2/24 dev peer
nsenter -t "$lan_pid" -n ip route add default via 10.20.0.1
nsenter -t "$wan_pid" -n ip addr add 198.51.100.2/24 dev peer
sysctl -qw net.ipv4.ip_forward=1
nft -f - <<'EOF'
table inet fixture {
 counter slow { }
 chain forward { type filter hook forward priority filter; policy accept;
  meta l4proto udp counter name slow
 }
}
EOF
if [ "$mode" = offload ]; then
    nft 'add flowtable inet fixture ft { hook ingress priority 0; devices = { lan, wan }; }'
    nft 'add rule inet fixture forward ct state established meta l4proto udp flow add @ft'
fi
"$binary" -i wan --manage-nft 0 --max-port 32000 >"$work/daemon.log" 2>&1 &
daemon_pid=$!
nsenter -t "$wan_pid" -n python3 -u - "$work/listening" <<'PY' &
import pathlib, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('198.51.100.2', 41234))
pathlib.Path(sys.argv[1]).touch()
while True:
    data, peer = s.recvfrom(2048)
    if peer == ('198.51.100.1', 31000):
        s.sendto(data, peer)
PY
echo_pid=$!
until [ -f "$work/listening" ]; do kill -0 "$echo_pid"; sleep 0.05; done
if ! nsenter -t "$lan_pid" -n python3 - <<'PY'
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('10.20.0.2', 31000))
s.connect(('198.51.100.2', 41234))
s.settimeout(0.3)
for attempt in range(50):
    s.send(b'ready')
    try:
        if s.recv(2048) == b'ready': break
    except TimeoutError: pass
else: raise SystemExit('no translated UDP reply')
for i in range(200):
    data = i.to_bytes(4, 'big')
    s.send(data)
    assert s.recv(2048) == data
    time.sleep(0.015)
PY
then
    cat "$work/daemon.log" >&2
    exit 1
fi
slow=$(nft list counter inet fixture slow | awk '/packets/{print $2}')
# At least 400 packets crossed the router. A hit bypasses the forward hook.
if [ "$mode" = offload ]; then
    if [ "$slow" -le 0 ] || [ "$slow" -ge 400 ]; then echo "unexpected slow-path count $slow" >&2; exit 1; fi
else
    [ "$slow" -ge 400 ] || exit 1
fi
echo "200 translated UDP round trips; $slow packets reached the forward hook"
