#!/bin/sh
# Run as root: sh SCRIPT DAEMON [routed|offload] [manage-nft].
set -eu
if [ "${1:-}" != --isolated ]; then
    exec unshare -nm --propagation private sh "$0" --isolated "$@"
fi
shift
mount -t sysfs sysfs /sys
binary=${1:?daemon path required}
mode=${2:-offload}
manage=${3:-0}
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
    unshare -n sh -c 'ip link set lo up && touch "$1" && exec sleep 300' sh "$work/$side" &
    pid=$!
    if [ "$side" = lan ]; then lan_pid=$pid; else wan_pid=$pid; fi
    until [ -f "$work/$side" ]; do kill -0 "$pid"; sleep 0.05; done
    ip link add "$side" type veth peer name peer netns "$pid"
    ip link set "$side" up
    nsenter -t "$pid" -n ip link set peer up
done
ip -6 addr add fd00:20::1/64 dev lan
ip -6 addr add 2001:db8:20::1/64 dev wan
nsenter -t "$lan_pid" -n ip -6 addr add fd00:20::2/64 dev peer
nsenter -t "$lan_pid" -n ip -6 route add default via fd00:20::1
nsenter -t "$wan_pid" -n ip -6 addr add 2001:db8:20::2/64 dev peer
sysctl -qw net.ipv6.conf.all.forwarding=1
sleep 2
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
"$binary" -i wan --manage-nft "$manage" --max-port 32000 --enable-v4 0 --enable-v6 1 >"$work/daemon.log" 2>&1 &
daemon_pid=$!
nsenter -t "$wan_pid" -n python3 -u - "$work/listening" <<'PY' &
import pathlib, socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind(('2001:db8:20::2', 41234))
pathlib.Path(sys.argv[1]).touch()
while True:
    data, peer = s.recvfrom(2048)
    if peer[:2] == ('2001:db8:20::1', 31000):
        s.sendto(data, peer)
PY
echo_pid=$!
until [ -f "$work/listening" ]; do kill -0 "$echo_pid"; sleep 0.05; done
if ! nsenter -t "$lan_pid" -n python3 - "$daemon_pid" "$mode" "$manage" <<'PY'
import socket, time, sys, os, json
pid, mode, manage = sys.argv[1:]
def stats():
    fields = open('/proc/'+pid+'/stat').read().split()
    status = dict(line.split(':',1) for line in open('/proc/'+pid+'/status') if ':' in line)
    return dict(cpu=(int(fields[13])+int(fields[14]))/os.sysconf('SC_CLK_TCK'),
                voluntary=int(status['voluntary_ctxt_switches']),
                involuntary=int(status['nonvoluntary_ctxt_switches']))
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind(('fd00:20::2',31000)); s.connect(('2001:db8:20::2',41234)); s.settimeout(.3)
for attempt in range(50):
    s.send(b'ready')
    try:
        if s.recv(2048) == b'ready': break
    except TimeoutError: pass
else: raise SystemExit('no translated UDP reply')
before=stats(); start=time.monotonic(); time.sleep(12); elapsed=time.monotonic()-start; after=stats()
print(json.dumps(dict(scenario='idle-with-mapping',mode=mode,manage_nft=manage,seconds=elapsed,
                     delta={k:after[k]-before[k] for k in before})),flush=True)
latencies=[]; before=stats(); start=time.monotonic_ns()
for i in range(20000):
    data=i.to_bytes(4,'big'); t=time.monotonic_ns(); s.send(data)
    assert s.recv(2048)==data
    latencies.append(time.monotonic_ns()-t)
elapsed=time.monotonic_ns()-start; after=stats(); latencies.sort()
print(json.dumps(dict(scenario='roundtrip',mode=mode,manage_nft=manage,successful=20000,
    total_ns=elapsed,ns_per_success=elapsed/20000,p50_ns=latencies[10000],p99_ns=latencies[19800],
    daemon_delta={k:after[k]-before[k] for k in before})),flush=True)
PY
then
    cat "$work/daemon.log" >&2
    exit 1
fi
slow=$(nft list counter inet fixture slow | awk '/packets/{print $2}')
# At least 40000 packets crossed the router. A hit bypasses the forward hook.
if [ "$mode" = offload ]; then
    if [ "$slow" -le 0 ] || [ "$slow" -ge 40000 ]; then echo "unexpected slow-path count $slow" >&2; exit 1; fi
else
    [ "$slow" -ge 40000 ] || exit 1
fi
echo "20000 translated UDP round trips; $slow packets reached the forward hook"
