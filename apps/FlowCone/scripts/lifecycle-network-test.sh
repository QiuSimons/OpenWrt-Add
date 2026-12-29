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
    unshare -n sh -c 'ip link set lo up && touch "$1" && exec sleep 600' sh "$work/$side" &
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
"$binary" -i wan --manage-nft "$manage" --max-port 32000 --interval 1 --timeout 120 --verbose >"$work/daemon.log" 2>&1 &
daemon_pid=$!
nsenter -t "$wan_pid" -n python3 -u - "$work/listening" <<'PY' &
import pathlib, socket, sys, select, time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('198.51.100.2',41234))
pathlib.Path(sys.argv[1]).touch(); pending=[]
while True:
    readable,_,_=select.select([s],[],[],.05)
    if readable:
        data,peer=s.recvfrom(65535)
        if peer[0]!='198.51.100.1': continue # ignore pre-readiness traffic
        if data==b'delay': pending.append((time.monotonic()+135,peer))
        else: s.sendto(data,peer)
    now=time.monotonic()
    for deadline,peer in pending[:]:
        if now>=deadline:
            s.sendto(b'expired-probe',peer); pending.remove((deadline,peer))
PY
echo_pid=$!
until [ -f "$work/listening" ]; do kill -0 "$echo_pid"; sleep 0.05; done
if ! nsenter -t "$lan_pid" -n python3 - "$daemon_pid" "$$" "$work/daemon.log" <<'PY'
import socket,time,sys,os,json,subprocess,signal
pid,router,log=sys.argv[1:]
def stats():
    f=open('/proc/'+pid+'/stat').read().split()
    st=dict(x.split(':',1) for x in open('/proc/'+pid+'/status') if ':' in x)
    return [int(f[13])+int(f[14]),int(st['voluntary_ctxt_switches']),int(st['nonvoluntary_ctxt_switches'])]
def emit(event,**kw): print(json.dumps(dict(event=event,**kw)),flush=True)
def ip(*args): subprocess.run(['nsenter','-t',router,'-n','ip',*args],check=True)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('10.20.0.2',31000)); s.connect(('198.51.100.2',41234)); s.settimeout(.2)
def ready():
    for _ in range(100):
        s.send(b'ready')
        try:
            if s.recv(2048)==b'ready': return
        except TimeoutError: pass
    raise AssertionError('NAT did not recover')
ready(); before=stats(); start=time.monotonic(); count=0
while time.monotonic()-start<float(os.getenv("FLOWCONE_RENEW_SECONDS","130")):
    data=count.to_bytes(8,'big'); s.send(data); assert s.recv(2048)==data; count+=1
    time.sleep(.01)
emit('long-renewal',seconds=time.monotonic()-start,successful=count,daemon_delta=[a-b for a,b in zip(stats(),before)])
ip('addr','del','198.51.100.1/24','dev','wan'); time.sleep(2)
ip('addr','add','198.51.100.1/24','dev','wan'); ready(); emit('address-recovery',ok=True)
for _ in range(50): os.kill(int(pid),signal.SIGHUP)
ready(); emit('sighup-burst',ok=True)
s.send(b'delay'); s.settimeout(140)
try:
    payload=s.recv(2048)
    raise AssertionError(('expired mapping accepted delayed inbound',payload))
except TimeoutError: pass
assert 'swept' in open(log).read(), 'daemon never reported actual expiry collection'
emit('real-expiry',seconds=140,unsolicited_inbound_dropped=True)
before=stats(); time.sleep(15); emit('empty-idle',seconds=15,daemon_delta=[a-b for a,b in zip(stats(),before)])
s.settimeout(.2); ready(); emit('post-expiry-new-mapping',ok=True)

PY
then
    cat "$work/daemon.log" >&2
    exit 1
fi
echo "lifecycle validation passed"
