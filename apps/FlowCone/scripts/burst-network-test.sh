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
    if [ "${FLOWCONE_TEST_JUMBO:-0}" = 1 ]; then ip link set "$side" mtu 9000; nsenter -t "$pid" -n ip link set peer mtu 9000; fi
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
"$binary" -i wan --manage-nft "$manage" --max-port 32000 >"$work/daemon.log" 2>&1 &
daemon_pid=$!
nsenter -t "$wan_pid" -n python3 -u - "$work/listening" <<'PY' &
import pathlib, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,int(__import__('os').getenv('FLOWCONE_TEST_RCVBUF','212992')))
s.bind(('198.51.100.2', 41234))
pathlib.Path(sys.argv[1]).touch()
while True:
    data, peer = s.recvfrom(65535)
    if peer[0] == '198.51.100.1':
        s.sendto(data, peer)
PY
echo_pid=$!
until [ -f "$work/listening" ]; do kill -0 "$echo_pid"; sleep 0.05; done
if ! nsenter -t "$lan_pid" -n python3 - "$daemon_pid" "$mode" "$manage" <<'PY'
import socket, time, sys, os, json, concurrent.futures
pid, mode, manage = sys.argv[1:]
def stats():
    fields = open('/proc/'+pid+'/stat').read().split()
    status = dict(line.split(':',1) for line in open('/proc/'+pid+'/status') if ':' in line)
    return dict(cpu=(int(fields[13])+int(fields[14]))/os.sysconf('SC_CLK_TCK'),
                voluntary=int(status['voluntary_ctxt_switches']),
                involuntary=int(status['nonvoluntary_ctxt_switches']))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('10.20.0.2',31000)); s.connect(('198.51.100.2',41234)); s.settimeout(.3)
for attempt in range(50):
    s.send(b'ready')
    try:
        if s.recv(2048) == b'ready': break
    except TimeoutError: pass
else: raise SystemExit('no translated UDP reply')
before=stats(); start=time.monotonic(); time.sleep(12); elapsed=time.monotonic()-start; after=stats()
print(json.dumps(dict(scenario='idle-with-mapping',mode=mode,manage_nft=manage,seconds=elapsed,
                     delta={k:after[k]-before[k] for k in before})),flush=True)
for size in map(int,os.getenv("FLOWCONE_TEST_SIZES","64,512,1400,4000").split(",")):
    for workers in [1,8]:
        def worker(index):
            sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,int(os.getenv('FLOWCONE_TEST_RCVBUF','212992')))
            sock.bind(('10.20.0.2',30000+index)); sock.connect(('198.51.100.2',41234)); sock.settimeout(.2)
            success=0; sent=0
            for batch in range(int(os.getenv("FLOWCONE_TEST_BATCHES","32"))):
                expected=set()
                for j in range(32):
                    seq=batch*32+j; payload=seq.to_bytes(4,'big')+bytes(size-4)
                    sock.send(payload); expected.add(seq); sent+=1
                deadline=time.monotonic()+.25
                while expected and time.monotonic()<deadline:
                    try:
                        data=sock.recv(65535); seq=int.from_bytes(data[:4],'big')
                        assert len(data)==size and data[4:]==bytes(size-4)
                        if seq in expected: expected.remove(seq); success+=1
                    except TimeoutError: break
            sock.close(); return sent,success
        before=stats(); start=time.monotonic_ns()
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            results=list(pool.map(worker,range(workers)))
        elapsed=time.monotonic_ns()-start; after=stats()
        sent=sum(x[0] for x in results); successful=sum(x[1] for x in results)
        assert successful>0
        print(json.dumps(dict(scenario='burst',size=size,workers=workers,sent=sent,successful=successful,
            lost=sent-successful,total_ns=elapsed,ns_per_success=elapsed/successful,
            daemon_delta={k:after[k]-before[k] for k in before})),flush=True)

if os.getenv('FLOWCONE_TEST_RECOVERY')=='1':
    s.send(b'stable-flow-after-pressure'); assert s.recv(2048)==b'stable-flow-after-pressure'
    print(json.dumps(dict(scenario='stable-hit-during-fragment-pressure',ok=True)),flush=True)
    time.sleep(15)
    payload=b'recovered'+bytes(3991)
    s.send(payload); assert s.recv(65535)==payload
    print(json.dumps(dict(scenario='fragment-capacity-recovered',after_seconds=15,ok=True)),flush=True)
PY
then
    cat "$work/daemon.log" >&2
    exit 1
fi
echo "burst measurement completed"
