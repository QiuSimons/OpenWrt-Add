#!/bin/sh
set -eu
jumbo=data_plane::game_gc_tests::long_ipv6_extension_offsets
checksum=data_plane::game_gc_tests::udp_socket_checksum_roundtrip
if [ "${1:-}" != --isolated ]; then
    [ "$#" -eq 1 ] || { echo "usage: $0 TEST_BINARY" >&2; exit 2; }
    binary=$(realpath -- "$1")
    sh "$(dirname "$0")/check-ignored.sh" "$binary" "$jumbo" "$checksum"
    exec unshare -nm --propagation private sh "$0" --isolated "$binary"
fi
shift
binary=$1
mount -t sysfs sysfs /sys
ip link set lo up
ip link add fc-tx type veth peer name fc-rx
ip link set fc-tx mtu 9000 up
ip link set fc-rx mtu 9000 up
ip addr add 10.0.0.2/32 dev fc-tx
ip addr add 198.51.100.7/32 dev fc-rx
ip addr add 203.0.113.1/32 dev fc-tx
ip -6 addr add fd00:1::2/128 dev fc-tx nodad
ip -6 addr add 2001:db8:2::7/128 dev fc-rx nodad
ip -6 addr add 2001:db8::100/128 dev fc-tx nodad
# Force local destinations across the veth pair before local delivery.
ip rule del pref 0
ip rule add pref 100 lookup local
ip -6 rule del pref 0
ip -6 rule add pref 100 lookup local
for dst in 198.51.100.7 203.0.113.1; do
    dev=fc-tx; [ "$dst" != 203.0.113.1 ] || dev=fc-rx
    ip rule add pref 50 iif lo to "$dst" lookup 100
    ip route add table 100 "$dst/32" dev "$dev"
done
for dst in 2001:db8:2::7 2001:db8::100; do
    dev=fc-tx; [ "$dst" != 2001:db8::100 ] || dev=fc-rx
    ip -6 rule add pref 50 iif lo to "$dst" lookup 100
    ip -6 route add table 100 "$dst/128" dev "$dev"
done
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.fc-tx.rp_filter=0 net.ipv4.conf.fc-rx.rp_filter=0
FLOWCONE_TEST_JUMBO_TX=fc-tx FLOWCONE_TEST_JUMBO_RX=fc-rx "$binary" "$jumbo" --exact --ignored --nocapture
python3 - <<'PY'
import json,subprocess
mac=lambda d:json.loads(subprocess.check_output(['ip','-j','link','show',d]))[0]['address']
for dev,peer,ips in [('fc-tx','fc-rx',['198.51.100.7','2001:db8:2::7']),('fc-rx','fc-tx',['203.0.113.1','2001:db8::100'])]:
 for ip in ips:subprocess.run(['ip','neigh','replace',ip,'lladdr',mac(peer),'nud','permanent','dev',dev],check=True)
PY
sysctl -qw net.ipv4.conf.all.accept_local=1 net.ipv4.conf.fc-tx.accept_local=1 net.ipv4.conf.fc-rx.accept_local=1
FLOWCONE_TEST_CSUM_TX=fc-tx FLOWCONE_TEST_CSUM_RX=fc-rx "$binary" "$checksum" --exact --ignored --nocapture
