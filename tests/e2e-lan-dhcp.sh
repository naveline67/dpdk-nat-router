#!/bin/bash
# End-to-end test of the DHCP server of a LAN network, with real DHCP clients
# (busybox udhcpc), a real kernel network stack and no physical NIC.
#
#   nr-h1  eth0 --+
#   nr-h2  eth0 --+
#   nr-h3  eth0 --+-- br0 (nr-sw) -- nrtap-l <-- tap, port 0: 192.168.77.1 --> natrouter <-- tap, port 1 --> nr-w  198.51.100.1
#   nr-h4  eth0 --+
#
# The bridge is the switch of the LAN. h1 is a host that knows nothing and
# says its name; h2 is a host the configuration names (lan-dhcp-host); h3
# asks for a given address, with the broadcast flag and without a client
# identifier; h4 has an address it set itself, in the second part, where the
# range has two addresses and h4 sits on one of them. In the last part the
# LAN has a second network on VLAN 20 with a server of its own: h2 and h3 are
# on it (a VLAN interface on their eth0; the bridge passes tagged frames as
# they are), h1 stays on the untagged one. Behind the WAN gateway, 100.64.9.9
# tells every client the address it sees it coming from.
#
# Run as root:  sudo tests/e2e-lan-dhcp.sh [path/to/natrouter]
# or without root, in a user namespace:
#   unshare -Urnm bash -c 'mount -t tmpfs tmpfs /run && tests/e2e-lan-dhcp.sh'
set -u
export LC_ALL=C
BIN=${1:-$(dirname "$0")/../build/natrouter}
BUSYBOX=${BUSYBOX:-$(command -v busybox || echo /usr/lib/initcpio/busybox)}
TMP=$(mktemp -d)
CTL=$TMP/ctl
FAILS=0
ROUTER_PID=
PUB=198.51.100.2
HOSTS="h1 h2 h3 h4"

ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }
check() { local name=$1; shift; if "$@" >"$TMP/last.log" 2>&1; then ok "$name"; else fail "$name"; sed 's/^/        /' "$TMP/last.log" | tail -5; fi; }
is() {  # NAME GOT WANT
    if [ "$2" = "$3" ]; then ok "$1"; else fail "$1: got '$2', expected '$3'"; fi
}
# The router's log has (exactly COUNT times, when given) a line with TEXT.
said() {  # NAME TEXT [COUNT]
    local n
    n=$(grep -c -F -- "$2" "$TMP/router.log")
    if [ -n "${3:-}" ]; then
        if [ "$n" = "$3" ]; then ok "$1"; else fail "$1: '$2' is $n time(s) in the router's log, expected $3"; fi
    elif [ "$n" -ge 1 ]; then ok "$1"
    else fail "$1: '$2' is not in the router's log"; fi
}
ctl() { "$BIN" ctl -s "$CTL" "$@"; }

if [ ! -x "$BUSYBOX" ] || ! "$BUSYBOX" udhcpc --help 2>&1 | grep -q IFACE; then
    echo "this test needs busybox with udhcpc (BUSYBOX=path): not run"
    exit 1
fi

stop_router() {
    [ -n "$ROUTER_PID" ] && kill -INT "$ROUTER_PID" 2>/dev/null && wait "$ROUTER_PID" 2>/dev/null
    ROUTER_PID=
}
stop_client() {  # HOST
    [ -s "$TMP/$1.pid" ] && kill "$(cat "$TMP/$1.pid")" 2>/dev/null
    rm -f "$TMP/$1.pid"
}
cleanup() {
    stop_router
    for ns in nr-sw nr-w $(for h in $HOSTS; do echo nr-$h; done); do
        for p in $(ip netns pids $ns 2>/dev/null); do kill "$p" 2>/dev/null; done
        ip netns del $ns 2>/dev/null
    done
    rm -rf "$TMP"
}
trap cleanup EXIT

# What udhcpc runs at each event: it sets the host up as told and writes what it was told.
cat >"$TMP/udhcpc.sh" <<'SCRIPT'
#!/bin/sh
case "$1" in
deconfig)
    ip addr flush dev "$interface"
    ip link set "$interface" up
    ;;
bound|renew)
    ip addr replace "$ip/$mask" dev "$interface"
    [ -n "$router" ] && ip route replace default via "${router%% *}"
    ;;
esac
echo "$1 ip=$ip mask=$mask router=$router dns=$dns domain=$domain lease=$lease server=$serverid ntp=$ntpsrv" >>"$EVENTS"
SCRIPT
chmod +x "$TMP/udhcpc.sh"

# A DHCP client on a host, which stays (it renews by itself, and at USR1). Its events go to TMP/HOST.events.
# On eth0, or on the interface IFACE names.
dhcp_start() {  # HOST [udhcpc options]
    local h=$1; shift
    : >"$TMP/$h.events"
    ip netns exec nr-$h env EVENTS="$TMP/$h.events" "$BUSYBOX" udhcpc -i "${IFACE:-eth0}" -f -s "$TMP/udhcpc.sh" -p "$TMP/$h.pid" \
        -t 4 -T 1 -A 2 "$@" >"$TMP/$h.log" 2>&1 &
}
# Waits until the client of HOST has written its Nth event of that kind (N: 1 when not given).
wait_event() {  # HOST KIND [N]
    for _ in $(seq 100); do
        [ "$(grep -c "^$2 " "$TMP/$1.events")" -ge "${3:-1}" ] && return 0
        sleep 0.1
    done
    return 1
}
# A field of the last event of that kind: field h1 bound ip
field() {  # HOST KIND NAME
    grep "^$2 " "$TMP/$1.events" | tail -1 | tr ' ' '\n' | sed -n "s/^$3=//p"
}
# All of what the last event of that kind said after "KIND ip=ADDR ".
told() { grep "^$2 " "$TMP/$1.events" | tail -1 | cut -d' ' -f3-; }
in_range() {  # ADDR FIRST LAST [PREFIX]: an address PREFIX.N (192.168.77.N when not given) with FIRST <= N <= LAST
    local n=${1##*.}
    [ "${1%.*}" = "${4:-192.168.77}" ] && [ "$n" -ge "$2" ] && [ "$n" -le "$3" ]
}
# The public address the Internet sees a host with: "none" without an answer.
seen() {  # HOST
    ip netns exec nr-$1 python3 -c "
import socket
s = socket.socket(); s.settimeout(3)
try:
    s.connect(('100.64.9.9', 8080)); print(s.makefile().readline().strip())
except OSError: print('none')"
}
counter() {  # NAME, from the last statistics
    kill -USR1 "$ROUTER_PID"; sleep 0.4
    grep -o " $1 [0-9]*" "$TMP/router.log" | tail -1 | awk '{print $2}'
}

conf() {  # the lan-dhcp lines in "$@"
    cat >"$TMP/router.conf" <<CONF
eal --no-huge -m 1024 --no-pci --in-memory --no-telemetry -l 0-5 --log-level 5
eal --vdev net_tap0,iface=nrtap-l --vdev net_tap1,iface=nrtap-w

lan-ip 192.168.77.1/24
wan-ip 198.51.100.2/24
wan-gw 198.51.100.1
control-socket $CTL
stats-interval 0
CONF
    for line in "$@"; do echo "$line" >>"$TMP/router.conf"; done
}
start_router() {
    "$BIN" -- --config "$TMP/router.conf" >"$TMP/router.log" 2>&1 &
    ROUTER_PID=$!
    # The kernel ends of the TAP devices may only be moved once the router
    # has set up all its ports: it says so with its first line.
    for _ in $(seq 150); do
        grep -q '^dpdk-nat-router: ' "$TMP/router.log" && break
        kill -0 "$ROUTER_PID" 2>/dev/null || break
        sleep 0.1
    done
    if ! grep -q '^dpdk-nat-router: ' "$TMP/router.log" || ! kill -0 "$ROUTER_PID" 2>/dev/null; then
        echo "the router did not start:"; sed 's/^/    /' "$TMP/router.log" | tail -20
        exit 1
    fi
    # Paused while its devices move, as in e2e-dualwan.sh.
    kill -STOP "$ROUTER_PID"
    for _ in $(seq 100); do grep -q '^State:.*stopped' /proc/"$ROUTER_PID"/status && break; sleep 0.01; done
    ip link set nrtap-l netns nr-sw
    ip link set nrtap-w netns nr-w
    kill -CONT "$ROUTER_PID"
    ip -n nr-sw link set nrtap-l address 02:00:00:77:00:a0
    ip -n nr-sw link set nrtap-l master br0
    ip -n nr-sw link set nrtap-l up
    ip -n nr-w link set nrtap-w address 02:00:00:51:00:01
    ip -n nr-w link set nrtap-w up
    ip -n nr-w addr add 198.51.100.1/24 dev nrtap-w
    for _ in $(seq 50); do ip netns exec nr-w ping -c 1 -W 1 $PUB >/dev/null 2>&1 && break; sleep 0.1; done
}

for ns in nr-sw nr-w; do ip netns del $ns 2>/dev/null; ip netns add $ns; ip -n $ns link set lo up; done
ip -n nr-sw link add br0 type bridge stp_state 0 forward_delay 0
ip -n nr-sw link set br0 up
n=0
for h in $HOSTS; do
    n=$((n + 1))
    ip netns del nr-$h 2>/dev/null; ip netns add nr-$h; ip -n nr-$h link set lo up
    ip link add $h netns nr-sw type veth peer name eth0 netns nr-$h
    ip -n nr-sw link set $h master br0
    ip -n nr-sw link set $h up
    ip -n nr-$h link set eth0 address 02:00:00:77:00:$n$n
    ip -n nr-$h link set eth0 up
done
ip -n nr-w addr add 100.64.9.9/32 dev lo
ip netns exec nr-w python3 -c "
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', 8080)); s.listen(128)
while True:
    c, peer = s.accept()
    try: c.sendall((peer[0] + '\n').encode())
    except OSError: pass
    c.close()" &

echo "== the hosts of the LAN get their addresses from the router =="
conf "lan-dhcp lan range=192.168.77.100-192.168.77.120 lease=10m dns=100.64.9.9,100.64.9.10 domain=home.example" \
     "lan-dhcp lan opt=42=ip:192.168.77.1" \
     "lan-dhcp-host 02:00:00:77:00:22 192.168.77.5 printer" \
     "lan-dhcp-leases $TMP/leases"
start_router
said "the server is announced at start" "DHCP server on LAN network lan: addresses 192.168.77.100 to 192.168.77.120, lease 600 s"
said "and the file of its leases" "DHCP server: leases kept in $TMP/leases: none yet"

dhcp_start h1 -x hostname:laptop
check "a host that asks gets an address" wait_event h1 bound
IP1=$(field h1 bound ip)
check "from the range ($IP1)" in_range "$IP1" 100 120
is "with the subnet, the gateway, the DNS servers, the domain, the lease and what opt= adds" "$(told h1 bound)" \
   "mask=24 router=192.168.77.1 dns=100.64.9.9 100.64.9.10 domain=home.example lease=600 server=192.168.77.1 ntp=192.168.77.1"
check "it reaches the router"                    ip netns exec nr-h1 ping -c 2 -W 2 192.168.77.1
is "and the Internet, as the router's address"   "$(seen h1)" $PUB

dhcp_start h2
check "a host the configuration names gets an address" wait_event h2 bound
is "its own, outside the range" "$(field h2 bound ip)" 192.168.77.5

dhcp_start h3 -B -C -r 192.168.77.110
check "a host that names an address, wants answers sent to everyone and gives no identifier" wait_event h3 bound
is "gets the address it named" "$(field h3 bound ip)" 192.168.77.110
is "h3 reaches the Internet too" "$(seen h3)" $PUB

said "the router says who got what" "DHCP server, lan: $IP1 to 02:00:00:77:00:11 (laptop), lease 600 s" 1
said "and the reserved host by its name of the configuration" "DHCP server, lan: 192.168.77.5 to 02:00:00:77:00:22 (printer), lease 600 s" 1
sleep 2.3   # the main lcore gets the leases a second or two after they change
LIST=$(ctl leases)
is "ctl leases lists the three" "$(echo "$LIST" | grep -c ' s left')" 3
is "h1 by its name" "$(echo "$LIST" | grep -c "^lan  $IP1  02:00:00:77:00:11  laptop  [0-9]* s left\$")" 1
is "the reserved host marked as such" "$(echo "$LIST" | grep -c "^lan  192.168.77.5  02:00:00:77:00:22  printer  [0-9]* s left  (lan-dhcp-host)\$")" 1
# The control socket is updated each second. Disk writes can be ten seconds apart.
for _ in $(seq 120); do
    [ "$(grep -c '^host lan address ' "$TMP/leases")" = 3 ] && break
    sleep 0.1
done
is "the leases are in the file" "$(grep -c '^host lan address ' "$TMP/leases")" 3
is "h1's with its name" "$(grep -c "^host lan address $IP1 mac 02:00:00:77:00:11 id 0102000077001[1] until [0-9]* name laptop\$" "$TMP/leases")" 1

# The control socket should reflect the release before the next disk write.
saved=$(stat -c %y "$TMP/leases")
is "lease file is private" "$(stat -c %a "$TMP/leases")" 600

# A renewal: the client asks the router itself, from its address.
kill -USR1 "$(cat "$TMP/h1.pid")"
check "a renewal is answered" wait_event h1 renew
is "with the same address" "$(field h1 renew ip)" "$IP1"
said "and is no news" "DHCP server, lan: $IP1 to" 1

# Given back, then asked for again.
kill -USR2 "$(cat "$TMP/h1.pid")"
for _ in $(seq 30); do grep -q "gives $IP1 back" "$TMP/router.log" && break; sleep 0.1; done
said "a host gives its address back" "DHCP server, lan: 02:00:00:77:00:11 gives $IP1 back" 1
sleep 2.3
is "renewal and release are batched" "$(stat -c %y "$TMP/leases")" "$saved"
is "ctl leases shows the lease as run out" "$(ctl leases | grep -c "^lan  $IP1  .* ran out [0-9]* s ago\$")" 1
kill -USR1 "$(cat "$TMP/h1.pid")"
check "it asks again" wait_event h1 bound 2
is "and gets the address it had" "$(field h1 bound ip)" "$IP1"

is "no request was dropped" "$(counter dhcpd_drop)" 0
is "nobody was refused" "$(grep -o 'refusals [0-9]*' "$TMP/router.log" | tail -1)" "refusals 0"

echo "== the router starts again: the leases of the last run =="
stop_router
is "the file has the three leases at stop" "$(grep -c '^host lan address ' "$TMP/leases")" 3
stop_client h3
ip -n nr-h3 addr flush dev eth0
start_router
said "the leases are read at start" "DHCP server: leases kept in $TMP/leases: 3 of the last run"
is "ctl leases has them before anyone asked" "$(ctl leases | grep -c ' s left')" 3
kill -USR1 "$(cat "$TMP/h1.pid")"
check "a host that still runs renews with the new router" wait_event h1 renew 2
is "and keeps its address" "$(field h1 renew ip)" "$IP1"
dhcp_start h3 -C
check "a host that starts again asks from the start" wait_event h3 bound
is "and gets the address of the last run, which it does not name this time" "$(field h3 bound ip)" 192.168.77.110
is "h1 still reaches the Internet" "$(seen h1)" $PUB
is "nobody was refused by the new router" "$(counter dhcpd_drop) $(grep -o 'refusals [0-9]*' "$TMP/router.log" | tail -1)" "0 refusals 0"
is "rss_mismatch" "$(counter rss_mismatch)" 0
stop_router
echo "-- router statistics --"; grep 'dhcp server:' "$TMP/router.log" | tail -1

echo "== an address someone uses without a lease, and a range that is full =="
# Two addresses to give, and h4 sits on one of them. Whichever of the two the
# server thinks of first for h1, it must give h1 the other one, and h3 none.
for h in h1 h2 h3; do stop_client $h; ip -n nr-$h addr flush dev eth0; done
ip -n nr-h4 addr add 192.168.77.100/24 dev eth0
conf "lan-dhcp lan range=192.168.77.100-192.168.77.101 dns=100.64.9.9"
start_router
said "leases not kept is said at start" "DHCP server: its leases are not kept from one run to the next"
dhcp_start h1
check "h1 gets an address" wait_event h1 bound
is "the one nobody uses" "$(field h1 bound ip)" 192.168.77.101
dhcp_start h3 -n
for _ in $(seq 80); do grep -q '^leasefail ' "$TMP/h3.events" && break; sleep 0.1; done
is "h3 gets none" "$(grep -c '^bound ' "$TMP/h3.events") $(grep -c '^leasefail ' "$TMP/h3.events" | sed 's/^[1-9][0-9]*$/some/')" "0 some"
said "the router says whose the address is" "DHCP server, lan: 192.168.77.100 is used by 02:00:00:77:00:44, which has no lease for it: not given for 600 s" 1
said "and that it has none left" "DHCP server, lan: no address left to give to 02:00:00:77:00:33" 1
is "one conflict counted" "$(grep -o 'conflicts [0-9]*' <<<"$(counter dhcpd_full >/dev/null; grep 'dhcp server:' "$TMP/router.log" | tail -1)")" "conflicts 1"
check "h4 was left alone: it still answers" ip netns exec nr-h1 ping -c 1 -W 2 192.168.77.100
is "rss_mismatch" "$(counter rss_mismatch)" 0
stop_router

echo "== a second LAN network on VLAN 20, with a server of its own =="
for h in $HOSTS; do stop_client $h; ip -n nr-$h addr flush dev eth0; done
for h in h2 h3; do
    ip -n nr-$h link add link eth0 name eth0.20 type vlan id 20
    ip -n nr-$h link set eth0.20 up
done
conf "lan-net 20:3=192.168.20.1/24 name=iot" \
     "lan-dhcp lan range=192.168.77.100-192.168.77.120 dns=100.64.9.9" \
     "lan-dhcp iot lease=5m dns=100.64.9.10 domain=iot.example" \
     "lan-dhcp-host 02:00:00:77:00:22 192.168.20.7 camera" \
     "lan-dhcp-leases $TMP/leases-vlan"
start_router
said "the server of the untagged network is announced" "DHCP server on LAN network lan: addresses 192.168.77.100 to 192.168.77.120"
said "and the one of the VLAN" "DHCP server on LAN network iot: addresses 192.168.20.128 to 192.168.20.254, lease 300 s"
dhcp_start h1
IFACE=eth0.20 dhcp_start h2
IFACE=eth0.20 dhcp_start h3 -x hostname:sensor
check "a host on the untagged network gets an address" wait_event h1 bound
check "of that network ($(field h1 bound ip))" in_range "$(field h1 bound ip)" 100 120
is "and its gateway" "$(field h1 bound router)" 192.168.77.1
check "a host on the VLAN gets an address" wait_event h3 bound
IP3=$(field h3 bound ip)
check "of the VLAN's network ($IP3)" in_range "$IP3" 128 254 192.168.20
is "with what that network's server says" "$(told h3 bound)" \
   "mask=24 router=192.168.20.1 dns=100.64.9.10 domain=iot.example lease=300 server=192.168.20.1 ntp="
check "the host the configuration names on the VLAN gets an address" wait_event h2 bound
is "its own" "$(field h2 bound ip)" 192.168.20.7
check "a host of the VLAN reaches the router's address there" ip netns exec nr-h3 ping -c 2 -W 2 192.168.20.1
is "and the Internet, as the router's address"   "$(seen h3)" $PUB
is "so does the host of the untagged network"    "$(seen h1)" $PUB
kill -USR1 "$(cat "$TMP/h3.pid")"
check "a renewal on the VLAN is answered" wait_event h3 renew
is "with the same address" "$(field h3 renew ip)" "$IP3"
sleep 2.3
LIST=$(ctl leases)
is "ctl leases: one lease on lan" "$(echo "$LIST" | grep -c '^lan  192\.168\.77\.[0-9]*  02:00:00:77:00:11  ')" 1
is "two on iot, by its name" "$(echo "$LIST" | grep -c '^iot  192\.168\.20\.')" 2
is "the reserved one among them" "$(echo "$LIST" | grep -c '^iot  192\.168\.20\.7  02:00:00:77:00:22  camera  [0-9]* s left  (lan-dhcp-host)$')" 1
is "h3 by the name it gave" "$(echo "$LIST" | grep -c "^iot  $IP3  02:00:00:77:00:33  sensor  ")" 1
stop_router
is "the file has the leases of both networks" "$(grep -c '^host lan address ' "$TMP/leases-vlan") $(grep -c '^host iot address ' "$TMP/leases-vlan")" "1 2"
start_router
said "a router that starts again reads them" "DHCP server: leases kept in $TMP/leases-vlan: 3 of the last run"
kill -USR1 "$(cat "$TMP/h3.pid")"
check "the host of the VLAN renews with it" wait_event h3 renew 2
is "and keeps its address" "$(field h3 renew ip)" "$IP3"
check "add a reservation on iot" ctl reservation add 02:00:00:77:00:88 192.168.20.8 radio
is "new reservation listed" "$(ctl reservation list | grep -c '192.168.20.8 radio')" 1
if ctl reservation del 192.168.20.7 >/dev/null 2>&1; then fail "active reservation removed"; else ok "active reservation protected"; fi
check "revoke the camera lease" ctl lease revoke 192.168.20.7
is "revocation visible immediately" "$(ctl leases | grep -c '^iot  ')" 1
check "delete the camera reservation" ctl reservation del 192.168.20.7
check "delete the radio reservation" ctl reservation del 192.168.20.8
is "nothing dropped, nobody refused" "$(counter dhcpd_drop) $(grep -o 'refusals [0-9]*' "$TMP/router.log" | tail -1)" "0 refusals 0"
is "rss_mismatch" "$(counter rss_mismatch)" 0
stop_router
echo "-- router statistics --"; grep 'dhcp server:' "$TMP/router.log" | tail -1

echo
[ "$FAILS" -eq 0 ] && echo "all LAN DHCP end-to-end checks passed" || echo "$FAILS LAN DHCP end-to-end check(s) failed"
exit "$FAILS"
