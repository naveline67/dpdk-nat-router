#!/bin/bash
# End-to-end test of one LAN subnet on two ports, with a real kernel network
# stack and no physical NIC.
#
#                         +-- nrtap-a <-- tap, port 0: 192.168.77.1 --+
#   nr-lan  br0 (bridge) -+                                           natrouter <-- tap, port 1 --> nr-w  gateway 198.51.100.1
#           192.168.77.10 +-- nrtap-b <-- tap, port 2: 192.168.77.2 --+
#
# The bridge stands for the switch both LAN ports are plugged into, and the
# namespace that holds it is the LAN host: it has two gateways. Behind the
# WAN gateway there is "the Internet": 100.64.9.9, 100.64.9.10 and all of
# 100.64.10.0/24, with a service on port 8080 that tells every client the
# address it sees it coming from and then echoes what the client sends, and
# one on port 8081 that sends as many bytes as the client asks for.
#
# What is measured is which port the router answers by: the bytes each of the
# two TAP devices receives from it.
#
# Run as root:  sudo tests/e2e-twin-lan.sh [path/to/natrouter]
# or without root, in a user namespace:
#   unshare -Urnm bash -c 'mount -t tmpfs tmpfs /run && tests/e2e-twin-lan.sh'
set -u
export LC_ALL=C
BIN=${1:-$(dirname "$0")/../build/natrouter}
TMP=$(mktemp -d)
FAILS=0
ROUTER_PID=
PUB=198.51.100.2

ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }
check() { local name=$1; shift; if "$@" >"$TMP/last.log" 2>&1; then ok "$name"; else fail "$name"; sed 's/^/        /' "$TMP/last.log" | tail -5; fi; }
is() {  # NAME GOT WANT
    if [ "$2" = "$3" ]; then ok "$1"; else fail "$1: got '$2', expected '$3'"; fi
}

stop_router() {
    [ -n "$ROUTER_PID" ] && kill -INT "$ROUTER_PID" 2>/dev/null && wait "$ROUTER_PID" 2>/dev/null
    ROUTER_PID=
}
cleanup() {
    stop_router
    for ns in nr-lan nr-w; do
        for p in $(ip netns pids $ns 2>/dev/null); do kill "$p" 2>/dev/null; done
        ip netns del $ns 2>/dev/null
    done
    rm -rf "$TMP"
}
trap cleanup EXIT

# The Internet: see the top of this file.
internet() {
    ip netns exec nr-w python3 -c "
import socket, threading
def listen(port, serve):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', port)); s.listen(128)
    def loop():
        while True:
            c, peer = s.accept()
            threading.Thread(target=serve, args=(c, peer), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
def echo(c, peer):
    try:
        c.sendall((peer[0] + '\n').encode())
        while True:
            d = c.recv(65536)
            if not d: break
            c.sendall(d)
    except OSError: pass
    c.close()
def bulk(c, peer):
    try:
        n = int(c.makefile().readline())
        c.sendall(b'x' * n)
    except (OSError, ValueError): pass
    c.close()
listen(8080, echo); listen(8081, bulk)
threading.Event().wait()" &
}
# The public address the Internet sees the LAN host with when it talks to DEST: "none" without an answer.
seen() {  # DEST
    ip netns exec nr-lan python3 -c "
import socket
s = socket.socket(); s.settimeout(3)
try:
    s.connect(('$1', 8080)); print(s.makefile().readline().strip())
except OSError: print('none')"
}
# Downloads BYTES from each of the destinations, one connection each: prints how many came in all.
fetch() {  # BYTES DEST...
    local n=$1; shift
    ip netns exec nr-lan python3 -c "
import socket, sys
got = 0
for dest in sys.argv[1:]:
    try:
        s = socket.socket(); s.settimeout(5); s.connect((dest, 8081)); s.sendall(b'$n\n')
        while True:
            d = s.recv(65536)
            if not d: break
            got += len(d)
        s.close()
    except OSError: pass
print(got)" "$@"
}
# A connection that stays open: writes the public address it has to FILE,
# waits for FILE.go to exist, then sends 400000 bytes and writes "again"
# when all of them came back, "broken" when not.
long_lived() {  # DEST FILE
    ip netns exec nr-lan python3 -c "
import os, socket, time
s = socket.socket(); s.settimeout(5)
out = open('$2', 'w')
try:
    s.connect(('$1', 8080)); f = s.makefile('rb')
    print(f.readline().strip().decode(), file=out, flush=True)
    while not os.path.exists('$2.go'): time.sleep(0.1)
    back = 0
    for _ in range(40):
        s.sendall(b'y' * 10000)
        while back < 10000 * (_ + 1):
            d = f.read1(65536)
            if not d: raise OSError
            back += len(d)
    print('again', file=out, flush=True)
except OSError: print('broken', file=out, flush=True)" &
}
# Bytes the TAP device of a LAN port has received from the router so far.
from_router() {  # DEVICE
    ip -n nr-lan -s -j link show dev "$1" | python3 -c "import json, sys; print(json.load(sys.stdin)[0]['stats64']['rx']['bytes'])"
}
# Runs a command and says how many bytes the router sent by each LAN port meanwhile: A= and B= are set.
A=0; B=0; OUT=
by_port() {
    local a0 b0
    a0=$(from_router nrtap-a); b0=$(from_router nrtap-b)
    OUT=$("$@")
    A=$(($(from_router nrtap-a) - a0)); B=$(($(from_router nrtap-b) - b0))
}
counter() {  # NAME, from the last statistics
    kill -USR1 "$ROUTER_PID"; sleep 0.4
    grep -o " $1 [0-9]*" "$TMP/router.log" | tail -1 | awk '{print $2}'
}

cat >"$TMP/router.conf" <<'CONF'
eal --no-huge -m 1024 --no-pci --in-memory --no-telemetry -l 0-5 --log-level 5
eal --vdev net_tap0,iface=nrtap-a --vdev net_tap1,iface=nrtap-w --vdev net_tap2,iface=nrtap-b

lan-ip 192.168.77.1/24
lan-net untagged=192.168.77.2/24 port=2     # the same subnet on a second port: a second gateway for its hosts
wan-ip 198.51.100.2/24
wan-gw 198.51.100.1
forward tcp:8022:192.168.77.10:2222
stats-interval 0
CONF
start_router() {  # extra application arguments in "$@"
    "$BIN" -- --config "$TMP/router.conf" "$@" >"$TMP/router.log" 2>&1 &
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
    ip link set nrtap-a netns nr-lan
    ip link set nrtap-b netns nr-lan
    ip link set nrtap-w netns nr-w
    kill -CONT "$ROUTER_PID"
    # The switch: a bridge with the two LAN ports of the router on it. The
    # kernel ends of the TAP devices get addresses of their own, so that the
    # router's are learnt behind them like those of any station.
    ip -n nr-lan link add br0 type bridge stp_state 0 forward_delay 0
    ip -n nr-lan link set br0 address 02:00:00:77:00:10
    ip -n nr-lan link set nrtap-a address 02:00:00:77:00:a0
    ip -n nr-lan link set nrtap-b address 02:00:00:77:00:b0
    ip -n nr-lan link set nrtap-a master br0
    ip -n nr-lan link set nrtap-b master br0
    ip -n nr-lan link set nrtap-a up
    ip -n nr-lan link set nrtap-b up
    ip -n nr-lan link set br0 up
    ip -n nr-lan addr add 192.168.77.10/24 dev br0
    # The host's two gateways: everything by the first, 100.64.9.10 by the
    # second, and 100.64.10.0/24 shared between the two.
    ip -n nr-lan route add default via 192.168.77.1
    ip -n nr-lan route add 100.64.9.10/32 via 192.168.77.2
    ip -n nr-lan route add 100.64.10.0/24 nexthop via 192.168.77.1 nexthop via 192.168.77.2
    ip -n nr-w link set nrtap-w address 02:00:00:51:00:01
    ip -n nr-w link set nrtap-w up
    ip -n nr-w addr add 198.51.100.1/24 dev nrtap-w
    for _ in $(seq 50); do ip netns exec nr-lan ping -c 1 -W 1 192.168.77.1 >/dev/null 2>&1 && break; sleep 0.1; done
}

for ns in nr-lan nr-w; do ip netns del $ns 2>/dev/null; ip netns add $ns; ip -n $ns link set lo up; done
ip -n nr-w addr add 100.64.9.9/32 dev lo
ip -n nr-w addr add 100.64.9.10/32 dev lo
ip -n nr-w route add local 100.64.10.0/24 dev lo
internet

echo "== one LAN subnet on two ports: two gateways for its hosts =="
start_router
if grep -q "the subnet of lan, on another port" "$TMP/router.log"; then ok "the second port of the subnet is announced at start"
else fail "the second port of the subnet is announced at start"; fi
check "ping the router's first address"   ip netns exec nr-lan ping -c 2 -W 2 192.168.77.1
check "ping the router's second address"  ip netns exec nr-lan ping -c 2 -W 2 192.168.77.2
MAC1=$(ip -n nr-lan neigh show 192.168.77.1 | awk '{print $5}')
MAC2=$(ip -n nr-lan neigh show 192.168.77.2 | awk '{print $5}')
if [ -n "$MAC1" ] && [ -n "$MAC2" ] && [ "$MAC1" != "$MAC2" ]; then ok "each address answers with the MAC address of its port ($MAC1, $MAC2)"
else fail "each address answers with the MAC address of its port: got '$MAC1' and '$MAC2'"; fi
is "through the first gateway, the public address"   "$(seen 100.64.9.9)" $PUB
is "through the second gateway, the same one"        "$(seen 100.64.9.10)" $PUB

# What goes out by a gateway comes back by the port of that gateway.
by_port fetch 2000000 100.64.9.9
is "a download through the first gateway arrives whole" "$OUT" 2000000
if [ "$A" -ge 2000000 ] && [ "$B" -lt 100000 ]; then ok "and comes back by the first port ($A bytes there, $B by the second)"
else fail "and comes back by the first port: $A bytes there, $B by the second"; fi
by_port fetch 2000000 100.64.9.10
is "a download through the second gateway arrives whole" "$OUT" 2000000
if [ "$B" -ge 2000000 ] && [ "$A" -lt 100000 ]; then ok "and comes back by the second port ($B bytes there, $A by the first)"
else fail "and comes back by the second port: $B bytes there, $A by the first"; fi

# A host that shares its connections between the two gateways: 60
# destinations, each by the gateway the kernel's hash of it chooses.
DESTS=$(for i in $(seq 1 60); do echo 100.64.10.$i; done)
# shellcheck disable=SC2086
by_port fetch 100000 $DESTS
is "60 downloads shared between the two gateways all arrive whole" "$OUT" 6000000
if [ "$A" -ge 1000000 ] && [ "$B" -ge 1000000 ] && [ $((A + B)) -ge 6000000 ]; then ok "and both ports carry their answers ($A and $B bytes)"
else fail "and both ports carry their answers: $A and $B bytes"; fi

# A connection whose host changes gateways while it is open: the answers follow.
long_lived 100.64.9.9 "$TMP/moved"
for _ in $(seq 50); do [ -s "$TMP/moved" ] && break; sleep 0.1; done
ip -n nr-lan route add 100.64.9.9/32 via 192.168.77.2
moved() { touch "$TMP/moved.go"; for _ in $(seq 80); do [ "$(wc -l <"$TMP/moved")" -ge 2 ] && break; sleep 0.1; done; tr '\n' ' ' <"$TMP/moved"; }
by_port moved
is "a connection moved to the second gateway goes on" "$OUT" "$PUB again "
if [ "$B" -ge 400000 ] && [ "$A" -lt 100000 ]; then ok "and its answers now come by the second port ($B bytes there, $A by the first)"
else fail "and its answers now come by the second port: $B bytes there, $A by the first"; fi
ip -n nr-lan route del 100.64.9.9/32

# From outside, through the forward: the host is reached, whichever port, and its answers leave by the uplink.
ip netns exec nr-lan python3 -c "
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', 2222)); s.listen(8)
while True:
    c, _ = s.accept(); c.sendall(b'the host\n'); c.close()" &
sleep 0.3
is "a forward reaches the host from outside" "$(ip netns exec nr-w python3 -c "
import socket
s = socket.socket(); s.settimeout(3)
try:
    s.connect(('$PUB', 8022)); print(s.makefile().readline().strip())
except OSError: print('none')")" "the host"

is "rss_mismatch" "$(counter rss_mismatch)" 0
is "nothing taken for a spoof" "$(counter spoof)" 0
stop_router
echo "-- router statistics --"; grep -A9 '^workers rx' "$TMP/router.log" | tail -10

echo
[ "$FAILS" -eq 0 ] && echo "all twin-LAN end-to-end checks passed" || echo "$FAILS twin-LAN end-to-end check(s) failed"
exit "$FAILS"
