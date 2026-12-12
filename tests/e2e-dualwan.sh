#!/bin/bash
# End-to-end test of two uplinks and of networks on four ports, with real
# kernel network stacks and no physical NIC.
#
#   nr-lan   192.168.77.10, .11, .20-.39  <-- tap, port 0 -->            <-- tap, port 1 -->  nr-w1  gateway 198.51.100.1
#                                                              natrouter                             (uplink "fibre")
#   nr-lan2  192.168.78.10               <-- tap, port 3 -->            <-- tap, port 2 -->  nr-w2  gateway 203.0.113.1
#                                                                                                    (uplink "lte")
# Behind each gateway there is "the Internet": the address 100.64.9.9, which
# answers ping (the probe of both uplinks) and runs a TCP service on port
# 8080 that tells every client the address it sees it coming from, then
# echoes what the client sends. That address says which uplink a host used.
#
# Run as root:  sudo tests/e2e-dualwan.sh [path/to/natrouter]
# or without root, in a user namespace:
#   unshare -Urnm bash -c 'mount -t tmpfs tmpfs /run && tests/e2e-dualwan.sh'
set -u
export LC_ALL=C
BIN=${1:-$(dirname "$0")/../build/natrouter}
TMP=$(mktemp -d)
FAILS=0
ROUTER_PID=
FIBRE=198.51.100.2
LTE=203.0.113.2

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
    for ns in nr-lan nr-lan2 nr-w1 nr-w2; do
        for p in $(ip netns pids $ns 2>/dev/null); do kill "$p" 2>/dev/null; done
        ip netns del $ns 2>/dev/null
    done
    rm -rf "$TMP"
}
trap cleanup EXIT

# The Internet behind a gateway: see the top of this file.
internet() {  # NS
    ip netns exec "$1" python3 -c "
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', 8080)); s.listen(64)
def serve(c, peer):
    try:
        c.sendall((peer[0] + '\n').encode())
        while True:
            d = c.recv(100)
            if not d: break
            c.sendall(d)
    except OSError: pass
    c.close()
while True:
    c, peer = s.accept()
    threading.Thread(target=serve, args=(c, peer), daemon=True).start()" &
}
# The public address the Internet sees a LAN host with: "none" when it gets no answer.
seen() {  # SOURCE [NS]
    ip netns exec "${2:-nr-lan}" python3 -c "
import socket
s = socket.socket(); s.settimeout(3)
try:
    s.bind(('$1', 0)); s.connect(('100.64.9.9', 8080)); print(s.makefile().readline().strip())
except OSError: print('none')"
}
# A connection that stays open: writes the public address it has to FILE,
# waits for FILE.go to exist, then sends a line and writes what comes back
# ("again" when the connection still works, "broken" when it does not).
long_lived() {  # SOURCE FILE
    ip netns exec nr-lan python3 -c "
import os, socket, time
s = socket.socket(); s.settimeout(4)
out = open('$2', 'w')
try:
    s.bind(('$1', 0)); s.connect(('100.64.9.9', 8080)); f = s.makefile()
    print(f.readline().strip(), file=out, flush=True)
    while not os.path.exists('$2.go'): time.sleep(0.1)
    s.sendall(b'again\n'); print(f.readline().strip() or 'broken', file=out, flush=True)
except OSError: print('broken', file=out, flush=True)" &
}
# Waits until the router has said something, 12 s at most.
said() {  # PATTERN
    for _ in $(seq 120); do
        grep -Eq "$1" "$TMP/router.log" && return 0
        sleep 0.1
    done
    return 1
}
# The state of the uplinks as the statistics give it: "fibre up, lte DOWN".
uplinks() {
    local n
    n=$(grep -c '^  uplinks:' "$TMP/router.log")
    kill -USR1 "$ROUTER_PID"
    for _ in $(seq 30); do
        [ "$(grep -c '^  uplinks:' "$TMP/router.log")" -gt "$n" ] && break
        sleep 0.1
    done
    grep '^  uplinks:' "$TMP/router.log" | tail -1 | sed -E 's/^  uplinks: //; s/ \([0-9]+ mappings\)//g; s/ \|.*//'
}
# Waits until the statistics give that state, 15 s at most.
until_uplinks() {  # STATE
    for _ in $(seq 30); do
        [ "$(uplinks)" = "$1" ] && return 0
        sleep 0.5
    done
    return 1
}
counter() {  # NAME, from the last statistics
    kill -USR1 "$ROUTER_PID"; sleep 0.4
    grep -o " $1 [0-9]*" "$TMP/router.log" | tail -1 | awk '{print $2}'
}

cat >"$TMP/router.conf" <<'CONF'
eal --no-huge -m 1024 --no-pci --in-memory --no-telemetry -l 0-5 --log-level 5
eal --vdev net_tap0,iface=nrtap-lan --vdev net_tap1,iface=nrtap-w1 --vdev net_tap2,iface=nrtap-w2 --vdev net_tap3,iface=nrtap-lan2

lan-ip 192.168.77.1/24
lan-net untagged=192.168.78.1/24 port=3     # a second LAN network, on a port of its own
uplink fibre port=1 ip=198.51.100.2/24 gw=198.51.100.1 probe=100.64.9.9
uplink lte   port=2 ip=203.0.113.2/24  gw=203.0.113.1  probe=100.64.9.9
stats-interval 0
CONF
start_router() {  # extra application arguments in "$@"
    "$BIN" -- --config "$TMP/router.conf" "$@" >"$TMP/router.log" 2>&1 &
    ROUTER_PID=$!
    # The kernel ends of the TAP devices may only be moved once the router
    # has set up all four ports: it says so with its first line.
    for _ in $(seq 150); do
        grep -q '^dpdk-nat-router: ' "$TMP/router.log" && break
        kill -0 "$ROUTER_PID" 2>/dev/null || break
        sleep 0.1
    done
    if ! grep -q '^dpdk-nat-router: ' "$TMP/router.log" || ! kill -0 "$ROUTER_PID" 2>/dev/null; then
        echo "the router did not start:"; sed 's/^/    /' "$TMP/router.log" | tail -20
        exit 1
    fi
    # The kernel takes a device down before it moves it to another namespace,
    # and afterwards the router cannot see it any more: if it asks for the link
    # state at that moment it reads "down" and never anything else, and the
    # uplink is dead for good ("no link"). So it is paused during the moves.
    kill -STOP "$ROUTER_PID"
    for _ in $(seq 100); do grep -q '^State:.*stopped' /proc/"$ROUTER_PID"/status && break; sleep 0.01; done
    ip link set nrtap-lan netns nr-lan
    ip link set nrtap-lan2 netns nr-lan2
    ip link set nrtap-w1 netns nr-w1
    ip link set nrtap-w2 netns nr-w2
    kill -CONT "$ROUTER_PID"
    ip -n nr-lan link set nrtap-lan address 02:00:00:77:00:10
    ip -n nr-lan link set nrtap-lan up
    for h in 10 11 $(seq 20 39); do ip -n nr-lan addr add 192.168.77.$h/24 dev nrtap-lan; done
    ip -n nr-lan route add default via 192.168.77.1
    ip -n nr-lan2 link set nrtap-lan2 address 02:00:00:78:00:10
    ip -n nr-lan2 link set nrtap-lan2 up
    ip -n nr-lan2 addr add 192.168.78.10/24 dev nrtap-lan2
    ip -n nr-lan2 route add default via 192.168.78.1
    ip -n nr-w1 link set nrtap-w1 address 02:00:00:51:00:01
    ip -n nr-w1 link set nrtap-w1 up
    ip -n nr-w1 addr add 198.51.100.1/24 dev nrtap-w1
    ip -n nr-w2 link set nrtap-w2 address 02:00:00:13:00:01
    ip -n nr-w2 link set nrtap-w2 up
    ip -n nr-w2 addr add 203.0.113.1/24 dev nrtap-w2
    # The router started before its neighbours existed, and it takes an
    # uplink for alive until three rounds have said otherwise: "up" means
    # something only after a few rounds with the neighbours in place.
    local p0 p1
    p0=$(counter probe_tx)
    for _ in $(seq 40); do p1=$(counter probe_tx); [ $((${p1:-0} - ${p0:-0})) -ge 6 ] && break; done
    if grep -q ' port link down' "$TMP/router.log"; then
        echo "the router read a TAP device as down while it was moved: this run cannot say anything"
        grep ' port link down' "$TMP/router.log" | sed 's/^/    /'
        exit 1
    fi
    until_uplinks "fibre up, lte up"
}

for ns in nr-lan nr-lan2 nr-w1 nr-w2; do ip netns del $ns 2>/dev/null; ip netns add $ns; ip -n $ns link set lo up; done
for ns in nr-w1 nr-w2; do ip -n $ns addr add 100.64.9.9/32 dev lo; internet $ns; done
# What makes an uplink die and come back: the Internet behind its gateway
# goes away (the gateway itself still answers), or the gateway goes silent.
internet_off() { ip -n "$1" addr del 100.64.9.9/32 dev lo; }
internet_on()  { ip -n "$1" addr add 100.64.9.9/32 dev lo; }

echo "== a main uplink and a backup (priority 2), a host tied to the backup, a forward on the backup =="
start_router --uplink "lte priority=2" --uplink-rule "192.168.77.11 lte only" --forward tcp:8022:192.168.77.10:2222@lte
is "both uplinks found alive" "$(uplinks)" "fibre up, lte up"
if grep -q "^uplink fibre: public address 198.51.100.2, gateway 198.51.100.1, priority 1, weight 1" "$TMP/router.log" &&
   grep -q "^uplink lte: public address 203.0.113.2, gateway 203.0.113.1, priority 2" "$TMP/router.log" &&
   grep -q "^hosts 192.168.77.11/32 use uplink lte and no other" "$TMP/router.log"; then ok "the uplinks and the rule are announced at start"
else fail "the uplinks and the rule are announced at start"; fi
check "ping the router from the LAN"                ip netns exec nr-lan ping -c 2 -W 2 192.168.77.1
check "ping the router from the second LAN port"    ip netns exec nr-lan2 ping -c 2 -W 2 192.168.78.1
check "ping the Internet through NAT"               ip netns exec nr-lan ping -c 2 -W 2 -I 192.168.77.10 100.64.9.9
is "a host leaves by the main uplink"               "$(seen 192.168.77.10)" $FIBRE
is "the host of the rule leaves by the backup"      "$(seen 192.168.77.11)" $LTE
is "a host of the second LAN port leaves by the main uplink" "$(seen 192.168.78.10 nr-lan2)" $FIBRE
check "each gateway reaches the router's address on its uplink" \
    sh -c "ip netns exec nr-w1 ping -c 2 -W 2 $FIBRE && ip netns exec nr-w2 ping -c 2 -W 2 $LTE"
if ip netns exec nr-lan2 ping -c 1 -W 1 192.168.77.10 >/dev/null 2>&1; then fail "the two LAN networks are not routed to each other"
else ok "the two LAN networks are not routed to each other"; fi

# The forward is on lte: reached by that uplink only, and answered by it,
# although the host's own traffic uses fibre.
forwarded() {  # NS TARGET
    ip netns exec nr-lan python3 -c "
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('192.168.77.10', 2222)); s.listen(1); s.settimeout(4)
try:
    c, peer = s.accept(); c.sendall(peer[0].encode()); c.close()
except OSError: pass" &
    local srv=$!
    sleep 0.5
    ip netns exec "$1" python3 -c "
import socket
s = socket.socket(); s.settimeout(2)
try:
    s.connect(('$2', 8022)); print(s.recv(100).decode())
except OSError: print('none')"
    wait $srv
}
is "the forward on lte is reached by lte"          "$(forwarded nr-w2 $LTE)" 203.0.113.1
is "and is not there on fibre"                     "$(forwarded nr-w1 $FIBRE)" none

# The Internet behind fibre goes away: its gateway still answers, the probe does not.
# A connection open on fibre at that moment is lost: its mapping moves to the
# backup, where the far end does not know it.
long_lived 192.168.77.10 "$TMP/cut"
sleep 0.7
internet_off nr-w1
if said "^uplink fibre is down: the probe address does not answer"; then ok "fibre is found dead: the probe address does not answer"
else fail "fibre is found dead: the probe address does not answer"; fi
is "the statistics say so"                          "$(uplinks)" "fibre DOWN, lte up"
is "its host now leaves by the backup"              "$(seen 192.168.77.10)" $LTE
touch "$TMP/cut.go"; sleep 1.2
is "the connection it had on fibre is cut"          "$(tr '\n' ' ' <"$TMP/cut")" "$FIBRE broken "
is "so does the second LAN port"                    "$(seen 192.168.78.10 nr-lan2)" $LTE
is "the host of the rule is where it was"           "$(seen 192.168.77.11)" $LTE
long_lived 192.168.77.10 "$TMP/keep"
sleep 0.7
internet_on nr-w1
if said "^uplink fibre is alive again"; then ok "fibre is found alive again"; else fail "fibre is found alive again"; fi
is "new connections go back to the main uplink"     "$(seen 192.168.77.10)" $FIBRE
touch "$TMP/keep.go"; sleep 0.7
is "the connection opened on the backup goes on there (failback keep)" "$(tr '\n' ' ' <"$TMP/keep")" "$LTE again "

# The gateway of lte goes silent: the host tied to lte alone has nowhere to go.
ip -n nr-w2 link set nrtap-w2 down
if said "^uplink lte is down: (no link|the gateway does not answer)"; then ok "lte is found dead: $(grep -o '^uplink lte is down: .*' "$TMP/router.log" | tail -1 | cut -d: -f2-)"
else fail "lte is found dead"; fi
is "the host tied to it gets nothing"               "$(seen 192.168.77.11)" none
is "the others are not touched"                     "$(seen 192.168.77.10)" $FIBRE
NU=$(counter no_uplink)
if [ "${NU:-0}" -ge 1 ]; then ok "no_uplink counts its packets ($NU)"; else fail "no_uplink counts its packets (${NU:-none})"; fi
ip -n nr-w2 link set nrtap-w2 up
if until_uplinks "fibre up, lte up"; then ok "lte is found alive again"; else fail "lte is found alive again: $(uplinks)"; fi
is "the host tied to it works again"                "$(seen 192.168.77.11)" $LTE
MISM=$(counter rss_mismatch); FO=$(counter failover)
is "rss_mismatch" "$MISM" 0
if [ "${FO:-0}" -ge 1 ]; then ok "failover counts the mappings that moved ($FO)"; else fail "failover counts the mappings that moved (${FO:-none})"; fi
stop_router
echo "-- what the router said about its uplinks --"; grep -E '^(uplink [^ ]+ is |no uplink)' "$TMP/router.log" | sed 's/^/  /'
echo "-- router statistics --"; grep -A9 '^workers rx' "$TMP/router.log" | tail -10

echo "== two equal uplinks share the hosts; with failback move a mapping follows its host back =="
start_router --failback move
ON_F=0; ON_L=0; SAME=0
for h in $(seq 20 39); do
    a=$(seen 192.168.77.$h); b=$(seen 192.168.77.$h)
    [ "$a" = "$b" ] && SAME=$((SAME + 1))
    [ "$a" = $FIBRE ] && ON_F=$((ON_F + 1))
    [ "$a" = $LTE ] && ON_L=$((ON_L + 1))
done
if [ $((ON_F + ON_L)) = 20 ] && [ "$ON_F" -ge 4 ] && [ "$ON_L" -ge 4 ]; then ok "20 hosts: $ON_F on fibre, $ON_L on lte"
else fail "20 hosts: $ON_F on fibre, $ON_L on lte"; fi
is "each host has the same uplink for every connection" "$SAME" 20
# A host of fibre, a connection it opens while fibre is dead, and fibre coming back.
HOST=
for h in $(seq 20 39); do [ "$(seen 192.168.77.$h)" = $FIBRE ] && { HOST=192.168.77.$h; break; }; done
internet_off nr-w1
if said "^uplink fibre is down"; then ok "fibre is found dead"; else fail "fibre is found dead"; fi
is "its host leaves by lte"                         "$(seen "$HOST")" $LTE
long_lived "$HOST" "$TMP/move"
sleep 0.7
internet_on nr-w1
if said "^uplink fibre is alive again"; then ok "fibre is found alive again"; else fail "fibre is found alive again"; fi
touch "$TMP/move.go"; sleep 1.2
is "the connection opened on lte is cut when its mapping moves back (failback move)" "$(tr '\n' ' ' <"$TMP/move")" "$LTE broken "
is "and the host is on fibre again"                 "$(seen "$HOST")" $FIBRE
is "rss_mismatch" "$(counter rss_mismatch)" 0
stop_router
echo "-- what the router said about its uplinks --"; grep -E '^(uplink [^ ]+ is |no uplink)' "$TMP/router.log" | sed 's/^/  /'
echo "-- router statistics --"; grep -A9 '^workers rx' "$TMP/router.log" | tail -10

echo
[ "$FAILS" -eq 0 ] && echo "all dual-WAN end-to-end checks passed" || echo "$FAILS dual-WAN end-to-end check(s) failed"
exit "$FAILS"
