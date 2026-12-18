#!/bin/bash
# End-to-end test of what changes while the router runs and of the traffic
# between LAN networks, with real kernel network stacks and no physical NIC.
#
#   nr-lan   192.168.77.10 (and .11)   network "lan",   untagged     \
#   nr-lan2  192.168.78.10             network "iot",   VLAN 20       >-- tap -- natrouter -- tap -- nr-wan
#   nr-lan3  192.168.79.10             network "guest", VLAN 30      /                   gateway 198.51.100.1
#                                                                                        far host 100.64.9.9
# The three LAN networks are routed to each other (lan-routing on) under two
# `lan` rules; rules, forwards and the DMZ host are then changed through the
# control socket with `natrouter ctl`.
#
# Run as root:  sudo tests/e2e-lan.sh [path/to/natrouter]
# or without root, in a user namespace:
#   unshare -Urnm bash -c 'mount -t tmpfs tmpfs /run && tests/e2e-lan.sh'
set -u
export LC_ALL=C
BIN=${1:-$(dirname "$0")/../build/natrouter}
TMP=$(mktemp -d)
FAILS=0
ROUTER_PID=
PIDS=
CTL="$TMP/control"

ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }
check() { local name=$1; shift; if "$@" >"$TMP/last.log" 2>&1; then ok "$name"; else fail "$name"; sed 's/^/        /' "$TMP/last.log" | tail -5; fi; }
refused() { local name=$1; shift; if "$@" >/dev/null 2>&1; then fail "$name"; else ok "$name"; fi; }
expect() {
    local name=$1 want=$2 got; shift 2
    got=$("$@" 2>/dev/null)
    if [ $? -eq 0 ] && [ "$got" = "$want" ]; then ok "$name"; else fail "$name (got '${got}', expected '$want')"; fi
}
in_log() { if grep -Eq -- "$2" "$TMP/router.log"; then ok "$1"; else fail "$1"; fi; }
ctl() { "$BIN" ctl -s "$CTL" "$@"; }
# ctl_ok NAME WORDS...: the command must be taken.
ctl_ok() { local name=$1; shift; check "$name" ctl "$@"; }

stop_router() {
    [ -n "$ROUTER_PID" ] && kill -INT "$ROUTER_PID" 2>/dev/null && wait "$ROUTER_PID" 2>/dev/null
    ROUTER_PID=
}
cleanup() {
    stop_router
    [ -n "$PIDS" ] && kill $PIDS 2>/dev/null
    for ns in nr-lan nr-lan2 nr-lan3 nr-wan; do
        for p in $(ip netns pids $ns 2>/dev/null); do kill "$p" 2>/dev/null; done
        ip netns del $ns 2>/dev/null
    done
    rm -rf "$TMP"
}
trap cleanup EXIT

cat >"$TMP/router.conf" <<CONF
eal --no-huge -m 1024 --no-pci --in-memory --no-telemetry -l 0-5 --log-level 5
eal --vdev net_tap0,iface=nrtap-lan --vdev net_tap1,iface=nrtap-wan   # port 0 is the LAN, port 1 the WAN

lan-ip 192.168.77.1/24
wan-ip 198.51.100.2/24
wan-gw 198.51.100.1
lan-ip6 fd00:77::1/64
wan-ip6 2001:db8:51::2/64
wan-gw6 2001:db8:51::1
stats-interval 0

lan-net 20:dscp=192.168.78.1/24,fd00:78::1/64 name=iot
lan-net 30=192.168.79.1/24 name=guest
lan-routing on
control-socket $CTL
control-state $TMP/policy
fw lan deny from net guest to net lan log     # the guests open nothing towards the main network
fw lan deny tcp from net iot to net lan port 2223
CONF

WDEV=nrtap-wan
start_router() {  # extra application arguments in "$@"; WAN_VLAN puts the outside behind a VLAN
    "$BIN" -- --config "$TMP/router.conf" "$@" >"$TMP/router.log" 2>&1 &
    ROUTER_PID=$!
    # The devices move to their namespaces once the router is through its
    # start: the line about the control socket comes after the ports.
    for _ in $(seq 100); do
        grep -q '^control socket' "$TMP/router.log" && break
        sleep 0.1
    done
    for ns in nr-lan nr-lan2 nr-lan3 nr-wan; do ip netns add $ns; ip -n $ns link set lo up; done
    ip link set nrtap-lan netns nr-lan
    ip -n nr-lan link set nrtap-lan address 02:00:00:77:00:10
    ip -n nr-lan link set nrtap-lan up
    ip -n nr-lan addr add 192.168.77.10/24 dev nrtap-lan
    ip -n nr-lan addr add 192.168.77.11/24 dev nrtap-lan
    ip -n nr-lan route add default via 192.168.77.1 src 192.168.77.10
    local n id
    for n in 2 3; do
        id=${n}0
        ip -n nr-lan link add link nrtap-lan name v$id type vlan id $id
        ip -n nr-lan link set v$id netns nr-lan$n
        ip -n nr-lan$n link set v$id address 02:00:00:7$((n + 6)):00:10
        ip -n nr-lan$n link set v$id up
        ip -n nr-lan$n addr add 192.168.7$((n + 6)).10/24 dev v$id
        ip -n nr-lan$n route add default via 192.168.7$((n + 6)).1
    done
    ip link set nrtap-wan netns nr-wan
    ip -n nr-wan link set nrtap-wan address 02:00:00:51:00:01
    ip -n nr-wan link set nrtap-wan up
    WDEV=nrtap-wan
    if [ -n "${WAN_VLAN:-}" ]; then
        WDEV=nrtap-wan.$WAN_VLAN
        ip -n nr-wan link add link nrtap-wan name $WDEV type vlan id "$WAN_VLAN"
        ip -n nr-wan link set $WDEV up
    fi
    ip -n nr-wan addr add 198.51.100.1/24 dev $WDEV
    ip -n nr-wan addr add 2001:db8:51::1/64 dev $WDEV nodad
    ip -n nr-wan addr add 100.64.9.9/32 dev lo
    ip -n nr-wan -6 route add fd00:77::/64 via 2001:db8:51::2
    ip -n nr-wan -6 route add fd00:78::/64 via 2001:db8:51::2
    # IPv6 addresses come from the router's advertisements, one prefix per network.
    LAN6= IOT6=
    for _ in $(seq 100); do
        LAN6=$(ip -n nr-lan -6 -o addr show dev nrtap-lan scope global -tentative | sed -n 's/.*inet6 \(fd00:77:[0-9a-f:]*\)\/64.*/\1/p' | head -1)
        IOT6=$(ip -n nr-lan2 -6 -o addr show dev v20 scope global -tentative | sed -n 's/.*inet6 \(fd00:78:[0-9a-f:]*\)\/64.*/\1/p' | head -1)
        [ -n "$LAN6" ] && [ -n "$IOT6" ] && break
        sleep 0.1
    done
}
drop_namespaces() {
    [ -n "$PIDS" ] && kill $PIDS 2>/dev/null
    PIDS=
    for ns in nr-lan nr-lan2 nr-lan3 nr-wan; do
        for p in $(ip netns pids $ns 2>/dev/null); do kill "$p" 2>/dev/null; done
        ip netns del $ns 2>/dev/null
    done
}

# serve NS ADDRESS: an HTTP server on port 8080 of ADDRESS, with the 20 MB file.
serve() {
    (cd "$TMP/www" && exec ip netns exec "$1" python3 -m http.server 8080 --bind "$2" >"$TMP/http-$1.log" 2>&1) &
    PIDS="$PIDS $!"
}
# tcp_to FROM_NS TO_NS ADDRESS PORT: a TCP connection from one namespace to a
# listener in another; prints the address the listener saw.
tcp_to() {
    ip netns exec "$2" python3 -c "
import socket
s = socket.socket(socket.AF_INET6 if ':' in '$3' else socket.AF_INET)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('$3', $4)); s.listen(1); s.settimeout(4)
try:
    c, peer = s.accept(); c.sendall(peer[0].encode()); c.close()
except OSError: pass" &
    local srv=$!
    sleep 0.5
    ip netns exec "$1" python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET6 if ':' in '$3' else socket.AF_INET); s.settimeout(2)
try:
    s.connect(('$3', $4)); print(s.recv(200).decode())
except OSError: sys.exit(1)"
    local rc=$?
    wait $srv
    return $rc
}
# udp_echo FROM_NS TO_NS ADDRESS SIZE: a datagram of SIZE bytes there and back
# (in fragments above 1472 bytes).
udp_echo() {
    ip netns exec "$2" python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('$3', 5355)); s.settimeout(4)
try:
    d, a = s.recvfrom(65535); s.sendto(d, a)
except OSError: pass" &
    local srv=$!
    sleep 0.5
    ip netns exec "$1" python3 -c "
import os, socket, sys
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(3)
data = os.urandom($4)
c.sendto(data, ('$3', 5355))
try: d, _ = c.recvfrom(65535)
except OSError: d = b''
sys.exit(0 if d == data else 1)"
    local rc=$?
    wait $srv
    return $rc
}
# The tag of the first echo message of the given kind that namespace NS
# receives on DEV in VLAN VID: "type priority vlan". KIND is 4:8 (IPv4 echo
# request), 4:0 (its reply) or 6:128 (IPv6 echo request).
sniff_echo() {  # NS DEV VID KIND
    ip netns exec "$1" python3 - "$2" "$3" "$4" <<'PY'
import socket, struct, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind((sys.argv[1], 0))
s.setsockopt(263, 8, 1)          # SOL_PACKET, PACKET_AUXDATA: the kernel reports the tag beside the frame
s.settimeout(6)
family, kind = (int(x) for x in sys.argv[3].split(":"))
try:
    while True:
        data, anc, _, addr = s.recvmsg(2048, 256)
        if addr[2] == 4: continue  # a frame this namespace sent
        if family == 4 and not (data[12:14] == b"\x08\x00" and data[23] == 1 and data[14 + (data[14] & 15) * 4] == kind): continue
        if family == 6 and not (data[12:14] == b"\x86\xdd" and data[20] == 58 and data[54] == kind): continue
        for level, what, cd in anc:
            if level != 263 or what != 8: continue
            status, _, _, _, _, tci, tpid = struct.unpack("IIIHHHH", cd[:20])
            if not status & 0x10 or tci & 0xfff != int(sys.argv[2]): continue
            print("%04x %d %d" % (tpid, tci >> 13, tci & 0xfff)); sys.exit(0)
except OSError:
    sys.exit(1)
PY
}
mkdir "$TMP/www"
head -c 20000000 /dev/urandom >"$TMP/www/blob"
drop_namespaces

echo "== three LAN networks routed to each other, two lan rules =="
start_router
serve nr-wan 100.64.9.9
serve nr-lan2 192.168.78.10
serve nr-lan2 "$IOT6"
serve nr-lan3 192.168.79.10
in_log "router says the three networks are routed to each other, under the lan rules" \
    '^the 3 LAN networks are routed to each other \(the lan rules say who may open a flow to whom\)'
in_log "router names the networks and says the priority of VLAN 20 comes from DSCP" \
    '^LAN network 192\.168\.78\.1/24: VLAN 20, priority from DSCP; in the rules: net iot$'
for ns in nr-lan nr-lan2 nr-lan3; do
    check "$ns: ping far host through NAT" ip netns exec $ns ping -c 2 -W 2 100.64.9.9
done
check "lan to iot: ping"                 ip netns exec nr-lan ping -c 3 -W 2 192.168.78.10
check "iot to lan: ping"                 ip netns exec nr-lan2 ping -c 3 -W 2 192.168.77.10
check "iot to guest: ping"               ip netns exec nr-lan2 ping -c 3 -W 2 192.168.79.10
check "lan to iot: IPv6 ping"            ip netns exec nr-lan ping -6 -c 3 -W 2 "$IOT6"
check "iot to lan: IPv6 ping"            ip netns exec nr-lan2 ping -6 -c 3 -W 2 "$LAN6"
check "lan to iot: flood of 2000 pings, none lost" ip netns exec nr-lan ping -f -c 2000 -W 2 192.168.78.10
check "lan to iot: TCP download 20 MB"   ip netns exec nr-lan curl -sS --max-time 60 -o "$TMP/got1" http://192.168.78.10:8080/blob
if cmp -s "$TMP/www/blob" "$TMP/got1"; then ok "downloaded file is identical"; else fail "downloaded file is identical"; fi
if grep -q '^192\.168\.77\.10 ' "$TMP/http-nr-lan2.log"; then ok "the server saw the client's own address: nothing is translated"
else fail "the server saw the client's own address: nothing is translated"; fi
check "lan to iot: IPv6 TCP download 20 MB" ip netns exec nr-lan curl -sS -g --max-time 60 -o "$TMP/got2" "http://[$IOT6]:8080/blob"
if cmp -s "$TMP/www/blob" "$TMP/got2"; then ok "downloaded file is identical"; else fail "downloaded file is identical"; fi
PIDS2=
for i in $(seq 40); do ip netns exec nr-lan curl -s --max-time 20 -o /dev/null http://192.168.78.10:8080/blob & PIDS2="$PIDS2 $!"; done
wait $PIDS2
check "still forwarding after 40 parallel downloads" ip netns exec nr-lan curl -sS --max-time 20 -o /dev/null http://192.168.78.10:8080/blob
check "iot to lan: UDP round trip"       udp_echo nr-lan2 nr-lan 192.168.77.10 500
check "lan to iot: 4000 bytes of UDP, in fragments both ways" udp_echo nr-lan nr-lan2 192.168.78.10 4000
if ip netns exec nr-lan ping -c 1 -W 2 -t 1 192.168.78.10 2>&1 | grep -q "From 192.168.77.1.*exceeded"; then
    ok "TTL 1 gets Time Exceeded from the router"; else fail "TTL 1 gets Time Exceeded from the router"; fi
# The error a host answers the first datagram of a flow with is about the half
# of the flow that a note between two workers makes, and it comes back within
# some tens of microseconds: many times, each a new flow, because a router
# that judged the error before it had read the note let most of them through
# with workers that poll, and a single one proved nothing (one in eight was
# lost with the sleep by the clock, two in three with the wait for an
# interrupt). The kernel answers one closed port a second unless told otherwise.
unreachable() {  # NAME ADDRESS
    check "$1" ip netns exec nr-lan python3 -c "
import socket, sys, time
fam = socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET
got = 0
for i in range(40):
    c = socket.socket(fam, socket.SOCK_DGRAM); c.settimeout(1)
    c.connect((sys.argv[1], 5999)); c.send(b'x')
    try: c.recv(100)
    except ConnectionRefusedError: got += 1
    except OSError: pass
    c.close(); time.sleep(0.02)
print(got, 'of 40 datagrams were answered')
sys.exit(got != 40)" "$2"
}
ip netns exec nr-lan2 sysctl -qw net.ipv4.icmp_ratelimit=0 net.ipv6.icmp.ratelimit=0
unreachable "a closed UDP port of the other network answers port unreachable, 40 times of 40" 192.168.78.10
unreachable "the same over IPv6" "$IOT6"
ip netns exec nr-lan2 sysctl -qw net.ipv4.icmp_ratelimit=1000 net.ipv6.icmp.ratelimit=1000
# The rules: who may open a flow to whom. The answers of a flow pass.
refused "guest to lan: ping refused by the rule"          ip netns exec nr-lan3 ping -c 2 -W 1 192.168.77.10
refused "guest to lan: TCP refused by the rule"           tcp_to nr-lan3 nr-lan 192.168.77.10 2222
check   "lan to guest: ping, the answers pass"            ip netns exec nr-lan ping -c 3 -W 2 192.168.79.10
check   "lan to guest: TCP download 20 MB"                ip netns exec nr-lan curl -sS --max-time 60 -o "$TMP/got3" http://192.168.79.10:8080/blob
if cmp -s "$TMP/www/blob" "$TMP/got3"; then ok "downloaded file is identical"; else fail "downloaded file is identical"; fi
check   "guest to iot: ping (no rule about it)"           ip netns exec nr-lan3 ping -c 2 -W 2 192.168.78.10
refused "iot to lan: port 2223 refused by the rule"       tcp_to nr-lan2 nr-lan 192.168.77.10 2223
expect  "iot to lan: port 2222 open, source address kept" "192.168.78.10" tcp_to nr-lan2 nr-lan 192.168.77.10 2222
sleep 0.3
in_log "the refused packets of the rule with log are reported" '^fw: lan deny icmp 192\.168\.79\.10 -> 192\.168\.77\.10 \(rule 1\)'
in_log "with their ports" '^fw: lan deny tcp 192\.168\.79\.10:[0-9]+ -> 192\.168\.77\.10:2222 \(rule 1\)'
# Priority from DSCP on VLAN 20, seen on the bare tap.
sniff_echo nr-lan nrtap-lan 20 4:8 >"$TMP/tag1" & SNIFF=$!
sleep 0.3; ip netns exec nr-lan ping -c 2 -W 1 -Q 0xb8 192.168.78.10 >/dev/null 2>&1; wait $SNIFF
expect "a packet with DSCP 46 goes to VLAN 20 with priority 5" "8100 5 20" cat "$TMP/tag1"
sniff_echo nr-lan nrtap-lan 20 4:8 >"$TMP/tag2" & SNIFF=$!
sleep 0.3; ip netns exec nr-lan ping -c 2 -W 1 192.168.78.10 >/dev/null 2>&1; wait $SNIFF
expect "a packet without DSCP goes with priority 0" "8100 0 20" cat "$TMP/tag2"
sniff_echo nr-lan nrtap-lan 20 6:128 >"$TMP/tag3" & SNIFF=$!
sleep 0.3; ip netns exec nr-lan ping -6 -c 2 -W 1 -Q 0x68 "$IOT6" >/dev/null 2>&1; wait $SNIFF
expect "an IPv6 packet with DSCP 26 goes with priority 3" "8100 3 20" cat "$TMP/tag3"
sniff_echo nr-lan nrtap-lan 20 4:0 >"$TMP/tag4" & SNIFF=$!
sleep 0.3; ip netns exec nr-lan2 ping -c 2 -W 1 -Q 0xb8 100.64.9.9 >/dev/null 2>&1; wait $SNIFF
expect "an answer from the Internet with DSCP 46 too" "8100 5 20" cat "$TMP/tag4"

echo "== the control socket: rules, forwards and the DMZ host changed while the router runs =="
expect "the socket is for its owner only" "600" stat -c %a "$CTL"
expect "fw list: the two rules of the configuration, numbered" \
    "1  lan deny from net guest to net lan log
2  lan deny tcp from net iot to net lan port 2223" ctl fw list
# A rule that begins before the test looks at it and ends within two minutes,
# for the end of this section: a ping to the gateway is refused meanwhile.
NOW=$(date +%s)
END=$(( (NOW / 60 + 1) * 60 )); [ $((END - NOW)) -lt 25 ] && END=$((END + 60))
ctl_ok "fw add: a rule for some minutes of the day" \
    fw add out deny icmp to 198.51.100.1 time "$(date -d @$((NOW - 120)) +%H:%M)-$(date -d @$END +%H:%M)"
refused "inside its minutes the rule refuses"             ip netns exec nr-lan ping -c 2 -W 1 198.51.100.1
ctl_ok "fw add: a rule for other hours of the day" \
    fw add out deny icmp to 100.64.9.9 time "$(date -d @$((NOW + 7200)) +%H:%M)-$(date -d @$((NOW + 10800)) +%H:%M)"
check   "outside its hours a rule refuses nothing"        ip netns exec nr-lan ping -c 2 -W 2 100.64.9.9
ctl_ok "fw del 4" fw del 4

# A rule added and taken away again.
ctl_ok "fw add: no ping from lan to iot" fw add lan deny icmp from net lan to net iot
refused "lan to iot: ping refused at once"                ip netns exec nr-lan ping -c 2 -W 1 192.168.78.10
check   "lan to iot: TCP still passes"                    ip netns exec nr-lan curl -sS --max-time 20 -o /dev/null http://192.168.78.10:8080/blob
check   "iot to lan: ping still passes"                   ip netns exec nr-lan2 ping -c 2 -W 2 192.168.77.10
ctl_ok "fw del 4" fw del 4
check   "lan to iot: ping passes again"                   ip netns exec nr-lan ping -c 2 -W 2 192.168.78.10

# A connection in use, cut by a rule that comes while it is open. The rule
# refuses what the main network opens towards port 7000; the server, which
# may still open flows towards the main network, goes on sending all the
# while, and must not bring the connection back that way.
ip netns exec nr-lan2 python3 -c "
import socket, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('192.168.78.10', 7000)); s.listen(1); s.settimeout(15)
try:
    c, _ = s.accept(); c.settimeout(15)
    c.sendall(c.recv(100))
    for _ in range(120):
        c.sendall(b'.'); time.sleep(0.1)
except OSError: pass" &
ECHO=$!
sleep 0.5
ip netns exec nr-lan python3 - "$TMP" >"$TMP/cut.log" 2>&1 <<'PY' &
import os, socket, sys, time
tmp = sys.argv[1]
c = socket.socket(); c.settimeout(3)
c.connect(("192.168.78.10", 7000))
c.sendall(b"one")
if not c.recv(100).startswith(b"one"): sys.exit("no echo on the open connection")
time.sleep(0.5)
if b"." not in c.recv(100): sys.exit("the server does not go on sending")
open(tmp + "/cut.open", "w").close()
for _ in range(100):
    if os.path.exists(tmp + "/cut.go"): break
    time.sleep(0.1)
else: sys.exit("the test never said go")
c.settimeout(0.3)
try:
    while c.recv(4096): pass    # what came before the rule held
except socket.timeout: pass
try: c.sendall(b"two")
except OSError: pass
c.settimeout(3)
try:
    d = c.recv(100)
except OSError:
    sys.exit(0)                 # silence in both directions: the rule holds for the open connection too
sys.exit("the connection still carries data: %r" % d)
PY
CUT=$!
for _ in $(seq 50); do [ -e "$TMP/cut.open" ] && break; sleep 0.1; done
ctl_ok "fw insert 1: a rule before the others, against a connection that is open" \
    fw insert 1 lan deny tcp from net lan to net iot port 7000
sleep 1.5      # the workers go through their sessions at a set pace
touch "$TMP/cut.go"
if wait $CUT; then ok "the open connection is cut by the new rule, though its server goes on sending"
else fail "the open connection is cut by the new rule, though its server goes on sending"; sed 's/^/        /' "$TMP/cut.log"; fi
kill $ECHO 2>/dev/null; wait $ECHO 2>/dev/null
expect "fw list shows it first" "1  lan deny tcp from net lan to net iot port 7000" bash -c "'$BIN' ctl -s '$CTL' fw list | head -1"
ctl_ok "fw del 1" fw del 1

# Conditions on the network and on the uplink, for traffic to the Internet.
ctl_ok "fw add: by LAN network" fw add out deny icmp from net iot to 100.64.9.9
refused "iot: ping to the far host refused"               ip netns exec nr-lan2 ping -c 2 -W 1 100.64.9.9
check   "lan: ping to the far host passes"                ip netns exec nr-lan ping -c 2 -W 2 100.64.9.9
ctl_ok "fw del 4" fw del 4
ctl_ok "fw add: by uplink" fw add out deny icmp to 100.64.9.9 via wan
refused "lan: ping to the far host refused on that uplink" ip netns exec nr-lan ping -c 2 -W 1 100.64.9.9
ctl_ok "fw del 4" fw del 4
check   "lan: ping to the far host passes again"          ip netns exec nr-lan ping -c 2 -W 2 100.64.9.9

# A limit: 3 new connections a minute across all 4 workers, the rest refused by the rule after it.
ctl_ok "fw add: a limit" fw add out allow tcp to 100.64.9.9 port 8080 limit 3/m log
ctl_ok "fw add: what the limit lets through no more" fw add out deny tcp to 100.64.9.9 port 8080
N=$(ip netns exec nr-lan python3 -c "
import socket, threading
got = []
def one():
    s = socket.socket(); s.settimeout(1.5)
    try: s.connect(('100.64.9.9', 8080)); got.append(1)
    except OSError: pass
    s.close()
t = [threading.Thread(target=one) for _ in range(40)]
for x in t: x.start()
for x in t: x.join()
print(len(got))")
if [ "${N:-0}" -eq 3 ]; then ok "of 40 connections at once, $N pass (3 across all workers)"
else fail "of 40 connections at once, ${N:-none} pass (expected 3)"; fi
sleep 0.3
in_log "an allow rule with log reports what it lets through" '^fw: out allow tcp 192\.168\.77\.10:[0-9]+ -> 100\.64\.9\.9:8080 \(rule 4\)'
ctl_ok "fw del 5" fw del 5
ctl_ok "fw del 4" fw del 4
check "without them every connection passes" ip netns exec nr-lan curl -sS --max-time 20 -o /dev/null http://100.64.9.9:8080/blob

# Forwards and the DMZ host.
refused "no forward yet: port 8022 is closed from outside" tcp_to nr-wan nr-lan 198.51.100.2 8022
ctl_ok "forward add" forward add tcp:8022:192.168.77.10:2222
ip netns exec nr-lan python3 -c "
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('192.168.77.10', 2222)); s.listen(1); s.settimeout(4)
try:
    c, peer = s.accept(); c.sendall(peer[0].encode()); c.close()
except OSError: pass" &
SRV=$!
sleep 0.5
expect "the forward works: public port 8022 reaches port 2222 of the host" "198.51.100.1" ip netns exec nr-wan python3 -c "
import socket
s = socket.socket(); s.settimeout(2); s.connect(('198.51.100.2', 8022)); print(s.recv(100).decode())"
wait $SRV
expect "forward list" "tcp:8022:192.168.77.10:2222" ctl forward list
ctl_ok "forward del" forward del tcp:8022
ip netns exec nr-lan python3 -c "
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('192.168.77.10', 2222)); s.listen(1); s.settimeout(3)
try: s.accept()
except OSError: pass" &
SRV=$!
sleep 0.5
refused "the forward is gone: port 8022 is closed again" ip netns exec nr-wan python3 -c "
import socket
s = socket.socket(); s.settimeout(2); s.connect(('198.51.100.2', 8022))"
wait $SRV
dmz_in() {  # a connection from outside to port 9000, which the DMZ host should get
    ip netns exec nr-lan python3 -c "
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('192.168.77.11', 9000)); s.listen(1); s.settimeout(3)
try:
    c, peer = s.accept(); c.sendall(peer[0].encode()); c.close()
except OSError: pass" &
    local srv=$!
    sleep 0.5
    ip netns exec nr-wan python3 -c "
import socket
s = socket.socket(); s.settimeout(2); s.connect(('198.51.100.2', 9000)); print(s.recv(100).decode())"
    local rc=$?
    wait $srv
    return $rc
}
expect "dmz show: none" "dmz off" ctl dmz show
ctl_ok "dmz ADDR" dmz 192.168.77.11
expect "the DMZ host gets a port nobody else claims" "198.51.100.1" dmz_in
expect "dmz show" "dmz 192.168.77.11" ctl dmz show
ctl_ok "dmz off" dmz off
refused "no DMZ host any more" dmz_in

# What the socket refuses, and what it leaves as it was.
refused "a rule that does not parse is refused" ctl fw add out maybe tcp
OUT=$(ctl fw add out maybe tcp 2>&1 >/dev/null); RC=$?
if [ $RC = 1 ] && [[ $OUT == error:* ]]; then ok "with the reason, and exit status 1 ($OUT)"; else fail "with the reason, and exit status 1 (got '$OUT', status $RC)"; fi
refused "a rule number that does not exist is refused" ctl fw del 99
refused "a network name nobody has is refused" ctl fw add lan deny from net cellar
refused "a forward to a host outside the LAN is refused" ctl forward add tcp:8023:10.9.9.9:22
refused "an unknown command is refused" ctl open sesame
"$BIN" ctl -s "$TMP/nothing" fw list >/dev/null 2>&1
if [ $? = 2 ]; then ok "no router behind the socket: exit status 2"; else fail "no router behind the socket: exit status 2"; fi
if [ "$(ctl fw list | wc -l)" = 3 ]; then ok "after all that the list has the two first rules and the one by time"; else fail "after all that the list has the two first rules and the one by time"; ctl fw list; fi
check "stats: the statistics, through the socket" bash -c "'$BIN' ctl -s '$CTL' stats | grep -q 'between LAN networks: forwarded [1-9]'"
check "help" bash -c "'$BIN' ctl -s '$CTL' help | grep -q '^fw insert N RULE'"
in_log "the router's log names each change" '^control: fw add lan deny icmp from net lan to net iot$'

# The rule by time ends by itself.
WAIT=$((END - $(date +%s) + 2))
[ $WAIT -gt 0 ] && { echo "  ...   waiting $WAIT s for the rule by time to end"; sleep $WAIT; }
check "past its minutes the rule refuses nothing, without a command" ip netns exec nr-lan ping -c 2 -W 2 198.51.100.1

ctl_ok "set a timeout" set udp-timeout 80
ctl_ok "restrict port mappings" set portmap 192.168.77.10
refused "port mappings outside the LAN" ctl set portmap 10.1.1.1
refused "do not add a shaper core" ctl set shape-up 10
echo "dmz-host 192.168.77.11" >>"$TMP/router.conf"
ctl_ok "reload configuration" reload
expect "reloaded DMZ" "dmz 192.168.77.11" ctl dmz show
echo "fw bad rule" >>"$TMP/router.conf"
refused "invalid reload" ctl reload
expect "DMZ unchanged on error" "dmz 192.168.77.11" ctl dmz show
sed -i '/^dmz-host /d; /^fw bad rule/d' "$TMP/router.conf"
echo "workers 1" >>"$TMP/router.conf"
refused "worker count requires restart" ctl reload
sed -i '/^workers 1/d' "$TMP/router.conf"
ctl_ok "change DMZ before saving" dmz 192.168.77.10
ctl_ok "save forward" forward add tcp:8333:192.168.77.10:33
ctl_ok "save source limit" fw add in allow tcp limit 1/m per-source
ctl_ok "save the policy" save
expect "saved file is private" "600" stat -c %a "$TMP/policy"
kill -USR1 "$ROUTER_PID"; sleep 0.5
stop_router
echo "-- router statistics --"; grep -A7 '^workers rx' "$TMP/router.log" | tail -8
CUTS=$(sed -n 's/.*sessions ended by a change of the rules \([0-9]*\).*/\1/p' "$TMP/router.log" | tail -1)
if [ "${CUTS:-0}" -ge 1 ]; then ok "the statistics count the sessions the changes ended ($CUTS)"; else fail "the statistics count the sessions the changes ended (${CUTS:-none})"; fi
LANDROP=$(sed -n 's/.*firewall drops out [0-9]* in [0-9]* lan \([0-9]*\).*/\1/p' "$TMP/router.log" | tail -1)
if [ "${LANDROP:-0}" -ge 5 ]; then ok "and the packets the lan rules refused ($LANDROP)"; else fail "and the packets the lan rules refused (${LANDROP:-none})"; fi
if [ ! -e "$CTL" ]; then ok "the socket is removed at stop"; else fail "the socket is removed at stop"; fi
drop_namespaces

echo "== lan-routing off, a socket left by a run that died, priority from DSCP on the uplink =="
python3 -c "
import socket
s = socket.socket(socket.AF_UNIX); s.bind('$CTL')"       # bound and never removed
WAN_VLAN=832 start_router --lan-routing off --wan-vlan 832:dscp --control-group "$(id -gn)"
expect "group control" "660" stat -c %a "$CTL"
expect "DMZ restored" "dmz 192.168.77.10" ctl dmz show
expect "forward restored" "tcp:8333:192.168.77.10:33" ctl forward list
check "source limit restored" bash -c "'$BIN' ctl -s '$CTL' fw list | grep -q 'limit 1/m per-source'"
ctl_ok "reload original with command-line options" reload
expect "startup file has no DMZ" "dmz off" ctl dmz show
in_log "router says the networks are not routed to each other" '^the 3 LAN networks are not routed to each other'
in_log "and that the priority on the uplink comes from DSCP" '^WAN network 198\.51\.100\.2/24: VLAN 832, priority from DSCP$'
check   "the router started over the dead socket, and answers on it" ctl fw list
check   "lan: ping far host through NAT"                  ip netns exec nr-lan ping -c 2 -W 2 100.64.9.9
refused "lan to iot: no route between the networks"       ip netns exec nr-lan ping -c 2 -W 1 192.168.78.10
refused "iot to lan: no route between the networks"       ip netns exec nr-lan2 ping -c 2 -W 1 192.168.77.10
sniff_echo nr-wan nrtap-wan 832 4:8 >"$TMP/tag5" & SNIFF=$!
sleep 0.3; ip netns exec nr-lan ping -c 2 -W 1 -Q 0xb8 100.64.9.9 >/dev/null 2>&1; wait $SNIFF
expect "a packet with DSCP 46 leaves by the uplink with priority 5" "8100 5 832" cat "$TMP/tag5"
sniff_echo nr-wan nrtap-wan 832 4:8 >"$TMP/tag6" & SNIFF=$!
sleep 0.3; ip netns exec nr-lan ping -c 2 -W 1 100.64.9.9 >/dev/null 2>&1; wait $SNIFF
expect "a packet without DSCP leaves with priority 0" "8100 0 832" cat "$TMP/tag6"
if ctl fw add lan deny from net guest 2>&1 | grep -q '^note: lan-routing is off'; then ok "a lan rule is taken, with a note that it judges nothing"
else fail "a lan rule is taken, with a note that it judges nothing"; fi
stop_router
drop_namespaces

echo
[ "$FAILS" -eq 0 ] && echo "all end-to-end checks passed" || echo "$FAILS end-to-end check(s) failed"
exit "$FAILS"
