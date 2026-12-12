#!/bin/bash
# End-to-end test with real kernel network stacks, no physical NIC involved.
#
#   namespace nr-lan (a LAN host)  <-- tap -->  natrouter  <-- tap -->  namespace nr-wan
#   192.168.77.10                                                      gateway 198.51.100.1
#   fd00:77::/64, address from the                                     2001:db8:51::1
#   router's advertisement                                             "internet" host 100.64.9.9
#                                                                      and 2001:db8:9::9
# Run as root:  sudo tests/e2e-netns.sh [path/to/natrouter]
# or without root, in a user namespace:
#   unshare -Urnm bash -c 'mount -t tmpfs tmpfs /run && tests/e2e-netns.sh'
set -u
export LC_ALL=C
BIN=${1:-$(dirname "$0")/../build/natrouter}
TMP=$(mktemp -d)
FAILS=0
ROUTER_PID=

ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }
check() { local name=$1; shift; if "$@" >"$TMP/last.log" 2>&1; then ok "$name"; else fail "$name"; sed 's/^/        /' "$TMP/last.log" | tail -5; fi; }

stop_router() {
    [ -n "$ROUTER_PID" ] && kill -INT "$ROUTER_PID" 2>/dev/null && wait "$ROUTER_PID" 2>/dev/null
    ROUTER_PID=
}
cleanup() {
    stop_router
    [ -n "${HTTP_PID:-}" ] && kill $HTTP_PID 2>/dev/null
    for ns in nr-lan nr-lan2 nr-lan3 nr-wan; do ip netns del $ns 2>/dev/null; done
    rm -rf "$TMP"
}
trap cleanup EXIT

# Creates a VLAN interface on top of DEV in namespace NS and prints its name.
# SPEC is a VLAN id, or OUTER.INNER for two stacked tags (the outer one 802.1ad).
vlan_dev() {  # NS DEV SPEC
    local ns=$1 dev=$2 spec=$3 lower=$2
    if [[ $spec == *.* ]]; then
        lower=$dev.s${spec%%.*}
        ip -n "$ns" link add link "$dev" name "$lower" type vlan proto 802.1ad id "${spec%%.*}"
        ip -n "$ns" link set "$lower" up
        spec=${spec#*.}
    fi
    ip -n "$ns" link add link "$lower" name "$dev.$spec" type vlan id "$spec"
    ip -n "$ns" link set "$dev.$spec" up
    echo "$dev.$spec"
}
# Prints the tags of the first frame received on DEV in namespace NS whose
# outer tag is VLAN VID: "type priority vlan", then the same for a second tag.
sniff_tags() {  # NS DEV VID
    ip netns exec "$1" python3 - "$2" "$3" <<'PY'
import socket, struct, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind((sys.argv[1], 0))
s.setsockopt(263, 8, 1)          # SOL_PACKET, PACKET_AUXDATA: the kernel reports the outer tag beside the frame
s.settimeout(6)
try:
    while True:
        data, anc, _, addr = s.recvmsg(2048, 256)
        if addr[2] == 4: continue  # a frame this namespace sent
        for level, kind, cd in anc:
            if level != 263 or kind != 8: continue
            status, _, _, _, _, tci, tpid = struct.unpack("IIIHHHH", cd[:20])
            if not status & 0x10 or tci & 0xfff != int(sys.argv[2]): continue
            out = "%04x %d %d" % (tpid, tci >> 13, tci & 0xfff)
            t2, tci2 = struct.unpack("!HH", data[12:16])
            if t2 == 0x8100: out += " %04x %d %d" % (t2, tci2 >> 13, tci2 & 0xfff)
            print(out); sys.exit(0)
except OSError:
    sys.exit(1)
PY
}

# The interface each namespace talks through: the tap itself, or a VLAN
# interface on top of it when start_router is called with LAN_VLAN / WAN_VLAN set.
LDEV=nrtap-lan
WDEV=nrtap-wan
# What every run shares is in a configuration file, EAL options included;
# what a run adds comes as options after it.
cat >"$TMP/router.conf" <<'CONF'
eal --no-huge -m 1024 --no-pci --in-memory --no-telemetry -l 0-5 --log-level 5
eal --vdev net_tap0,iface=nrtap-lan --vdev net_tap1,iface=nrtap-wan   # port 0 is the LAN, port 1 the WAN

lan-ip 192.168.77.1/24
wan-ip 198.51.100.2/24
wan-gw 198.51.100.1
lan-ip6 fd00:77::1/64
wan-ip6 2001:db8:51::2/64
wan-gw6 2001:db8:51::1
stats-interval 0
CONF
start_router() {  # extra application arguments in "$@"
    "$BIN" -- --config "$TMP/router.conf" "$@" >"$TMP/router.log" 2>&1 &
    ROUTER_PID=$!
    for _ in $(seq 50); do
        ip link show nrtap-lan >/dev/null 2>&1 && ip link show nrtap-wan >/dev/null 2>&1 && break
        sleep 0.1
    done
    # The kernel end of each tap gets its own MAC, distinct from the router's.
    LDEV=nrtap-lan
    WDEV=nrtap-wan
    ip link set nrtap-lan netns nr-lan
    ip -n nr-lan link set nrtap-lan address 02:00:00:77:00:10
    ip -n nr-lan link set nrtap-lan up
    [ -n "${LAN_VLAN:-}" ] && LDEV=$(vlan_dev nr-lan nrtap-lan "$LAN_VLAN")
    ip -n nr-lan addr add 192.168.77.10/24 dev $LDEV
    ip -n nr-lan route add default via 192.168.77.1
    ip link set nrtap-wan netns nr-wan
    ip -n nr-wan link set nrtap-wan address 02:00:00:51:00:01
    ip -n nr-wan link set nrtap-wan up
    [ -n "${WAN_VLAN:-}" ] && WDEV=$(vlan_dev nr-wan nrtap-wan "$WAN_VLAN")
    ip -n nr-wan addr add 198.51.100.1/24 dev $WDEV
    ip -n nr-wan addr add 2001:db8:51::1/64 dev $WDEV nodad
    ip -n nr-wan -6 route add fd00:77::/64 via 2001:db8:51::2
    sleep 0.5
    # The LAN host has no IPv6 configuration of its own: address and default
    # route must come from the router's advertisement.
    LAN6=
    for _ in $(seq 100); do
        LAN6=$(ip -n nr-lan -6 -o addr show dev $LDEV scope global -tentative | sed -n 's/.*inet6 \(fd00:77:[0-9a-f:]*\)\/64.*/\1/p' | head -1)
        [ -n "$LAN6" ] && break
        sleep 0.1
    done
}

ip netns del nr-lan 2>/dev/null; ip netns del nr-wan 2>/dev/null
ip netns add nr-lan; ip netns add nr-wan
ip -n nr-lan link set lo up; ip -n nr-wan link set lo up
ip -n nr-wan addr add 100.64.9.9/32 dev lo
head -c 20000000 /dev/urandom >"$TMP/blob"
ip -n nr-wan addr add 2001:db8:9::9/128 dev lo nodad
(cd "$TMP" && exec ip netns exec nr-wan python3 -m http.server 8080 --bind 100.64.9.9 >"$TMP/http.log" 2>&1) &
HTTP_PID=$!
(cd "$TMP" && exec ip netns exec nr-wan python3 -m http.server 8080 --bind 2001:db8:9::9 >"$TMP/http6.log" 2>&1) &
HTTP_PID="$HTTP_PID $!"

# Tries a TCP connection from the outside to port 2222 of the LAN host.
inbound6() {
    ip netns exec nr-lan python3 -c "
import socket
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('::', 2222)); s.listen(1); s.settimeout(4)
try: s.accept()
except OSError: pass" &
    local srv=$!
    sleep 0.5
    ip netns exec nr-wan python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET6); s.settimeout(2)
try: s.connect(('$LAN6', 2222))
except OSError: sys.exit(1)"
    local rc=$?
    wait $srv
    return $rc
}

# TCP from the outside to TARGET:PORT, which a listener bound to BIND:BPORT in
# the LAN namespace should get. Prints "peer local": the addresses the listener
# saw. Usage: inbound TARGET PORT BIND BPORT
inbound() {
    ip netns exec nr-lan python3 -c "
import socket
s = socket.socket(socket.AF_INET6 if ':' in '$3' else socket.AF_INET)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('$3', $4)); s.listen(1); s.settimeout(4)
try:
    c, peer = s.accept(); c.sendall(('%s %s' % (peer[0], c.getsockname()[0])).encode()); c.close()
except OSError: pass" &
    local srv=$!
    sleep 0.5
    ip netns exec nr-wan python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET6 if ':' in '$1' else socket.AF_INET); s.settimeout(2)
try:
    s.connect(('$1', $2)); print(s.recv(200).decode())
except OSError: sys.exit(1)"
    local rc=$?
    wait $srv
    return $rc
}
# expect NAME WANTED COMMAND...: the command must succeed and print exactly WANTED.
expect() {
    local name=$1 want=$2 got; shift 2
    got=$("$@" 2>/dev/null)
    if [ $? -eq 0 ] && [ "$got" = "$want" ]; then ok "$name"; else fail "$name (got '${got}', expected '$want')"; fi
}
refused() { local name=$1; shift; if "$@" >/dev/null 2>&1; then fail "$name"; else ok "$name"; fi; }
# One packet to a WAN neighbour the router has never heard of, and one answer
# expected: the packet must wait for the address resolution, not be lost. With
# IPv6 the answer waits too, since the router does not know the LAN host yet.
first_packet() {
    ip -n nr-wan addr add 198.51.100.7/24 dev $WDEV
    ip -n nr-wan addr add 2001:db8:51::7/64 dev $WDEV nodad
    check "first packet to an unresolved neighbour arrives$1"      ip netns exec nr-lan ping -c 1 -W 2 198.51.100.7
    check "first IPv6 packet to an unresolved neighbour arrives$1" ip netns exec nr-lan ping -6 -c 1 -W 2 2001:db8:51::7
}
# After stop_router: the router held at least WANTED packets for a neighbour.
held() {
    local n; n=$(sed -n 's/.* neigh_wait \([0-9]*\).*/\1/p' "$TMP/router.log" | tail -1)
    if [ "${n:-0}" -ge "$1" ]; then ok "the router held ${n} packets while resolving"; else fail "the router held ${n:-no} packets while resolving (expected $1 or more)"; fi
}

# A datagram of SIZE bytes to the far host, which sends it back whole: both
# ways it crosses the router as fragments (the links carry 1500 bytes).
big_udp() {  # SIZE [SOURCE ADDRESS]
    ip netns exec nr-lan python3 - "$1" "${2:-}" <<'PY'
import os, socket, subprocess, sys, time
size, src = int(sys.argv[1]), sys.argv[2]
srv = subprocess.Popen(["ip", "netns", "exec", "nr-wan", "python3", "-c",
    "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('100.64.9.9', 5355)); s.settimeout(4)\n"
    "try:\n    d, a = s.recvfrom(65535); s.sendto(d, a)\nexcept OSError: pass"])
time.sleep(0.5)
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(3)
if src: c.bind((src, 0))
data = os.urandom(size)
c.sendto(data, ("100.64.9.9", 5355))
try: d, _ = c.recvfrom(65535)
except OSError: d = b""
srv.wait(timeout=6)
sys.exit(0 if d == data else 1)
PY
}
# After stop_router: the router forwarded at least WANTED fragments, dropped none, and the NIC model held.
fragments() {
    local fwd drop; fwd=$(sed -n 's/.* frag_fwd \([0-9]*\).*/\1/p' "$TMP/router.log" | tail -1)
    drop=$(sed -n 's/.* frag \([0-9]*\) .*/\1/p' "$TMP/router.log" | tail -1)
    if [ "${fwd:-0}" -ge "$1" ] && [ "${drop:-x}" = 0 ]; then ok "the router forwarded ${fwd} fragments and dropped none"
    else fail "the router forwarded ${fwd:-no} fragments and dropped ${drop:-?} (expected $1 or more, and 0)"; fi
}

echo "== plain NAT, 4 workers =="
start_router
check "ping router LAN address"        ip netns exec nr-lan ping -c 2 -W 2 192.168.77.1
first_packet ""
check "ping WAN gateway through NAT"   ip netns exec nr-lan ping -c 2 -W 2 198.51.100.1
check "ping far host through NAT"      ip netns exec nr-lan ping -c 2 -W 2 100.64.9.9
check "ping router WAN address from outside" ip netns exec nr-wan ping -c 2 -W 2 198.51.100.2
if ip netns exec nr-lan ping -c 1 -W 2 -t 1 100.64.9.9 2>&1 | grep -q "From 192.168.77.1.*exceeded"; then
    ok "TTL 1 gets Time Exceeded from the router"; else fail "TTL 1 gets Time Exceeded from the router"; fi
check "TCP download 20 MB" ip netns exec nr-lan curl -sS --max-time 60 -o "$TMP/got" http://100.64.9.9:8080/blob
if cmp -s "$TMP/blob" "$TMP/got"; then ok "downloaded file is identical"; else fail "downloaded file is identical"; fi
if grep -q '^198\.51\.100\.2 ' "$TMP/http.log"; then ok "server saw the public address"; else fail "server saw the public address"; fi
# 40 parallel connections: different source ports land on different workers.
PIDS=
for i in $(seq 40); do ip netns exec nr-lan curl -s --max-time 20 -o /dev/null http://100.64.9.9:8080/blob & PIDS="$PIDS $!"; done
wait $PIDS
check "still forwarding after 40 parallel downloads" ip netns exec nr-lan curl -sS --max-time 20 -o /dev/null http://100.64.9.9:8080/blob
check "UDP round trip" ip netns exec nr-lan python3 - <<'PY'
import socket, subprocess, sys, time
srv = subprocess.Popen(["ip", "netns", "exec", "nr-wan", "python3", "-c",
    "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('100.64.9.9', 5353));\n"
    "d, a = s.recvfrom(2048); s.sendto(d + b'|' + a[0].encode(), a)"])
time.sleep(0.5)
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(3)
c.sendto(b"hello", ("100.64.9.9", 5353))
d, _ = c.recvfrom(2048)
srv.wait(timeout=3)
sys.exit(0 if d == b"hello|198.51.100.2" else 1)
PY
if ip netns exec nr-wan python3 -c "
import socket,sys
s=socket.socket(); s.settimeout(2)
try: s.connect(('198.51.100.2', 22)); sys.exit(1)
except OSError: sys.exit(0)"; then ok "unsolicited inbound TCP is not forwarded"; else fail "unsolicited inbound TCP is not forwarded"; fi
# Fragments: 3 each way for 4000 bytes, 44 for 65000.
check "ping far host with 4000 bytes (fragments both ways)" ip netns exec nr-lan ping -c 3 -W 2 -s 4000 100.64.9.9
check "a 5000-byte datagram comes back whole"   big_udp 5000
check "a 65000-byte datagram comes back whole"  big_udp 65000

echo "== IPv6 through the same router: forwarded, not translated =="
if [ -n "$LAN6" ] && ip -n nr-lan -6 route show default | grep -q 'via fe80:.*proto ra'; then
    ok "LAN host got $LAN6 and a default route from the router advertisement"
else fail "LAN host got an address and a default route from the router advertisement"; fi
check "ping router LAN address"        ip netns exec nr-lan ping -6 -c 2 -W 2 fd00:77::1
check "ping WAN gateway"               ip netns exec nr-lan ping -6 -c 3 -W 2 2001:db8:51::1
check "ping far host"                  ip netns exec nr-lan ping -6 -c 2 -W 2 2001:db8:9::9
check "ping router WAN address from outside" ip netns exec nr-wan ping -6 -c 2 -W 2 2001:db8:51::2
if ip netns exec nr-lan ping -6 -c 1 -W 2 -t 1 2001:db8:9::9 2>&1 | grep -qi "From fd00:77::1.*exceeded"; then
    ok "hop limit 1 gets Time Exceeded from the router"; else fail "hop limit 1 gets Time Exceeded from the router"; fi
check "TCP download 20 MB" ip netns exec nr-lan curl -sS -g --max-time 60 -o "$TMP/got6" "http://[2001:db8:9::9]:8080/blob"
if cmp -s "$TMP/blob" "$TMP/got6"; then ok "downloaded file is identical"; else fail "downloaded file is identical"; fi
if grep -q "^$LAN6 " "$TMP/http6.log"; then ok "server saw the LAN host's own address"; else fail "server saw the LAN host's own address"; fi
PIDS=
for i in $(seq 40); do ip netns exec nr-lan curl -s -g --max-time 20 -o /dev/null "http://[2001:db8:9::9]:8080/blob" & PIDS="$PIDS $!"; done
wait $PIDS
check "still forwarding after 40 parallel downloads" ip netns exec nr-lan curl -sS -g --max-time 20 -o /dev/null "http://[2001:db8:9::9]:8080/blob"
check "UDP round trip" ip netns exec nr-lan python3 - "$LAN6" <<'PY'
import socket, subprocess, sys, time
srv = subprocess.Popen(["ip", "netns", "exec", "nr-wan", "python3", "-c",
    "import socket; s=socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind(('2001:db8:9::9', 5353));\n"
    "d, a = s.recvfrom(2048); s.sendto(d + b'|' + a[0].encode(), a)"])
time.sleep(0.5)
c = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); c.settimeout(3)
c.sendto(b"hello", ("2001:db8:9::9", 5353))
d, _ = c.recvfrom(2048)
srv.wait(timeout=3)
sys.exit(0 if d == b"hello|" + sys.argv[1].encode() else 1)
PY
if inbound6; then fail "unsolicited inbound TCP is not forwarded"; else ok "unsolicited inbound TCP is not forwarded"; fi
stop_router
held 3
fragments 100
echo "-- router statistics --"; grep -A4 '^workers rx' "$TMP/router.log" | tail -5

echo "== IPv6 firewall off =="
start_router --ip6-firewall off
check "ping far host"                  ip netns exec nr-lan ping -6 -c 3 -W 2 2001:db8:9::9
if inbound6; then ok "inbound TCP reaches the LAN host"; else fail "inbound TCP reaches the LAN host"; fi
stop_router

echo "== port forwards, DMZ host, firewall rules =="
# The LAN namespace plays two hosts: .10 has a forwarded port, .11 is the DMZ host.
start_router --forward tcp:8022:192.168.77.10:2222 --forward udp:5354:192.168.77.10:5353 \
    --dmz-host 192.168.77.11 \
    --fw "out deny tcp from 192.168.77.10 to any port 8080" \
    --fw "in deny tcp to any port 2223" \
    --fw "in deny icmp from 100.64.9.9" \
    --fw "out deny udp to 2001:db8:9::9 port 5353" \
    --fw "in allow tcp to fd00:77::/64 port 2222"
ip -n nr-lan addr add 192.168.77.11/24 dev $LDEV
check "ping far host through NAT" ip netns exec nr-lan ping -c 3 -W 2 100.64.9.9
expect "forward: public port 8022 reaches port 2222 of the host, source address kept" \
    "198.51.100.1 192.168.77.10" inbound 198.51.100.2 8022 192.168.77.10 2222
check "forward: UDP round trip, the answer leaves from the public port" ip netns exec nr-wan python3 - <<'PY'
import socket, subprocess, sys, time
srv = subprocess.Popen(["ip", "netns", "exec", "nr-lan", "python3", "-c",
    "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('192.168.77.10', 5353));\n"
    "d, a = s.recvfrom(2048); s.sendto(d + b'|' + a[0].encode(), a)"])
time.sleep(0.5)
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(3)
c.connect(("198.51.100.2", 5354))   # connected: only an answer from that very endpoint is accepted
c.send(b"hello")
d = c.recv(2048)
srv.wait(timeout=3)
sys.exit(0 if d == b"hello|198.51.100.1" else 1)
PY
expect "DMZ host gets a port nobody else claims, port number kept" \
    "198.51.100.1 192.168.77.11" inbound 198.51.100.2 9000 192.168.77.11 9000
refused "in rule closes port 2223 of the DMZ host" inbound 198.51.100.2 2223 192.168.77.11 2223
refused "out rule stops host .10 from reaching port 8080" \
    ip netns exec nr-lan curl -sS --max-time 3 -o /dev/null http://100.64.9.9:8080/blob
: >"$TMP/http.log"
check "DMZ host downloads 20 MB (not covered by that rule)" \
    ip netns exec nr-lan curl -sS --interface 192.168.77.11 --max-time 60 -o "$TMP/got3" http://100.64.9.9:8080/blob
if cmp -s "$TMP/blob" "$TMP/got3"; then ok "downloaded file is identical"; else fail "downloaded file is identical"; fi
if grep -q '^198\.51\.100\.2 ' "$TMP/http.log"; then ok "server saw the public address"; else fail "server saw the public address"; fi
check "router answers a ping from outside" ip netns exec nr-wan ping -c 2 -W 2 198.51.100.2
refused "in rule: no answer to a ping from 100.64.9.9" ip netns exec nr-wan ping -c 2 -W 1 -I 100.64.9.9 198.51.100.2
expect "IPv6: allow rule opens port 2222 from outside" "2001:db8:51::1 $LAN6" inbound "$LAN6" 2222 :: 2222
refused "IPv6: other ports stay closed" inbound "$LAN6" 2224 :: 2224
check "IPv6: TCP download still works" ip netns exec nr-lan curl -sS -g --max-time 60 -o /dev/null "http://[2001:db8:9::9]:8080/blob"
refused "IPv6: out rule drops UDP to port 5353 of the far host" ip netns exec nr-lan python3 - <<'PY'
import socket, subprocess, sys, time
srv = subprocess.Popen(["ip", "netns", "exec", "nr-wan", "python3", "-c",
    "import socket; s=socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind(('2001:db8:9::9', 5353)); s.settimeout(3)\n"
    "try:\n    d, a = s.recvfrom(2048); s.sendto(d, a)\nexcept OSError: pass"])
time.sleep(0.5)
c = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); c.settimeout(2)
c.sendto(b"hello", ("2001:db8:9::9", 5353))
try: c.recvfrom(2048)
except OSError: srv.wait(); sys.exit(1)
PY
stop_router
echo "-- router statistics --"; grep -A5 '^workers rx' "$TMP/router.log" | tail -6

echo "== VLANs: LAN on VLAN 10, WAN on VLAN 832 =="
# Each namespace reaches the router through a VLAN interface on its tap, so
# it only sees frames carrying that tag, and everything it sends carries it.
LAN_VLAN=10 WAN_VLAN=832 start_router --lan-vlan 10 --wan-vlan 832
if grep -q 'LAN network 192.168.77.1/24: VLAN 10,' "$TMP/router.log" && grep -q 'WAN network 198.51.100.2/24: VLAN 832,' "$TMP/router.log"; then
    ok "router reports the VLAN of each network"; else fail "router reports the VLAN of each network"; fi
check "ping router LAN address"        ip netns exec nr-lan ping -c 2 -W 2 192.168.77.1
check "ping far host through NAT"      ip netns exec nr-lan ping -c 3 -W 2 100.64.9.9
check "ping far host with 4000 bytes (tagged fragments both ways)" ip netns exec nr-lan ping -c 2 -W 2 -s 4000 100.64.9.9
check "ping router WAN address from outside" ip netns exec nr-wan ping -c 2 -W 2 198.51.100.2
: >"$TMP/http.log"
# Full-size packets: the frames are 4 bytes longer than without a tag.
check "TCP download 20 MB" ip netns exec nr-lan curl -sS --max-time 60 -o "$TMP/got4" http://100.64.9.9:8080/blob
if cmp -s "$TMP/blob" "$TMP/got4"; then ok "downloaded file is identical"; else fail "downloaded file is identical"; fi
if grep -q '^198\.51\.100\.2 ' "$TMP/http.log"; then ok "server saw the public address"; else fail "server saw the public address"; fi
if [ -n "$LAN6" ]; then ok "LAN host got $LAN6 from a tagged router advertisement"
else fail "LAN host got an address from a tagged router advertisement"; fi
check "IPv6: ping far host"            ip netns exec nr-lan ping -6 -c 3 -W 2 2001:db8:9::9
check "IPv6: TCP download 20 MB" ip netns exec nr-lan curl -sS -g --max-time 60 -o "$TMP/got5" "http://[2001:db8:9::9]:8080/blob"
if cmp -s "$TMP/blob" "$TMP/got5"; then ok "downloaded file is identical"; else fail "downloaded file is identical"; fi
# The same subnet on the bare tap, without a tag: the router must not answer.
ip -n nr-lan addr del 192.168.77.10/24 dev $LDEV
ip -n nr-lan addr add 192.168.77.10/24 dev nrtap-lan
refused "untagged frames on the LAN port get no answer" ip netns exec nr-lan ping -c 2 -W 1 192.168.77.1
stop_router
if grep -q 'wrong_vlan [1-9]' "$TMP/router.log"; then ok "the untagged frames were counted as wrong_vlan"
else fail "the untagged frames were counted as wrong_vlan"; fi
echo "-- router statistics --"; grep -A4 '^workers rx' "$TMP/router.log" | tail -5

echo "== three LAN networks (VLAN 10, VLAN 20, stacked 7.30), WAN on stacked tags 100.832, priorities =="
# Each LAN network has its own namespace, holding only the VLAN interface of
# that network: nr-lan (VLAN 10), nr-lan2 (VLAN 20), nr-lan3 (VLAN 30 inside
# 802.1ad VLAN 7). The WAN namespace is behind VLAN 832 inside 802.1ad VLAN 100.
ip netns add nr-lan2; ip netns add nr-lan3
ip -n nr-lan2 link set lo up; ip -n nr-lan3 link set lo up
LAN_VLAN=10 WAN_VLAN=100.832 start_router --lan-vlan 10:2 --wan-vlan 100.832:6 \
    --lan-net 20:4=192.168.78.1/24,fd00:78::1/64 --lan-net 7.30=192.168.79.1/24
ip -n nr-wan -6 route add fd00:78::/64 via 2001:db8:51::2
D2=$(vlan_dev nr-lan nrtap-lan 20); ip -n nr-lan link set $D2 netns nr-lan2
D3=$(vlan_dev nr-lan nrtap-lan 7.30); ip -n nr-lan link set $D3 netns nr-lan3
ip -n nr-lan2 link set $D2 up; ip -n nr-lan2 addr add 192.168.78.10/24 dev $D2; ip -n nr-lan2 route add default via 192.168.78.1
ip -n nr-lan3 link set $D3 up; ip -n nr-lan3 addr add 192.168.79.10/24 dev $D3; ip -n nr-lan3 route add default via 192.168.79.1
if [ "$(grep -c '^LAN network' "$TMP/router.log")" = 3 ] && grep -q 'WAN network .*VLAN 832 inside VLAN 100 (outer tag type 0x88a8), priority 6' "$TMP/router.log"; then
    ok "router reports three LAN networks and the stacked WAN tags"; else fail "router reports three LAN networks and the stacked WAN tags"; fi
for ns in nr-lan nr-lan2 nr-lan3; do
    check "$ns: ping its router address"      ip netns exec $ns ping -c 2 -W 2 "$(ip -n $ns route show default | awk '{print $3}')"
    check "$ns: ping far host through NAT"    ip netns exec $ns ping -c 3 -W 2 100.64.9.9
    check "$ns: TCP download 20 MB (full-size frames)" ip netns exec $ns curl -sS --max-time 60 -o "$TMP/got-$ns" http://100.64.9.9:8080/blob
    if cmp -s "$TMP/blob" "$TMP/got-$ns"; then ok "$ns: downloaded file is identical"; else fail "$ns: downloaded file is identical"; fi
done
LAN6B=
for _ in $(seq 100); do
    LAN6B=$(ip -n nr-lan2 -6 -o addr show dev $D2 scope global -tentative | sed -n 's/.*inet6 \(fd00:78:[0-9a-f:]*\)\/64.*/\1/p' | head -1)
    [ -n "$LAN6B" ] && break
    sleep 0.1
done
if [ -n "$LAN6B" ] && [ -n "$LAN6" ]; then ok "each network got the prefix of its own advertisement ($LAN6, $LAN6B)"
else fail "each network got the prefix of its own advertisement (${LAN6:-none}, ${LAN6B:-none})"; fi
if ip -n nr-lan3 -6 -o addr show dev $D3 scope global | grep -q inet6; then fail "the network without a prefix got no advertisement"
else ok "the network without a prefix got no advertisement"; fi
check "nr-lan2: IPv6 ping far host"       ip netns exec nr-lan2 ping -6 -c 3 -W 2 2001:db8:9::9
check "nr-lan2: IPv6 TCP download 20 MB"  ip netns exec nr-lan2 curl -sS -g --max-time 60 -o "$TMP/got7" "http://[2001:db8:9::9]:8080/blob"
if cmp -s "$TMP/blob" "$TMP/got7"; then ok "downloaded file is identical"; else fail "downloaded file is identical"; fi
# The LAN networks are not routed to each other.
refused "VLAN 20 cannot reach a host of VLAN 10"     ip netns exec nr-lan2 ping -c 2 -W 1 192.168.77.10
refused "VLAN 10 cannot reach a host of VLAN 7.30"   ip netns exec nr-lan ping -c 2 -W 1 192.168.79.10
refused "VLAN 10 cannot reach VLAN 20 over IPv6"     ip netns exec nr-lan ping -6 -c 2 -W 1 "$LAN6B"
# What is on the wire, seen from the bare taps: types, priorities and VLANs of the tags.
sniff_tags nr-wan nrtap-wan 100 >"$TMP/tags-wan" & SNIFF=$!
sleep 0.3; ip netns exec nr-lan ping -c 2 -W 1 100.64.9.9 >/dev/null 2>&1; wait $SNIFF
expect "WAN frames: 802.1ad tag 100 and 802.1Q tag 832, both priority 6" "88a8 6 100 8100 6 832" cat "$TMP/tags-wan"
sniff_tags nr-lan nrtap-lan 20 >"$TMP/tags-lan" & SNIFF=$!
sleep 0.3; ip netns exec nr-lan2 ping -c 2 -W 1 100.64.9.9 >/dev/null 2>&1; wait $SNIFF
expect "frames to VLAN 20 carry priority 4" "8100 4 20" cat "$TMP/tags-lan"
sniff_tags nr-lan nrtap-lan 7 >"$TMP/tags-lan3" & SNIFF=$!
sleep 0.3; ip netns exec nr-lan3 ping -c 2 -W 1 100.64.9.9 >/dev/null 2>&1; wait $SNIFF
expect "frames to the stacked LAN network carry 802.1ad tag 7 and tag 30" "88a8 0 7 8100 0 30" cat "$TMP/tags-lan3"
stop_router
echo "-- router statistics --"; grep -A4 '^workers rx' "$TMP/router.log" | tail -5
ip netns del nr-lan2; ip netns del nr-lan3

echo "== VLAN on the WAN port only, with the shaper =="
WAN_VLAN=832 start_router --wan-vlan 832 --shape-down 20 --shape-up 20
check "ping through shaper" ip netns exec nr-lan ping -c 4 -W 2 100.64.9.9
SPEED=$(ip netns exec nr-lan curl -s --max-time 60 -o "$TMP/got6" -w '%{speed_download}' http://100.64.9.9:8080/blob)
MBIT=$(python3 -c "print(round($SPEED * 8 / 1e6, 1))")
if python3 -c "import sys; sys.exit(0 if 16 <= $MBIT <= 20.5 else 1)"; then ok "download rate $MBIT Mbit/s (limit 20)"; else fail "download rate $MBIT Mbit/s (limit 20)"; fi
if cmp -s "$TMP/blob" "$TMP/got6"; then ok "shaped download is identical"; else fail "shaped download is identical"; fi
# Upload goes out of the tagged port through the shaper core.
SPEED=$(ip netns exec nr-lan python3 - <<'PY'
import socket, subprocess, time
srv = subprocess.Popen(["ip", "netns", "exec", "nr-wan", "python3", "-c",
    "import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('100.64.9.9', 5001)); s.listen(1)\n"
    "c, _ = s.accept(); n = 0\n"
    "while True:\n    d = c.recv(65536)\n    if not d: break\n    n += len(d)\n"
    "print(n)"], stdout=subprocess.PIPE)
time.sleep(0.5)
c = socket.socket(); c.connect(("100.64.9.9", 5001))
t = time.time(); c.sendall(b"x" * 10000000); c.shutdown(socket.SHUT_WR)
got = int(srv.stdout.read().decode() or 0); dt = time.time() - t
print(got * 8 / dt / 1e6 if got == 10000000 else 0)
PY
)
MBIT=$(python3 -c "print(round(${SPEED:-0}, 1))")
if python3 -c "import sys; sys.exit(0 if 16 <= $MBIT <= 20.5 else 1)"; then ok "upload rate $MBIT Mbit/s (limit 20)"; else fail "upload rate $MBIT Mbit/s (limit 20)"; fi
stop_router
echo "-- router statistics --"; grep -A6 '^workers rx' "$TMP/router.log" | tail -6

echo "== 4 workers + shaper, both directions limited to 20 Mbit/s =="
start_router --shape-down 20 --shape-up 20
first_packet " (shaped)"
check "ping through shaper" ip netns exec nr-lan ping -c 4 -W 2 100.64.9.9
check "a 5000-byte datagram comes back whole through the shaper" big_udp 5000
SPEED=$(ip netns exec nr-lan curl -s --max-time 60 -o "$TMP/got2" -w '%{speed_download}' http://100.64.9.9:8080/blob)
MBIT=$(python3 -c "print(round($SPEED * 8 / 1e6, 1))")
if python3 -c "import sys; sys.exit(0 if 16 <= $MBIT <= 20.5 else 1)"; then ok "download rate $MBIT Mbit/s (limit 20)"; else fail "download rate $MBIT Mbit/s (limit 20)"; fi
if cmp -s "$TMP/blob" "$TMP/got2"; then ok "shaped download is identical"; else fail "shaped download is identical"; fi
ip netns exec nr-lan ping -6 -c 2 -W 2 2001:db8:9::9 >/dev/null 2>&1
SPEED=$(ip netns exec nr-lan curl -s -g --max-time 60 -o /dev/null -w '%{speed_download}' "http://[2001:db8:9::9]:8080/blob")
MBIT=$(python3 -c "print(round($SPEED * 8 / 1e6, 1))")
if python3 -c "import sys; sys.exit(0 if 16 <= $MBIT <= 20.5 else 1)"; then ok "IPv6 download rate $MBIT Mbit/s (limit 20)"; else fail "IPv6 download rate $MBIT Mbit/s (limit 20)"; fi
# Latency under load: ping while a download saturates the shaper.
ip netns exec nr-lan curl -s --max-time 30 -o /dev/null http://100.64.9.9:8080/blob &
LOAD_PID=$!
sleep 1
RTT=$(ip netns exec nr-lan ping -c 10 -i 0.2 -W 2 100.64.9.9 | sed -n 's/.*= [0-9.]*\/\([0-9.]*\)\/.*/\1/p')
wait $LOAD_PID
if python3 -c "import sys; sys.exit(0 if 0 < float('${RTT:-0}') < 30 else 1)"; then ok "average ping under load ${RTT} ms"; else fail "average ping under load ${RTT:-none} ms"; fi
stop_router
held 3
echo "-- router statistics --"; grep -A6 '^workers rx' "$TMP/router.log" | tail -6

echo "== jumbo frames on the LAN: MTU 9000 there, 1500 on the WAN =="
start_router --lan-mtu 9000
if grep -q 'LAN port 0: MTU 9000, one frame per buffer' "$TMP/router.log"; then ok "router reports the MTU of the LAN port"
else fail "router reports the MTU of the LAN port"; fi
ip -n nr-lan link set nrtap-lan mtu 9000
check "ping router LAN address with 8000 bytes"   ip netns exec nr-lan ping -c 2 -W 2 -M do -s 8000 192.168.77.1
check "IPv6: ping router LAN address with 8000 bytes" ip netns exec nr-lan ping -6 -c 2 -W 2 -s 8000 fd00:77::1
# Sent in one 3028-byte packet that routers may fragment: the router does, and
# the far host puts the three fragments together.
check "a 3000-byte datagram that may be fragmented arrives whole" ip netns exec nr-lan python3 - <<'PY'
import socket, subprocess, sys, time
srv = subprocess.Popen(["ip", "netns", "exec", "nr-wan", "python3", "-c",
    "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('100.64.9.9', 5353)); s.settimeout(4)\n"
    "d, a = s.recvfrom(65535); s.sendto(b'%d %d|' % (len(d), sum(d)) + a[0].encode(), a)"])
time.sleep(0.5)
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(3)
c.setsockopt(socket.IPPROTO_IP, 10, 0)   # IP_MTU_DISCOVER = IP_PMTUDISC_DONT: "don't fragment" is not set
data = bytes(i * 7 % 251 for i in range(3000))
c.sendto(data, ("100.64.9.9", 5353))
try: d, _ = c.recvfrom(2048)
except OSError: d = b""
srv.wait(timeout=6)
sys.exit(0 if d == b"%d %d|198.51.100.2" % (3000, sum(data)) else 1)
PY
# "Don't fragment" set: the router answers with the size that passes. To the
# gateway, so that what the host learns here does not change the checks above.
if ip netns exec nr-lan ping -c 1 -W 2 -M do -s 3000 198.51.100.1 2>&1 | grep -qi "From 192.168.77.1.*frag needed.*mtu = 1500"; then
    ok "a 3000-byte packet that must not be fragmented gets \"fragmentation needed, MTU 1500\""
else fail "a 3000-byte packet that must not be fragmented gets \"fragmentation needed, MTU 1500\""; fi
if ip netns exec nr-lan ping -6 -c 1 -W 2 -s 3000 2001:db8:51::1 2>&1 | grep -qi "From fd00:77::1.*too big.*mtu=1500"; then
    ok "IPv6: a 3000-byte packet gets \"packet too big, MTU 1500\""
else fail "IPv6: a 3000-byte packet gets \"packet too big, MTU 1500\""; fi
# 20000 bytes leave the LAN host as three fragments of up to 9000 bytes, which
# the router cuts further; the answer comes back in 1500-byte fragments.
check "a 20000-byte datagram comes back whole (jumbo fragments cut again)" big_udp 20000
# TCP needs none of this: each end announces the segment size its own link takes.
check "TCP download 20 MB" ip netns exec nr-lan curl -sS --max-time 60 -o "$TMP/got8" http://100.64.9.9:8080/blob
if cmp -s "$TMP/blob" "$TMP/got8"; then ok "downloaded file is identical"; else fail "downloaded file is identical"; fi
check "IPv6: TCP download 20 MB" ip netns exec nr-lan curl -sS -g --max-time 60 -o "$TMP/got9" "http://[2001:db8:9::9]:8080/blob"
if cmp -s "$TMP/blob" "$TMP/got9"; then ok "downloaded file is identical"; else fail "downloaded file is identical"; fi
stop_router
TOOBIG=$(sed -n 's/.* too_big \([0-9]*\).*/\1/p' "$TMP/router.log" | tail -1)
FRAGS=$(sed -n 's/.* frag_out \([0-9]*\).*/\1/p' "$TMP/router.log" | tail -1)
if [ "${TOOBIG:-0}" -ge 2 ] && [ "${FRAGS:-0}" -ge 1 ]; then ok "counted: too_big $TOOBIG, frag_out $FRAGS"
else fail "counted: too_big ${TOOBIG:-none}, frag_out ${FRAGS:-none}"; fi
echo "-- router statistics --"; grep -A4 '^workers rx' "$TMP/router.log" | tail -5

echo
[ "$FAILS" -eq 0 ] && echo "all end-to-end checks passed" || echo "$FAILS end-to-end check(s) failed"
exit "$FAILS"
