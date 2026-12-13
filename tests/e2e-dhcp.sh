#!/bin/bash
# End-to-end test of an uplink whose addresses come from the provider, with
# real kernel network stacks and no physical NIC:
#
#   namespace nd-lan (a LAN host)  <-- tap -->  natrouter  <-- tap, VLAN 832 -->  namespace nd-wan
#   192.168.77.10                               address by DHCP,                 tests/fake-provider.py:
#   IPv6 address from the router's              prefix by DHCPv6,                DHCP and DHCPv6 servers,
#   advertisement, in the /64 number 7          gateway from its                 a router that advertises itself;
#   of the delegated prefix                     advertisement                    "internet" host 100.99.9.9
#                                                                                and 2001:db8:9::9
#
# The provider answers only a box it knows: its MAC address, the options it
# sends, and 802.1p priority 6 on its DHCP and DHCPv6 messages (--wan-mac,
# --wan-dhcp-option, --wan-dhcp6-option, --wan-dhcp-prio). The leases are
# short (20 s, 40 s for the prefix), so the test also sees them renewed,
# changed by the provider, run out, and come back. It takes about 3 minutes.
#
# Run as root:  sudo tests/e2e-dhcp.sh [path/to/natrouter]
# or without root, in a user namespace:
#   unshare -Urnm bash -c 'mount -t tmpfs tmpfs /run && tests/e2e-dhcp.sh'
set -u
export LC_ALL=C
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${1:-$HERE/../build/natrouter}
TMP=$(mktemp -d)
FAILS=0
ROUTER_PID=
PROVIDER_PID=
SRV_PIDS=
BOX=02:11:22:33:44:55
ROUTER_LL=fe80::11:22ff:fe33:4455            # what the router makes of that MAC address
export AUTH_HEX=00000000000000000000001a0900000558010341010d6674692f61626364656667   # made up

ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }
check() { local name=$1; shift; if "$@" >"$TMP/last.log" 2>&1; then ok "$name"; else fail "$name"; sed 's/^/        /' "$TMP/last.log" | tail -5; fi; }
# Waits until a line of the router's output matches, SECONDS at most.
wait_log() {  # SECONDS PATTERN [FROM_LINE]
    local from=${3:-1}
    for _ in $(seq $(($1 * 5))); do
        tail -n +"$from" "$TMP/router.log" | grep -qE "$2" && return 0
        sleep 0.2
    done
    return 1
}
lines() { wc -l <"$TMP/router.log"; }
# Counts the provider's log entries that a Python condition on `e` holds for, from line FROM on.
seen() {  # CONDITION [FROM_LINE]
    python3 - "$TMP/state/log" "$1" "${2:-1}" <<'PY'
import json, sys
n = 0
for i, line in enumerate(open(sys.argv[1]), 1):
    if i < int(sys.argv[3]): continue
    e = json.loads(line)
    o = e.get("opts", {})
    if eval(sys.argv[2]): n += 1
print(n)
PY
}
plines() { wc -l <"$TMP/state/log"; }

stop_router() {
    [ -n "$ROUTER_PID" ] && kill -INT "$ROUTER_PID" 2>/dev/null && wait "$ROUTER_PID" 2>/dev/null
    ROUTER_PID=
}
stop_provider() {
    [ -n "$PROVIDER_PID" ] && kill "$PROVIDER_PID" 2>/dev/null && wait "$PROVIDER_PID" 2>/dev/null
    PROVIDER_PID=
}
cleanup() {
    stop_router
    stop_provider
    [ -n "$SRV_PIDS" ] && kill $SRV_PIDS 2>/dev/null
    for ns in nd-lan nd-wan; do
        for p in $(ip netns pids $ns 2>/dev/null); do kill "$p" 2>/dev/null; done
        ip netns del $ns 2>/dev/null
    done
    rm -rf "$TMP"
}
trap cleanup EXIT

cat >"$TMP/router.conf" <<CONF
eal --no-huge -m 1024 --no-pci --in-memory --no-telemetry -l 0-5 --log-level 5
eal --vdev net_tap0,iface=ndtap-lan --vdev net_tap1,iface=ndtap-wan   # port 0 is the LAN, port 1 the WAN

lan-ip 192.168.77.1/24
lan-ip6 pd:7
wan-vlan 832
wan-mac $BOX
wan-ip dhcp
wan-nd-prio 6
wan-dhcp-option 60=str:sagem
wan-dhcp-option 77=hex:2b,str:FSVDSL_livebox.Internet.softathome.Livebox7
wan-dhcp-option 90=hex:$AUTH_HEX
wan-dhcp6 on
wan-dhcp6-option 11=hex:$AUTH_HEX
wan-dhcp6-option 15=hex:002b,str:FSVDSL_livebox.Internet.softathome.Livebox7
wan-dhcp6-option 16=hex:0000040E0005736167656D
stats-interval 0
CONF

start_provider() {
    ip netns exec nd-wan python3 "$HERE/fake-provider.py" ndtap-wan 832 $BOX "$TMP/state" 2>>"$TMP/provider.err" &
    PROVIDER_PID=$!
}
start_router() {  # extra application arguments in "$@"
    "$BIN" -- --config "$TMP/router.conf" "$@" >"$TMP/router.log" 2>&1 &
    ROUTER_PID=$!
    # Until it says it runs: a TAP device moved away while the router still
    # sets up its queues makes it fail at start.
    for _ in $(seq 100); do
        grep -q '^dpdk-nat-router: ' "$TMP/router.log" && break
        kill -0 "$ROUTER_PID" 2>/dev/null || break
        sleep 0.1
    done
    if ! grep -q '^dpdk-nat-router: ' "$TMP/router.log"; then
        echo "the router did not start:"; sed 's/^/    /' "$TMP/router.log"; exit 1
    fi
    # The kernel takes a device down before it moves it to another namespace,
    # and afterwards the router cannot see it: it is paused during the moves,
    # so that it does not read "link down" at that moment and for good.
    kill -STOP "$ROUTER_PID"
    for _ in $(seq 100); do grep -q '^State:.*stopped' /proc/"$ROUTER_PID"/status && break; sleep 0.01; done
    ip link set ndtap-lan netns nd-lan
    ip link set ndtap-wan netns nd-wan
    kill -CONT "$ROUTER_PID"
    # The kernel end of each tap gets a MAC address of its own: the router keeps the one it was given.
    ip -n nd-lan link set ndtap-lan address 02:00:00:77:00:10
    ip -n nd-lan link set ndtap-lan up
    ip -n nd-lan addr add 192.168.77.10/24 dev ndtap-lan
    ip -n nd-lan route add default via 192.168.77.1
    ip -n nd-wan link set ndtap-wan address 02:00:00:51:00:01
    ip -n nd-wan link set ndtap-wan up
    ip -n nd-wan link add link ndtap-wan name ndtap-wan.832 type vlan id 832
    ip -n nd-wan link set ndtap-wan.832 up
    ip -n nd-wan addr add 100.64.0.1/22 dev ndtap-wan.832
    ip -n nd-wan addr add fe80::1/64 dev ndtap-wan.832 nodad
    # Both prefixes the provider delegates in this test are routed to the box.
    ip -n nd-wan -6 route add 2001:db8:aa00::/56 via $ROUTER_LL dev ndtap-wan.832
    ip -n nd-wan -6 route add 2001:db8:bb00::/56 via $ROUTER_LL dev ndtap-wan.832
}
# The global IPv6 address of the LAN host inside PREFIX (a text prefix of the address), or nothing.
lan6() {  # PREFIX [FLAG to require, e.g. deprecated]
    ip -n nd-lan -6 -o addr show dev ndtap-lan scope global -tentative | grep "${2:-}" |
        sed -n "s/.*inet6 \($1[0-9a-f:]*\)\/64.*/\1/p" | head -1
}
wait_lan6() {  # PREFIX SECONDS
    for _ in $(seq $(($2 * 5))); do [ -n "$(lan6 "$1")" ] && return 0; sleep 0.2; done
    return 1
}
# The source address the "internet" host sees for a connection of the LAN host.
whoami4() { ip netns exec nd-lan curl -sS --max-time 4 http://100.99.9.9:8081/; }
whoami6() { ip netns exec nd-lan curl -sS -g --max-time 4 "http://[2001:db8:9::9]:8081/"; }

mkdir "$TMP/state"
echo 100.64.3.7 >"$TMP/state/addr4"
echo 2001:db8:aa00::/56 >"$TMP/state/prefix6"
: >"$TMP/state/log"
for ns in nd-lan nd-wan; do
    for p in $(ip netns pids $ns 2>/dev/null); do kill "$p" 2>/dev/null; done
    ip netns del $ns 2>/dev/null
done
ip netns add nd-lan; ip netns add nd-wan
ip -n nd-lan link set lo up; ip -n nd-wan link set lo up
ip -n nd-wan addr add 100.99.9.9/32 dev lo
ip -n nd-wan addr add 2001:db8:9::9/128 dev lo nodad
head -c 5000000 /dev/urandom >"$TMP/blob"
(cd "$TMP" && exec ip netns exec nd-wan python3 -m http.server 8080 --bind 100.99.9.9 >"$TMP/http.log" 2>&1) &
SRV_PIDS=$!
(cd "$TMP" && exec ip netns exec nd-wan python3 -m http.server 8080 --bind 2001:db8:9::9 >"$TMP/http6.log" 2>&1) &
SRV_PIDS="$SRV_PIDS $!"
# Answers every connection with the address it came from.
ip netns exec nd-wan python3 - <<'PY' &
import socket, threading
def serve(family, addr):
    s = socket.socket(family); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, 8081)); s.listen(16)
    while True:
        c, peer = s.accept()
        c.recv(2048)
        body = peer[0].encode()
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        c.close()
threading.Thread(target=serve, args=(socket.AF_INET6, "2001:db8:9::9"), daemon=True).start()
serve(socket.AF_INET, "100.99.9.9")
PY
SRV_PIDS="$SRV_PIDS $!"

echo "== a box the provider does not know: no priority on its DHCP messages =="
start_router
start_provider
sleep 9
if [ "$(seen "e['proto']=='dhcp4' and e['type']==1 and e['refused']=='priority 0, not 6'")" -ge 1 ]; then ok "the provider sees the DISCOVER and ignores it (priority 0)"
else fail "the provider sees the DISCOVER and ignores it (priority 0)"; tail -3 "$TMP/state/log"; fi
if grep -q "address 100.64" "$TMP/router.log"; then fail "the router has no address"; else ok "the router has no address"; fi
check "the router says it is asking" grep -q "^uplink wan: asking for an address by DHCP" "$TMP/router.log"
if ip netns exec nd-lan ping -c 1 -W 1 100.99.9.9 >/dev/null 2>&1; then fail "nothing is forwarded without an address"; else ok "nothing is forwarded without an address"; fi
kill -USR1 "$ROUTER_PID"; sleep 0.5
check "the statistics say so" grep -qE "from the provider: wan no address yet \(DHCP\).*no_addr [1-9]" "$TMP/router.log"
stop_provider
stop_router
ip netns exec nd-wan ip link del ndtap-wan.832 2>/dev/null

echo "== the box the provider knows =="
: >"$TMP/state/log"
start_router --wan-dhcp-prio 6
start_provider
if wait_log 40 "^uplink wan: address 100.64.3.7/22, gateway 100.64.0.1, by DHCP from 100.64.0.1, lease 20 s"; then ok "address by DHCP"
else fail "address by DHCP"; sed 's/^/        /' "$TMP/router.log" | tail -8; tail -3 "$TMP/state/log"; fi
check "the port has the MAC address of the box" grep -qi "MAC address.*$BOX" "$TMP/router.log"
[ "$(seen "e['proto']=='dhcp4' and e['type']==1 and not e['refused'] and e['prio']==6 and e['tos']==0xc0 and e['to']=='everyone'")" -ge 1 ] &&
    ok "DISCOVER: MAC address, options 60, 61, 77 and 90, priority 6" || fail "DISCOVER as the box sends it"
[ "$(seen "e['proto']=='dhcp4' and e['type']==3 and not e['refused'] and e['prio']==6 and o.get('50')=='6440 0307'.replace(' ','')")" -ge 1 ] &&
    ok "REQUEST for the address offered, with the same options" || fail "REQUEST for the address offered"
check "ping the internet host" ip netns exec nd-lan ping -c 3 -i 0.2 -W 2 100.99.9.9
[ "$(whoami4)" = 100.64.3.7 ] && ok "TCP leaves from the leased address" || fail "TCP leaves from the leased address: $(whoami4)"
check "TCP download 5 MB" ip netns exec nd-lan curl -sS --max-time 30 -o "$TMP/got" http://100.99.9.9:8080/blob
check "download is intact" cmp "$TMP/blob" "$TMP/got"
check "the router answers a ping to its address" ip netns exec nd-wan ping -c 2 -i 0.2 -W 2 100.64.3.7

if wait_log 20 "^uplink wan: IPv6 prefix 2001:db8:aa00::/56 delegated by DHCPv6, valid 40 s, preferred 20 s"; then ok "prefix by DHCPv6"
else fail "prefix by DHCPv6"; sed 's/^/        /' "$TMP/router.log" | tail -8; fi
check "the LAN network has its /64 of it" grep -q "^LAN network 0: IPv6 address 2001:db8:aa00:7::1/64, from the delegated prefix" "$TMP/router.log"
if wait_log 10 "^uplink wan: IPv6 gateway fe80::1, from its router advertisement"; then ok "IPv6 gateway from the provider's advertisement"
else fail "IPv6 gateway from the provider's advertisement"; fi
[ "$(seen "e['proto']=='dhcp6' and e['type']==1 and not e['refused'] and e['prio']==6 and e['tclass']==0xc0 and e['hlim']==1 and e['prefix']=='::/56'")" -ge 1 ] &&
    ok "SOLICIT: identifier of the box, options 11, 15 and 16, a /56 wished for, priority 6" || fail "SOLICIT as the box sends it"
[ "$(seen "e['proto']=='dhcp6' and e['type']==3 and not e['refused'] and e['prio']==6 and e['prefix']=='2001:db8:aa00::/56' and e['server']")" -ge 1 ] &&
    ok "REQUEST for the prefix advertised, to its server" || fail "REQUEST for the prefix advertised"
if wait_lan6 2001:db8:aa00:7: 10; then ok "the LAN host has an address in the delegated prefix ($(lan6 2001:db8:aa00:7:))"
else fail "the LAN host has an address in the delegated prefix"; ip -n nd-lan -6 addr show dev ndtap-lan; fi
check "the LAN host has the router as IPv6 gateway" sh -c "ip -n nd-lan -6 route show default | grep -q 'via fe80::'"
check "ping6 the internet host" ip netns exec nd-lan ping -6 -c 3 -i 0.2 -W 2 2001:db8:9::9
case "$(whoami6)" in 2001:db8:aa00:7:*) ok "IPv6 leaves from the host's own address, untranslated";; *) fail "IPv6 source: $(whoami6)";; esac
check "TCP download 5 MB over IPv6" ip netns exec nd-lan curl -sS -g --max-time 30 -o "$TMP/got6" "http://[2001:db8:9::9]:8080/blob"
check "download is intact" cmp "$TMP/blob" "$TMP/got6"
check "the router answers a ping to its LAN address" ip netns exec nd-lan ping -6 -c 2 -i 0.2 -W 2 2001:db8:aa00:7::1

# What the router says itself has priority 6, what it forwards has the priority of the VLAN (0).
[ "$(seen "e['proto'] in ('dhcp4','dhcp6') and e['prio']!=6")" -eq 0 ] && ok "every DHCP and DHCPv6 message has priority 6" || fail "a DHCP message without priority 6"
[ "$(seen "e['proto']=='arp' and e['prio']==6")" -ge 1 ] && [ "$(seen "e['proto']=='arp' and e['prio']!=6")" -eq 0 ] &&
    ok "ARP has priority 6 (--wan-nd-prio)" || fail "ARP priority: $(seen "e['proto']=='arp' and e['prio']==6") with 6, $(seen "e['proto']=='arp' and e['prio']!=6") without"
[ "$(seen "e['proto']=='nd' and e['prio']==6")" -ge 1 ] && [ "$(seen "e['proto']=='nd' and e['prio']!=6")" -eq 0 ] &&
    ok "neighbour discovery has priority 6" || fail "neighbour discovery priority"
[ "$(seen "e['proto']=='traffic4' and e['prio']==0")" -ge 10 ] && [ "$(seen "e['proto'] in ('traffic4','traffic6') and e['prio']!=0")" -eq 0 ] &&
    [ "$(seen "e['proto']=='traffic6' and e['prio']==0")" -ge 10 ] && ok "the traffic has priority 0" || fail "traffic priority"

echo "== renewals =="
P0=$(plines)
sleep 13
[ "$(seen "e['proto']=='dhcp4' and e['type']==3 and e['to']=='server' and e['ciaddr']=='100.64.3.7' and e['prio']==6 and not e['refused']" "$P0")" -ge 1 ] &&
    ok "the lease is renewed with the server, from the address" || fail "DHCP renewal"
[ "$(seen "e['proto']=='dhcp6' and e['type']==5 and e['prefix']=='2001:db8:aa00::/56' and e['prio']==6 and not e['refused']" "$P0")" -ge 1 ] &&
    ok "the delegation is renewed" || fail "DHCPv6 renewal"
[ "$(grep -c '^uplink wan: address' "$TMP/router.log")" -eq 1 ] && [ "$(grep -c 'delegated by DHCPv6' "$TMP/router.log")" -eq 1 ] &&
    ok "nothing changed for the router" || fail "a renewal was taken for a change"
# A connection that stays open across renewals keeps working: the mappings are not touched.
ip netns exec nd-lan python3 - >"$TMP/long.log" 2>&1 <<'PY' &
import socket, time
s = socket.create_connection(("100.99.9.9", 8081), timeout=5)
time.sleep(24)                     # two renewals of a 20 s lease
s.sendall(b"GET / HTTP/1.0\r\n\r\n")
print(s.recv(2048).decode().split("\r\n\r\n")[1])
PY
LONG_PID=$!
sleep 25
wait $LONG_PID
[ "$(cat "$TMP/long.log")" = 100.64.3.7 ] && ok "a connection open across two renewals still works" || fail "a connection across renewals: $(cat "$TMP/long.log")"
check "IPv6 still works" ip netns exec nd-lan ping -6 -c 2 -i 0.2 -W 2 2001:db8:9::9

echo "== the provider changes the address and the prefix =="
L0=$(lines)
echo 100.64.3.99 >"$TMP/state/addr4"
echo 2001:db8:bb00::/56 >"$TMP/state/prefix6"
if wait_log 15 "^uplink wan: the DHCP server 100.64.0.1 refused 100.64.3.7" "$L0"; then ok "the renewal of the old address is refused"
else fail "the renewal of the old address is refused"; fi
if wait_log 20 "^uplink wan: address 100.64.3.99/22, gateway 100.64.0.1" "$L0"; then ok "the router takes the new address"
else fail "the router takes the new address"; sed 's/^/        /' "$TMP/router.log" | tail -6; fi
[ "$(whoami4)" = 100.64.3.99 ] && ok "TCP leaves from the new address" || fail "TCP after the change: $(whoami4)"
check "the router answers a ping to the new address" ip netns exec nd-wan ping -c 2 -i 0.2 -W 2 100.64.3.99
if wait_log 15 "^uplink wan: IPv6 prefix 2001:db8:bb00::/56 delegated by DHCPv6" "$L0"; then ok "the router takes the new prefix"
else fail "the router takes the new prefix"; sed 's/^/        /' "$TMP/router.log" | tail -6; fi
if wait_lan6 2001:db8:bb00:7: 10; then ok "the LAN host has an address in the new prefix"
else fail "the LAN host has an address in the new prefix"; ip -n nd-lan -6 addr show dev ndtap-lan; fi
sleep 1
[ -n "$(lan6 2001:db8:aa00:7: deprecated)" ] && ok "its address in the old prefix is deprecated" || { fail "its address in the old prefix is deprecated"; ip -n nd-lan -6 addr show dev ndtap-lan; }
case "$(whoami6)" in 2001:db8:bb00:7:*) ok "IPv6 leaves from the address in the new prefix";; *) fail "IPv6 source after the change: $(whoami6)";; esac

echo "== the provider goes silent, then comes back =="
L0=$(lines)
stop_provider
if wait_log 30 "^uplink wan: the DHCP lease of 100.64.3.99 ran out and was not renewed, the address is gone" "$L0"; then ok "the lease runs out"
else fail "the lease runs out"; fi
if ip netns exec nd-lan ping -c 1 -W 1 100.99.9.9 >/dev/null 2>&1; then fail "nothing is forwarded after it"; else ok "nothing is forwarded after it"; fi
if wait_log 30 "^uplink wan: the delegated prefix 2001:db8:bb00::/56 ran out and was not renewed, it is gone" "$L0"; then ok "the delegation runs out"
else fail "the delegation runs out"; fi
L0=$(lines)
start_provider
if wait_log 70 "^uplink wan: address 100.64.3.99/22" "$L0"; then ok "the address comes back when the provider answers again"
else fail "the address comes back"; sed 's/^/        /' "$TMP/router.log" | tail -6; fi
if wait_log 130 "^uplink wan: IPv6 prefix 2001:db8:bb00::/56 delegated by DHCPv6" "$L0"; then ok "and the prefix"
else fail "the prefix comes back"; sed 's/^/        /' "$TMP/router.log" | tail -6; fi
check "IPv4 works again" ip netns exec nd-lan ping -c 2 -i 0.2 -W 2 100.99.9.9
wait_lan6 2001:db8:bb00:7: 10
sleep 1
check "IPv6 works again" ip netns exec nd-lan ping -6 -c 2 -i 0.2 -W 2 2001:db8:9::9

kill -USR1 "$ROUTER_PID"; sleep 0.5
check "the statistics name the address, the prefix and the gateway" \
    grep -qE "from the provider: wan 100.64.3.99/22 gateway 100.64.0.1 \(DHCP, lease 20 s\), wan prefix 2001:db8:bb00::/56 \(DHCPv6\), IPv6 gateway fe80::1 \| dhcp tx [0-9]+ rx [0-9]+" "$TMP/router.log"
check "no packet for the clients was lost between workers" sh -c "grep -E 'handoff [0-9]+ \(of which' '$TMP/router.log' | tail -1 | grep -q ', drop 0)'"
stop_provider
stop_router
[ -s "$TMP/provider.err" ] && { fail "the provider script had errors"; sed 's/^/        /' "$TMP/provider.err" | tail -5; }

echo
[ "$FAILS" -eq 0 ] && echo "all end-to-end checks passed" || echo "$FAILS end-to-end check(s) failed"
exit "$FAILS"
