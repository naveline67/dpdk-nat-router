#!/bin/bash
# Live test with one cable: the WAN side is a real NIC port on a real network,
# the LAN side is a TAP device whose other end is a network namespace acting
# as a LAN host. Shows the NIC steering inbound Internet traffic.
#
#   sudo tests/live-wan-test.sh PCI_ADDR WAN_IP/LEN GATEWAY [LCORES [router options]]
#   sudo tests/live-wan-test.sh 0000:04:00.1 192.168.1.250/24 192.168.1.1
#
# With HUGE=1 in the environment (sudo HUGE=1 tests/live-wan-test.sh ...) the
# router takes the machine's hugepages; without, it runs on ordinary memory.
# IDLE_PING=ADDRESS: the host whose answers time a packet after a pause, in
# place of the gateway (a host of the WAN network that answers evenly).
# MIXED=1: a third port that has no interrupts (a null device, with a LAN
# network nobody is on) beside the two that have: the lcores then sleep by
# the clock, with the card started for interrupts all the same.
#
# The port must already be bound to vfio-pci. WAN_IP must be a free address.
set -u
export LC_ALL=C
[ $# -ge 3 ] || { sed -n '2,12p' "$0"; exit 2; }
PCI=$1; WANIP=$2; GW=$3; LCORES=${4:-2-6}
BIN=$(dirname "$0")/../build/natrouter
TMP=$(mktemp -d); FAILS=0; ROUTER_PID=
ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }
check() { local name=$1; shift; if "$@" >"$TMP/last.log" 2>&1; then ok "$name"; else fail "$name"; sed 's/^/        /' "$TMP/last.log" | tail -4; fi; }
stop_router() {
    [ -n "$ROUTER_PID" ] && kill -INT "$ROUTER_PID" 2>/dev/null && wait "$ROUTER_PID" 2>/dev/null
    ROUTER_PID=
}
cleanup() {
    stop_router
    ip netns del nr-lan 2>/dev/null
    rm -rf /etc/netns/nr-lan "$TMP"
}
trap cleanup EXIT
NS="ip netns exec nr-lan"

ip netns del nr-lan 2>/dev/null; ip netns add nr-lan; ip -n nr-lan link set lo up
mkdir -p /etc/netns/nr-lan; echo "nameserver 1.1.1.1" >/etc/netns/nr-lan/resolv.conf
# Without hugepages VFIO allows about 250 MB, hence the small session table.
# With HUGE=1 the EAL takes hugepages, which must be free (about 250 MB).
MEM="--no-huge -m 240 --iova-mode=va"; [ "${HUGE:-0}" = 1 ] && MEM=
MIXDEV=; MIXNET=()
[ "${MIXED:-0}" = 1 ] && { MIXDEV="--vdev net_null0,no-rx=1"; MIXNET=(--lan-net "untagged=192.168.78.1/24 port=net_null0"); }
"$BIN" -l "$LCORES" $MEM --in-memory --no-telemetry --log-level 5 \
    -a "$PCI" --vdev net_tap0,iface=nrtap-lan $MIXDEV -- \
    --lan-port net_tap0 --wan-port "$PCI" --lan-ip 192.168.77.1/24 --wan-ip "$WANIP" --wan-gw "$GW" \
    --max-sessions 65536 --stats-interval 0 "${MIXNET[@]}" "${@:5}" >"$TMP/router.log" 2>&1 &
ROUTER_PID=$!
for _ in $(seq 100); do ip link show nrtap-lan >/dev/null 2>&1 && break; sleep 0.1; done
ip link set nrtap-lan netns nr-lan || { cat "$TMP/router.log"; exit 1; }
ip -n nr-lan link set nrtap-lan address 02:00:00:77:00:10
ip -n nr-lan addr add 192.168.77.10/24 dev nrtap-lan
ip -n nr-lan link set nrtap-lan up
ip -n nr-lan route add default via 192.168.77.1
# Link negotiation on a copper port takes several seconds.
for _ in $(seq 200); do grep -q '^WAN port link up' "$TMP/router.log" && break; sleep 0.1; done
grep -q '^WAN port link up' "$TMP/router.log" || { echo "WAN port has no link"; exit 1; }
grep -E ' port |worker\(s\)' "$TMP/router.log"
# A switch port usually needs a few seconds after link-up before it forwards.
T0=$(date +%s.%N); UP=
for _ in $(seq 40); do
    if $NS ping -c 1 -W 1 "$GW" >/dev/null 2>&1; then UP=$(python3 -c "print(round($(date +%s.%N) - $T0, 1))"); break; fi
    sleep 0.3
done
[ -n "$UP" ] && echo "  gateway first answered $UP s after link-up" || echo "  gateway never answered"

check "ping the gateway $GW"            $NS ping -c 4 -W 2 "$GW"
# How the lcores idle, and what a packet after a pause waits for them. The
# port is on a real network, whose broadcasts wake the router as they
# please: the numbers are printed, not judged. One thing is: a frame that
# the card receives must reach its lcore at once, however the lcores idle.
# A wait that only its time ended (10 ms) would hold each answer 5 ms on
# average; and a card whose queue interrupts were turned off keeps a frame
# until the next one comes (the X710: 18 ms on average, seen with MIXED=1).
echo "-- idle --"
grep '^idle' "$TMP/router.log" | sed 's/^/  /'
"$(dirname "$0")/idle-report.py" "$ROUTER_PID" 5 | sed 's/^/  /'
IDLE_PING=${IDLE_PING:-$GW}
pings() { $NS ping "$@" -q "$IDLE_PING" | sed -n 's/.*= \([0-9.\/]*\) ms.*/\1/p'; }
SPARSE=$(pings -i 0.2 -c 30); CLOSE=$(pings -i 0.01 -c 300)
echo "  ping $IDLE_PING, min/avg/max/mdev in ms: every 200 ms ${SPARSE:-no answer}; every 10 ms ${CLOSE:-no answer}"
AVG=$(echo "${SPARSE:-0/999}" | cut -d/ -f2)
if python3 -c "import sys; sys.exit(0 if $AVG < 3 else 1)"; then ok "a frame on the card reaches its lcore at once: sparse pings answered in $AVG ms on average"
else fail "a frame on the card reaches its lcore at once: sparse pings take $AVG ms on average"; fi
check "ping 1.1.1.1"                    $NS ping -c 3 -W 2 1.1.1.1
# Asked straight to a server outside: the system resolver would answer through
# the host's own resolver service, which a namespace shares, and not through the router.
check "DNS lookup over UDP"             $NS sh -c 'dig +short +time=2 +tries=2 @1.1.1.1 speed.cloudflare.com A | grep -q .'
check "60 UDP sockets, three remotes each" $NS python3 - <<'PY'
import socket, sys
q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
good = 0
for i in range(60):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    for r in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):          # same socket, three remotes: one mapping
        s.sendto(q, (r, 53))
    try:
        got = {s.recvfrom(2048)[1][0] for _ in range(3)}
        good += len(got) == 3
    except socket.timeout:
        pass
print(good, "of 60 sockets got all three answers")
sys.exit(0 if good >= 57 else 1)
PY
URL="https://speed.cloudflare.com/__down?bytes=25000000"   # this server answers 429 after a few runs in a row
# The interrupts the card's receive queues raised so far (vfio-pci names them
# by vector; vector 0 is the device's own).
queue_irqs() { awk -v dev="($PCI)" 'index($NF, "vfio-msi") == 1 && index($NF, dev) && $NF !~ /\[0\]/ { for (i = 2; i < NF; i++) if ($i ~ /^[0-9]+$/) n += $i } END { print n + 0 }' /proc/interrupts; }
IRQ0=$(queue_irqs)
PIDS=; T0=$(date +%s.%N)
for i in $(seq 8); do $NS curl -s --max-time 120 -o /dev/null -w '%{size_download} %{time_total} %{http_code}\n' "$URL" >"$TMP/dl$i" & PIDS="$PIDS $!"; done
wait $PIDS
T1=$(date +%s.%N)
IRQS=$(( $(queue_irqs) - IRQ0 ))
BYTES=$(cat "$TMP"/dl* | awk '{b+=$1} END {printf "%d", b}')
SECS=$(python3 -c "print(round($T1 - $T0, 1))")
MBIT=$(python3 -c "print(round($BYTES * 8 / ($T1 - $T0) / 1e6))")
if [ "$BYTES" -eq 200000000 ]; then ok "8 parallel HTTPS downloads, 200 MB in $SECS s = $MBIT Mbit/s"
elif grep -q ' 429$' "$TMP"/dl*; then echo "  skip  parallel downloads: the test server is rate-limiting this address (HTTP 429)"
else fail "8 parallel downloads: got $BYTES bytes, HTTP codes: $(awk '{printf "%s ", $3}' "$TMP"/dl*)"; fi
# Under load the lcores poll and the card's interrupts are off: they are on
# only while an lcore waits. A port left with them on would raise one for
# every few frames, under the lcore that is reading them.
if [ "$BYTES" -ge 100000000 ] && grep -q '^idle: an lcore without packets .* waits until one comes' "$TMP/router.log"; then
    FRAMES=$((BYTES / 1448))
    if [ "$IRQS" -lt $((FRAMES / 5)) ]; then ok "under the downloads the lcores poll: $IRQS interrupts of the card's queues for some $FRAMES frames"
    else fail "under the downloads the card raised $IRQS interrupts for some $FRAMES frames: its queue interrupts are on while the lcores poll"; fi
fi

stop_router
echo "-- router statistics --"; awk '/^workers rx/ { out = "" } { out = out $0 "\n" } END { printf "%s", out }' "$TMP/router.log" | grep -E '^(workers rx|  )'
MIS=$(grep -o 'rss_mismatch [0-9]*' "$TMP/router.log" | tail -1 | cut -d' ' -f2)
[ "${MIS:-x}" = 0 ] && ok "rss_mismatch is 0" || fail "rss_mismatch is ${MIS:-unknown}"
echo; [ "$FAILS" -eq 0 ] && echo "all live checks passed" || echo "$FAILS live check(s) failed"
exit "$FAILS"
