#!/bin/bash
# Live test with both ports of the NIC on real cables, plugged into the same
# switch (and VLAN) as a third interface of this machine (HOST_IF, the uplink).
#
#   namespace nr-lan                    natrouter                    namespace nr-out
#   macvlan on HOST_IF   -- switch -->  LAN port | WAN port  -- switch -->  macvlan on HOST_IF, OUT_IP
#   192.168.10.x, fd77:10::x            192.168.10.1  WAN_IP               fd77:1::11; and the gateway
#
# Both hosts are macvlan interfaces on HOST_IF, each alone in a namespace and
# isolated from the other (mode private), so everything they exchange leaves
# on the wire and crosses the router: in by the LAN port, out by the WAN
# port, to the outside host (local checks at wire speed) or to the gateway
# (Internet checks). Nothing is configured on HOST_IF itself, and this
# machine's firewall is not involved.
# IPv6 uses private prefixes between the two namespaces, with the router's
# advertisements off: the LAN port is on the home network here, and an
# advertisement would reconfigure every device on it.
#
#   sudo tests/live-two-port-test.sh LAN_PCI WAN_PCI HOST_IF WAN_IP/LEN GATEWAY OUT_IP [LCORES [router options]]
#   sudo tests/live-two-port-test.sh 0000:04:00.0 0000:04:00.1 enp0s20f0u5 192.168.1.250/24 192.168.1.1 192.168.1.251
#
# With HUGE=1 in the environment (sudo HUGE=1 tests/live-two-port-test.sh ...)
# the router takes the machine's hugepages, as it does in service; without,
# it runs on ordinary memory, which any machine has.
# With SERVICE=1 the router runs as a service of the system's systemd, under
# every restriction of the unit (build/natrouter.service: one capability, the
# system call filter, the read-only file system, the watchdog), and the
# whole test goes through that. Nothing is installed: the unit is a transient
# one, and the binary is copied to /run for the time of the test.
#
# With USERSVC=1 as well, that service runs as the user who called sudo
# instead of root, the way dist/systemd/natrouter-user.conf.in has it: the
# VFIO device of each port given to the user (natrouter-bind own), one
# ambient capability, the EAL's memory without files.
#
# Both ports must already be bound to vfio-pci. WAN_IP (the router) and OUT_IP
# (the outside host) must be two free addresses of the WAN network.
set -u
export LC_ALL=C
[ $# -ge 6 ] || { sed -n '2,32p' "$0"; exit 2; }
LANPCI=$1; WANPCI=$2; HOSTIF=$3; WANCIDR=$4; GW=$5; OUTIP=$6; LCORES=${7:-2-6}
WANIP=${WANCIDR%/*}
BIN=$(dirname "$0")/../build/natrouter
LANNET=192.168.10          # the LAN subnet, a /24
H6=fd77:1::11; W6=fd77:1::250; L6=fd77:10    # the outside host, the router's WAN address, the LAN prefix (a /64)
TMP=$(mktemp -d); FAILS=0; ROUTER_PID=; SRV_PIDS=
UNIT=natrouter-live-test; UNITFILE=$(dirname "$0")/../build/natrouter.service; SVCDIR=/run/$UNIT; SVC_UP=; SINCE=; MADE=
NS="ip netns exec nr-lan"; OUT="ip netns exec nr-out"

ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }
check() { local name=$1; shift; if "$@" >"$TMP/last.log" 2>&1; then ok "$name"; else fail "$name"; sed 's/^/        /' "$TMP/last.log" | tail -4; fi; }
# Like check, and the last line the command printed is added to the name.
measure() { local name=$1; shift; if "$@" >"$TMP/last.log" 2>&1; then ok "$name: $(tail -1 "$TMP/last.log")"; else fail "$name"; sed 's/^/        /' "$TMP/last.log" | tail -4; fi; }
expect() {
    local name=$1 want=$2 got; shift 2
    got=$("$@" 2>/dev/null)
    if [ $? -eq 0 ] && [ "$got" = "$want" ]; then ok "$name"; else fail "$name (got '${got}', expected '$want')"; fi
}
refused() { local name=$1; shift; if "$@" >/dev/null 2>&1; then fail "$name"; else ok "$name"; fi; }
# The router as a transient service with the lines of the unit: all of its
# [Service] section but what names the program, starts it again, or makes
# /var/lib/natrouter (nothing here keeps leases).
start_service() {
    local props=() line d
    while IFS= read -r line; do props+=(-p "$line"); done < <(
        sed -n '/^\[Service\]/,/^\[Install\]/p' "$UNITFILE" | grep -E '^[A-Z][A-Za-z]*=' |
        grep -vE '^(Exec[A-Za-z]*|EnvironmentFile|Restart|RestartSec|StateDirectory)=')
    [ ${#props[@]} -ge 40 ] || { echo "cannot read the unit $UNITFILE"; exit 1; }
    for d in /run/dpdk /run/natrouter; do [ -e $d ] || MADE="$MADE $d"; done   # RuntimeDirectory= makes them
    # ProtectHome hides the build directory: the program runs from /run, as it would from /usr/local/bin.
    mkdir -p "$SVCDIR" && cp "$BIN" "$SVCDIR/natrouter" || exit 1
    if [ "${USERSVC:-0}" = 1 ]; then
        local u=${SUDO_USER:?USERSVC=1 needs sudo, to know the user}
        printf 'eal -a %s -a %s\n' "$LANPCI" "$WANPCI" >"$TMP/own.conf"
        "$(dirname "$0")/../dist/natrouter-bind" own "$u" "$TMP/own.conf" || { echo "the VFIO devices could not be given to $u"; exit 1; }
        props+=(-p "User=$u" -p "AmbientCapabilities=CAP_IPC_LOCK")
        set -- --in-memory "$@"
    fi
    systemctl reset-failed "$UNIT" 2>/dev/null
    SINCE=$(date '+%Y-%m-%d %H:%M:%S')
    systemd-run --quiet --no-block --unit "$UNIT" "${props[@]}" "$SVCDIR/natrouter" "$@" || { echo "systemd-run refused the unit"; exit 1; }
    SVC_UP=1
    journalctl -u "$UNIT" --since "$SINCE" -o cat -f --no-pager >"$TMP/router.log" 2>/dev/null &
    JOURNAL_PID=$!
}
router_alive() {
    if [ -n "$SVC_UP" ]; then [[ $(systemctl show -p ActiveState --value "$UNIT") == activ* ]]; else kill -0 "$ROUTER_PID" 2>/dev/null; fi
}
stop_router() {
    [ -n "$ROUTER_PID" ] && kill -INT "$ROUTER_PID" 2>/dev/null && wait "$ROUTER_PID" 2>/dev/null
    ROUTER_PID=
    if [ -n "$SVC_UP" ]; then
        systemctl stop "$UNIT"; SVC_UP=
        kill $JOURNAL_PID 2>/dev/null; wait $JOURNAL_PID 2>/dev/null
        journalctl --sync; journalctl -u "$UNIT" --since "$SINCE" -o cat --no-pager >"$TMP/router.log" 2>/dev/null
        systemctl reset-failed "$UNIT" 2>/dev/null
        rm -rf "$SVCDIR"
        for d in $MADE; do rm -rf "$d"; done
    fi
}
cleanup() {
    stop_router
    [ -n "$SRV_PIDS" ] && kill $SRV_PIDS 2>/dev/null
    # A process left in a namespace would keep it alive after its name is
    # gone, and with it the macvlan interface and its MAC address.
    for ns in nr-lan nr-out; do
        ip netns pids $ns 2>/dev/null | xargs -r kill 2>/dev/null
        ip netns del $ns 2>/dev/null         # takes the macvlan interface with it
    done
    rm -rf /etc/netns/nr-lan "$TMP"
}
trap cleanup EXIT

for a in "$WANIP" "$OUTIP"; do
    ping -c 1 -W 1 "$a" >/dev/null 2>&1 && { echo "$a is already in use"; exit 1; }
done

# The traffic tool: a server for the outside host, two clients for the LAN host.
cat >"$TMP/blast.py" <<'PY'
import select, socket, struct, sys, threading, time

def fam(a): return socket.AF_INET6 if ":" in a else socket.AF_INET

def server(addr, port):
    """UDP: answers each datagram with the source it saw. TCP: 'U' counts what
    the client sends and reports the count, 'D' sends until the client closes."""
    u = socket.socket(fam(addr), socket.SOCK_DGRAM); u.bind((addr, port))
    u.setsockopt(socket.SOL_SOCKET, 33, 8 << 20)   # SO_RCVBUFFORCE: room for a burst of datagrams
    def echo():
        while True:
            _, a = u.recvfrom(2048)
            u.sendto(("%s %d" % (a[0], a[1])).encode(), a)
    threading.Thread(target=echo, daemon=True).start()
    b = socket.socket(fam(addr), socket.SOCK_DGRAM); b.bind((addr, port + 1))   # sends each datagram back whole
    b.setsockopt(socket.SOL_SOCKET, 33, 8 << 20)
    def back():
        while True:
            d, a = b.recvfrom(65535)
            b.sendto(d, a)
    threading.Thread(target=back, daemon=True).start()
    l = socket.socket(fam(addr)); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind((addr, port)); l.listen(128)
    def conn(c):
        try:
            mode = c.recv(1)
            if mode == b"U":
                n = 0
                while True:
                    d = c.recv(1 << 20)
                    if not d: break
                    n += len(d)
                c.sendall(struct.pack("!Q", n))
            elif mode == b"D":
                buf = bytes(1 << 18)
                while True: c.sendall(buf)
        except OSError: pass
        finally: c.close()
    while True:
        c, _ = l.accept()
        threading.Thread(target=conn, args=(c,), daemon=True).start()

def tcp(direction, dst, port, secs, min_mbit, srcs):
    """One stream per source address, all at once, for secs seconds."""
    res = [None] * len(srcs)
    def run(i, src):
        try:
            s = socket.socket(fam(dst)); s.settimeout(10); s.bind((src, 0)); s.connect((dst, port))
            end = time.monotonic() + secs; n = 0
            if direction == "up":
                s.sendall(b"U"); buf = bytes(1 << 16)
                while time.monotonic() < end: s.sendall(buf); n += len(buf)
                s.shutdown(socket.SHUT_WR)
                got = b""
                while len(got) < 8:
                    d = s.recv(8 - len(got))
                    if not d: break
                    got += d
                if len(got) != 8 or struct.unpack("!Q", got)[0] != n:
                    print("stream from", src, "sent", n, "bytes, the server counted", got); return
            else:
                s.sendall(b"D")
                while time.monotonic() < end:
                    d = s.recv(1 << 20)
                    if not d: print("stream from", src, "closed early"); return
                    n += len(d)
            res[i] = n
        except OSError as e: print("stream from", src, "failed:", e)
    t0 = time.monotonic()
    th = [threading.Thread(target=run, args=(i, s)) for i, s in enumerate(srcs)]
    for t in th: t.start()
    for t in th: t.join()
    dt = time.monotonic() - t0
    good = [n for n in res if n is not None]
    mbit = sum(good) * 8 / dt / 1e6
    print("%d of %d streams, %d MB in %.1f s = %d Mbit/s" % (len(good), len(srcs), sum(good) / 1e6, dt, mbit))
    return len(good) == len(srcs) and mbit >= min_mbit

def udp(dst, port, nports, want, srcs):
    """nports sockets per source address, one datagram each to the echo
    server. want: the address the server must see ('' = the socket's own).
    A flow that got no answer is tried again, twice: while a neighbour is
    being resolved the router holds only 8 packets per worker for it and
    drops the rest."""
    socks = {}
    for src in srcs:
        for _ in range(nports):
            s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.bind((src, 0)); s.connect((dst, port)); socks[s] = None
    by_fd = {s.fileno(): s for s in socks}
    first = None
    for _ in range(3):
        pending = [s for s in socks if socks[s] is None]
        if not pending: break
        p = select.poll()
        for s in pending: p.register(s, select.POLLIN)
        for s in pending:   # paced: a burst would overflow the echo server's socket, not test the router
            try: s.send(b"x")
            except OSError: pass
            time.sleep(0.001)
        end = time.monotonic() + 1.5
        while time.monotonic() < end and any(socks[s] is None for s in pending):
            for fd, _ in p.poll(200):
                s = by_fd[fd]
                try: socks[s] = s.recv(200).decode()
                except OSError: pass
                p.unregister(s)
        if first is None: first = sum(v is not None for v in socks.values())
    seen = [v for v in socks.values() if v is not None]
    bad = 0
    for s, v in socks.items():
        if v is None: continue
        a, pt = v.split()
        own = s.getsockname()
        if want: bad += a != want
        else: bad += (a, int(pt)) != (own[0], own[1])
    print("%d of %d flows answered (%d at the first try), %d distinct endpoints seen by the server, %d wrong"
          % (len(seen), len(socks), first, len(set(seen)), bad))
    return len(seen) == len(socks) and len(set(seen)) == len(socks) and bad == 0

def bigudp(dst, port, size, nports, srcs):
    """nports sockets per source address, one datagram of size bytes each to
    the server that sends it back whole. Longer than the link takes, so each
    crosses the router as fragments, both ways. Paced, and tried again twice,
    as udp() does."""
    import os
    socks = {}
    for src in srcs:
        for _ in range(nports):
            s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.bind((src, 0)); s.connect((dst, port)); socks[s] = [os.urandom(size), None]
    first = None
    for _ in range(3):
        pending = [s for s in socks if socks[s][1] is None]
        if not pending: break
        for s in pending:
            try: s.send(socks[s][0])
            except OSError: pass
            time.sleep(0.003)
        end = time.monotonic() + 1.5
        while time.monotonic() < end and any(socks[s][1] is None for s in pending):
            r, _, _ = select.select([s for s in pending if socks[s][1] is None], [], [], 0.2)
            for s in r:
                try: socks[s][1] = s.recv(65535)
                except OSError: pass
        if first is None: first = sum(v[1] is not None for v in socks.values())
    good = sum(v[1] == v[0] for v in socks.values())
    print("%d of %d datagrams of %d bytes came back whole (%d at the first try)" % (good, len(socks), size, first))
    return good == len(socks)

a = sys.argv
if a[1] == "bigudp": sys.exit(0 if bigudp(a[2], int(a[3]), int(a[4]), int(a[5]), a[6:]) else 1)
elif a[1] == "server": server(a[2], int(a[3]))
elif a[1] == "tcp": sys.exit(0 if tcp(a[2], a[3], int(a[4]), float(a[5]), float(a[6]), a[7:]) else 1)
elif a[1] == "udp": sys.exit(0 if udp(a[2], int(a[3]), int(a[4]), a[5], a[6:]) else 1)
PY

# TCP to TARGET:PORT, which a listener bound to BIND:BPORT in the LAN
# namespace should get. FROM is "out" (the outside host) or a LAN
# address (hairpin). Prints "peer local": the addresses the listener saw.
inbound() {  # FROM TARGET PORT BIND BPORT
    $NS python3 -c "
import socket
s = socket.socket(socket.AF_INET6 if ':' in '$4' else socket.AF_INET)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('$4', $5)); s.listen(1); s.settimeout(4)
try:
    c, peer = s.accept(); c.sendall(('%s %s' % (peer[0], c.getsockname()[0])).encode()); c.close()
except OSError: pass" &
    local srv=$! run= src=$1
    if [ "$1" = out ]; then run=$OUT; src=$OUTIP; [[ $2 == *:* ]] && src=$H6; else run=$NS; fi
    sleep 0.5
    $run python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET6 if ':' in '$2' else socket.AF_INET); s.settimeout(2)
try:
    s.bind(('$src', 0)); s.connect(('$2', $3)); print(s.recv(200).decode())
except OSError: sys.exit(1)"
    local rc=$?
    wait $srv
    return $rc
}

# --- the LAN host: a macvlan on HOST_IF, alone in a namespace ---
ip netns del nr-lan 2>/dev/null; ip netns add nr-lan; ip -n nr-lan link set lo up
mkdir -p /etc/netns/nr-lan; echo "nameserver 1.1.1.1" >/etc/netns/nr-lan/resolv.conf
# The home network's own router advertisements must not configure this host.
$NS sysctl -qw net.ipv6.conf.all.accept_ra=0 net.ipv6.conf.default.accept_ra=0
ip link add link "$HOSTIF" name nr-mv netns nr-lan address 02:00:00:10:00:10 type macvlan mode private \
    || { echo "cannot create a macvlan interface on $HOSTIF"; exit 1; }
# .10 forward target, .11 DMZ host, .13 hairpin client, .20 to .35 traffic sources
for i in 10 11 13 $(seq 20 35); do ip -n nr-lan addr add $LANNET.$i/24 dev nr-mv; done
for i in 10 $(seq 20 35); do ip -n nr-lan addr add $L6::$i/64 dev nr-mv nodad; done
ip -n nr-lan link set nr-mv up || { echo "cannot bring the macvlan interface up (is a namespace of an earlier run still alive? see lsns -t net)"; exit 1; }
ip -n nr-lan route add default via $LANNET.1 src $LANNET.20
ip -n nr-lan -6 route add default via $L6::1
SRC4=$(for i in $(seq 20 35); do echo $LANNET.$i; done)
SRC6=$(for i in $(seq 20 35); do echo $L6::$i; done)

# --- the outside host: a second macvlan on HOST_IF, in the WAN network ---
ip netns del nr-out 2>/dev/null; ip netns add nr-out; ip -n nr-out link set lo up
$OUT sysctl -qw net.ipv6.conf.all.accept_ra=0 net.ipv6.conf.default.accept_ra=0
ip link add link "$HOSTIF" name nr-mo netns nr-out address 02:00:00:01:00:99 type macvlan mode private \
    || { echo "cannot create a second macvlan interface on $HOSTIF"; exit 1; }
ip -n nr-out addr add "$OUTIP/${WANCIDR#*/}" dev nr-mo
ip -n nr-out addr add $H6/64 dev nr-mo nodad
ip -n nr-out link set nr-mo up || { echo "cannot bring the second macvlan interface up"; exit 1; }
ip -n nr-out -6 route add $L6::/64 via $W6
$OUT python3 "$TMP/blast.py" server "$OUTIP" 5201 & SRV_PIDS=$!
$OUT python3 "$TMP/blast.py" server $H6 5201 & SRV_PIDS="$SRV_PIDS $!"

# Without hugepages VFIO allows about 250 MB, hence the small session table.
# With HUGE=1 the EAL takes hugepages, which must be free (about 250 MB).
MEM="--no-huge -m 240 --iova-mode=va"; [ "${HUGE:-0}" = 1 ] && MEM=
ARGS=(-l "$LCORES" $MEM --no-telemetry --log-level 5 \
    -a "$LANPCI" -a "$WANPCI" -- \
    --lan-port "$LANPCI" --wan-port "$WANPCI" --lan-ip $LANNET.1/24 --wan-ip "$WANCIDR" --wan-gw "$GW" \
    --lan-ip6 $L6::1/64 --wan-ip6 $W6/64 --wan-gw6 $H6 --ra off \
    --forward tcp:8022:$LANNET.10:2222 --forward udp:5354:$LANNET.10:5353 --dmz-host $LANNET.11 \
    --fw "in deny tcp to any port 2223" --fw "in allow tcp to $L6::/64 port 2222" \
    --fw "in allow icmp to $L6::20" --fw "in allow esp to $L6::20" \
    --max-sessions 65536 --stats-interval 0 "${@:8}")
if [ "${SERVICE:-0}" = 1 ]; then
    start_service "${ARGS[@]}"      # with the EAL's files in /run/dpdk, as the service has them
else
    "$BIN" --in-memory "${ARGS[@]}" >"$TMP/router.log" 2>&1 &
    ROUTER_PID=$!
fi
# Link negotiation on a copper port takes several seconds.
for _ in $(seq 300); do
    grep -q '^LAN port link up' "$TMP/router.log" && grep -q '^WAN port link up' "$TMP/router.log" && break
    router_alive || break
    sleep 0.1
done
grep -E ' port |worker\(s\)|^IPv6|^forward|^DMZ|^firewall' "$TMP/router.log"
for side in LAN WAN; do
    grep -q "^$side port link up" "$TMP/router.log" || { echo "$side port has no link"; tail -15 "$TMP/router.log"; exit 1; }
    grep -q "^$side port [0-9]*: RSS key installed" "$TMP/router.log" && ok "$side port: crafted RSS key installed" \
        || fail "$side port: crafted RSS key installed"
done
# A switch port usually needs a few seconds after link-up before it forwards
# (up to 30 s with spanning tree). First the LAN port's, then the WAN port's.
T0=$(date +%s.%N)
wait_for() {  # ADDRESS: prints the seconds since link-up when it first answers a ping from the LAN host
    for _ in $(seq 40); do
        if $NS ping -c 1 -W 1 "$1" >/dev/null 2>&1; then python3 -c "print(round($(date +%s.%N) - $T0, 1))"; return 0; fi
        sleep 0.3
    done
    return 1
}
if UP=$(wait_for $LANNET.1); then echo "  router's LAN address first answered $UP s after link-up"
else
    echo "  FAIL  the LAN host gets no answer from the router's LAN address $LANNET.1"
    echo "        Nothing else can pass, stopping here. Are $HOSTIF and the LAN port's cable in the"
    echo "        same VLAN of the switch? The router's counters for the two ports:"
    stop_router
    grep -E '^  (LAN|WAN) port:' "$TMP/router.log" | tail -2 | sed 's/^/      /'
    exit 1
fi
UP=$(wait_for "$GW") && echo "  gateway first answered $UP s after link-up" || echo "  gateway never answered"

if [ -n "$SVC_UP" ]; then
    echo "== the router as a service, with what the unit leaves of root =="
    P=$(systemctl show -p MainPID --value "$UNIT")
    expect "the service is active: the router said READY" active systemctl show -p ActiveState --value "$UNIT"
    expect "capabilities, in force and at most: CAP_IPC_LOCK alone" "0000000000004000 0000000000004000" \
        awk '/^Cap(Eff|Bnd)/ {printf "%s%s", s, $2; s = " "}' "/proc/$P/status"
    expect "the system call filter is in force" 2 awk '/^Seccomp:/ {print $2}' "/proc/$P/status"
    expect "no new privileges" 1 awk '/^NoNewPrivs:/ {print $2}' "/proc/$P/status"
fi

echo "== IPv4: LAN port -> NAT -> WAN port -> the network =="
check "ping the router's LAN address"   $NS ping -c 2 -W 2 $LANNET.1
check "ping the gateway $GW"            $NS ping -c 4 -W 2 "$GW"
check "ping the outside host ($OUTIP)" $NS ping -c 3 -W 2 "$OUTIP"
check "ping 1.1.1.1"                    $NS ping -c 3 -W 2 1.1.1.1
check "the router answers a ping from outside" $OUT ping -c 2 -W 2 "$WANIP"
# Asked straight to a server outside: the system resolver would answer through
# the host's own resolver service, which a namespace shares, and not through the router.
check "DNS lookup over UDP"             $NS sh -c 'dig +short +time=2 +tries=2 @1.1.1.1 speed.cloudflare.com A | grep -q .'
measure "512 UDP flows from 16 LAN addresses, each mapped to its own public port" \
    $NS python3 "$TMP/blast.py" udp "$OUTIP" 5201 32 "$WANIP" $SRC4
# Fragments. The card hashes them by their addresses alone, so each datagram
# reaches the worker that owns its flow through a hand-off, and a fragment the
# card put elsewhere than the router expects counts as an rss_mismatch.
check "ping the outside host with 4000 bytes (fragments both ways)" $NS ping -c 3 -W 2 -s 4000 "$OUTIP"
check "ping the gateway with 4000 bytes"  $NS ping -c 3 -W 2 -s 4000 "$GW"
measure "128 datagrams of 4000 bytes from 16 LAN addresses, in fragments both ways" \
    $NS python3 "$TMP/blast.py" bigudp "$OUTIP" 5202 4000 8 $SRC4
measure "32 datagrams of 60000 bytes, 41 fragments each" \
    $NS python3 "$TMP/blast.py" bigudp "$OUTIP" 5202 60000 2 $SRC4
measure "TCP upload, 16 streams, 6 s"   $NS python3 "$TMP/blast.py" tcp up "$OUTIP" 5201 6 100 $SRC4
measure "TCP download, 16 streams, 6 s" $NS python3 "$TMP/blast.py" tcp down "$OUTIP" 5201 6 100 $SRC4
# Someone who knows the two addresses and the two ports of a connection, and
# not where its sequence numbers stand, sends resets in the server's name:
# far ahead, one byte behind, and half the number space away. The server's
# real number is read from the LAN host's acknowledgment on the wire, so that
# none of the three falls right by chance. A session with a reset is
# forgotten after 10 s (18 s with the expiry round); what the server sends
# 20 s later arrives only when the router did not believe them.
check "3 resets with made-up sequence numbers: the connection still works 20 s later" \
    $OUT python3 - "$OUTIP" $LANNET.20 <<'PY'
import socket, struct, subprocess, sys, time
host, lan = sys.argv[1:3]
PORT = 5203
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind((host, PORT)); l.listen(1); l.settimeout(5)
sniff = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800)); sniff.bind(("nr-mo", 0)); sniff.settimeout(0.5)
cli = subprocess.Popen(["ip", "netns", "exec", "nr-lan", "python3", "-c",
    "import socket\n"
    "s = socket.socket(); s.settimeout(30); s.bind(('%s', 0)); s.connect(('%s', %d)); s.sendall(b'a')\n"
    "d = s.recv(10)\n"
    "s.sendall(b'k' if d == b'z' else b'?')" % (lan, host, PORT)], stderr=subprocess.DEVNULL)
try:
    c, peer = l.accept(); c.settimeout(5)
    if c.recv(1) != b"a": raise OSError("nothing from the LAN host")
    nxt = None; end = time.monotonic() + 3
    while nxt is None and time.monotonic() < end:
        try: d = sniff.recv(2048)
        except OSError: continue
        ihl = (d[0] & 15) * 4
        if d[9] != 6 or socket.inet_ntoa(d[12:16]) != peer[0] or len(d) < ihl + 14: continue
        sp, dp, seq, ack, off, fl = struct.unpack("!HHIIBB", d[ihl:ihl + 14])
        if sp == peer[1] and dp == PORT and fl & 0x10 and not fl & 0x02: nxt = ack
    if nxt is None: raise OSError("the LAN host's packets were not seen on the wire")
    def csum(b):
        if len(b) & 1: b += b"\0"
        n = sum(struct.unpack("!%dH" % (len(b) // 2), b))
        while n >> 16: n = (n & 0xffff) + (n >> 16)
        return ~n & 0xffff
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP); raw.bind((host, 0))
    for seq in (nxt + 0x40000000, nxt - 1, nxt + 0x80000000):
        t = struct.pack("!HHIIBBHHH", PORT, peer[1], seq & 0xffffffff, 0, 0x50, 0x04, 0, 0, 0)
        ph = socket.inet_aton(host) + socket.inet_aton(peer[0]) + struct.pack("!BBH", 0, 6, len(t))
        raw.sendto(t[:16] + struct.pack("!H", csum(ph + t)) + t[18:], (peer[0], 0))
    time.sleep(20)
    c.sendall(b"z")
    got = c.recv(1)
    print("the LAN host answered %r" % got)
    sys.exit(0 if got == b"k" else 1)
except OSError as e:
    print("failed:", e); cli.kill(); sys.exit(1)
PY
URL="https://speed.cloudflare.com/__down?bytes=25000000"   # this server answers 429 after a few runs in a row
PIDS=; T0=$(date +%s.%N)
for i in $(seq 8); do $NS curl -s --max-time 120 -o /dev/null -w '%{size_download} %{time_total} %{http_code}\n' "$URL" >"$TMP/dl$i" & PIDS="$PIDS $!"; done
wait $PIDS
T1=$(date +%s.%N)
BYTES=$(cat "$TMP"/dl* | awk '{b+=$1} END {printf "%d", b}')
SECS=$(python3 -c "print(round($T1 - $T0, 1))")
MBIT=$(python3 -c "print(round($BYTES * 8 / ($T1 - $T0) / 1e6))")
if [ "$BYTES" -eq 200000000 ]; then ok "8 parallel HTTPS downloads from the Internet, 200 MB in $SECS s = $MBIT Mbit/s"
elif grep -q ' 429$' "$TMP"/dl*; then echo "  skip  Internet downloads: the test server is rate-limiting this address (HTTP 429)"
else fail "8 parallel Internet downloads: got $BYTES bytes, HTTP codes: $(awk '{printf "%s ", $3}' "$TMP"/dl*)"; fi

echo "== IPv4: from outside in, and hairpin =="
expect "forward: public port 8022 reaches port 2222 of the host, source address kept" \
    "$OUTIP $LANNET.10" inbound out "$WANIP" 8022 $LANNET.10 2222
check "forward: UDP round trip, the answer leaves from the public port" $OUT python3 - "$OUTIP" "$WANIP" $LANNET.10 <<'PY'
import socket, subprocess, sys, time
host, wan, lan = sys.argv[1:4]
srv = subprocess.Popen(["ip", "netns", "exec", "nr-lan", "python3", "-c",
    "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('%s', 5353)); s.settimeout(4)\n"
    "d, a = s.recvfrom(2048); s.sendto(d + b'|' + a[0].encode(), a)" % lan], stderr=subprocess.DEVNULL)
time.sleep(0.5)
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(3)
c.bind((host, 0)); c.connect((wan, 5354))   # connected: only an answer from that very endpoint is accepted
c.send(b"hello")
try: d = c.recv(2048)
except OSError: d = b""
srv.wait()
sys.exit(0 if d == b"hello|" + host.encode() else 1)
PY
expect "DMZ host gets a port nobody else claims, port number kept" \
    "$OUTIP $LANNET.11" inbound out "$WANIP" 9000 $LANNET.11 9000
refused "in rule closes port 2223 of the DMZ host" inbound out "$WANIP" 2223 $LANNET.11 2223
expect "hairpin: a LAN host reaches the forward by the public address" \
    "$WANIP $LANNET.10" inbound $LANNET.13 "$WANIP" 8022 $LANNET.10 2222

echo "== IPv6: forwarded both ways behind the firewall =="
check "ping the router's LAN address"   $NS ping -6 -c 2 -W 2 $L6::1
check "ping the outside host ($H6)" $NS ping -6 -c 3 -W 2 $H6
check "the router answers a ping from outside" $OUT ping -6 -c 2 -W 2 $W6
measure "512 UDP flows from 16 LAN addresses, untranslated" \
    $NS python3 "$TMP/blast.py" udp $H6 5201 32 "" $SRC6
measure "TCP upload, 16 streams, 6 s"   $NS python3 "$TMP/blast.py" tcp up $H6 5201 6 100 $SRC6
measure "TCP download, 16 streams, 6 s" $NS python3 "$TMP/blast.py" tcp down $H6 5201 6 100 $SRC6
# Since 2026-12-16: fragments, pings from outside and ESP at the IPv6 firewall.
check "ping the outside host with 3000 bytes (IPv6 fragments both ways)" $NS ping -6 -c 3 -W 2 -s 3000 $H6
measure "128 datagrams of 4000 bytes from 16 LAN addresses, in IPv6 fragments both ways" \
    $NS python3 "$TMP/blast.py" bigudp $H6 5202 4000 8 $SRC6
measure "32 datagrams of 60000 bytes, 41 fragments each, IPv6" \
    $NS python3 "$TMP/blast.py" bigudp $H6 5202 60000 2 $SRC6
refused "a ping from outside to a LAN host is dropped" $OUT ping -6 -c 2 -W 1 $L6::10
check "and answered where a rule opens it (in allow icmp to $L6::20)" $OUT ping -6 -c 2 -W 2 $L6::20
# ESP: a raw socket each side (the kernel has no state for it and says nothing itself).
esp() {  # FROM_NS FROM_ADDR TO_NS TO_ADDR: one ESP packet, and its answer
    $3 python3 -c "
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, 50); s.bind(('$4', 0)); s.settimeout(3)
try:
    d, a = s.recvfrom(200)
    if d[:4] == bytes([0, 0, 0x12, 0x34]): s.sendto(bytes([0, 0, 0x56, 0x78]) + d[4:], (a[0], 0))
except OSError: pass" &
    local srv=$!
    sleep 0.5
    $1 python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, 50); s.bind(('$2', 0)); s.settimeout(2)
s.sendto(bytes([0, 0, 0x12, 0x34]) + bytes(28), ('$4', 0))
try:
    d, a = s.recvfrom(200)
    sys.exit(0 if d[:4] == bytes([0, 0, 0x56, 0x78]) and a[0] == '$4' else 1)
except OSError: sys.exit(1)"
    local rc=$?
    wait $srv 2>/dev/null
    return $rc
}
check "ESP from a LAN host to the outside host, and its answer" esp "$NS" $L6::21 "$OUT" $H6
refused "ESP from outside to a LAN host is dropped" esp "$OUT" $H6 "$NS" $L6::22
check "and passes where a rule opens it (in allow esp to $L6::20)" esp "$OUT" $H6 "$NS" $L6::20
expect "allow rule opens port 2222 from outside" "$H6 $L6::10" inbound out $L6::10 2222 :: 2222
refused "other ports stay closed" inbound out $L6::10 2224 :: 2224

stop_router
echo "-- router statistics --"; awk '/^workers rx/ { out = "" } { out = out $0 "\n" } END { printf "%s", out }' "$TMP/router.log" | grep -E '^(workers rx|  )'
last() { grep -o "$1 [0-9]*" "$TMP/router.log" | tail -1 | awk '{print $NF}'; }
MIS=$(last rss_mismatch)
[ "${MIS:-x}" = 0 ] && ok "rss_mismatch is 0" || fail "rss_mismatch is ${MIS:-unknown}"
IDLE=$(grep '^workers rx:' "$TMP/router.log" | tail -1 | awk '{n = 0; for (i = 3; i <= NF; i++) n += ($i == 0); print n}')
[ "${IDLE:-x}" = 0 ] && ok "every worker received packets" || fail "${IDLE:-?} worker(s) received nothing"
# A fragment is dropped when the first fragment of its datagram never comes.
# That is the router's fault unless the first fragment was lost before it: a
# frame the card received damaged (rx_crc_errors) is one the router never saw.
FWD=$(last frag_fwd); FWAIT=$(last frag_wait); FDROP=$(grep -o ' frag [0-9]*' "$TMP/router.log" | tail -1 | awk '{print $NF}')
CRC=$(awk '/^workers rx/ { n = 0 } /rx_crc_errors/ { n += $2 } END { print n + 0 }' "$TMP/router.log")
if [ "${FWD:-0}" -ge 1000 ] && [ "${FDROP:-x}" = 0 ]; then ok "$FWD fragments forwarded, none dropped"
elif [ "${FWD:-0}" -ge 1000 ] && [ "$CRC" -gt 0 ] && [ "${FDROP:-x}" = "${FWAIT:-y}" ]; then
    ok "$FWD fragments forwarded; $FDROP waited for a first fragment that never came (the card received $CRC damaged frames: rx_crc_errors)"
else fail "${FWD:-no} fragments forwarded, ${FDROP:-?} dropped (${FWAIT:-?} had waited for their first fragment, $CRC damaged frames received)"; fi
# The three forged resets, and the ends of the hundred real connections of this test beside them.
DOUBT=$(grep -o 'tcp: [0-9]* reset' "$TMP/router.log" | tail -1 | awk '{print $2}')
if [ "${DOUBT:-0}" = 3 ]; then ok "ends from outside not believed: the 3 forged resets, and none of a real connection"
elif [ "${DOUBT:-0}" -gt 3 ]; then ok "ends from outside not believed: $DOUBT, the 3 forged resets and $((DOUBT - 3)) of real connections"
else fail "ends from outside not believed: ${DOUBT:-0}, where 3 forged resets were sent"; fi
if [ "${SERVICE:-0}" = 1 ]; then
    grep -q "Deactivated successfully" "$TMP/router.log" && ok "the service stopped cleanly, after $(( $(date +%s) - $(date -d "$SINCE" +%s) )) s under a watchdog of $(sed -n 's/^WatchdogSec=//p' "$UNITFILE") s" \
        || { fail "the service stopped cleanly"; grep -iE "natrouter-live-test|fatal|EAL" "$TMP/router.log" | tail -5 | sed 's/^/        /'; }
    # (As a user the router cannot choose the processor of an interrupt, and says so: that one is expected.)
    if grep -iE "not permitted|permission denied" "$TMP/router.log" | { [ "${USERSVC:-0}" = 1 ] && grep -v "interrupt" || cat; } >"$TMP/refused"; [ -s "$TMP/refused" ]; then
        fail "something the router asked for was refused:"; sed 's/^/        /' "$TMP/refused"
    else ok "nothing the router asked for was refused"; fi
fi
for c in tx_drop "rx missed" "rx no-buffer" "tx errors"; do
    N=$(grep -o "$c [0-9]*" "$TMP/router.log" | awk '{s += $NF} END {print s + 0}')
    [ "$N" = 0 ] && ok "$c is 0" || fail "$c is $N"
done
echo; [ "$FAILS" -eq 0 ] && echo "all live checks passed" || echo "$FAILS live check(s) failed"
exit "$FAILS"
