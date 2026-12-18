#!/bin/bash
# The router as a systemd service, without root: it runs under the user's
# service manager, in a user namespace, on TAP devices. Checks what the
# service unit relies on: the READY notification, the status line, the
# watchdog, log lines that reach the journal as they are printed, a clean
# stop. The unit file itself is checked with systemd-analyze.
#
#   tests/systemd-test.sh [path/to/natrouter] [path/to/natrouter.service]
set -u
export LC_ALL=C
BIN=$(readlink -f "${1:-$(dirname "$0")/../build/natrouter}")
UNITFILE=$(readlink -f "${2:-$(dirname "$0")/../build/natrouter.service}")
U=natrouter-test-$$
TMP=$(mktemp -d) || exit 1
CTL="$TMP/control"
ctl() { "$BIN" ctl -s "$CTL" "$@"; }
FAILS=0
ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }
prop() { systemctl --user show "$U" -p "$1" --value; }
cleanup() { systemctl --user stop "$U" 2>/dev/null; systemctl --user reset-failed "$U" 2>/dev/null; rm -rf "$TMP"; }
trap cleanup EXIT

systemctl --user is-system-running >/dev/null 2>&1 || systemctl --user show-environment >/dev/null 2>&1 ||
    { echo "no user service manager in this session: nothing tested"; exit 77; }

echo "== the unit file =="
# Only what systemd says about this unit; the two programs it names are not installed here.
OUT=$(systemd-analyze verify "$UNITFILE" 2>&1 | grep -F "$(basename "$UNITFILE")" | grep -v "is not executable")
if [ -z "$OUT" ]; then ok "systemd-analyze verify finds nothing wrong"; else fail "systemd-analyze verify"; echo "$OUT" | sed 's/^/        /'; fi
for want in "Type=notify" "WatchdogSec=" "Restart=on-failure" "ExecStartPre=+" "RuntimeDirectory=dpdk" "StateDirectory=natrouter" \
            "NoNewPrivileges=yes" "CapabilityBoundingSet=CAP_" "SystemCallFilter=@system-service" "RestrictAddressFamilies=AF_UNIX"; do
    grep -q "^$want" "$UNITFILE" || fail "the unit has no $want"
done

# The EAL makes its runtime directory under what RUNTIME_DIRECTORY names, and
# stops when that is the list of two directories the service manager makes of
# the unit's RuntimeDirectory= line (the service did not start on the card for
# that, 2026-12-13; the runs below would not notice, --in-memory forgives it).
# Here: what a service with the unit's lines finds in its environment.
RD=()
for key in RuntimeDirectory UnsetEnvironment; do
    V=$(sed -n "s/^$key=//p" "$UNITFILE"); [ -n "$V" ] && RD+=(-p "$key=$V")
done
# (env, not a shell with ${RUNTIME_DIRECTORY}: the service manager would replace that itself, by nothing.)
GOT=$(systemd-run --user --quiet --wait --pipe --collect "${RD[@]}" env 2>&1 | sed -n 's/^RUNTIME_DIRECTORY=//p')
if [ ${#RD[@]} -lt 2 ]; then fail "the unit has no RuntimeDirectory="
elif [ -z "$GOT" ]; then ok "the unit's runtime directories are not named to the EAL (RUNTIME_DIRECTORY unset)"
elif [[ $GOT != *:* ]]; then ok "RUNTIME_DIRECTORY names one directory: $GOT"
else fail "RUNTIME_DIRECTORY in the service is $GOT: the EAL cannot make its directory under that"; fi

WRAP=()                    # a command between the user namespace and the router
MEM=(--no-huge -m 512)     # the EAL's memory
run() {  # starts the router as a transient service; returns when it said READY, or failed to
    systemd-run --user --quiet --unit="$U" -p Type=notify -p NotifyAccess=main -p WatchdogSec=6 -p Restart=no \
        -p TimeoutStartSec=30 "$@" \
        unshare -Urn "${WRAP[@]}" "$BIN" "${MEM[@]}" --no-pci --in-memory --no-telemetry -l 0-4 --log-level 5 \
        --vdev net_tap0,iface=nrtap-lan --vdev net_tap1,iface=nrtap-wan -- \
        --control-socket "$CTL" --control-group root --control-state "$TMP/policy" \
        --lan-ip 192.168.77.1/24 --wan-ip 198.51.100.2/24 --wan-gw 198.51.100.1 --stats-interval 0
}

echo "== start, status, watchdog, stop =="
if run; then ok "the service manager got READY"; else fail "the service manager got READY"; journalctl --user -u "$U" -n 20 --no-pager; exit 1; fi
[ "$(prop ActiveState)" = active ] && ok "active" || fail "active: $(prop ActiveState)"
sleep 1
ST=$(prop StatusText)
case $ST in
    "4 worker(s), LAN link "*", WAN link "*) ok "status line: $ST" ;;
    *) fail "status line: $ST" ;;
esac
if journalctl --user -u "$U" --no-pager | grep -q "dpdk-nat-router: 4 worker(s)"; then ok "start messages are in the journal while it runs"
else fail "start messages are in the journal while it runs"; fi
# Three watchdog periods: without the signs of life it would have been killed.
sleep 18
if [ "$(prop ActiveState)" = active ] && [ "$(prop NRestarts)" = 0 ]; then ok "still running after three watchdog periods"
else fail "still running after three watchdog periods: $(prop ActiveState), result $(prop Result)"; fi
systemctl --user kill -s USR1 "$U"; sleep 0.5
if journalctl --user -u "$U" --no-pager | grep -q "^.*workers rx:"; then ok "SIGUSR1: statistics in the journal"; else fail "SIGUSR1: statistics in the journal"; fi
systemctl --user stop "$U"
R=$(prop Result); C=$(prop ExecMainStatus)
if [ "$R" = success ] && [ "$C" = 0 ]; then ok "stopped cleanly (exit status 0)"; else fail "stopped cleanly: result $R, exit status $C"; fi
N=$(journalctl --user -u "$U" --no-pager | grep -c "workers rx:")
[ "$N" = 2 ] && ok "final statistics in the journal" || fail "final statistics in the journal ($N statistics blocks)"
systemctl --user reset-failed "$U" 2>/dev/null

echo "== a router that stops giving signs of life =="
U=$U-wd
if run -p WatchdogSignal=SIGKILL; then
    systemctl --user kill -s STOP "$U"     # every thread frozen: no sign of life any more
    for _ in $(seq 20); do [ "$(prop ActiveState)" = active ] || break; sleep 1; done
    R=$(prop Result)
    if [ "$R" = watchdog ]; then ok "the watchdog ends it (result: watchdog)"; else fail "the watchdog ends it: state $(prop ActiveState), result $R"; fi
else
    fail "second start"
fi

echo "== what the unit takes away from root =="
# The router with the restrictions of the unit, read from the unit: its
# system call filter, socket families and flags, set by the service manager,
# and its capabilities plus the one TAP devices need, set inside the user
# namespace (where the router is root, as in the service). With hugepages
# when the machine has them free. What this cannot show: a card on vfio-pci.
U=${U%-wd}-hard
PROPS=()
for key in SystemCallFilter SystemCallErrorNumber RestrictAddressFamilies RestrictRealtime MemoryDenyWriteExecute \
           LockPersonality SystemCallArchitectures; do
    V=$(sed -n "s/^$key=//p" "$UNITFILE")
    if [ -n "$V" ]; then PROPS+=(-p "$key=$V"); else fail "the unit has no $key="; fi
done
SET=-all
WANT=
for c in $(sed -n 's/^CapabilityBoundingSet=//p' "$UNITFILE") CAP_NET_ADMIN; do
    c=${c#CAP_}; SET+=",+${c,,}"; WANT+="cap_${c,,} "
done
WRAP=(setpriv --bounding-set "$SET")
if [ "$(awk '/^HugePages_Free/ {print $2}' /proc/meminfo)" -ge 512 ] && [ "$(awk '/^Hugepagesize/ {print $2}' /proc/meminfo)" = 2048 ]; then
    MEM=(-m 512); HOW="hugepages"
else
    HOW="no hugepages free: ordinary memory"
fi
if ! command -v setpriv >/dev/null; then
    echo "  skip  no setpriv on this machine"
elif run "${PROPS[@]}"; then
    ok "READY with the unit's restrictions ($HOW)"
    if [ "$(stat -c %a "$CTL")" = 660 ] && ctl fw add out deny udp to any port 9 &&
       ctl save && [ -s "$TMP/policy" ] && ctl reload && [ -z "$(ctl fw list)" ]; then
        ok "group control socket, policy save and reload under the service restrictions"
    else
        fail "live configuration under the service restrictions"
    fi
    P=$(prop MainPID)
    HAVE=$(for b in $(seq 0 63); do
               [ $(( 0x$(awk '/^CapEff/ {print $2}' /proc/"$P"/status) >> b & 1 )) = 1 ] && capsh --decode=$(printf '%x' $((1 << b))) | cut -d= -f2
           done 2>/dev/null | sort | tr '\n' ' ')
    if ! command -v capsh >/dev/null; then echo "  skip  no capsh to name the capabilities"
    elif [ "$HAVE" = "$(echo $WANT | tr ' ' '\n' | sort | tr '\n' ' ')" ]; then ok "capabilities of the router: $HAVE"
    else fail "capabilities of the router: $HAVE(wanted: $WANT)"; fi
    [ "$(awk '/^Seccomp:/ {print $2}' /proc/"$P"/status)" = 2 ] && ok "the system call filter is in force" || fail "the system call filter is in force"
    sleep 8
    if [ "$(prop ActiveState)" = active ]; then ok "still running after a watchdog period"; else fail "still running: $(prop ActiveState), result $(prop Result)"; fi
    systemctl --user kill -s USR1 "$U"; sleep 0.5
    if journalctl --user -u "$U" --no-pager | grep -q "workers rx:"; then ok "statistics on SIGUSR1"; else fail "statistics on SIGUSR1"; fi
    systemctl --user stop "$U"
    R=$(prop Result); C=$(prop ExecMainStatus)
    if [ "$R" = success ] && [ "$C" = 0 ]; then ok "stopped cleanly"; else fail "stopped cleanly: result $R, exit status $C"; fi
    if journalctl --user -u "$U" --no-pager | grep -qiE "operation not permitted|permission denied.*(socket|mmap|mlock)"; then
        fail "something the router asked for was refused:"; journalctl --user -u "$U" --no-pager | grep -iE "not permitted|denied" | sed 's/^/        /'
    else ok "nothing the router asked for was refused"; fi
else
    fail "READY with the unit's restrictions"; journalctl --user -u "$U" -n 30 --no-pager
fi

echo
[ "$FAILS" -eq 0 ] && echo "all service checks passed" || echo "$FAILS service check(s) failed"
exit "$FAILS"
