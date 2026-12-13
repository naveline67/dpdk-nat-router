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
FAILS=0
ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }
prop() { systemctl --user show "$U" -p "$1" --value; }
cleanup() { systemctl --user stop "$U" 2>/dev/null; systemctl --user reset-failed "$U" 2>/dev/null; }
trap cleanup EXIT

systemctl --user is-system-running >/dev/null 2>&1 || systemctl --user show-environment >/dev/null 2>&1 ||
    { echo "no user service manager in this session: nothing tested"; exit 77; }

echo "== the unit file =="
# Only what systemd says about this unit; the two programs it names are not installed here.
OUT=$(systemd-analyze verify "$UNITFILE" 2>&1 | grep -F "$(basename "$UNITFILE")" | grep -v "is not executable")
if [ -z "$OUT" ]; then ok "systemd-analyze verify finds nothing wrong"; else fail "systemd-analyze verify"; echo "$OUT" | sed 's/^/        /'; fi
for want in "Type=notify" "WatchdogSec=" "Restart=on-failure" "ExecStartPre=+" "RuntimeDirectory=dpdk" "StateDirectory=natrouter"; do
    grep -q "^$want" "$UNITFILE" || fail "the unit has no $want"
done

run() {  # starts the router as a transient service; returns when it said READY, or failed to
    systemd-run --user --quiet --unit="$U" -p Type=notify -p NotifyAccess=main -p WatchdogSec=6 -p Restart=no \
        -p TimeoutStartSec=30 "$@" \
        unshare -Urn "$BIN" --no-huge -m 512 --no-pci --in-memory --no-telemetry -l 0-4 --log-level 5 \
        --vdev net_tap0,iface=nrtap-lan --vdev net_tap1,iface=nrtap-wan -- \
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

echo
[ "$FAILS" -eq 0 ] && echo "all service checks passed" || echo "$FAILS service check(s) failed"
exit "$FAILS"
