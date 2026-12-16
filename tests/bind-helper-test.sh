#!/bin/bash
# dist/natrouter-bind against a made-up /sys and a made-up "ip": which
# devices it finds in a configuration, what it refuses, what it writes.
# No root, no real device. (Nothing here can make a driver change, so the
# last step of a real bind, the kernel probing the device, is not covered.)
set -u
export LC_ALL=C
HELPER=$(readlink -f "$(dirname "$0")/../dist/natrouter-bind")
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
FAILS=0
ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; FAILS=$((FAILS + 1)); }
expect() {  # NAME WANTED_STATUS PATTERN -- command...: status and a line of the output
    local name=$1 want=$2 pat=$3; shift 4
    local out rc
    out=$("$@" 2>&1); rc=$?
    if [ $rc = "$want" ] && echo "$out" | grep -q -- "$pat"; then ok "$name"; else fail "$name (status $rc)"; echo "$out" | sed 's/^/        /'; fi
}

S=$T/sys
dev() {  # ADDRESS DRIVER [NETDEV]: a device bound to a driver
    mkdir -p "$S/bus/pci/devices/$1" "$S/bus/pci/drivers/$2"
    ln -s "$S/bus/pci/drivers/$2" "$S/bus/pci/devices/$1/driver"
    : >"$S/bus/pci/devices/$1/driver_override"; : >"$S/bus/pci/drivers/$2/unbind"
    [ -z "${3:-}" ] || mkdir -p "$S/bus/pci/devices/$1/net/$3"
}
mkdir -p "$S/bus/pci/drivers/vfio-pci"; : >"$S/bus/pci/drivers_probe"
dev 0000:04:00.0 vfio-pci
dev 0000:04:00.1 i40e eno2np1
dev 0000:05:00.0 i40e eno9
# An "ip" that reports a default route on eno9 and does nothing else.
mkdir -p "$T/bin"
cat >"$T/bin/ip" <<'IP'
#!/bin/sh
case "$*" in
    "-4 -o route show default") echo "default via 192.168.1.1 dev eno9 proto dhcp src 192.168.1.11 metric 100" ;;
esac
exit 0
IP
chmod +x "$T/bin/ip"
run() { NATROUTER_SYSFS=$S PATH=$T/bin:$PATH "$HELPER" "$@"; }

cat >"$T/a.conf" <<'CONF'
# eal -a 0000:99:00.0      a comment is not a device
eal -l 0-5 --no-huge
eal -a 0000:04:00.0 -a 04:00.1,rx_vec=1   # short form and device arguments; -a 0000:98:00.0
eal --vdev net_tap0,iface=x
lan-ip 192.168.10.1/24
CONF
echo "== devices of a configuration =="
expect "status lists the two devices of the eal lines" 0 "^0000:04:00.1: i40e (eno2np1)$" -- run status "$T/a.conf"
[ "$(run status "$T/a.conf" | wc -l)" = 2 ] && ok "and nothing else (comments, virtual devices)" || fail "and nothing else"
expect "--allow and --allow= are read too" 0 "^0000:05:00.0: i40e (eno9)$" -- run status <(printf 'eal --allow 0000:04:00.0 --allow=0000:05:00.0\n')
expect "a configuration without devices is an error" 1 "names no PCI device" -- run bind <(printf 'eal --vdev net_tap0\n')
expect "a device that does not exist is an error" 1 "0000:07:00.0: no such PCI device" -- run status <(printf 'eal -a 0000:07:00.0\n')
expect "a missing file is an error" 1 "cannot read" -- run bind "$T/none.conf"
expect "no action: usage" 2 "natrouter-bind bind" -- run

echo "== own =="
# The device of an IOMMU group, as /dev/vfio/N; the user is the one who runs
# the test, the only one a chown without root can name.
ME=$(id -un)
D=$T/dev
mkdir -p "$D/vfio" "$S/kernel/iommu_groups/37"
ln -s "$S/kernel/iommu_groups/37" "$S/bus/pci/devices/0000:04:00.0/iommu_group"
: >"$D/vfio/37"; chmod 666 "$D/vfio/37"
own() { NATROUTER_DEV=$D run own "$@"; }
expect "the group device of a port on vfio-pci is given" 0 "0000:04:00.0: $D/vfio/37 is $ME's" -- own "$ME" <(printf 'eal -a 0000:04:00.0\n')
[ "$(stat -c %a "$D/vfio/37")" = 600 ] && ok "and nobody else may open it" || fail "and nobody else may open it"
expect "a port on its kernel driver has none to give" 1 "on i40e, not on vfio-pci" -- own "$ME" <(printf 'eal -a 0000:04:00.1\n')
rm "$D/vfio/37"
expect "no group device: said, with the reason" 1 "no IOMMU group device" -- own "$ME" <(printf 'eal -a 0000:04:00.0\n')
expect "a user that does not exist is refused" 1 "there is no user no-such-user-here" -- own no-such-user-here <(printf 'eal -a 0000:04:00.0\n')
expect "own without a user: usage" 2 "natrouter-bind own USER" -- own

echo "== bind =="
expect "a device already on vfio-pci is left alone" 0 "0000:04:00.0: already on vfio-pci" -- run bind <(printf 'eal -a 0000:04:00.0\n')
expect "the port with the default route is refused" 1 "eno9 carries a default route" -- run bind <(printf 'eal -a 0000:05:00.0\n')
[ ! -s "$S/bus/pci/devices/0000:05:00.0/driver_override" ] && [ ! -s "$S/bus/pci/drivers/i40e/unbind" ] &&
    ok "and nothing was written for it" || fail "and nothing was written for it"
# Allowed explicitly: the override and the unbind are written. (No kernel
# here to move the device, so the helper then reports it did not change.)
expect "with NATROUTER_ALLOW_DEFAULT_ROUTE=yes it is taken" 1 "taken all the same" -- env NATROUTER_ALLOW_DEFAULT_ROUTE=yes \
    NATROUTER_SYSFS="$S" PATH="$T/bin:$PATH" "$HELPER" bind <(printf 'eal -a 0000:05:00.0\n')
[ "$(cat "$S/bus/pci/devices/0000:05:00.0/driver_override")" = vfio-pci ] && [ "$(cat "$S/bus/pci/drivers/i40e/unbind")" = 0000:05:00.0 ] &&
    [ "$(cat "$S/bus/pci/drivers_probe")" = 0000:05:00.0 ] && ok "override, unbind and probe written" || fail "override, unbind and probe written"
: >"$S/bus/pci/drivers/i40e/unbind"
run bind <(printf 'eal -a 0000:04:00.1\n') >/dev/null 2>&1
[ "$(cat "$S/bus/pci/devices/0000:04:00.1/driver_override")" = vfio-pci ] && [ "$(cat "$S/bus/pci/drivers/i40e/unbind")" = 0000:04:00.1 ] &&
    ok "a port without the default route is taken without asking" || fail "a port without the default route is taken without asking"

echo "== release =="
expect "a device on its kernel driver is left alone" 0 "0000:05:00.0: on i40e, not on vfio-pci: left alone" -- run release <(printf 'eal -a 0000:05:00.0\n')
run release <(printf 'eal -a 0000:04:00.0\n') >/dev/null 2>&1
[ "$(cat "$S/bus/pci/drivers/vfio-pci/unbind")" = 0000:04:00.0 ] && [ "$(tr -d '\n' <"$S/bus/pci/devices/0000:04:00.0/driver_override")" = "" ] &&
    ok "override cleared, device unbound from vfio-pci" || fail "override cleared, device unbound from vfio-pci"

echo
[ "$FAILS" -eq 0 ] && echo "all bind helper checks passed" || echo "$FAILS bind helper check(s) failed"
exit "$FAILS"
