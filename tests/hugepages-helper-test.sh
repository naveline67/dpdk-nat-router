#!/bin/bash
# dist/natrouter-hugepages against a made-up /sys: how much it asks for,
# when it leaves the pools alone, what it writes. No root, no real pool.
# (A plain file takes any number, so the kernel giving fewer pages than
# asked is only shown by a file that cannot be written.)
set -u
export LC_ALL=C
HELPER=$(readlink -f "$(dirname "$0")/../dist/natrouter-hugepages")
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
P=$S/kernel/mm/hugepages
pool() {  # SIZE_KB PAGES [FREE]: a pool of pages of that size
    mkdir -p "$P/hugepages-${1}kB"
    echo "$2" >"$P/hugepages-${1}kB/nr_hugepages"; echo "${3:-$2}" >"$P/hugepages-${1}kB/free_hugepages"
}
small() { cat "$P/hugepages-2048kB/nr_hugepages"; }
is() { [ "$(small)" = "$2" ] && ok "$1" || fail "$1 (pool of 2 MB pages at $(small), expected $2)"; }
run() { env -u NATROUTER_HUGEPAGES_MB NATROUTER_SYSFS="$S" "$HELPER" "$@"; }
runmb() { local mb=$1; shift; NATROUTER_HUGEPAGES_MB=$mb NATROUTER_SYSFS="$S" "$HELPER" "$@"; }

echo 'eal -l 0-5 -a 0000:04:00.0 -a 0000:04:00.1' >"$T/plain.conf"
cat >"$T/m.conf" <<'CONF'
# eal -m 9999              a comment is not a setting
eal -l 0-5 -m 2048         # -m 7777
lan-ip 192.168.10.1/24
CONF

echo "== how much =="
pool 2048 0
expect "an empty pool gets the default, 512 MB" 0 "raised from 0 to 256, for 512 MB in all (the default)" -- run ensure "$T/plain.conf"
is "256 pages written" 256
expect "a second run changes nothing" 0 "512 MB of hugepages (0 MB free), 512 MB wanted (the default): nothing to do" -- run ensure "$T/plain.conf"
is "still 256" 256
pool 2048 100 40
expect "a pool that is too small gets the difference" 0 "raised from 100 to 256" -- run ensure "$T/plain.conf"
expect "used pages count as much as free ones" 0 "512 MB of hugepages (80 MB free).*nothing to do" -- run ensure "$T/plain.conf"
expect "NATROUTER_HUGEPAGES_MB sets the amount" 0 "raised from 256 to 500, for 1000 MB in all (NATROUTER_HUGEPAGES_MB)" -- runmb 1000 ensure "$T/plain.conf"
pool 2048 0
expect "an odd amount is rounded up to whole pages" 0 "raised from 0 to 3, for 5 MB" -- runmb 5 ensure "$T/plain.conf"
expect "the -m of the eal lines sets it" 0 "raised from 3 to 1024, for 2048 MB in all (the -m of the eal lines)" -- run ensure "$T/m.conf"
pool 2048 0
expect "-m written in one word too" 0 "raised from 0 to 150" -- run ensure <(printf 'eal -l 0-5 -m300\n')
pool 2048 0
expect "the variable wins over -m" 0 "raised from 0 to 50" -- runmb 100 ensure "$T/m.conf"

echo "== left alone =="
pool 2048 5000
run ensure "$T/plain.conf" >/dev/null 2>&1; runmb 16 ensure "$T/plain.conf" >/dev/null 2>&1
is "a larger pool is never lowered" 5000
pool 2048 0
expect "--no-huge in the eal lines: nothing to do" 0 "without them (--no-huge), nothing to do" -- run ensure <(printf 'eal -l 0-5 --no-huge -m 240\n')
expect "NATROUTER_HUGEPAGES_MB=0: nothing to do" 0 "is 0, the pools are left alone" -- runmb 0 ensure "$T/plain.conf"
expect "status says what ensure would do" 0 'the router is to have 512 MB (the default): "ensure" adds 256 pages of 2 MB' -- run status "$T/plain.conf"
expect "status lists the pools" 0 "^pages of 2048 kB: 0, 0 free$" -- run status "$T/plain.conf"
is "and none of these wrote anything" 0
pool 1048576 1
expect "pages of another size count" 0 "1024 MB of hugepages (1024 MB free), 512 MB wanted (the default): nothing to do" -- run ensure "$T/plain.conf"
expect "and are topped up with 2 MB pages" 0 "raised from 0 to 488, for 2000 MB in all" -- runmb 2000 ensure "$T/plain.conf"
rm -r "$P/hugepages-1048576kB"

echo "== errors =="
pool 2048 10
if [ "$(id -u)" = 0 ]; then
    echo "  skip  a pool that cannot be raised (root writes any file)"
else
    chmod 444 "$P/hugepages-2048kB/nr_hugepages"
    expect "a pool that does not grow stops the start" 1 "is at 10, not at the 256 asked for.*vm.nr_hugepages = 256" -- run ensure "$T/plain.conf"
    chmod 644 "$P/hugepages-2048kB/nr_hugepages"
fi
expect "an amount that is not a number" 1 "NATROUTER_HUGEPAGES_MB: not a number of megabytes: lots" -- runmb lots ensure "$T/plain.conf"
expect "a -m that is not a number" 1 "the -m of the eal lines: not a number of megabytes: 1G" -- run ensure <(printf 'eal -m 1G\n')
expect "oversized reservation" 1 "limited to 16384 MB" -- runmb 16385 ensure "$T/plain.conf"
expect "oversized configuration" 1 "limited to 16384 MB" -- run ensure <(printf 'eal -m 9999999\n')
is "and nothing was written for them" 10
rm -r "$P/hugepages-2048kB"
expect "no pool of 2 MB pages" 1 "no pool of 2 MB pages" -- run ensure "$T/plain.conf"
expect "a missing file is an error" 1 "cannot read" -- run ensure "$T/none.conf"
expect "no action: usage" 2 "natrouter-hugepages ensure" -- run
expect "--help" 0 "NATROUTER_HUGEPAGES_MB=0 (pages reserved another way" -- run --help

echo
[ "$FAILS" -eq 0 ] && echo "all hugepages helper checks passed" || echo "$FAILS hugepages helper check(s) failed"
exit "$FAILS"
