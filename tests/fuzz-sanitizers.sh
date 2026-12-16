#!/bin/bash
# The worker code under the address and undefined-behaviour sanitizers:
# first the unit tests as they are, then damaged packets ("unit-tests fuzz",
# at the end of tests/test_main.cpp). No root, no NIC, no hugepages.
#
#   tests/fuzz-sanitizers.sh [PACKETS [SEED]]      default 600000 packets, seed 1
#
# The build is a second one beside the ordinary one, in build-san/ (not
# optimised for speed and without LTO: about five times slower). Any report
# of a sanitizer stops the program: the script then ends with its status.
# A seed that found something finds it again.
set -eu -o pipefail
cd "$(dirname "$0")/.."
export PKG_CONFIG_PATH=${PKG_CONFIG_PATH:-/usr/local/lib/pkgconfig}
B=build-san
[ -d $B ] || meson setup $B -Db_sanitize=address,undefined -Db_lto=false -Db_ndebug=false -Dbuildtype=debugoptimized >/dev/null
ninja -C $B unit-tests >/dev/null
# DPDK itself is not built for the sanitizers; its memory is mapped, so the
# leak check has nothing to say about buffers, and is left off.
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=0:halt_on_error=1
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
# The test functions are long and the sanitizer gives every local its own
# place with a guard around it: the usual 8 MB of stack do not hold them.
ulimit -s unlimited 2>/dev/null || ulimit -s "$(ulimit -Hs)"
echo "== unit tests under the sanitizers =="
$B/unit-tests | tail -3
echo "== damaged packets =="
$B/unit-tests fuzz "${1:-600000}" "${2:-1}"
