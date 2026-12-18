#!/bin/bash
# Builds natrouter for another x86-64 machine and packs it as a tarball.
#
#   packaging/build-package.sh [--march LEVEL] [--drivers LIST] [--jobs N] [--skip-tests] [--no-container]
#
# The build of the repository (meson setup build) is for this machine: it
# uses -march=native and the DPDK installed here, which was built the same
# way, and it loads this distribution's shared libraries. None of that
# travels. This script therefore
#
#   0. starts itself again inside a Debian container (packaging/Dockerfile),
#      for the compiler and the static C and C++ libraries of a
#      distribution built for any x86-64 processor. The libraries of this
#      workstation are not: CachyOS builds glibc for x86-64-v4;
#   1. downloads the DPDK sources (checksum verified) and builds a small
#      static DPDK for the instruction set LEVEL, with only the drivers of
#      LIST and none of the optional libraries but libnuma;
#   2. builds the router against it, for the same LEVEL, linked statically:
#      the binary needs no library of the target machine, whatever its
#      distribution;
#   3. runs the unit tests with that build, natively and on an emulated
#      processor of the lowest kind LEVEL allows (qemu-x86_64), which fails
#      on any instruction above LEVEL, in the router, in DPDK or in the
#      C library;
#   4. packs the binary, the service unit, its two helpers, the example
#      configuration, the dashboard and install.sh into
#      build-pkg/out/natrouter-VERSION-linux-x86_64-LEVEL.tar.gz
#
# --march LEVEL    what every target processor has: x86-64-v2 (default; any
#                  x86-64 server or router box since about 2009, Atom
#                  included), x86-64-v3 (AVX2: Haswell, Zen and later),
#                  x86-64-v4 (AVX-512), or a GCC name such as skylake.
#                  The NIC drivers pick their AVX2 and AVX-512 paths when
#                  they start, whatever the level; the level sets what the
#                  router's own code may use.
# --drivers LIST   DPDK network drivers to include, comma-separated
#                  (default: i40e,ice,ixgbe,e1000,virtio,vmxnet3,tap,af_packet;
#                  e1000 is also the driver of the igb and igc cards).
#                  The NIC steering was verified on the X710 (i40e) only.
# --jobs N         parallel compile jobs (default: all processors)
# --skip-tests     pack without running the tests of step 3
# --no-container   build with the tools of this machine instead of the
#                  container: for a machine that runs a generic distribution
#                  and has gcc, the static libc, libstdc++ and libnuma, meson,
#                  ninja, python3 with pyelftools, curl and qemu-user
#
# Needs docker (or podman, with CONTAINER=podman). Everything is built under
# build-pkg/, as the user who runs the script.
set -euo pipefail
export LC_ALL=C

DPDK_VERSION=26.07
DPDK_SHA256=7141a8b5bad9d7d965483ac0d75317ac0c21dcee1d13d373693c655f9e3fabe6
DPDK_URL=https://fast.dpdk.org/rel/dpdk-$DPDK_VERSION.tar.xz

ARGS=("$@")
CONTAINER=${CONTAINER:-docker}
IN_CONTAINER=${NATROUTER_IN_CONTAINER:-0}
MARCH=x86-64-v2
DRIVERS=i40e,ice,ixgbe,e1000,virtio,vmxnet3,tap,af_packet
JOBS=$(nproc)
TESTS=1
while [ $# -gt 0 ]; do
    case $1 in
        --march) MARCH=$2; shift 2 ;;
        --drivers) DRIVERS=$2; shift 2 ;;
        --jobs) JOBS=$2; shift 2 ;;
        --skip-tests) TESTS=0; shift ;;
        --no-container) IN_CONTAINER=1; shift ;;
        -h|--help) sed -n '2,45s/^# \{0,1\}//p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1 (see --help)" >&2; exit 2 ;;
    esac
done
[ "$MARCH" != native ] || { echo "--march native builds for this machine only: use meson setup build instead" >&2; exit 2; }
[ "$(uname -m)" = x86_64 ] || { echo "this script builds on x86-64, for x86-64" >&2; exit 1; }

SRC=$(cd "$(dirname "$0")/.." && pwd)
[ -f "$SRC/meson.build" ] || { echo "cannot find the source tree" >&2; exit 1; }
W=$SRC/build-pkg
VERSION=$(sed -n "s/^ *version *: *'\([^']*\)'.*/\1/p" "$SRC/meson.build" | head -1)
NAME=natrouter-$VERSION-linux-x86_64-${MARCH#x86-64-}
DPDK_SRC=$W/src/dpdk-$DPDK_VERSION
DPDK_BUILD=$W/dpdk-build-$MARCH
DPDK_PREFIX=$W/dpdk-$MARCH
step() { printf '\n== %s ==\n' "$*"; }
# Removes a directory of the work tree, and nothing that is not inside it.
clean() {
    case $1 in
        "$SRC"/build-pkg/?*) rm -rf -- "$1" ;;
        *) echo "refusing to remove $1" >&2; exit 1 ;;
    esac
}

# ---- 0. the container ------------------------------------------------------
if [ "$IN_CONTAINER" != 1 ]; then
    command -v "$CONTAINER" >/dev/null || { echo "missing tool: $CONTAINER (or use --no-container, see --help)" >&2; exit 1; }
    step "build container"
    "$CONTAINER" build -q -t natrouter-build "$SRC/packaging"
    # The source tree at the same path as here, so that the build directories
    # can be looked at from outside; the user's own uid, so that they are theirs.
    exec "$CONTAINER" run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e NATROUTER_IN_CONTAINER=1 \
        -e NATROUTER_REV="$(git -C "$SRC" describe --always --dirty 2>/dev/null || echo unknown)" \
        -v "$SRC:$SRC" -w "$SRC" natrouter-build packaging/build-package.sh "${ARGS[@]}"
fi

for tool in gcc g++ meson ninja python3 curl tar sha256sum; do
    command -v $tool >/dev/null || { echo "missing tool: $tool" >&2; exit 1; }
done
for lib in libc.a libstdc++.a libm.a libnuma.a; do
    [ -e "$(gcc -print-file-name=$lib)" ] || { echo "the static library $lib is not installed" >&2; exit 1; }
done
# A build directory made with another compiler (the container's, or this
# machine's) is of no use to this one.
TOOLCHAIN="$(gcc -dumpfullversion) $(gcc -print-file-name=libc.a | xargs sha256sum | cut -c1-16)"
for d in "$DPDK_BUILD" "$W/router-$MARCH"; do
    if [ -e "$d" ] && [ "$(cat "$d/.toolchain" 2>/dev/null)" != "$TOOLCHAIN" ]; then clean "$d"; fi
done

# ---- 1. DPDK ---------------------------------------------------------------
step "DPDK $DPDK_VERSION sources"
mkdir -p "$W/dl" "$W/src" "$W/out"
TARBALL=$W/dl/dpdk-$DPDK_VERSION.tar.xz
[ -s "$TARBALL" ] || curl -fL --retry 3 -o "$TARBALL" "$DPDK_URL"
echo "$DPDK_SHA256  $TARBALL" | sha256sum -c - || { echo "delete $TARBALL and run again" >&2; exit 1; }
[ -d "$DPDK_SRC" ] || tar -C "$W/src" -xf "$TARBALL"

step "DPDK for $MARCH, drivers: $DRIVERS"
EMPTY=$W/no-pkgconfig
mkdir -p "$EMPTY"
if [ ! -e "$DPDK_BUILD/build.ninja" ] || [ "$(cat "$DPDK_BUILD/.drivers" 2>/dev/null)" != "$DRIVERS" ]; then
    [ ! -e "$DPDK_BUILD" ] || clean "$DPDK_BUILD"
    [ ! -e "$DPDK_PREFIX" ] || clean "$DPDK_PREFIX"
    # No pkg-config path: none of the optional libraries of this machine
    # (libbsd, libarchive, jansson, libpcap, openssl, libbpf, libelf) gets
    # into the build, so the static link needs none of them. Of the optional
    # DPDK libraries, only those a driver of the default list asks for: gso
    # (tap), security and cryptodev (ixgbe).
    PKG_CONFIG_LIBDIR=$EMPTY meson setup "$DPDK_BUILD" "$DPDK_SRC" -Dcpu_instruction_set="$MARCH" \
        --prefix "$DPDK_PREFIX" --libdir lib --buildtype release --default-library static \
        -Denable_drivers="bus/pci,bus/vdev,mempool/ring,$(echo "$DRIVERS" | sed 's/[^,][^,]*/net\/&/g')" \
        -Denable_libs=gso,security,cryptodev -Ddisable_apps='*' -Dtests=false -Dexamples= -Denable_docs=false \
        -Dmax_numa_nodes=8 -Dmax_lcores=128 >"$W/dpdk-setup.log" 2>&1 || { tail -30 "$W/dpdk-setup.log"; exit 1; }
    echo "$DRIVERS" >"$DPDK_BUILD/.drivers"
    echo "$TOOLCHAIN" >"$DPDK_BUILD/.toolchain"
fi
ninja -C "$DPDK_BUILD" -j "$JOBS" >"$W/dpdk-build.log" 2>&1 || { tail -40 "$W/dpdk-build.log"; exit 1; }
meson install -C "$DPDK_BUILD" --no-rebuild >"$W/dpdk-install.log" 2>&1 || { tail -20 "$W/dpdk-install.log"; exit 1; }
for d in $(echo "$DRIVERS" | tr , ' '); do
    ls "$DPDK_PREFIX"/lib/librte_net_"$d".a >/dev/null 2>&1 ||
        { echo "DPDK did not build the driver $d: see $W/dpdk-setup.log" >&2; exit 1; }
done

# ---- 2. the router ---------------------------------------------------------
step "natrouter $VERSION for $MARCH, static"
B=$W/router-$MARCH
export PKG_CONFIG_LIBDIR=$DPDK_PREFIX/lib/pkgconfig
unset PKG_CONFIG_PATH
# DPDK exports symbols for dynamically loaded drivers. All drivers here are
# built in. Exporting TLS symbols leaves relocations glibc cannot resolve
# during static PIE startup, before it has initialized thread-local storage.
sed -i 's/-Wl,--export-dynamic//g' "$PKG_CONFIG_LIBDIR/libdpdk.pc"
if [ ! -e "$B/build.ninja" ] || [ ! -e "$B/.static-pie-local" ]; then
    [ ! -e "$B" ] || clean "$B"
    meson setup "$B" "$SRC" --prefix /usr/local --sysconfdir /etc --buildtype release \
        -Dmarch="$MARCH" -Dcpp_link_args=-static-pie -Db_pie=false >"$W/router-setup.log" 2>&1 || { tail -30 "$W/router-setup.log"; exit 1; }
    echo "$TOOLCHAIN" >"$B/.toolchain"
    touch "$B/.static-pie-local"
fi
ninja -C "$B" -j "$JOBS" >"$W/router-build.log" 2>&1 || { tail -40 "$W/router-build.log"; exit 1; }
if readelf -d "$B/natrouter" | grep -q NEEDED || readelf -l "$B/natrouter" | grep -q INTERP; then
    echo "natrouter is not a static binary:" >&2
    readelf -d "$B/natrouter" | grep NEEDED >&2
    exit 1
fi
readelf -h "$B/natrouter" | grep 'Type:.*DYN' >/dev/null || { echo "expected static PIE" >&2; exit 1; }
"$B/natrouter" --version  # exercise static relocation even with --skip-tests
echo "static PIE, $(stat -c %s "$B/natrouter") bytes"

# ---- 3. tests --------------------------------------------------------------
if [ $TESTS = 1 ]; then
    step "unit tests of this build"
    "$B/unit-tests" >"$W/unit-tests.log" 2>&1 || { tail -20 "$W/unit-tests.log"; exit 1; }
    tail -1 "$W/unit-tests.log"
    case $MARCH in
        x86-64-v2) QCPU=Nehalem ;;
        x86-64-v3) QCPU=Haswell ;;
        x86-64-v4) QCPU=Skylake-Server ;;
        *) QCPU= ;;
    esac
    if [ -n "$QCPU" ] && command -v qemu-x86_64 >/dev/null; then
        step "unit tests on an emulated $QCPU processor (nothing above $MARCH may be used)"
        if ! qemu-x86_64 -cpu "$QCPU" "$B/unit-tests" >"$W/unit-tests-qemu.log" 2>&1; then
            tail -20 "$W/unit-tests-qemu.log"
            echo "the build does not run on a $QCPU processor: it must not be shipped as $MARCH." >&2
            echo "(An illegal instruction at the very start means the C library of this machine is itself built for a higher level.)" >&2
            exit 1
        fi
        tail -1 "$W/unit-tests-qemu.log"
        qemu-x86_64 -cpu "$QCPU" "$B/natrouter" --version
    else
        echo "NOT run on an emulated processor (no qemu-x86_64, or no model known for $MARCH): the level is unverified"
    fi
fi

# ---- 4. the tarball --------------------------------------------------------
step "package"
[ ! -e "$W/stage" ] || clean "$W/stage"
STAGE=$W/stage/$NAME
mkdir -p "$STAGE"
DESTDIR=$STAGE/root meson install -C "$B" --no-rebuild >"$W/router-install.log" 2>&1 || { tail -20 "$W/router-install.log"; exit 1; }
strip "$STAGE"/root/usr/local/bin/natrouter "$STAGE"/root/usr/local/lib/natrouter/hw-steer-test
install -m 755 "$SRC/packaging/install.sh" "$SRC/packaging/uninstall.sh" "$STAGE/"
cat >"$STAGE/BUILD-INFO" <<INFO
natrouter $VERSION
built for: linux x86-64, instruction set $MARCH (the processor must have at least this)
linked statically with DPDK $DPDK_VERSION; drivers: $DRIVERS
source revision: ${NATROUTER_REV:-$(git -C "$SRC" describe --always --dirty 2>/dev/null || echo unknown)}
compiler: $(gcc --version | head -1)
install: sudo ./install.sh   (then see /usr/local/share/doc/natrouter/MANUAL.md, "Install on another machine")
INFO
tar -C "$W/stage" --owner=0 --group=0 --numeric-owner -czf "$W/out/$NAME.tar.gz" "$NAME"
( cd "$W/out" && sha256sum "$NAME.tar.gz" >"$NAME.tar.gz.sha256" )
echo "$W/out/$NAME.tar.gz"
tar -tzf "$W/out/$NAME.tar.gz" | sed 's/^/  /'
