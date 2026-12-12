#!/bin/sh
# Removes the files install.sh copied, one by one from the list of the
# tarball. /etc/natrouter is kept.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DEST=${DESTDIR:-}
[ -d "$HERE/root/usr/local" ] || { echo "uninstall.sh: run it from the unpacked tarball" >&2; exit 1; }
if [ -z "$DEST" ] && [ "$(id -u)" != 0 ]; then echo "uninstall.sh: must run as root" >&2; exit 1; fi
if [ -z "$DEST" ] && command -v systemctl >/dev/null 2>&1; then systemctl disable --now natrouter 2>/dev/null || true; fi
# Every installed file is under usr/local: a name that is not is never removed.
( cd "$HERE/root" && find usr/local ! -type d ) | while read -r f; do
    case $f in
        usr/local/?*) rm -f -- "$DEST/usr/local/${f#usr/local/}" ;;
    esac
done
for d in lib/natrouter share/natrouter/grafana share/natrouter/prometheus share/natrouter share/doc/natrouter; do
    rmdir "$DEST/usr/local/$d" 2>/dev/null || true
done
if [ -z "$DEST" ] && command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload || true; fi
echo "removed; /etc/natrouter was kept"
