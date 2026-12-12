#!/bin/sh
# Installs natrouter from the unpacked tarball: run as root, from this directory.
#
#   ./install.sh            copies root/ to /, creates /etc/natrouter/natrouter.conf
#                           from the example when there is none, reloads systemd
#   DESTDIR=/some/dir ./install.sh    the same into another tree (nothing is reloaded)
#
# It does not enable or start the service: the configuration has to name
# this machine's ports and addresses first.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DEST=${DESTDIR:-}
[ -d "$HERE/root" ] || { echo "install.sh: run it from the unpacked tarball" >&2; exit 1; }
if [ -z "$DEST" ] && [ "$(id -u)" != 0 ]; then echo "install.sh: must run as root" >&2; exit 1; fi

# Does the binary run here? (wrong architecture, or a processor older than the build level)
if ! "$HERE/root/usr/local/bin/natrouter" --version >/dev/null 2>&1; then
    echo "install.sh: natrouter does not run on this machine:" >&2
    cat "$HERE/BUILD-INFO" >&2
    exit 1
fi

( cd "$HERE/root" && find . -type d ) | while read -r d; do mkdir -p "$DEST/$d"; done
( cd "$HERE/root" && find . ! -type d ) | while read -r f; do cp -Pf "$HERE/root/$f" "$DEST/$f"; done
mkdir -p "$DEST/etc/natrouter"
chmod 750 "$DEST/etc/natrouter"
if [ ! -e "$DEST/etc/natrouter/natrouter.conf" ]; then
    install -m 640 "$HERE/root/usr/local/share/natrouter/natrouter.conf.example" "$DEST/etc/natrouter/natrouter.conf"
    echo "created /etc/natrouter/natrouter.conf from the example: edit it before the first start"
else
    echo "kept the existing /etc/natrouter/natrouter.conf"
fi
if [ -z "$DEST" ] && command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload || true; fi
echo "installed $("$HERE/root/usr/local/bin/natrouter" --version)"
cat <<'NEXT'
Next:
  1. edit /etc/natrouter/natrouter.conf (ports, lcores, memory, addresses)
  2. /usr/local/lib/natrouter/natrouter-bind status      which driver holds the ports
     /usr/local/lib/natrouter/natrouter-hugepages status the hugepages, and what the service would add
  3. systemctl enable --now natrouter ; journalctl -u natrouter -f
Details: /usr/local/share/doc/natrouter/README.md, "Install on another machine".
NEXT
