#!/usr/bin/env bash
# Put the Antigravity CLI where run rooms find it: /opt/ap2/bin/agy (a root-owned copy of the given
# binary) and /opt/ap2/bin/ap2-agy (agy_room.py: a private keyring for the run's handed-out login).
#
#   sudo ./agy.sh install /path/to/agy
set -euo pipefail
bin=/opt/ap2/bin
here="$(cd "$(dirname "$0")" && pwd)"
if [[ "$(id -u)" -ne 0 || "${1:-}" != install || ! -x "${2:-}" ]]; then
    echo "usage: sudo $0 install /path/to/agy" >&2
    exit 2
fi
command -v dbus-run-session gnome-keyring-daemon secret-tool >/dev/null || { echo "needs dbus, gnome-keyring, secret-tool" >&2; exit 2; }
install -d -o root -g root -m 755 "$bin"
install -m 0755 -o root -g root "$2" "$bin/.agy.new" && mv -f "$bin/.agy.new" "$bin/agy"
install -m 0755 -o root -g root "$here/agy_room.py" "$bin/ap2-agy"
echo "installed $("$bin/agy" --version 2>/dev/null | head -1 || echo agy) and ap2-agy in $bin"
