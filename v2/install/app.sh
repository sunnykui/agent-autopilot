#!/usr/bin/env bash
# Install the gate's code where the gate user can read it and nobody but root can change it.
#
#   sudo ./app.sh install [APP_DIR]      (default /usr/local/lib/autopilot)
#
# SPEC §5.4 rule 20: install only from merged main; this script copies the tree it lives in,
# so run it from a checkout of the commit you mean to run.
set -euo pipefail
action="${1:-}"
dest="${2:-/usr/local/lib/autopilot}"
dest="$(realpath -m -- "$dest")"
here="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$(id -u)" -ne 0 || "$action" != install || "$dest" != /* ]]; then
    echo "usage: sudo $0 install [APP_DIR]" >&2
    exit 2
fi
tmp="$(mktemp -d "$(dirname "$dest")/.autopilot-new.XXXXXX")"
cp -R --no-preserve=ownership "$here/autopilot" "$tmp/autopilot"
find "$tmp" -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root "$tmp"
chmod -R u=rwX,go=rX "$tmp"
rm -rf "$dest.old"
[[ -e "$dest" ]] && mv "$dest" "$dest.old"
mv "$tmp" "$dest"
rm -rf "$dest.old"
echo "installed $dest"
# A running gate keeps the code it started with: restart the service (service.sh) if it runs this copy,
# and fail loudly if the new code does not stay up.
if systemctl show -p ExecStart --value autopilot-gate.service 2>/dev/null | grep -qF " $dest run --config "; then
    if systemctl is-active --quiet autopilot-gate.service; then
        systemctl restart autopilot-gate.service
        /usr/local/libexec/autopilot-gate-started
        echo "restarted autopilot-gate"
    fi
fi
