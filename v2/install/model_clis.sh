#!/usr/bin/env bash
# Keep the run rooms' model CLIs (/opt/ap2/bin/claude, /opt/ap2/bin/codex and codex's helpers) at the version the
# installing user runs. provision_peer_worker.sh copies them once; the CLIs then update themselves for that user
# while the rooms kept the old copy, so a model the new version knows was refused in every room
# (meme-sticker, 2026-12-12: rooms on codex 0.174.0 rejected gpt-6.3-astra, the user's 0.177.3 accepted it).
#
#   model_clis.sh refresh [USER]          copy each CLI whose version differs (atomic replace, root-owned 755)
#   model_clis.sh install-timer [USER]    install and start autopilot-refresh-clis.timer (hourly refresh)
#   model_clis.sh status [USER]           print the user's and the rooms' version of each CLI
#
# Runs as root. A running room keeps the file it started with (replace is a rename), so this is safe at any time.
set -euo pipefail

BIN=${AP2_BIN:-/opt/ap2/bin}
CLIS=(claude codex)
action=${1:-}
user=${2:-ubuntu}

die() { echo "model_clis.sh: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run as root"

user_cli() {  # the real path of the user's CLI, or nothing
    local found
    found=$(sudo -u "$user" -i bash -c "command -v $1" 2>/dev/null || true)
    [[ -n "$found" ]] && readlink -f "$found"
}

version_of() { "$1" --version 2>/dev/null | head -n 1 || true; }

replace() {  # replace SRC DEST: copy beside DEST, then rename over it
    local src=$1 dest=$2 tmp
    tmp="$(dirname "$dest")/.$(basename "$dest").new.$$"
    install -o root -g root -m 755 "$src" "$tmp"
    mv -f "$tmp" "$dest"
}

refresh() {
    install -d -o root -g root -m 755 "$BIN"
    local cli real have want helper changed=0
    for cli in "${CLIS[@]}"; do
        real=$(user_cli "$cli") || true
        if [[ -z "$real" ]]; then
            echo "$cli: $user has none on PATH, left as it is"
            continue
        fi
        want=$(version_of "$real")
        have=$([[ -x "$BIN/$cli" ]] && version_of "$BIN/$cli" || echo none)
        if [[ "$want" == "$have" ]]; then
            echo "$cli: $have (current)"
            continue
        fi
        for helper in "$(dirname "$real")"/"$cli"-*; do  # codex runs helpers of its own next to it
            [[ -f "$helper" && -x "$helper" ]] && replace "$helper" "$BIN/$(basename "$helper")"
        done
        replace "$real" "$BIN/$cli"
        echo "$cli: $have -> $(version_of "$BIN/$cli")"
        changed=1
    done
    return 0
}

status() {
    local cli real
    for cli in "${CLIS[@]}"; do
        real=$(user_cli "$cli") || true
        echo "$cli: user=$( [[ -n "$real" ]] && version_of "$real" || echo none )  rooms=$( [[ -x "$BIN/$cli" ]] && version_of "$BIN/$cli" || echo none )"
    done
}

install_timer() {
    local self
    self=$(readlink -f "$0")
    install -o root -g root -m 755 "$self" /usr/local/libexec/autopilot-refresh-clis
    cat > /etc/systemd/system/autopilot-refresh-clis.service <<EOF
[Unit]
Description=Keep the autopilot run rooms' model CLIs at the installing user's version

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/autopilot-refresh-clis refresh $user
EOF
    cat > /etc/systemd/system/autopilot-refresh-clis.timer <<EOF
[Unit]
Description=Refresh the autopilot run rooms' model CLIs hourly

[Timer]
OnBootSec=5min
OnUnitActiveSec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now autopilot-refresh-clis.timer
    systemctl start autopilot-refresh-clis.service
    systemctl --no-pager --lines=0 status autopilot-refresh-clis.timer | head -n 3
}

case "$action" in
    refresh) refresh ;;
    status) status ;;
    install-timer) install_timer ;;
    *) sed -n '2,13p' "$0" >&2; exit 64 ;;
esac
