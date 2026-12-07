#!/usr/bin/env bash
# Run the gate's scheduler as a system service: started at boot, restarted after a crash, logs in the journal.
#
#   sudo ./service.sh install GATE_USER APP_DIR CONFIG [INTERVAL]   (INTERVAL: seconds between passes, default 30)
#   sudo ./service.sh remove
#
# Logs:     journalctl -u autopilot-gate -f
# Restart:  app.sh install restarts it when it runs, so new code is always the running code.
#
# A crash is restarted a minute later. Five failed starts within ten minutes (bad configuration, broken
# code) leave the service "failed" instead of retrying forever: systemctl status shows it. So does exit 75,
# another gate holding the ledger's lock: that is never retried, as two gates must not take turns.
# Stopping or restarting signals the whole service, rooms' launcher calls included; the next start clears
# what is left (the same as after a crash).
#
# The service is not sandboxed by systemd: the gate starts its rooms through sudo (the launcher), and that
# is where the isolation is (launcher.sh). CONFIG decides what the gate runs, so it must be root's alone.
set -euo pipefail

UNIT=autopilot-gate
STARTED=/usr/local/libexec/autopilot-gate-started  # also used by app.sh after it restarts the service
action="${1:-}"

if [[ "$(id -u)" -ne 0 ]]; then
    echo "must run as root (use sudo)" >&2
    exit 2
fi

write_started_check() {
    cat >"$STARTED" <<'EOF'
#!/usr/bin/env bash
# Succeeds when autopilot-gate has run for 15 seconds without restarting; otherwise shows why and fails.
set -euo pipefail
pid="$(systemctl show -p MainPID --value autopilot-gate)"
sleep 15
if ! systemctl is-active --quiet autopilot-gate || [[ "$(systemctl show -p MainPID --value autopilot-gate)" != "$pid" ]]; then
    echo "autopilot-gate did not stay up:" >&2
    journalctl -u autopilot-gate -n 20 --no-pager >&2 || true
    exit 1
fi
EOF
    chmod 0755 "$STARTED"
}

install_all() {
    user="${2:?GATE_USER}"
    app="${3:?APP_DIR}"
    config="${4:?CONFIG}"
    interval="${5:-30}"
    python3 -I - "$user" "$app" "$config" "$interval" <<'PY'
import os, pwd, re, stat, sys
user, app, config, interval = sys.argv[1:]
if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) or pwd.getpwnam(user).pw_uid == 0:
    sys.exit("GATE_USER: a plain, non-root user name")
if not re.fullmatch(r"[0-9]{1,5}", interval) or not 5 <= int(interval) <= 3600:
    sys.exit("INTERVAL: whole seconds from 5 to 3600")
for name, path in (("APP_DIR", app), ("CONFIG", config)):
    if not re.fullmatch(r"/[A-Za-z0-9._/-]+", path) or os.path.realpath(path) != path:
        sys.exit(f"{name}: a plain absolute path with no symbolic link in it")
if not os.path.isfile(os.path.join(app, "autopilot", "__main__.py")):
    sys.exit("APP_DIR: no installed gate here (app.sh install)")
# What the service runs and how it is configured: root's alone, every file of the code and every
# folder up to the root of the file system.
def root_only(path):
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        sys.exit(f"{path} must be owned by root, writable by root only, and not a symbolic link")
for top in (app, config):
    path = os.path.dirname(top)
    while path != "/":
        root_only(path)
        path = os.path.dirname(path)
root_only(config)
for folder, dirs, files in os.walk(app):
    root_only(folder)
    for name in files + [d for d in dirs if os.path.islink(os.path.join(folder, d))]:
        root_only(os.path.join(folder, name))
PY
    # The configuration has to be valid as the gate user reads it, before the service is changed.
    runuser -u "$user" -- python3 -I -c 'import sys
sys.path.insert(0, sys.argv[1])
from autopilot.__main__ import main
sys.exit(main(sys.argv[2:]))' "$app" config check --host "$config" >/dev/null
    write_started_check
    cat >"/etc/systemd/system/$UNIT.service" <<EOF
[Unit]
Description=autopilot v2 gate: the scheduler
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=600
StartLimitBurst=5

[Service]
Type=simple
User=$user
WorkingDirectory=/
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from autopilot.__main__ import main; sys.exit(main(sys.argv[2:]))' $app run --config $config --interval $interval
Restart=on-failure
RestartSec=60
RestartPreventExitStatus=75
TimeoutStopSec=60

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "$UNIT.service" >/dev/null
    systemctl reset-failed "$UNIT.service" 2>/dev/null || true
    systemctl restart "$UNIT.service"
    "$STARTED"
    echo "$UNIT running; logs: journalctl -u $UNIT -f"
}

remove_all() {
    systemctl disable --now "$UNIT.service" 2>/dev/null || true
    rm -f "/etc/systemd/system/$UNIT.service" "$STARTED"
    systemctl daemon-reload
    echo "$UNIT removed"
}

case "$action" in
    install) install_all "$@" ;;
    remove) remove_all ;;
    *)
        echo "usage: $0 install GATE_USER APP_DIR CONFIG [INTERVAL] | remove" >&2
        exit 2
        ;;
esac
