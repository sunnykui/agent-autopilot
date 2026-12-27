#!/usr/bin/env bash
# Mail the owner what the gate wants them to see (see notify_mail.py).
#
#   sudo ./notify.sh install CONFIG.json     CONFIG.json: log, state, run_as, argv (holds the recipient)
#                                            (example and options in notify_mail.py; its deadman_hour, default 10,
#                                            must be at least an hour after the gate's [report] hour in host.toml,
#                                            default 9: nothing checks that)
#   sudo ./notify.sh test                    mail one test notice now
#   sudo ./notify.sh remove
#
# What "install" does:
#   /etc/autopilot/notify-mail.json            the configuration (root-owned, 0600)
#   /usr/local/libexec/autopilot-notify-mail   the mailer (root; the mail command runs as run_as)
#   autopilot-notify-mail.timer                runs it every minute
set -euo pipefail

CONFIG=/etc/autopilot/notify-mail.json
MAILER=/usr/local/libexec/autopilot-notify-mail
UNIT=autopilot-notify-mail
here="$(cd "$(dirname "$0")" && pwd)"

if [[ "$(id -u)" -ne 0 ]]; then
    echo "must run as root (use sudo)" >&2
    exit 2
fi

case "${1:-}" in
install)
    src="${2:?CONFIG.json}"
    install -m 0600 -o root -g root "$src" "$CONFIG"
    install -m 0755 -o root -g root "$here/notify_mail.py" "$MAILER"
    cat >"/etc/systemd/system/$UNIT.service" <<EOF
[Unit]
Description=Mail the owner the autopilot gate's notices

[Service]
Type=oneshot
ExecStart=$MAILER --check-unit autopilot-gate.service
EOF
    cat >"/etc/systemd/system/$UNIT.timer" <<EOF
[Unit]
Description=Mail the owner the autopilot gate's notices, every minute

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now "$UNIT.timer" >/dev/null
    "$MAILER"
    ;;
test)
    python3 -I - "$CONFIG" "$MAILER" <<'PY'
import importlib.machinery, importlib.util, json, sys
loader = importlib.machinery.SourceFileLoader("notify_mail", sys.argv[2])
spec = importlib.util.spec_from_loader("notify_mail", loader)
mail = importlib.util.module_from_spec(spec)
loader.exec_module(mail)
cfg = json.load(open(sys.argv[1]))
entry = {"key": "test:mail", "title": "mail channel works", "urgent": True,
         "body": "This is a test: notices that need you will arrive like this one."}
sys.exit(0 if mail.send(cfg["argv"], cfg["run_as"], entry) else 1)
PY
    ;;
remove)
    systemctl disable --now "$UNIT.timer" 2>/dev/null || true
    rm -f "/etc/systemd/system/$UNIT.service" "/etc/systemd/system/$UNIT.timer" "$MAILER"
    systemctl daemon-reload
    echo "removed; $CONFIG and the state file are kept"
    ;;
*)
    echo "usage: $0 install CONFIG.json | test | remove" >&2
    exit 2
    ;;
esac
