#!/bin/sh
# Installs the testbed's Dev and production environments on this host (not part of autopilot).
#   sudo v2/install/testenv/install.sh            install or update, then (re)start both
#   sudo v2/install/testenv/install.sh remove     stop and remove everything it made
set -eu
USER_NAME=ap2-testenv
DELIVERY=/var/lib/ap2/delivery
STATE=/var/lib/ap2/testenv
CODE=/usr/local/libexec/ap2-testenv.py
UNIT=/etc/systemd/system/ap2-testenv@.service

if [ "${1:-}" = remove ]; then
    systemctl disable --now ap2-testenv@dev ap2-testenv@prod 2>/dev/null || true
    rm -f "$UNIT" "$CODE" /etc/autopilot/testenv-dev.env /etc/autopilot/testenv-prod.env
    systemctl daemon-reload
    rm -rf "$STATE" "$DELIVERY"
    id "$USER_NAME" >/dev/null 2>&1 && userdel "$USER_NAME"
    exit 0
fi

id "$USER_NAME" >/dev/null 2>&1 || useradd --system --home-dir "$STATE" --shell /usr/sbin/nologin "$USER_NAME"
install -d -m 755 -o root -g root "$DELIVERY"
install -d -m 755 -o ap2-gate -g ap2-gate "$DELIVERY/artifacts"
if [ ! -d "$DELIVERY/deploy.git" ]; then
    install -d -m 755 -o ap2-gate -g ap2-gate "$DELIVERY/deploy.git"
    sudo -u ap2-gate git init -q --bare -b main "$DELIVERY/deploy.git"
fi
install -d -m 700 -o "$USER_NAME" -g "$USER_NAME" "$STATE" "$STATE/dev" "$STATE/prod"
install -m 755 "$(dirname "$0")/testenv.py" "$CODE"
echo "PORT=18101" > /etc/autopilot/testenv-dev.env
echo "PORT=18201" > /etc/autopilot/testenv-prod.env
cat > "$UNIT" <<UNIT
[Unit]
Description=autopilot testbed environment %i
After=network.target

[Service]
User=$USER_NAME
EnvironmentFile=/etc/autopilot/testenv-%i.env
ExecStart=/usr/bin/python3 -I $CODE reconcile --env %i --port \${PORT} --deploy $DELIVERY/deploy.git --store $DELIVERY/artifacts --state $STATE/%i
Restart=always
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$STATE/%i
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now ap2-testenv@dev ap2-testenv@prod
systemctl restart ap2-testenv@dev ap2-testenv@prod
echo "testbed environments: dev on 127.0.0.1:18101, prod on 127.0.0.1:18201"
