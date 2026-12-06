#!/usr/bin/env bash
# Shadow run before the switch from v1 (SPEC §8): every hour, read v1's state and let the gate user
# compare v2's decisions with v1's. GitHub is only read; nothing outside BASE_DIR is written.
#
#   sudo ./shadow.sh install ENV_FILE
#   sudo ./shadow.sh remove
#
# ENV_FILE is read as data (KEY=VALUE lines, nothing is run). Keys:
#   V1_DB         v1's autopilot.db (opened read only)
#   V1_PROJECTS   v1's projects folder (<name>/WORKFLOW.md)
#   V1_USER       the (non-root) user v1 runs as and who owns V1_DB: v1's state is read as this user
#   APP_DIR       the installed v2 code (app.sh install)
#   GATE_USER     the gate's (non-root) system user: runs the comparison
#   TOKEN_FILE    the gate's GitHub token file (the comparison sends GET requests only)
#   BASE_DIR      a folder under /var/lib for the snapshot and the records, apart from everything else
#   SETTINGS      optional: per-repository additions v1 does not say (autopilot/shadow.py read_settings)
#
# How a pass runs: v1's user prints a JSON snapshot of v1's state (install/shadow_copy.py); root writes
# that output into a new file of its own, so it never touches anything v1's user can change; the gate
# user compares. Every attempted pass leaves a record. Records: BASE_DIR/out; read them with
#   runuser -u GATE_USER -- python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]);
#     from autopilot.__main__ import main; sys.exit(main(sys.argv[2:]))' APP_DIR shadow summary --out BASE_DIR/out
set -euo pipefail

CONFIG=/etc/autopilot/shadow.env
RUN=/usr/local/libexec/autopilot-shadow
COPY=/usr/local/libexec/autopilot-shadow-copy
UNIT=autopilot-shadow
MARK=.autopilot-shadow
action="${1:-}"
here="$(cd "$(dirname "$0")" && pwd)"

if [[ "$(id -u)" -ne 0 ]]; then
    echo "must run as root (use sudo)" >&2
    exit 2
fi

install_all() {
    env_file="${2:?ENV_FILE}"
    tmp="$(mktemp)"
    python3 -I - "$env_file" "$tmp" "$MARK" <<'PY'
import os, pwd, re, stat, sys
source, out, mark = sys.argv[1:]
keys = {"V1_DB", "V1_PROJECTS", "V1_USER", "APP_DIR", "GATE_USER", "TOKEN_FILE", "BASE_DIR", "SETTINGS"}
values = {}
for n, line in enumerate(open(source, encoding="utf-8"), 1):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    key, sep, value = line.partition("=")
    if not sep or key not in keys or key in values:
        sys.exit(f"line {n}: unknown or repeated key {key!r}")
    values[key] = value
missing = keys - {"SETTINGS"} - set(values)
if missing:
    sys.exit(f"missing: {sorted(missing)}")
for key, value in values.items():
    if key.endswith("_USER"):
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", value):
            sys.exit(f"{key}: not a plain user name")
    elif not re.fullmatch(r"/[A-Za-z0-9._/-]+", value) or os.path.realpath(value) != value:
        sys.exit(f"{key}: must be a plain absolute path with no symbolic link in it")
v1, gate = pwd.getpwnam(values["V1_USER"]).pw_uid, pwd.getpwnam(values["GATE_USER"]).pw_uid
if 0 in (v1, gate) or v1 == gate:
    sys.exit("V1_USER and GATE_USER must be two different non-root users")
for key in ("V1_DB", "TOKEN_FILE") + (("SETTINGS",) if "SETTINGS" in values else ()):
    if not os.path.isfile(values[key]):
        sys.exit(f"{key}: no such file")
for key in ("V1_PROJECTS", "APP_DIR"):
    if not os.path.isdir(values[key]):
        sys.exit(f"{key}: no such folder")
if os.stat(values["V1_DB"]).st_uid != v1:
    sys.exit("V1_USER must own V1_DB: v1's state is read with v1's rights, no more")
if "SETTINGS" in values:
    info = os.stat(values["SETTINGS"])
    if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        sys.exit("SETTINGS must be owned by root and writable by root only")
base = values["BASE_DIR"]
if not base.startswith("/var/lib/") or len(base.split("/")) < 4:
    sys.exit("BASE_DIR must be a folder under /var/lib")
for other in (os.path.dirname(values["V1_DB"]), values["V1_PROJECTS"], values["APP_DIR"],
              os.path.dirname(values["TOKEN_FILE"]), os.path.dirname(values.get("SETTINGS", "/x/y"))):
    if other == base or other.startswith(base + "/") or base.startswith(other + "/"):
        sys.exit(f"BASE_DIR overlaps {other}")
parent = os.path.dirname(base)
while parent != "/":
    info = os.lstat(parent)
    if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        sys.exit(f"{parent} must be owned by root and writable by root only")
    parent = os.path.dirname(parent)
if os.path.lexists(base):
    info = os.lstat(base)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or not os.path.isfile(os.path.join(base, mark)):
        sys.exit("BASE_DIR exists and was not made by this installer")
with open(out, "w", encoding="utf-8") as f:
    f.writelines(f"{k}={v}\n" for k, v in sorted(values.items()))
PY
    # shellcheck disable=SC1090
    . "$tmp"
    install -d -m 0755 -o root -g root "$BASE_DIR"
    touch "$BASE_DIR/$MARK"
    install -d -m 0750 -o "$GATE_USER" -g "$GATE_USER" "$BASE_DIR/out"
    install -m 0644 -o root -g root "$tmp" "$CONFIG"
    rm -f "$tmp"
    install -m 0755 -o root -g root "$here/shadow_copy.py" "$COPY"
    cat >"$RUN" <<'EOF'
#!/usr/bin/env bash
# One shadow pass: v1's user prints v1's state, root keeps it in a file of its own, the gate user compares.
set -euo pipefail
. /etc/autopilot/shadow.env
cli() {
    runuser -u "$GATE_USER" -- python3 -I -c 'import sys
sys.path.insert(0, sys.argv[1])
from autopilot.__main__ import main
sys.exit(main(sys.argv[2:]))' "$APP_DIR" "$@"
}
cd /
new="$BASE_DIR/v1.json.new"
rm -f "$new"
umask 077
if ! runuser -u "$V1_USER" -- python3 -I /usr/local/libexec/autopilot-shadow-copy "$V1_DB" "$V1_PROJECTS" >"$new"; then
    rm -f "$new"
    cli shadow failed --out "$BASE_DIR/out" "reading v1's state as $V1_USER failed" || true
    exit 1
fi
chgrp "$GATE_USER" "$new"
chmod 0640 "$new"
mv -f "$new" "$BASE_DIR/v1.json"
args=(shadow run --v1 "$BASE_DIR/v1.json" --out "$BASE_DIR/out" --token-file "$TOKEN_FILE")
if [[ -n "${SETTINGS:-}" ]]; then args+=(--settings "$SETTINGS"); fi
cli "${args[@]}"
EOF
    chmod 0755 "$RUN"
    cat >"/etc/systemd/system/$UNIT.service" <<EOF
[Unit]
Description=autopilot v2 shadow run: compare v2's decisions with v1's, reading only

[Service]
Type=oneshot
ExecStart=$RUN
EOF
    cat >"/etc/systemd/system/$UNIT.timer" <<EOF
[Unit]
Description=autopilot v2 shadow run, hourly

[Timer]
OnBootSec=5min
OnUnitActiveSec=1h
AccuracySec=1min

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now "$UNIT.timer" >/dev/null
}

remove_all() {
    systemctl disable --now "$UNIT.timer" 2>/dev/null || true
    rm -f "/etc/systemd/system/$UNIT.service" "/etc/systemd/system/$UNIT.timer" "$RUN" "$COPY" "$CONFIG"
    systemctl daemon-reload
    echo "shadow run removed; its records stay in BASE_DIR"
}

case "$action" in
    install) install_all "$@" ;;
    remove) remove_all ;;
    *)
        echo "usage: $0 install ENV_FILE | remove" >&2
        exit 2
        ;;
esac
