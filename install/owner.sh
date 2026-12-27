#!/usr/bin/env bash
# Let the gate run the owner's allow-listed commands as the owner (routines, post-merge acceptance).
#
#   sudo ./owner.sh install PREFIX COMMANDS.json   COMMANDS.json: see owner_run.py (copied root-owned)
#
# Installs /usr/local/libexec/autopilot-owner-run (root) and a sudo rule that lets PREFIX-gate run only it.
set -euo pipefail
helper=/usr/local/libexec/autopilot-owner-run
here="$(cd "$(dirname "$0")" && pwd)"
if [[ "$(id -u)" -ne 0 || "${1:-}" != install || -z "${2:-}" || ! -f "${3:-}" ]]; then
    echo "usage: sudo $0 install PREFIX COMMANDS.json" >&2
    exit 2
fi
prefix="$2"
id "$prefix-gate" >/dev/null
python3 -I - "$3" <<'PY'
import json, os, re, sys
cfg = json.load(open(sys.argv[1]))
assert set(cfg) == {"owner", "slice", "log_dir", "commands"}, "keys: owner, slice, log_dir, commands"
assert os.path.isabs(cfg["log_dir"])
for name, c in cfg["commands"].items():
    assert re.fullmatch(r"[a-z][a-z0-9-]{1,40}", name), name
    assert set(c) <= {"run", "cwd", "timeout", "env", "account_lock", "account_wait"} and isinstance(c["run"], str) and c["run"].strip(), name
    assert os.path.isabs(c["cwd"]) and isinstance(c["timeout"], int) and 10 <= c["timeout"] <= 14400, name
    assert all(re.fullmatch(r"[A-Z][A-Z0-9_]{1,40}", k) for k in c.get("env", [])), name
    assert re.fullmatch(r"[a-z][a-z0-9-]{1,40}", c.get("account_lock", "aa")), name
    assert isinstance(c.get("account_wait", 1), int) and 1 <= c.get("account_wait", 1) <= 14400, name
PY
owner="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["owner"])' "$3")"
log_dir="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["log_dir"])' "$3")"
install -m 0644 -o root -g root "$3" /etc/autopilot/owner-commands.json
install -d -m 0755 -o root -g root "$(dirname "$log_dir")"
install -d -m 0755 -o root -g root "$log_dir"
install -m 0755 -o root -g root "$here/owner_run.py" "$helper"
tmp="$(mktemp)"
cat >"$tmp" <<SUDO
$prefix-gate ALL=(root) NOPASSWD: $helper
SUDO
visudo -cf "$tmp" >/dev/null
install -m 0440 -o root -g root "$tmp" "/etc/sudoers.d/$prefix-owner-run"
rm -f "$tmp"
visudo -c >/dev/null
echo "installed $helper for $prefix-gate (runs as $owner, logs in $log_dir)"
