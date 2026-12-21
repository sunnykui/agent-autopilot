#!/usr/bin/env bash
# One-step signed approval, run on the owner's own device (the one that holds the approval key), never on the host.
#
#   approve_remote.sh SSH_HOST KEY ACTION ARGS...
#   approve_remote.sh my-host ~/.ssh/autopilot-owner resume 'example/app#304'
#   approve_remote.sh my-host ~/.ssh/autopilot-owner merge 'example/app#310'
#
# It does what the three manual steps do (SPEC §3), nothing more:
#   1. on the host, over ssh: autopilot approve ask --config CONFIG ACTION ARGS...
#   2. here: shows the whole request text, asks y/N, signs exactly that text with
#      ssh-keygen -Y sign -f KEY -n autopilot-approval (the key never leaves this device)
#   3. on the host, over ssh: autopilot approve give --config CONFIG ID < the signature
# The host still checks the signature against the owner's public key, the nonce and the expiry; this script
# only saves typing. Copy it to the device once, for example:
#   scp HOST:/path/to/agent-autopilot/v2/tools/approve_remote.sh ~/bin/ && chmod +x ~/bin/approve_remote.sh
#
# Environment: AP_CONFIG (host file, default /etc/autopilot/host.toml), AP_APP (installed gate code, default
# /opt/ap2/app), AP_GATE_USER (default ap2-gate), AP_REMOTE (replaces the whole remote command prefix; tests).
set -euo pipefail

if (($# < 3)); then
    sed -n '2,7p' "$0" >&2
    exit 64
fi
host=$1 key=$2
shift 2
config=${AP_CONFIG:-/etc/autopilot/host.toml}
app=${AP_APP:-/opt/ap2/app}
user=${AP_GATE_USER:-ap2-gate}
[[ -r "$key" ]] || { echo "no readable signing key: $key" >&2; exit 66; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

gate() {  # the gate's own command line on the host, as its user; arguments quoted for the remote shell
    local prefix
    if [[ -n "${AP_REMOTE:-}" ]]; then
        prefix=$AP_REMOTE
    else
        prefix="$(printf '%q ' sudo -n -u "$user" python3 -I -c \
            'import sys; sys.path.insert(0, sys.argv.pop(1)); from autopilot.__main__ import main; sys.exit(main(sys.argv[1:]))' \
            "$app")"
    fi
    ssh -o BatchMode=yes -- "$host" "$prefix$(printf ' %q' "$@")"
}

gate approve ask --config "$config" "$@" < /dev/null > "$work/ask.out"  # ssh would read ahead the y/N answer
sed -n '/^autopilot approval$/,$p' "$work/ask.out" > "$work/request"
id="$(sed -n 's/^id: //p' "$work/request" | head -n 1)"
if [[ ! -s "$work/request" || ! "$id" =~ ^[0-9a-f]{8,64}$ ]]; then
    echo "the host gave no approval request:" >&2
    cat "$work/ask.out" >&2
    exit 65
fi

# What is shown is what is signed: a control or format character (carriage return, escape, C1, bidi override,
# zero-width mark) could make the terminal show other text, so such a request is refused unread (pure Python 3
# stdlib unicodedata; exact same classes as approvals._clean, zero perl dependency).
if ! python3 -I -c '
import sys, unicodedata
raw = sys.stdin.buffer.read()
try:
    text = raw.decode("utf-8")
except UnicodeDecodeError:
    sys.exit(1)
bad = {"Cc", "Cf", "Cs", "Co", "Zl", "Zp"}
sys.exit(1 if any(c != "\n" and (unicodedata.category(c) in bad or c in ("\u2028", "\u2029")) for c in text) else 0)
' < "$work/request"; then
    echo "the request holds control characters or is not UTF-8: not shown, not signed" >&2
    exit 65
fi
echo "---- the text you are about to sign ----"
cat "$work/request"
echo "----------------------------------------"
read -r -p "Sign this approval? [y/N] " answer || answer=""
if [[ ! "$answer" =~ ^[yY]$ ]]; then
    echo "not signed; nothing was approved"
    exit 1
fi
ssh-keygen -q -Y sign -f "$key" -n autopilot-approval < "$work/request" > "$work/request.sig"
give_args=(--config "$config")
[[ "${AP_AUTOMATED:-}" == 1 ]] && give_args+=(--automated)
gate approve give "${give_args[@]}" "$id" < "$work/request.sig"
