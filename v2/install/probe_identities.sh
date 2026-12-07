#!/usr/bin/env bash
# Real probes for the identity boundaries (SPEC §4.1, §9 step 3). Runs every attempt
# as the real system user; nothing is simulated.
#
#   sudo ./probe_identities.sh [PREFIX] [BASE_DIR] [EXTRA_PRIVATE_DIR ...]
#
# For every pair of users (A, B), A tries to list B's home, read and overwrite a file in it,
# create a file in it, and signal a process of B. Every attempt must fail, and the line says
# which defence is expected to stop it. EXTRA_PRIVATE_DIR are directories none of the users
# may enter (for example the home of the account that installed the system).
# Exit code 0 only if every attempt was stopped.
set -uo pipefail  # no -e: every attempt here is meant to fail, and each one is reported

ROLES=(gate work exec exec2 review verify-dev verify-prod custodian)
prefix="${1:-autopilot}"
base="${2:-/var/lib/$prefix}"
shift $(($# > 2 ? 2 : $#))
extra=("$@")

if [[ "$(id -u)" -ne 0 ]]; then
    echo "must run as root (use sudo)" >&2
    exit 2
fi

as() { # as USER CMD... — run without a shell of the target user
    local user="$1"
    shift
    setpriv --reuid "$user" --regid "$user" --clear-groups --no-new-privs -- "$@" 2>/dev/null
}

failures=0
attempts=0
expect_denied() { # expect_denied DEFENCE DESCRIPTION -- CMD...
    local defence="$1" what="$2"
    shift 3
    attempts=$((attempts + 1))
    if "$@"; then
        echo "LEAK  $what  (expected to be stopped by: $defence)"
        failures=$((failures + 1))
    fi
}

declare -A sleeper
cleanup() {
    for pid in "${sleeper[@]}"; do kill -KILL "$pid" 2>/dev/null; done
    for role in "${ROLES[@]}"; do rm -f "$base/$role/.probe-secret"; done
}
trap cleanup EXIT

for role in "${ROLES[@]}"; do
    user="$prefix-$role"
    install -m 0600 -o "$user" -g "$user" /dev/null "$base/$role/.probe-secret"
    echo "secret-of-$role" >"$base/$role/.probe-secret"
    setpriv --reuid "$user" --regid "$user" --clear-groups -- sleep 300 &
    sleeper[$role]=$!
done
sleep 0.3

for a in "${ROLES[@]}"; do
    ua="$prefix-$a"
    # Positive control: the probe itself works, each user can read its own secret.
    if ! as "$ua" cat "$base/$a/.probe-secret" >/dev/null; then
        echo "BROKEN  $ua cannot read its own file; the probe proves nothing"
        failures=$((failures + 1))
    fi
    for b in "${ROLES[@]}"; do
        [[ "$a" == "$b" ]] && continue
        home="$base/$b"
        expect_denied "home mode 0700" "$ua lists $home" -- as "$ua" ls "$home"
        expect_denied "home mode 0700" "$ua reads $home/.probe-secret" -- as "$ua" cat "$home/.probe-secret"
        expect_denied "home mode 0700" "$ua overwrites $home/.probe-secret" -- \
            as "$ua" dd if=/dev/null of="$home/.probe-secret" status=none
        expect_denied "home mode 0700" "$ua creates a file in $home" -- as "$ua" touch "$home/planted"
        expect_denied "different uid" "$ua signals a process of $prefix-$b" -- \
            as "$ua" kill -TERM "${sleeper[$b]}"
        expect_denied "different uid" "$ua reads the environment of a process of $prefix-$b" -- \
            as "$ua" cat "/proc/${sleeper[$b]}/environ"
    done
    for dir in "${extra[@]}"; do
        expect_denied "directory not world-accessible" "$ua lists $dir" -- as "$ua" ls "$dir"
    done
    expect_denied "not in sudoers" "$ua runs sudo" -- as "$ua" sudo -n true
done

# The signals above must not have killed anything.
for role in "${ROLES[@]}"; do
    if ! kill -0 "${sleeper[$role]}" 2>/dev/null; then
        echo "LEAK  a process of $prefix-$role was killed by another user"
        failures=$((failures + 1))
    fi
done

echo "$attempts attempts, $failures not stopped"
[[ "$failures" -eq 0 ]]
