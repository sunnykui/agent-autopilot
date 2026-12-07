#!/usr/bin/env bash
# Create (or remove) the dedicated system users the gate and its isolated rooms run as (SPEC §4.1).
#
#   sudo ./identities.sh create [PREFIX] [BASE_DIR]
#   sudo ./identities.sh remove [PREFIX] [BASE_DIR]
#   ./identities.sh check  [PREFIX] [BASE_DIR]     # no root needed
#
# PREFIX defaults to "autopilot"; users are named PREFIX-ROLE. BASE_DIR defaults to /var/lib/PREFIX.
# Each user gets its own group, a home directory only it can enter, and no login shell.
# None of them is added to any other group, and nothing is written to sudoers.
# "create" is safe to run again. "remove" deletes the users and BASE_DIR.
set -euo pipefail

ROLES=(gate work exec exec2 review verify-dev verify-prod custodian)
MARKER=.autopilot-install

action="${1:-}"
prefix="${2:-autopilot}"
base="${3:-/var/lib/$prefix}"

if [[ ! "$prefix" =~ ^[a-z][a-z0-9]{1,15}$ ]]; then
    echo "PREFIX must be 2-16 lowercase letters or digits, starting with a letter" >&2
    exit 2
fi
if [[ "$base" != /* || "$base" == "/" ]]; then
    echo "BASE_DIR must be an absolute path other than /" >&2
    exit 2
fi

need_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "'$action' must run as root (use sudo)" >&2
        exit 2
    fi
}

create() {
    need_root
    install -d -m 0755 -o root -g root "$base"
    # Role users must not be able to swap any directory on the way to their homes.
    dir="$base"
    while :; do
        if [[ "$(stat -c '%u' "$dir")" != 0 || -L "$dir" || -n "$(find "$dir" -maxdepth 0 -perm /022)" ]]; then
            echo "$dir must be a root-owned directory that others cannot write" >&2
            exit 2
        fi
        [[ "$dir" == "/" ]] && break
        dir="$(dirname "$dir")"
    done
    # Marks the directory as ours; "remove" deletes nothing without it.
    echo "$prefix" >"$base/$MARKER"
    chmod 0644 "$base/$MARKER"
    for role in "${ROLES[@]}"; do
        user="$prefix-$role"
        home="$base/$role"
        if ! id "$user" >/dev/null 2>&1; then
            useradd --system --user-group --home-dir "$home" --no-create-home \
                --shell /usr/sbin/nologin --comment "$prefix $role" "$user"
        fi
        install -d -m 0700 -o "$user" -g "$user" "$home"
    done
    check
}

remove() {
    need_root
    if [[ -L "$base" || "$(cat "$base/$MARKER" 2>/dev/null)" != "$prefix" ]]; then
        echo "refusing to remove: $base was not created by '$0 create $prefix'" >&2
        exit 2
    fi
    if [[ -e /etc/sudoers.d/autopilot-$prefix ]]; then
        echo "remove the launcher first (launcher.sh remove $prefix)" >&2
        exit 2
    fi
    for role in "${ROLES[@]}"; do
        user="$prefix-$role"
        if id "$user" >/dev/null 2>&1; then
            pkill -KILL -u "$user" 2>/dev/null || true
            userdel "$user"
        fi
    done
    rm -rf --one-file-system "$base"
    echo "removed users $prefix-* and $base"
}

check() {
    local failed=0
    for role in "${ROLES[@]}"; do
        user="$prefix-$role"
        home="$base/$role"
        if ! id "$user" >/dev/null 2>&1; then
            echo "MISSING  $user"
            failed=1
            continue
        fi
        groups="$(id -nG "$user")"
        if [[ "$groups" != "$user" ]]; then
            echo "BAD      $user is in extra groups: $groups"
            failed=1
        fi
        if [[ "$(stat -c '%a %U' "$home" 2>/dev/null)" != "700 $user" ]]; then
            echo "BAD      $home must be mode 700 owned by $user"
            failed=1
        fi
        shell="$(getent passwd "$user" | cut -d: -f7)"
        if [[ "$shell" != */nologin && "$shell" != */false ]]; then
            echo "BAD      $user has a login shell: $shell"
            failed=1
        fi
        echo "ok       $user  home=$home"
    done
    return "$failed"
}

case "$action" in
    create) create ;;
    remove) remove ;;
    check) check ;;
    *)
        echo "usage: $0 create|remove|check [PREFIX] [BASE_DIR]" >&2
        exit 2
        ;;
esac
