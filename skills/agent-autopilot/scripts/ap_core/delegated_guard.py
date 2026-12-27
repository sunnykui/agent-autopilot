"""Delegated projects inside a guard that holds no credential, with GitHub reachable only through a host-side broker.

A delegated project runs the repository's own autopilot script and the coding model it drives, both steered by issue text. Without
this module that runs as the owner with the owner's ambient `gh` token (every repository, `workflow` scope), keyring, SSH keys and the
Mac CLI bridge in reach. With `extra.delegated_isolation: thin` the command runs in `build_delegated_bwrap`:

* the home directory is an allowlist: a private tmpfs with toolchains bound back READ-ONLY. The owner's shell profile is not shown
  (it may export credentials): only PATH and toolchain directories are taken from it; ~/.gitconfig and cargo's config are rebuilt from
  allowlisted settings;
* model-CLI state (~/.codex, ~/.claude, ~/.gemini), package caches and cargo's registry are copy-on-write overlays whose writes land
  in a per-project upper dir, so nothing the host later executes or obeys (CLI binaries, hooks, shell snapshots, MCP settings, crate
  sources) can be changed; only the login files are bound writable, so a token refresh inside is not lost to the host;
* host-private history (model sessions) is replaced by per-project private dirs;
* the workspace and the listed paths are writable and must be exclusive to autopilot: a workspace whose `.git` is shared with a
  worktree outside the guard is refused (git obeys `.git/commondir`, `config.worktree`, hooks: a host-side git there would run
  whatever the guard planted);
* TCP connect is limited by Landlock to the listed ports plus the broker's; abstract unix sockets (the desktop X server) and signals
  outside are scoped away; a seccomp filter leaves no other transport (MPTCP, ...) around those limits; the environment is an allowlist;
* `gh` is `gh_shim.py`, `bwrap` is the Landlock stand-in (nested user namespaces are refused by Ubuntu's AppArmor profile), only the
  listed SSH aliases and their keys are visible.

The Broker runs the real `gh` with the token, in its own bwrap that sees only a scratch dir (no home, no /proc), only for this
repository and only for an allowlist of commands; jq/templates are evaluated inside the guard, never next to the token; file arguments
are only the attachments the shim shipped. `pr merge` first checks the PR is an agent-branch PR into the base that touches no protected
path and pins the merge to the verified head. Workflow dispatch is limited to the listed workflows on the base or an agent branch;
rerun/cancel to runs on agent branches or of those workflows. git reaches github.com through the Broker's smart-HTTP proxy: fetches
pass; a push is indexed into a scratch repository over a host-side mirror and forwarded only if every ref is
`refs/heads/<branch_prefix>…` and every new tip keeps each protected path (`.github`) identical to the current base branch, so no
branch can carry a workflow change (or revive an old one) that would hand the organization's secrets to branch code.

gh arguments are parsed with gh's own flag table (generated from `gh --help`): unknown flags, repeated single-value flags (gh keeps the
last one), valued switches and short-flag clusters are refused, so the broker and gh can never read a command line differently.
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import fcntl
import gzip
import hashlib
import hmac
import http.client
import http.server
import io
import json
import math
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from . import landlock_guard
from .models import PolicyFreezeError, WorkflowConfig


class GuardError(Exception):
    """The delegated guard cannot be set up as configured."""


class Blocked(Exception):
    """The broker refused a request from inside the guard."""


# Home entries bound back READ-ONLY (everything else under $HOME is invisible). Missing entries are skipped.
HOME_RO_ALLOW: tuple[str, ...] = (
    ".cargo/bin", ".cargo/env", ".rustup",
    ".local/bin", ".local/share/uv", ".local/share/claude", ".local/share/agent-autopilot/routines", ".orca/agent-runtimes", ".config/orca-managed-agy-path.sh", ".config/antigravity",
    ".antigravity-hub-server",
)
# The owner's profile, git and cargo configs may carry credentials (exports, extraHeader, URL userinfo, registry tokens), so the guard
# gets rebuilt ones with only these settings.
_LOGIN_ENV_KEEP = re.compile(r"PATH|GOPATH|[A-Z][A-Z0-9_]*_(HOME|ROOT|DIR)")
_LOGIN_ENV_DROP = re.compile(r"XDG_.*|GH_.*|GIT_.*|GNUPG.*|SSH_.*")
_LOGIN_PATHS = re.compile(r"/[A-Za-z0-9_./+@ -]*(:/[A-Za-z0-9_./+@ -]*)*")
_GITCONFIG_KEEP = re.compile(
    r"user\.(name|email|useconfigonly)|init\.defaultbranch|safe\.directory|core\.(autocrlf|eol|safecrlf|quotepath|longpaths|filemode|"
    r"symlinks|ignorecase|precomposeunicode|abbrev)|pull\.(rebase|ff)|push\.(default|autosetupremote|followtags)|fetch\.(prune|prunetags|"
    r"parallel)|rebase\.(autostash|autosquash|updaterefs)|merge\.(conflictstyle|ff|renamelimit)|diff\.(algorithm|renames|renamelimit|"
    r"colormoved|mnemonicprefix|noprefix)|rerere\.(enabled|autoupdate)|color\.ui|advice\.[a-z]+|filter\.lfs\.(clean|smudge|process|required)")
_CARGO_TABLES = {"alias", "build", "future-incompat-report", "install", "net", "patch", "profile", "registries", "registry", "source",
                 "target", "term", "unstable"}
_URL_USERINFO = re.compile(r"://[^/\s]*@")
# Copy-on-write package caches: the guard sees the host content, its writes go to a per-slot upper dir that persists.
HOME_OVERLAYS: tuple[str, ...] = (".npm", ".local/share/pnpm", ".cargo/registry", ".cargo/git", ".cache/node")
# Model CLI homes are NOT shown as a whole (they hold host session transcripts, shell snapshots with exported secrets, state
# databases and daemon control sockets). Each run gets a fresh dir with only the allowlisted config: files copied, dirs as
# copy-on-write overlays whose writes are discarded after the run. History lives in the per-slot private dirs below.
MODEL_DIRS: tuple[str, ...] = (".codex", ".claude", ".gemini")
MODEL_CONFIG_FILES: tuple[str, ...] = (
    ".codex/config.toml", ".codex/AGENTS.md", ".codex/AGENTS.override.md", ".codex/hooks.json", ".codex/models_cache.json",
    ".codex/version.json", ".codex/installation_id", ".claude/settings.json", ".claude/CLAUDE.md", ".claude/keybindings.json",
    ".gemini/settings.json", ".gemini/GEMINI.md",
)
MODEL_CONFIG_DIRS: tuple[str, ...] = (
    ".codex/skills", ".codex/plugins", ".codex/packages", ".codex/prompts", ".codex/rules", ".claude/skills", ".claude/plugins",
    ".claude/agents", ".claude/commands", ".claude/output-styles", ".gemini/config", ".gemini/commands",
)
# Model logins: copied in (only `keep` top-level keys, None = all). After the run ONLY the `tokens` fields are written back
# to the host (a refresh-token rotation inside must reach it), and only if the identity fields are present and unchanged and
# the host's copy of this login was not refreshed meanwhile. Everything else (API keys, auth mode, other logins in the same
# file such as Claude's MCP OAuth tokens) stays the host's. A file without identity fields is never written back.
@dataclasses.dataclass(frozen=True)
class LoginSpec:
    keep: tuple[str, ...] | None
    identity: tuple[tuple[str, ...], ...]
    tokens: tuple[tuple[str, ...], ...]


HOME_LOGINS: dict[str, LoginSpec] = {
    ".codex/auth.json": LoginSpec(None, (("tokens", "account_id"),),
                                  (("tokens", "access_token"), ("tokens", "id_token"), ("tokens", "refresh_token"), ("last_refresh",))),
    ".claude/.credentials.json": LoginSpec(("claudeAiOauth",), (("claudeAiOauth", "accountUuid"), ("claudeAiOauth", "organizationUuid")),
                                           tuple(("claudeAiOauth", k) for k in ("accessToken", "refreshToken", "expiresAt",
                                                                                "refreshTokenExpiresAt"))),
    ".gemini/oauth_creds.json": LoginSpec(None, (), ()),
    ".gemini/jetski-standalone-oauth-token": LoginSpec(None, (("id_token_email",),),
                                                       tuple(("token", k) for k in ("access_token", "refresh_token", "expiry", "expires_in"))),
}
# ~/.claude.json is regenerated from the host's copy every run without these top-level keys (MCP servers, per-project state,
# repo paths); every copied JSON/TOML config additionally loses key-, token- and helper-like entries at any depth.
_CLAUDE_JSON_DROP = re.compile(r"(?i)mcp|^projects$|repopath")
_SECRET_KEY = re.compile(r"(?i)token|secret|passw|credential|api_?key|bearer|authorization|cookie|helper|private_?key|awsauth|mcp|headers")
# Whole tables dropped from copied configs at any depth (env injection into tools).
_CONFIG_DROP_TABLES = {"env", "set", "shell_environment_policy", "http_headers", "env_http_headers"}
_CONFIG_ENV_KEEP = re.compile(r"(CLAUDE_CODE_|ENABLE_|DISABLE_|MAX_|BASH_)[A-Z0-9_]*")
# Per-project private replacements for host-private history inside the overlays (dirs, then files).
HOME_PRIVATE_DIRS: tuple[str, ...] = (".codex/sessions", ".codex/archived_sessions", ".claude/projects", ".claude/todos",
                                      ".claude/shell-snapshots", ".claude/file-history", ".gemini/tmp")
HOME_PRIVATE_FILES: tuple[str, ...] = (".codex/history.jsonl", ".claude/history.jsonl")
# Environment passed into the guard (everything else is dropped).
_ENV_ALLOW = re.compile(r"(PATH|USER|LOGNAME|SHELL|LANG|LANGUAGE|LC_[A-Z]+|TERM|TZ|NO_COLOR|AUTOPILOT_[A-Z0-9_]+|AP_DELEGATED_[A-Z0-9_]+|"
                        r"CARGO_[A-Z0-9_]+|RUSTUP_[A-Z0-9_]+|RUST_[A-Z0-9_]+|NODE_OPTIONS)")
_ENV_SECRET = re.compile(r"TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|_KEY\b|KEY_|_PAT\b")
# `delegated_rw_paths` may not be, contain, or sit inside any of these (home-relative).
_FORBIDDEN_RW: tuple[str, ...] = (
    ".ssh", ".config", ".local", ".gnupg", ".aws", ".kube", ".secrets", ".cache", ".claude", ".claude.json", ".codex", ".gemini",
    ".bashrc", ".profile", ".bash_profile", ".bash_login", ".cargo", ".rustup", ".gitconfig", ".git-credentials", ".netrc", ".orca",
    ".npm", ".docker", ".Xauthority", ".ICEauthority", ".pki", ".vnc",
)
# `delegated_ro_paths` may not be, contain, or sit inside any of these.
_FORBIDDEN_RO: tuple[str, ...] = (
    ".ssh", ".config/gh", ".config/mac-cli-bridge", ".config/lark-cli", ".local/share/keyrings", ".local/state", ".gnupg", ".aws",
    ".kube", ".secrets", ".cache/agent-work", ".docker", ".Xauthority", ".ICEauthority", ".netrc", ".git-credentials", ".orca",
    ".claude.json", ".codex/auth.json", ".claude/.credentials.json",
)
_VAR_RO = {"lib", "cache", "opt", "local"}
_REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_ALIAS_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_WORKFLOW_RE = re.compile(r"[A-Za-z0-9_.-]+\.ya?ml")
_PROTECTED = (".github",)
_DEFAULT_PORTS = (22, 443)  # not 80: cloud metadata services hand out the host's credentials on http://169.254.169.254


@dataclasses.dataclass(frozen=True)
class GuardSettings:
    repo: str
    branch_prefix: str
    base_ref: str
    rw_paths: tuple[str, ...]
    ssh_hosts: tuple[str, ...]
    protected: tuple[str, ...] = _PROTECTED
    dispatch_workflows: tuple[str, ...] = ()
    tcp_ports: tuple[int, ...] = _DEFAULT_PORTS
    ro_paths: tuple[str, ...] = ()

    def to_json(self) -> str:
        return json.dumps(dataclasses.asdict(self), sort_keys=True)

    @classmethod
    def from_json(cls, raw: str) -> "GuardSettings":
        d = json.loads(raw)
        return cls(
            repo=str(d["repo"]), branch_prefix=str(d["branch_prefix"]), base_ref=str(d["base_ref"]),
            rw_paths=tuple(str(x) for x in d["rw_paths"]), ssh_hosts=tuple(str(x) for x in d["ssh_hosts"]),
            protected=tuple(str(x) for x in d.get("protected") or _PROTECTED),
            dispatch_workflows=tuple(str(x) for x in d.get("dispatch_workflows") or ()),
            tcp_ports=tuple(int(x) for x in d.get("tcp_ports") or _DEFAULT_PORTS),
            ro_paths=tuple(str(x) for x in d.get("ro_paths") or ()),
        )


def _within(child: Path, parent: Path) -> bool:
    return child == parent or parent in child.parents


def _home_path(raw: str, home: Path, src: str, what: str) -> Path:
    s = str(raw).strip()
    p = Path(os.path.expanduser(s)) if s.startswith("~") else Path(s)
    if not p.is_absolute():
        raise PolicyFreezeError(f"{src}: {what} entry {raw!r} must be absolute or start with ~/")
    p = Path(os.path.normpath(str(p)))
    if p.exists():
        p = p.resolve()
    if _within(home, p):
        raise PolicyFreezeError(f"{src}: {what} entry {raw!r} would expose the whole home (or more)")
    if home not in p.parents:
        raise PolicyFreezeError(f"{src}: {what} entry {raw!r} must be inside {home}")
    return p


def _check_path(raw: str, home: Path, src: str, what: str, forbidden: tuple[str, ...]) -> str:
    p = _home_path(raw, home, src, what)
    for rel in forbidden:
        f = home / rel
        if _within(p, f) or _within(f, p):
            raise PolicyFreezeError(f"{src}: {what} entry {raw!r} overlaps the credential/host-code path ~/{rel}")
    return str(p)


def guard_settings_from_cfg(cfg: WorkflowConfig, *, home: Path | None = None) -> GuardSettings | None:
    """None keeps today's behaviour (plain `bash -lc` with the ambient token); "thin" turns the guard on. Raises on bad config."""
    src = cfg.source_path or cfg.project_id
    raw = cfg.extra.get("delegated_isolation")
    if raw in (None, "", "host"):
        return None
    if raw != "thin":
        raise PolicyFreezeError(f"{src}: extra.delegated_isolation must be 'thin' or 'host', got {raw!r}")
    if len(cfg.repos) != 1 or not _REPO_RE.fullmatch(cfg.repos[0]):
        raise PolicyFreezeError(f"{src}: the delegated guard needs exactly one owner/name repo, got {list(cfg.repos)}")
    hhome = (home or Path.home()).resolve()
    rw: list[str] = []
    for item in (cfg.workspace_path, *list(cfg.extra.get("delegated_rw_paths") or [])):
        path = _check_path(str(item), hhome, src, "delegated_rw_paths", _FORBIDDEN_RW)
        if path not in rw:
            rw.append(path)
    ro = [_check_path(str(x), hhome, src, "delegated_ro_paths", _FORBIDDEN_RO) for x in (cfg.extra.get("delegated_ro_paths") or [])]
    hosts_raw = cfg.extra.get("delegated_ssh_hosts") or []
    if not isinstance(hosts_raw, list) or not all(isinstance(h, str) and _ALIAS_RE.fullmatch(h) for h in hosts_raw):
        raise PolicyFreezeError(f"{src}: extra.delegated_ssh_hosts must be a list of plain SSH Host aliases, got {hosts_raw!r}")
    wfs = cfg.extra.get("delegated_dispatch_workflows") or []
    if not isinstance(wfs, list) or not all(isinstance(w, str) and _WORKFLOW_RE.fullmatch(w) for w in wfs):
        raise PolicyFreezeError(f"{src}: extra.delegated_dispatch_workflows must list workflow file names, got {wfs!r}")
    ports = cfg.extra.get("delegated_tcp_ports") or list(_DEFAULT_PORTS)
    if not isinstance(ports, list) or not all(isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536 for p in ports):
        raise PolicyFreezeError(f"{src}: extra.delegated_tcp_ports must be a list of TCP ports, got {ports!r}")
    base = (cfg.authorized_base_ref or "main").removeprefix("refs/heads/")
    if not valid_branch(base):
        raise PolicyFreezeError(f"{src}: authorized_base_ref {cfg.authorized_base_ref!r} must be a plain branch name")
    prefix = cfg.branch_prefix or "agent/"
    if not prefix.endswith("/") or len(prefix) < 2 or not valid_branch(prefix.rstrip("/")):
        raise PolicyFreezeError(f"{src}: branch_prefix {prefix!r} must be a plain branch name ending with '/'")
    return GuardSettings(
        repo=cfg.repos[0], branch_prefix=prefix, base_ref=base, rw_paths=tuple(rw),
        ssh_hosts=tuple(dict.fromkeys(hosts_raw)), dispatch_workflows=tuple(dict.fromkeys(wfs)),
        tcp_ports=tuple(sorted(set(ports))), ro_paths=tuple(dict.fromkeys(ro)),
    )


# --------------------------------------------------------------------------------------------------------------------------------
# SSH: only the listed Host blocks and their keys
# --------------------------------------------------------------------------------------------------------------------------------

_SSH_EXEC_KEYS = {"proxycommand", "proxyjump", "localcommand", "permitlocalcommand", "knownhostscommand", "match", "include",
                  "remotecommand", "localforward", "remoteforward", "dynamicforward", "pkcs11provider", "securitykeyprovider",
                  "forwardagent", "forwardx11", "forwardx11trusted", "identityagent"}


def _is_github_host(value: str) -> bool:
    v = value.strip().strip('"').lower().rstrip(".")
    return v == "github.com" or v.endswith(".github.com") or v.endswith(".githubusercontent.com")


def extract_ssh_host_blocks(config_text: str, hosts: tuple[str, ...], *, home: Path) -> tuple[str, tuple[str, ...]]:
    """The `Host` blocks for exactly `hosts` (verbatim) and the identity files they name. Refuses command-running or forwarding
    options, multi-name blocks, and anything pointing at GitHub (its key would bypass the git proxy)."""
    blocks: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in config_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            if current is not None:
                current.append(line)
            continue
        parts = re.split(r"[\s=]+", stripped, maxsplit=1)
        key = parts[0].lower()
        if key == "host":
            names = parts[1].split() if len(parts) == 2 else []
            current = [line]
            for n in names:
                blocks.setdefault(n, current)
            continue
        if key == "include":
            raise GuardError("~/.ssh/config uses Include; the guard can only check keys in a single plain config file")
        if key == "match" and current is None:
            raise GuardError(f"~/.ssh/config uses top-level {parts[0]!r}; the guard copies plain Host blocks only")
        if current is not None:
            current.append(line)
    out: list[str] = []
    keys: list[str] = []
    key_owner: dict[str, str] = {}
    for h in hosts:
        if _is_github_host(h):
            raise GuardError("GitHub is reachable only through the broker; its SSH alias cannot be handed to the guard")
        blk = blocks.get(h)
        if blk is None:
            raise GuardError(f"SSH alias {h!r} is not a Host block in ~/.ssh/config")
        header = re.split(r"[\s=]+", blk[0].strip(), maxsplit=1)
        if len(header) != 2 or header[1].split() != [h]:
            raise GuardError(f"SSH alias {h!r} must have its own single-name Host block")
        has_hostname = False
        for line in blk[1:]:
            parts = re.split(r"[\s=]+", line.strip(), maxsplit=1)
            k = parts[0].lower()
            if not k or k.startswith("#"):
                continue
            if k in _SSH_EXEC_KEYS:
                raise GuardError(f"SSH alias {h!r} uses {parts[0]}; the guard does not copy command-running or forwarding options")
            if k == "hostname" and len(parts) == 2:
                has_hostname = True
                if _is_github_host(parts[1]) or "%" in parts[1]:
                    raise GuardError(f"SSH alias {h!r} points at GitHub (or uses tokens); GitHub is reachable only through the broker")
            if k == "identityfile" and len(parts) == 2:
                v = parts[1].strip().strip('"')
                p = (home / v[2:]) if v.startswith("~/") else Path(v)
                if "%" in v or not p.is_absolute():
                    raise GuardError(f"SSH alias {h!r}: IdentityFile {v!r} must be a plain absolute or ~/ path")
                if any(re.fullmatch(r"id_(rsa|dsa|ecdsa|ecdsa_sk|ed25519|ed25519_sk|xmss)", n) for n in (p.name, p.resolve().name)):
                    raise GuardError(f"SSH alias {h!r}: {p.name} is a default key name ssh offers to every host; use a dedicated key")
                if str(p) not in keys:
                    keys.append(str(p))
                key_owner.setdefault(str(p.resolve()), h)
        if not has_hostname:
            raise GuardError(f"SSH alias {h!r} needs an explicit HostName")
        out.extend(blk)
    # A handed-over key must be dedicated to the allowed aliases: the same key on another Host (or a top-level/`Host *` default)
    # would carry the guard's access there too.
    allowed = set(hosts)
    others: list[tuple[str, list[str]]] = []
    seen: set[int] = set()
    top: list[str] = []
    for line in config_text.splitlines():
        if re.split(r"[\s=]+", line.strip(), maxsplit=1)[0].lower() == "host":
            break
        top.append(line)
    others.append(("(top level)", top))
    for name, blk in blocks.items():
        if id(blk) in seen or name in allowed:
            continue
        seen.add(id(blk))
        others.append((name, blk))
    for name, blk in others:
        for line in blk:
            parts = re.split(r"[\s=]+", line.strip(), maxsplit=1)
            if parts[0].lower() == "identityfile" and len(parts) == 2:
                v = parts[1].strip().strip('"')
                p = str(((home / v[2:]) if v.startswith("~/") else Path(v)).resolve())
                if p in key_owner:
                    raise GuardError(f"SSH key {p} of alias {key_owner[p]!r} is also used by Host {name}; give the alias a dedicated key")
    return "\n".join(out) + "\n", tuple(keys)


# --------------------------------------------------------------------------------------------------------------------------------
# gh policy
# --------------------------------------------------------------------------------------------------------------------------------

# --- gh flag tables -------------------------------------------------------------------------------------------------------------
# Parsing mirrors gh's own flag definitions (cobra/pflag): an unknown flag, a bool given a value, a single-value flag given twice
# (pflag keeps the LAST one, a policy reading the first would be fooled) or a combined short-flag cluster is refused outright.
# Regenerate the table with `gh <cmd> <sub> --help` when gh gains flags the delegated flow needs.
# Generated from `gh <cmd> <sub> --help` (gh 2.106.0): long[|short]:kind, kind b=bool v=one value m=repeatable value.
_GH_FLAG_TABLE: dict[str, str] = {
    "pr list": "--app:v --assignee|-a:v --author|-A:v --base|-B:v --draft|-d:b --head|-H:v --jq|-q:v --json:v --label|-l:m --limit|-L:v --search|-S:v --state|-s:v --template|-t:v --web|-w:b",
    "pr view": "--comments|-c:b --jq|-q:v --json:v --template|-t:v --web|-w:b",
    "pr create": "--assignee|-a:v --attach:v --base|-B:v --body|-b:v --body-file|-F:v --draft|-d:b --dry-run:b --editor|-e:b --fill|-f:b --fill-first:b --fill-verbose:b --head|-H:v --label|-l:v --milestone|-m:v --no-maintainer-edit:b --project|-p:v --recover:v --reviewer|-r:v --template|-T:v --title|-t:v --web|-w:b",
    "pr edit": "--add-assignee:v --add-label:v --add-project:v --add-reviewer:v --attach:v --base|-B:v --body|-b:v --body-file|-F:v --milestone|-m:v --remove-assignee:v --remove-label:v --remove-milestone:b --remove-project:v --remove-reviewer:v --title|-t:v",
    "pr comment": "--attach:v --body|-b:v --body-file|-F:v --create-if-none:b --delete-last:b --edit-last:b --editor|-e:b --web|-w:b --yes:b",
    "pr merge": "--admin:b --author-email|-A:v --auto:b --body|-b:v --body-file|-F:v --delete-branch|-d:b --disable-auto:b --match-head-commit:v --merge|-m:b --rebase|-r:b --squash|-s:b --subject|-t:v",
    "pr checks": "--fail-fast:b --interval|-i:v --jq|-q:v --json:v --required:b --template|-t:v --watch:b --web|-w:b",
    "pr diff": "--allow-escape-sequences:b --color:v --exclude|-e:v --name-only:b --patch:b --web|-w:b",
    "pr ready": "--undo:b",
    "pr close": "--comment|-c:v --delete-branch|-d:b",
    "pr reopen": "--comment|-c:v",
    "pr status": "--conflict-status|-c:b --jq|-q:v --json:v --template|-t:v",
    "issue list": "--app:v --assignee|-a:v --author|-A:v --jq|-q:v --json:v --label|-l:m --limit|-L:v --mention:v --milestone|-m:v --search|-S:v --state|-s:v --template|-t:v --type:v --web|-w:b",
    "issue view": "--comments|-c:b --jq|-q:v --json:v --template|-t:v --web|-w:b",
    "issue create": "--assignee|-a:v --attach:v --blocked-by:v --blocking:v --body|-b:v --body-file|-F:v --editor|-e:b --label|-l:v --milestone|-m:v --parent:v --project|-p:v --recover:v --template|-T:v --title|-t:v --type:v --web|-w:b",
    "issue edit": "--add-assignee:v --add-blocked-by:v --add-blocking:v --add-label:v --add-project:v --add-sub-issue:v --attach:v --body|-b:v --body-file|-F:v --milestone|-m:v --parent:v --remove-assignee:v --remove-blocked-by:v --remove-blocking:v --remove-label:v --remove-milestone:b --remove-parent:b --remove-project:v --remove-sub-issue:v --remove-type:b --title|-t:v --type:v",
    "issue comment": "--attach:v --body|-b:v --body-file|-F:v --create-if-none:b --delete-last:b --edit-last:b --editor|-e:b --web|-w:b --yes:b",
    "issue close": "--comment|-c:v --duplicate-of:v --reason|-r:v",
    "issue reopen": "--comment|-c:v",
    "issue status": "--jq|-q:v --json:v --template|-t:v",
    "run list": "--all|-a:b --branch|-b:v --commit|-c:v --created:v --event|-e:v --jq|-q:v --json:v --limit|-L:v --status|-s:v --template|-t:v --user|-u:v --workflow|-w:v",
    "run view": "--attempt|-a:v --exit-status:b --job|-j:v --jq|-q:v --json:v --log:b --log-failed:b --template|-t:v --verbose|-v:b --web|-w:b",
    "run watch": "--compact:b --exit-status:b --interval|-i:v",
    "run rerun": "--debug|-d:b --failed:b --job|-j:v",
    "run cancel": "--force:b",
    "workflow list": "--all|-a:b --jq|-q:v --json:v --limit|-L:v --template|-t:v",
    "workflow view": "--ref|-r:v --web|-w:b --yaml|-y:b",
    "workflow run": "--field|-F:m --json:b --raw-field|-f:m --ref|-r:v",
    "label list": "--jq|-q:v --json:v --limit|-L:v --order:v --search|-S:v --sort:v --template|-t:v --web|-w:b",
    "repo view": "--branch|-b:v --jq|-q:v --json:v --template|-t:v --web|-w:b",
    "api": "--allow-escape-sequences:b --cache:v --field|-F:m --header|-H:m --hostname:v --include|-i:b --input:v --jq|-q:v --method|-X:v --paginate:b --preview|-p:m --raw-field|-f:m --silent:b --slurp:b --template|-t:v --verbose:b",
}


def _load_flag_table() -> dict[str, dict[str, tuple[str, str]]]:
    out: dict[str, dict[str, tuple[str, str]]] = {}
    for key, spec in _GH_FLAG_TABLE.items():
        tbl: dict[str, tuple[str, str]] = {}
        for ent in spec.split():
            names, kind = ent.rsplit(":", 1)
            long_, _, short = names.partition("|")
            tbl[long_] = (long_, kind)
            if short:
                tbl[short] = (long_, kind)
        out[key] = tbl
    return out


_GH_FLAGS = _load_flag_table()
_GH_SUBS: dict[str, set[str]] = {}
for _k in _GH_FLAGS:
    if " " in _k:
        _c, _s = _k.split(" ", 1)
        _GH_SUBS.setdefault(_c, set()).add(_s)
# Refused wherever they appear: evaluated next to the token (jq/templates), read local files (attach/recover), open UIs, act outside
# the repository (projects are organization boards; relationship flags take other repositories' issue URLs), or bypass checks.
_DENY_FLAGS = {"--jq", "--template", "--hostname", "--web", "--editor", "--attach", "--recover", "--admin", "--match-head-commit",
               "--project", "--add-project", "--remove-project", "--parent", "--add-sub-issue", "--remove-sub-issue", "--blocked-by",
               "--blocking", "--add-blocked-by", "--add-blocking", "--remove-blocked-by", "--remove-blocking", "--duplicate-of"}
_DENY_SUB_FLAGS: dict[str, set[str]] = {
    "api": {"--verbose", "--allow-escape-sequences"},
    "pr close": {"--delete-branch"},   # would delete any same-repo PR's head branch, agent or not
    "pr edit": {"--base"},
}
# Single-value flags that may repeat harmlessly (gh accumulates them).
_REPEAT_OK = {"--exclude", "--label", "--assignee", "--reviewer", "--add-label", "--remove-label", "--add-assignee", "--remove-assignee",
              "--add-reviewer", "--remove-reviewer"}
_FLAGLIKE_CLUSTER = re.compile(r"-[A-Za-z]\S+")
# `pr/issue list --search` is pasted into a GitHub search next to `repo:<repo>`: qualifiers, parentheses and boolean operators could
# widen it to other repositories, so only plain words are accepted.
_SEARCH_OK = re.compile(r"[^:()\"]*")
_SEARCH_OPS = re.compile(r"\b(OR|AND|NOT)\b")
_API_HEADERS_OK = ("accept", "x-github-api-version")
_PLACEHOLDER = re.compile(r"@@APF\d{1,2}@@")
_BRANCH_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,200}")
# The release flow reads one issue comment by GraphQL node id; nothing else in GraphQL is reachable from the guard.
_GRAPHQL_NODE_IDENTS = {"query", "ID", "node", "id", "on", "IssueComment", "fullDatabaseId", "url", "issue", "author", "login",
                        "authorAssociation", "body", "createdAt", "lastEditedAt", "updatedAt"}
# Non-GET REST calls under repos/<repo>/ the delegated flow may make. Reviews (an APPROVE would count as the owner's), merge (only via checked `gh pr merge`), refs, contents,
# secrets, hooks, keys, collaborators, settings and workflow dispatch (only via checked `gh workflow run`) are not here.
_API_MUTATIONS: tuple[tuple[frozenset[str], re.Pattern[str]], ...] = tuple(
    (frozenset(m), re.compile(p))
    for m, p in (
        ({"POST"}, r"issues"),
        ({"PATCH"}, r"issues/\d+"),
        ({"POST"}, r"issues/\d+/comments"),
        ({"PATCH", "DELETE"}, r"issues/comments/\d+"),
        ({"POST", "PUT"}, r"issues/\d+/labels"),
        ({"DELETE"}, r"issues/\d+/labels(/[^/]+)?"),
        ({"POST", "DELETE"}, r"issues/\d+/assignees"),
        ({"POST"}, r"pulls/\d+/comments"),
        ({"POST", "DELETE"}, r"pulls/\d+/requested_reviewers"),
    )
)
_API_RUN_MUTATION = re.compile(r"actions/runs/(\d+)/(rerun|rerun-failed-jobs|cancel)")
_API_JOB_MUTATION = re.compile(r"actions/jobs/(\d+)/rerun")


@dataclasses.dataclass(frozen=True)
class GhDecision:
    argv: list[str]
    merge_selector: str | None = None
    run_check: tuple[str, str] | None = None  # ("run" | "job", id): must be on an agent branch or of an allowed workflow
    serialize: bool = False
    graphql_node: bool = False                 # the response's node must belong to the repository


def valid_branch(name: str) -> bool:
    return (bool(_BRANCH_RE.fullmatch(name)) and ".." not in name and "//" not in name and "/." not in name
            and not name.endswith(("/", ".lock", ".")))


def _flag_argv(flags: list[tuple[str, str | None]]) -> list[str]:
    out: list[str] = []
    for k, v in flags:
        out += [k] if v is None else [k, v]
    return out


class GhPolicy:
    def __init__(self, *, repo: str, branch_prefix: str, base_ref: str, protected: tuple[str, ...] = _PROTECTED,
                 dispatch_workflows: tuple[str, ...] = ()) -> None:
        self.repo = repo
        self.owner, self.name = repo.split("/", 1)
        self.prefix = branch_prefix
        self.base_ref = base_ref
        self.protected = protected
        self.dispatch_workflows = dispatch_workflows
        esc = re.escape(repo)
        self._pr_url = re.compile(rf"https://github\.com/{esc}/pull/(\d+)", re.IGNORECASE)
        self._issue_url = re.compile(rf"https://github\.com/{esc}/issues/(\d+)", re.IGNORECASE)

    def agent_branch(self, name: str) -> bool:
        return name.startswith(self.prefix) and len(name) > len(self.prefix) and valid_branch(name)

    def _repo_ok(self, value: str) -> None:
        v = value.strip().lower()
        if v.startswith("https://github.com/"):
            v = v[len("https://github.com/"):]
        if v.removesuffix(".git").strip("/") != self.repo.lower():
            raise Blocked(f"only {self.repo} is reachable from the guard (got repo {value!r})")

    @staticmethod
    def _parse(key: str, rest: list[str]) -> tuple[list[str], list[tuple[str, str | None]]]:
        """Positionals and (long flag, value|None) exactly as gh would see them; anything ambiguous is refused."""
        table = _GH_FLAGS[key]
        deny = _DENY_FLAGS | _DENY_SUB_FLAGS.get(key, set())
        pos: list[str] = []
        flags: list[tuple[str, str | None]] = []
        seen: set[str] = set()
        i = 0
        while i < len(rest):
            a = rest[i]
            if a == "--":
                pos.extend(rest[i + 1:])
                break
            if not a.startswith("-") or a == "-":
                pos.append(a)
                i += 1
                continue
            name, eq, val = a.partition("=") if a.startswith("--") else (a, "", "")
            if not a.startswith("--") and len(a) != 2:
                raise Blocked(f"combined or attached short flags ({a!r}) are not accepted from the guard; write `-x value`")
            ent = table.get(name)
            if ent is None:
                raise Blocked(f"`gh {key}`: flag {name} is not accepted from the guard")
            long_, kind = ent
            if long_ in deny:
                raise Blocked(f"`gh {key}`: {long_} is not accepted from the guard")
            if kind == "b":
                if eq:
                    raise Blocked(f"`gh {key}`: write the switch {long_} without a value")
                value: str | None = None
            elif eq:
                value = val
            else:
                if i + 1 >= len(rest):
                    raise Blocked(f"`gh {key}`: {long_} needs a value")
                value = rest[i + 1]
                i += 1
            if kind != "m" and long_ not in _REPEAT_OK:
                if long_ in seen:
                    raise Blocked(f"`gh {key}`: {long_} given twice")
                seen.add(long_)
            flags.append((long_, value))
            i += 1
        return pos, flags

    @staticmethod
    def _check_files(key: str, flags: list[tuple[str, str | None]]) -> None:
        """File-reading flag values must be attachments the shim shipped (never a host path)."""
        for k, v in flags:
            v = v or ""
            if k in ("--body-file", "--input") and not _PLACEHOLDER.fullmatch(v):
                raise Blocked(f"{k} takes only a file shipped by the gh shim")
            if k in ("--field",) and key in ("api", "workflow run"):
                _, sep, fv = v.partition("=")
                if sep and fv.startswith("@") and not _PLACEHOLDER.fullmatch(fv[1:]):
                    raise Blocked(f"{k} key=@file takes only a file shipped by the gh shim")

    def _pr_selector(self, p: str) -> bool:
        return p.isdigit() or self.agent_branch(p) or bool(self._pr_url.fullmatch(p))

    def check(self, argv: list[str], *, cwd_branch: str = "") -> GhDecision:
        if not argv:
            raise Blocked("empty gh command")
        branch = cwd_branch if self.agent_branch(cwd_branch) else ""
        args: list[str] = []
        i = 0
        while i < len(argv):
            a = argv[i]
            if "\0" in a:
                raise Blocked("NUL in an argument")
            if _FLAGLIKE_CLUSTER.fullmatch(a):
                raise Blocked(f"combined or attached short flags ({a!r}) are not accepted from the guard; write `-x value`")
            name, eq, val = a.partition("=") if a.startswith("--") else (a, "", "")
            if name in ("-R", "--repo"):
                self._repo_ok(val if eq else (argv[i + 1] if i + 1 < len(argv) else ""))
                i += 1 if eq else 2
                continue
            args.append(a)
            i += 1
        if not args:
            raise Blocked("empty gh command")
        cmd = args[0]
        if cmd in ("version", "--version"):
            if len(args) != 1:
                raise Blocked(f"`gh {cmd}` takes no arguments from the guard")
            return GhDecision(args)
        if cmd == "auth":
            if args[1:] != ["status"]:
                raise Blocked("only a bare `gh auth status` is allowed")
            return GhDecision(args)
        if cmd == "api":
            return self._check_api(args[1:])
        sub = args[1] if len(args) > 1 else ""
        if sub not in _GH_SUBS.get(cmd, set()):
            raise Blocked(f"`gh {cmd} {sub}` is not on the guard's allowlist")
        key = f"{cmd} {sub}"
        pos, flags = self._parse(key, args[2:])
        self._check_files(key, flags)
        for k, v in flags:
            if k == "--search" and cmd in ("pr", "issue") and not (_SEARCH_OK.fullmatch(v or "") and not _SEARCH_OPS.search(v or "")):
                raise Blocked("--search takes plain words only from the guard (no qualifiers, parentheses or OR/AND/NOT)")
        if len(pos) > 1:
            raise Blocked(f"`gh {key}` takes at most one selector")
        if any("%" in p or p.startswith("-") for p in pos):
            raise Blocked("a selector may not be encoded or start with '-'")
        sel = pos[0] if pos else None
        if key == "pr merge":
            return self._check_merge(flags, sel, branch)
        if key == "pr create":
            return GhDecision(self._check_create(flags, sel, branch))
        if key == "workflow run":
            return GhDecision(self._check_workflow_run(flags, sel))
        if sub in ("list", "status") or cmd in ("label", "repo"):
            if sel is not None:
                raise Blocked(f"`gh {key}` takes no selector from the guard")
            return GhDecision(args)
        if cmd == "pr":
            if sel is None:
                if not branch:
                    raise Blocked(f"`gh pr {sub}` without a PR number needs a checked-out {self.prefix}… branch")
                return GhDecision(["pr", sub, *_flag_argv(flags), branch], serialize=(sub == "edit"))
            if not self._pr_selector(sel):
                raise Blocked(f"PR selector {sel!r} must be a number, a {self.prefix}… branch or a pull URL of {self.repo}")
            return GhDecision(["pr", sub, *_flag_argv(flags), sel], serialize=(sub == "edit"))
        if key == "issue create":
            if sel is not None:
                raise Blocked("gh issue create takes no positional arguments")
            return GhDecision(["issue", "create", *_flag_argv(flags)])
        if cmd == "issue":
            if sel is None or not (sel.isdigit() or self._issue_url.fullmatch(sel)):
                raise Blocked(f"issue selector must be a number or an issue URL of {self.repo}")
            return GhDecision(["issue", sub, *_flag_argv(flags), sel])
        if cmd == "run":
            if sel is not None and not sel.isdigit():
                raise Blocked(f"`gh run {sub}` needs a numeric run id")
            job = next((v for k, v in flags if k == "--job"), None)
            if sub in ("rerun", "cancel"):
                if job is not None:
                    if not (job or "").isdigit() or sel is not None:
                        raise Blocked("gh run rerun --job needs a numeric job id and no run id")
                    return GhDecision(["run", sub, *_flag_argv(flags)], run_check=("job", job))
                if sel is None:
                    raise Blocked(f"gh run {sub} needs a numeric run id")
                return GhDecision(["run", sub, *_flag_argv(flags), sel], run_check=("run", sel))
            return GhDecision(["run", sub, *_flag_argv(flags), *pos])
        if cmd == "workflow":  # view
            if sel is not None and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_. -]{0,99}", sel):
                raise Blocked("workflow selector must be a workflow file name, id or name")
            return GhDecision(["workflow", sub, *_flag_argv(flags), *pos])
        raise Blocked(f"`gh {key}` is not on the guard's allowlist")

    def _check_merge(self, flags: list[tuple[str, str | None]], sel: str | None, branch: str) -> GhDecision:
        sel = sel if sel is not None else branch
        if not (sel.isdigit() or self.agent_branch(sel)):
            raise Blocked(f"gh pr merge needs a PR number or a {self.prefix}… branch")
        return GhDecision(["pr", "merge", *_flag_argv(flags)], merge_selector=sel, serialize=True)

    def _check_create(self, flags: list[tuple[str, str | None]], sel: str | None, branch: str) -> list[str]:
        if sel is not None:
            raise Blocked("gh pr create takes no positional arguments")
        head = next((v for k, v in flags if k == "--head"), None) or branch
        base = next((v for k, v in flags if k == "--base"), None)
        if base is not None and base != self.base_ref:
            raise Blocked(f"PR base may only be {self.base_ref!r}")
        if not self.agent_branch(head):
            raise Blocked(f"PR head must be a {self.prefix}… branch (got {head!r})")
        rest = [(k, v) for k, v in flags if k not in ("--head", "--base")]
        return ["pr", "create", *_flag_argv(rest), "--head", head, "--base", self.base_ref]

    def _check_workflow_run(self, flags: list[tuple[str, str | None]], sel: str | None) -> list[str]:
        if sel is None or sel not in self.dispatch_workflows:
            raise Blocked(f"only these workflows may be dispatched from the guard: {list(self.dispatch_workflows) or 'none'}")
        ref = next((v for k, v in flags if k == "--ref"), None)
        if ref is not None and ref != self.base_ref and not self.agent_branch(ref):
            raise Blocked(f"workflows may be dispatched only on {self.base_ref!r} or a {self.prefix}… branch")
        rest = [(k, v) for k, v in flags if k != "--ref"]
        return ["workflow", "run", sel, *_flag_argv(rest), "--ref", ref or self.base_ref]

    def _check_graphql(self, pos: list[str], flags: list[tuple[str, str | None]]) -> GhDecision:
        fields: dict[str, str] = {}
        for k, v in flags:
            if k not in ("--raw-field", "--field"):
                raise Blocked(f"gh api graphql: {k} is not accepted from the guard")
            name, sep, val = (v or "").partition("=")
            if not sep or name in fields or name not in ("query", "id") or (k == "--field" and val.startswith("@")):
                raise Blocked("gh api graphql takes exactly -f query=… -f id=… from the guard")
            fields[name] = val
        q = fields.get("query", "")
        if set(fields) != {"query", "id"} or not re.fullmatch(r"[A-Za-z0-9_=+/-]{1,100}", fields["id"]):
            raise Blocked("gh api graphql takes exactly -f query=… -f id=<node id> from the guard")
        idents = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", q))
        if not idents <= _GRAPHQL_NODE_IDENTS or q.count("node") != 1 or not re.fullmatch(r"[\sA-Za-z0-9_(){}$!:.,]*", q) \
                or not re.match(r"\s*query\s*\(\s*\$id\s*:\s*ID!\s*\)\s*\{\s*node\s*\(\s*id\s*:\s*\$id\s*\)", q):
            raise Blocked("gh api graphql: only reading one issue comment by node id is allowed from the guard")
        return GhDecision(["api", "graphql", *_flag_argv(flags)], graphql_node=True)

    def _check_api(self, rest: list[str]) -> GhDecision:
        pos, flags = self._parse("api", rest)
        self._check_files("api", flags)
        if len(pos) != 1:
            raise Blocked("gh api needs exactly one endpoint")
        method = next(((v or "").upper() for k, v in flags if k == "--method"), None)
        has_fields = any(k in ("--raw-field", "--field", "--input") for k, _ in flags)
        method = method or ("POST" if has_fields else "GET")
        for k, v in flags:
            if k == "--header" and (v or "").split(":", 1)[0].strip().lower() not in _API_HEADERS_OK:
                raise Blocked(f"gh api header {(v or '').split(':', 1)[0]!r} is not allowed")
        ep = pos[0]
        if ep == "graphql" and method == "POST":
            return self._check_graphql(pos, flags)
        if ep.lstrip("/") == "user" and method == "GET" and not has_fields:
            return GhDecision(["api", *_flag_argv(flags), "user"])  # the release flow checks who it is commenting as
        if ep.lower().startswith("https://api.github.com/"):
            ep = ep[len("https://api.github.com/"):]
        elif "://" in ep:
            raise Blocked("gh api may only reach api.github.com")
        if "{" in ep.replace("{owner}", "").replace("{repo}", ""):
            raise Blocked("only the {owner} and {repo} placeholders are accepted")
        ep = ep.lstrip("/").replace("{owner}", self.owner).replace("{repo}", self.name)
        path = ep.split("?", 1)[0].split("#", 1)[0]
        if "%" in path or "\\" in path:
            raise Blocked("encoded characters in the endpoint path")
        if any(s in ("", ".", "..") for s in path.split("/")):
            raise Blocked("dot or empty segments in the endpoint path")
        pref = f"repos/{self.repo}".lower()
        low = path.lower()
        if not (low == pref or low.startswith(pref + "/")):
            raise Blocked(f"gh api may only reach repos/{self.repo}/… (got {path!r})")
        argv = ["api", *_flag_argv(flags), ep]
        if method in ("GET", "HEAD"):
            return GhDecision(argv)
        rel = path[len(pref) + 1:]
        if (m := _API_RUN_MUTATION.fullmatch(rel)) and method == "POST":
            return GhDecision(argv, run_check=("run", m.group(1)))
        if (m := _API_JOB_MUTATION.fullmatch(rel)) and method == "POST":
            return GhDecision(argv, run_check=("job", m.group(1)))
        for methods, pat in _API_MUTATIONS:
            if method in methods and pat.fullmatch(rel):
                return GhDecision(argv)
        raise Blocked(f"gh api {method} {rel!r} is not on the guard's allowlist")


def verify_merge_target(pr: dict[str, Any], files: list[str], *, branch_prefix: str, base_ref: str, protected: tuple[str, ...]) -> None:
    head = str(pr.get("headRefName") or "")
    if not head.startswith(branch_prefix) or len(head) <= len(branch_prefix):
        raise Blocked(f"only {branch_prefix}… PRs may be merged from the guard (head {head!r})")
    if str(pr.get("baseRefName") or "") != base_ref:
        raise Blocked(f"only PRs into {base_ref!r} may be merged from the guard")
    if pr.get("isCrossRepository"):
        raise Blocked("cross-repository PRs may not be merged from the guard")
    if int(pr.get("changedFiles") or 0) > len(files) or len(files) >= 3000:
        raise Blocked("the PR's file list is truncated; merge it by hand")
    for f in files:
        for p in protected:
            if f == p or f.startswith(p.rstrip("/") + "/"):
                raise Blocked(f"PR touches protected path {f!r}")


# --------------------------------------------------------------------------------------------------------------------------------
# git receive-pack validation
# --------------------------------------------------------------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class RefUpdate:
    old: str
    new: str
    ref: str

    @property
    def is_delete(self) -> bool:
        return set(self.new) == {"0"}


def _pkt(payload: bytes) -> bytes:
    return f"{len(payload) + 4:04x}".encode() + payload


def parse_receive_pack_request(body: bytes) -> tuple[list[RefUpdate], set[str], bytes]:
    ups: list[RefUpdate] = []
    caps: set[str] = set()
    i = 0

    def read_pkt() -> bytes | None:
        nonlocal i
        if i + 4 > len(body):
            raise Blocked("truncated push request")
        try:
            n = int(body[i:i + 4], 16)
        except ValueError as exc:
            raise Blocked("malformed push request") from exc
        if n == 0:
            i += 4
            return None
        if n < 4 or i + n > len(body):
            raise Blocked("malformed push request")
        data = body[i + 4:i + n]
        i += n
        return data

    while True:
        line = read_pkt()
        if line is None:
            break
        line = line.rstrip(b"\n")
        if line.startswith(b"shallow "):
            continue
        if not ups and b"\0" in line:
            line, raw_caps = line.split(b"\0", 1)
            caps = set(raw_caps.decode("ascii", "replace").split())
        parts = line.decode("ascii", "replace").split(" ")
        if len(parts) != 3 or not all(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", x) for x in parts[:2]) or not parts[2].startswith("refs/"):
            raise Blocked("malformed ref update in push")
        ups.append(RefUpdate(parts[0], parts[1], parts[2]))
    if "push-options" in caps:
        while read_pkt() is not None:
            pass
    return ups, caps, body[i:]


def _git_env(home: Path) -> dict[str, str]:
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(home), "LANG": "C.UTF-8", "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": "/dev/null",
    }


def _rev(git_dir: Path, env: dict[str, str], spec: str) -> str | None:
    r = subprocess.run(["git", "--git-dir", str(git_dir), "rev-parse", "-q", "--verify", spec], capture_output=True, env=env,
                       stdin=subprocess.DEVNULL, timeout=60)
    return r.stdout.decode().strip() if r.returncode == 0 else None


def _ref_ok(ref: str, branch_prefix: str) -> bool:
    want = "refs/heads/" + branch_prefix
    return ref.startswith(want) and len(ref) > len(want) and valid_branch(ref[len("refs/heads/"):])


def validate_receive_pack(body: bytes, *, mirror: Path, main_ref: str, branch_prefix: str, protected: tuple[str, ...]) -> list[RefUpdate]:
    ups, _caps, pack = parse_receive_pack_request(body)
    if not ups:
        raise Blocked("push carries no ref updates")
    for u in ups:
        if not _ref_ok(u.ref, branch_prefix):
            raise Blocked(f"only {branch_prefix}… branches may be pushed from the guard (got {u.ref})")
    tips = [u for u in ups if not u.is_delete]
    if not tips:
        return ups
    if not pack.startswith(b"PACK"):
        raise Blocked("push without a pack")
    scratch = Path(tempfile.mkdtemp(prefix="ap-push-"))
    try:
        env = _git_env(scratch)
        sgit = scratch / "s.git"
        subprocess.run(["git", "init", "-q", "--bare", str(sgit)], check=True, capture_output=True, env=env, stdin=subprocess.DEVNULL)
        (sgit / "objects" / "info" / "alternates").write_text(str((mirror / "objects").resolve()) + "\n", encoding="utf-8")
        r = subprocess.run(["git", "--git-dir", str(sgit), "index-pack", "--stdin", "--fix-thin"], input=pack, capture_output=True,
                           env=env, timeout=900)
        if r.returncode != 0:
            raise Blocked("push pack does not apply on top of the mirror: " + r.stderr.decode(errors="replace").strip()[:200])
        main = _rev(mirror, env, main_ref)
        if not main:
            raise Blocked(f"mirror has no {main_ref}")
        for u in tips:
            if _rev(sgit, env, f"{u.new}^{{commit}}") != u.new:
                raise Blocked(f"{u.ref}: pushed tip {u.new[:12]} is not a commit in the pack")
            mb = subprocess.run(["git", "--git-dir", str(sgit), "merge-base", u.new, main], capture_output=True, env=env,
                                stdin=subprocess.DEVNULL, timeout=300)
            if mb.returncode != 0 or not mb.stdout.strip():
                raise Blocked(f"{u.ref}: no common history with {main_ref}")
            for p in protected:
                # Against the CURRENT base, not the merge-base: a branch cut from an old commit would otherwise revive
                # workflow definitions the base has since tightened (push-triggered runs use the branch's own .github).
                if _rev(sgit, env, f"{main}:{p}") != _rev(sgit, env, f"{u.new}:{p}"):
                    raise Blocked(f"{u.ref}: {p} differs from the current {main_ref.removeprefix('refs/heads/')}; workflow changes "
                                  f"cannot be pushed from the guard (merge the base branch first if it changed {p})")
        return ups
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def receive_pack_rejection(ups: list[RefUpdate], reason: str, caps: set[str]) -> bytes:
    why = re.sub(r"[\r\n]+", " ", reason)[:300]
    report = _pkt(b"unpack ok\n") + b"".join(_pkt(f"ng {u.ref} {why}\n".encode()) for u in ups) + b"0000"
    if "side-band-64k" in caps or "side-band" in caps:
        return _pkt(b"\x02" + f"autopilot guard: push refused: {why}\n".encode()) + _pkt(b"\x01" + report) + b"0000"
    return report


# --------------------------------------------------------------------------------------------------------------------------------
# Broker (host side)
# --------------------------------------------------------------------------------------------------------------------------------

_MAX_BODY = 512 * 1024 * 1024
_MAX_FILE = 8 * 1024 * 1024
_MAX_OUT = 64 * 1024 * 1024
_GIT_PATH_RE = re.compile(r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/(info/refs|git-upload-pack|git-receive-pack)")


def gh_sandbox_argv(real_gh: str, workdir: Path) -> list[str]:
    """The real gh in a bwrap that sees system dirs and the scratch dir only: no home, no /proc (no /proc/self/environ), no git repo.
    gh inherits bwrap's environment: the token must not be an argument, every local user can read command lines."""
    argv = ["bwrap", "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-ipc", "--ro-bind", "/usr", "/usr"]
    for name in ("bin", "sbin", "lib", "lib32", "lib64"):
        src = Path("/") / name
        if src.is_symlink():
            argv += ["--symlink", os.readlink(src), f"/{name}"]
        elif src.is_dir():
            argv += ["--ro-bind", str(src), f"/{name}"]
    for p in ("/etc/ssl", "/etc/ca-certificates", "/etc/pki", "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/passwd",
              "/etc/group", "/etc/localtime", "/run/systemd/resolve", "/etc/gai.conf"):
        argv += ["--ro-bind-try", p, p]
    argv += ["--dev", "/dev", "--tmpfs", "/tmp", "--bind", str(workdir), "/w", "--chdir", "/w"]
    real = str(Path(real_gh).resolve())
    if not real.startswith("/usr/"):
        argv += ["--ro-bind", real, real]
    return argv + ["--", real]


def _peer_uid(client: tuple[str, int], server_port: int) -> int | None:
    """Owner of the other end of a 127.0.0.1 connection."""
    ends = [f"0100007F:{client[1]:04X}", f"0100007F:{server_port:04X}"]
    if client[0] != "127.0.0.1":
        return None
    for _ in range(3):  # the kernel's table can skip an entry while other connections come and go
        with contextlib.suppress(OSError):
            for line in Path("/proc/net/tcp").read_text(encoding="ascii").splitlines()[1:]:
                f = line.split()
                if f[1:3] == ends:
                    return int(f[7])
        time.sleep(0.01)
    return None


class Broker:
    def __init__(
        self,
        *,
        settings: GuardSettings,
        token: str,
        real_gh: str,
        mirror: Path,
        audit_path: Path,
        upstream: str = "https://github.com",
        mirror_sync: Callable[[], None] | None = None,
        gh_timeout: int = 900,
        gh_watch_timeout: int = 3600,
    ) -> None:
        self.settings = settings
        self.policy = GhPolicy(repo=settings.repo, branch_prefix=settings.branch_prefix, base_ref=settings.base_ref,
                               protected=settings.protected, dispatch_workflows=settings.dispatch_workflows)
        self._token = token
        self.real_gh = real_gh
        self.mirror = mirror
        self.audit_path = audit_path
        self.upstream = upstream.rstrip("/")
        self._mirror_sync = mirror_sync or self.sync_mirror
        self.gh_timeout = gh_timeout
        self.gh_watch_timeout = gh_watch_timeout
        self._secret = secrets.token_urlsafe(24)
        self._audit_lock = threading.Lock()
        self._serial = threading.Lock()
        self._server: http.server.ThreadingHTTPServer | None = None
        self.base_url = ""
        self.port = 0

    # ---- lifecycle
    def start(self) -> None:
        broker = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a: object) -> None:
                pass

            def do_GET(self) -> None:  # noqa: N802
                broker._handle(self, "GET")

            def do_POST(self) -> None:  # noqa: N802
                broker._handle(self, "POST")

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        threading.Thread(target=self._server.serve_forever, name="ap-gh-broker", daemon=True).start()
        self.port = int(self._server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}/s/{self._secret}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    # ---- helpers
    def _audit(self, **rec: Any) -> None:
        rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self._audit_lock, contextlib.suppress(OSError):
            fd = os.open(str(self.audit_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd, (json.dumps(rec, ensure_ascii=False) + "\n").encode())
            finally:
                os.close(fd)

    def _basic(self) -> str:
        return "Basic " + base64.b64encode(f"x-access-token:{self._token}".encode()).decode()

    def sync_mirror(self) -> None:
        """Bring the host-side mirror (never visible inside the guard) up to date with every branch on GitHub."""
        home = Path(tempfile.mkdtemp(prefix="ap-mirror-home-"))
        try:
            env = _git_env(home)
            env.update({"GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_1": "http.extraHeader", "GIT_CONFIG_VALUE_1": f"Authorization: {self._basic()}"})
            if not (self.mirror / "objects").is_dir():
                self.mirror.mkdir(parents=True, exist_ok=True, mode=0o700)
                subprocess.run(["git", "init", "-q", "--bare", str(self.mirror)], check=True, capture_output=True, env=env,
                               stdin=subprocess.DEVNULL)
            url = f"{self.upstream}/{self.settings.repo}.git"
            r = subprocess.run(["git", "--git-dir", str(self.mirror), "fetch", "-q", "--prune", "--no-tags", url,
                                "+refs/heads/*:refs/heads/*"], capture_output=True, env=env, stdin=subprocess.DEVNULL, timeout=1800)
            if r.returncode != 0:
                raise Blocked("could not refresh the host-side mirror: " + r.stderr.decode(errors="replace").strip()[:200])
        finally:
            shutil.rmtree(home, ignore_errors=True)

    @staticmethod
    def _read_body(h: http.server.BaseHTTPRequestHandler) -> bytes:
        if "chunked" in (h.headers.get("Transfer-Encoding") or "").lower():
            out = bytearray()
            while True:
                size_line = h.rfile.readline(1024)
                try:
                    size = int(size_line.split(b";", 1)[0].strip() or b"0", 16)
                except ValueError as exc:
                    raise Blocked("malformed chunked body") from exc
                if size < 0:
                    raise Blocked("malformed chunked body")
                if size == 0:
                    while h.rfile.readline(1024) not in (b"\r\n", b"\n", b""):
                        pass
                    break
                if len(out) + size > _MAX_BODY:
                    raise Blocked("request too large")
                out += h.rfile.read(size)
                h.rfile.readline(4)
            return bytes(out)
        try:
            n = int(h.headers.get("Content-Length") or "0")
        except ValueError as exc:
            raise Blocked("bad Content-Length") from exc
        if n < 0 or n > _MAX_BODY:
            raise Blocked("request too large")
        return h.rfile.read(n) if n else b""

    @staticmethod
    def _send(h: http.server.BaseHTTPRequestHandler, code: int, body: bytes, ctype: str = "text/plain; charset=utf-8") -> None:
        h.send_response(code)
        h.send_header("Content-Type", ctype)
        h.send_header("Content-Length", str(len(body)))
        h.send_header("Connection", "close")
        h.end_headers()
        h.wfile.write(body)

    # ---- dispatch
    def _handle(self, h: http.server.BaseHTTPRequestHandler, method: str) -> None:
        try:
            # The URL secret shows up in command lines (git passes URLs to its helpers), which other local users can read.
            if _peer_uid(h.client_address, self.port) != os.getuid():
                self._send(h, 403, b"forbidden\n")
                return
            parts = h.path.split("/", 3)  # "", "s", secret, rest
            if len(parts) < 4 or parts[1] != "s" or not hmac.compare_digest(parts[2].encode(), self._secret.encode()):
                self._send(h, 403, b"forbidden\n")
                return
            rest = parts[3]
            if rest == "gh" and method == "POST":
                self._handle_gh(h)
            elif rest.startswith("git/"):
                self._handle_git(h, method, rest[4:])
            else:
                self._send(h, 404, b"not found\n")
        except Blocked as exc:
            self._audit(kind="request", decision="blocked", reason=str(exc))
            with contextlib.suppress(OSError):
                self._send(h, 403, f"autopilot guard: {exc}\n".encode())
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # the broker must never take the delegated run down with a traceback
            self._audit(kind="request", decision="error", reason=f"{type(exc).__name__}: {exc}"[:300])
            with contextlib.suppress(OSError):
                self._send(h, 500, b"autopilot guard: internal error\n")

    # ---- gh
    def _run_gh(self, argv: list[str], *, workdir: Path, stdin: bytes = b"", timeout: int | None = None) -> subprocess.CompletedProcess[bytes]:
        (workdir / "cfg").mkdir(mode=0o700, exist_ok=True)
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/w", "LANG": "C.UTF-8", "GH_CONFIG_DIR": "/w/cfg", "GH_TOKEN": self._token,
            "GH_REPO": self.settings.repo, "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1", "GH_SPINNER_DISABLED": "1",
            "NO_COLOR": "1", "GIT_TERMINAL_PROMPT": "0",
        }
        try:
            return subprocess.run([*gh_sandbox_argv(self.real_gh, workdir), *argv], input=stdin, capture_output=True, env=env,
                                  timeout=timeout or self.gh_timeout)
        except subprocess.TimeoutExpired as exc:
            return subprocess.CompletedProcess(argv, 124, exc.stdout or b"", (exc.stderr or b"") + b"\nautopilot guard: gh timed out\n")

    def _gh_json(self, argv: list[str], workdir: Path, what: str) -> Any:
        r = self._run_gh(argv, workdir=workdir)
        if r.returncode != 0:
            raise Blocked(f"cannot read {what}: " + r.stderr.decode(errors="replace").strip()[:200])
        try:
            return json.loads(r.stdout.decode() or "null")
        except ValueError as exc:
            raise Blocked(f"unreadable {what}") from exc

    def _verify_merge(self, selector: str, workdir: Path) -> tuple[int, str]:
        pr = self._gh_json(["pr", "view", selector, "--json",
                            "number,headRefName,headRefOid,baseRefName,isCrossRepository,changedFiles"], workdir, "the PR to merge")
        num = pr.get("number") if isinstance(pr, dict) else None
        if not isinstance(num, int) or isinstance(num, bool):
            raise Blocked("unreadable PR number")
        pages = self._gh_json(["api", f"repos/{self.settings.repo}/pulls/{num}/files?per_page=100", "--paginate", "--slurp"],
                              workdir, "the PR's files")
        names: list[str] = []
        for page in pages if isinstance(pages, list) else []:
            for f in page if isinstance(page, list) else [page]:
                if isinstance(f, dict):
                    names.extend(str(f[k]) for k in ("filename", "previous_filename") if f.get(k))
        verify_merge_target(pr, names, branch_prefix=self.settings.branch_prefix, base_ref=self.settings.base_ref,
                            protected=self.settings.protected)
        oid = str(pr.get("headRefOid") or "")
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", oid):
            raise Blocked("unreadable PR head commit")
        return num, oid

    def _verify_run(self, kind: str, ident: str, workdir: Path) -> None:
        if kind == "job":
            job = self._gh_json(["api", f"repos/{self.settings.repo}/actions/jobs/{ident}"], workdir, "the job")
            ident = str((job or {}).get("run_id") or "") if isinstance(job, dict) else ""
            if not ident.isdigit():
                raise Blocked("unreadable job")
        run = self._gh_json(["api", f"repos/{self.settings.repo}/actions/runs/{ident}"], workdir, "the run")
        run = run if isinstance(run, dict) else {}
        head = str(run.get("head_branch") or "")
        wf = os.path.basename(str(run.get("path") or "").split("@", 1)[0])
        if not (self.policy.agent_branch(head) or wf in self.settings.dispatch_workflows):
            raise Blocked(f"only runs on {self.settings.branch_prefix}… branches or of the allowed workflows may be rerun/cancelled")

    def _gh_reply(self, h: http.server.BaseHTTPRequestHandler, rc: int, stdout: bytes, stderr: bytes) -> None:
        out = {"rc": rc, "stdout": base64.b64encode(stdout[:_MAX_OUT]).decode(), "stderr": base64.b64encode(stderr[:_MAX_OUT]).decode()}
        self._send(h, 200, json.dumps(out).encode(), "application/json")

    def _blocked_reply(self, h: http.server.BaseHTTPRequestHandler, argv: list[str], exc: Exception) -> None:
        self._audit(kind="gh", argv=argv, decision="blocked", reason=str(exc))
        self._gh_reply(h, 4, b"", f"gh (autopilot guard): blocked: {exc}\n".encode())

    def _handle_gh(self, h: http.server.BaseHTTPRequestHandler) -> None:
        try:
            req = json.loads(self._read_body(h).decode() or "{}")
        except ValueError as exc:
            raise Blocked("malformed gh request") from exc
        if not isinstance(req, dict):
            raise Blocked("malformed gh request")
        argv = [str(a) for a in req.get("argv") or []]
        files = req.get("files") or {}
        try:
            if not isinstance(files, dict) or len(files) > 16:
                raise Blocked("bad file attachments")
            decision = self.policy.check(argv, cwd_branch=str(req.get("cwd_branch") or ""))
        except Blocked as exc:
            self._blocked_reply(h, argv, exc)
            return
        workdir = Path(tempfile.mkdtemp(prefix="ap-gh-"))
        try:
            run_argv = list(decision.argv)
            att = workdir / "att"
            att.mkdir(mode=0o700)
            try:
                for key, b64 in files.items():
                    if not _PLACEHOLDER.fullmatch(str(key)):
                        raise Blocked("bad file attachment name")
                    data = base64.b64decode(str(b64), validate=True)
                    if len(data) > _MAX_FILE:
                        raise Blocked("attachment too large")
                    (att / key.strip("@")).write_bytes(data)
                    run_argv = [a.replace(key, f"/w/att/{key.strip('@')}") for a in run_argv]
                if any(_PLACEHOLDER.search(a) for a in run_argv):
                    raise Blocked("an argument names an attachment that was not shipped")
                stdin = base64.b64decode(str(req.get("stdin") or ""), validate=True)
            except (ValueError, Blocked) as exc:
                self._blocked_reply(h, argv, exc if isinstance(exc, Blocked) else Blocked("bad attachment encoding"))
                return
            lock = self._serial if decision.serialize else contextlib.nullcontext()
            with lock:
                try:
                    if decision.merge_selector is not None:
                        num, oid = self._verify_merge(decision.merge_selector, workdir)
                        run_argv = [*run_argv[:2], str(num), *run_argv[2:], "--match-head-commit", oid]
                    if decision.run_check is not None:
                        self._verify_run(*decision.run_check, workdir)
                except Blocked as exc:
                    self._blocked_reply(h, argv, exc)
                    return
                watch = run_argv[:2] == ["run", "watch"] or "--watch" in run_argv
                proc = self._run_gh(run_argv, workdir=workdir, stdin=stdin, timeout=self.gh_watch_timeout if watch else None)
            if decision.graphql_node:
                # gh prints `data` next to `errors` and exits 1: check the answer whatever the exit code, and never pass on the
                # output of a failed query.
                try:
                    node = (json.loads(proc.stdout.decode() or "null") or {}).get("data", {}).get("node") or {}
                except (ValueError, AttributeError):
                    node = {}
                url = str(node.get("url") or "") if isinstance(node, dict) else ""
                if proc.returncode != 0 or not url.lower().startswith(f"https://github.com/{self.settings.repo.lower()}/"):
                    self._blocked_reply(h, argv, Blocked(f"the GraphQL answer failed or does not belong to {self.settings.repo}"))
                    return
            self._audit(kind="gh", argv=argv, decision="allowed", rc=proc.returncode)
            self._gh_reply(h, proc.returncode, proc.stdout, proc.stderr)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    # ---- git smart HTTP
    def _handle_git(self, h: http.server.BaseHTTPRequestHandler, method: str, rest: str) -> None:
        path, _, query = rest.partition("?")
        m = _GIT_PATH_RE.fullmatch(path)
        repo = f"{m.group(1)}/{m.group(2)}" if m else ""
        if (m and method == "GET" and query == "service=git-upload-pack" and m.group(3) == "info/refs"
                and repo.startswith(self.settings.repo) and repo != self.settings.repo):
            # insteadOf matches by prefix, so owner/name-lib arrives here too: send it back to GitHub, without the token.
            h.send_response(302)
            h.send_header("Location", f"{self.upstream}/{repo}.git/info/refs?{query}")
            h.send_header("Content-Length", "0")
            h.end_headers()
            return
        if not m or repo.lower() != self.settings.repo.lower():
            raise Blocked(f"git access is limited to {self.settings.repo}")
        op = m.group(3)
        if op == "info/refs":
            svc = urllib.parse.parse_qs(query).get("service", [""])[0]
            if method != "GET" or svc not in ("git-upload-pack", "git-receive-pack") or query != f"service={svc}":
                raise Blocked("unsupported git request")
        elif method != "POST" or query:
            raise Blocked("unsupported git request")
        body = self._read_body(h) if method == "POST" else b""
        if op == "git-receive-pack":
            # Validate exactly the bytes that will be forwarded: decompress here, forward the decompressed body uncompressed.
            if (h.headers.get("Content-Encoding") or "").lower() == "gzip":
                body = gzip.GzipFile(fileobj=io.BytesIO(body)).read(_MAX_BODY + 1)
                if len(body) > _MAX_BODY:
                    raise Blocked("request too large")
            if body == b"0000":
                # Above http.postBuffer git first sends a bare flush to probe auth; it updates nothing.
                self._forward(h, method, f"/{self.settings.repo}.git/{op}", body, drop_encoding=True)
                return
            ups, caps, _ = parse_receive_pack_request(body)
            try:
                lock_path = self.mirror.parent / f".{self.mirror.name}.lock"
                lock_path.parent.mkdir(parents=True, exist_ok=True)
                with open(lock_path, "a+b") as lk:
                    fcntl.flock(lk, fcntl.LOCK_EX)
                    if any(not u.is_delete for u in ups):
                        self._mirror_sync()
                    validate_receive_pack(body, mirror=self.mirror, main_ref=f"refs/heads/{self.settings.base_ref}",
                                          branch_prefix=self.settings.branch_prefix, protected=self.settings.protected)
            except Blocked as exc:
                self._audit(kind="push", refs=[u.ref for u in ups], decision="blocked", reason=str(exc))
                if "report-status" in caps or "report-status-v2" in caps:
                    self._send(h, 200, receive_pack_rejection(ups, str(exc), caps), "application/x-git-receive-pack-result")
                    return
                raise
            self._audit(kind="push", refs=[f"{u.ref}:{u.new[:12]}" for u in ups], decision="allowed")
            self._forward(h, method, f"/{self.settings.repo}.git/{op}", body, drop_encoding=True)
            return
        self._forward(h, method, f"/{self.settings.repo}.git/{op}" + (f"?{query}" if query else ""), body)

    def _forward(self, h: http.server.BaseHTTPRequestHandler, method: str, upath: str, body: bytes, *, drop_encoding: bool = False) -> None:
        u = urllib.parse.urlsplit(self.upstream)
        conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(u.hostname or "github.com", u.port, timeout=900)
        try:
            names = ("Content-Type", "Accept", "Git-Protocol", "User-Agent") + (() if drop_encoding else ("Content-Encoding",))
            headers = {k: v for k in names if (v := h.headers.get(k))}
            headers["Authorization"] = self._basic()
            if method == "POST":
                headers["Content-Length"] = str(len(body))
            conn.request(method, (u.path.rstrip("/") + upath), body=body if method == "POST" else None, headers=headers)
            resp = conn.getresponse()
            h.send_response(resp.status)
            for k in ("Content-Type", "Cache-Control", "Expires", "Pragma"):
                if (v := resp.getheader(k)):
                    h.send_header(k, v)
            h.send_header("Connection", "close")
            h.end_headers()
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                h.wfile.write(chunk)
        finally:
            conn.close()


# --------------------------------------------------------------------------------------------------------------------------------
# Building the guarded command
# --------------------------------------------------------------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class LoginCopy:
    host: Path
    copy: Path
    seeded: str  # the JSON written into the guard
    spec: LoginSpec


@dataclasses.dataclass(frozen=True)
class GuardPlan:
    argv: list[str]
    env: dict[str, str]
    scratch: tuple[Path, ...] = ()  # host-only per-run dirs; discard_plan() after the run
    logins: tuple[LoginCopy, ...] = ()


_LOGIN_JOURNAL = "logins.json"  # in the (host-only) state dir: what each login copy of the current run started from


def _rmtree(path: Path) -> None:
    """rm -rf of a tree the guard could shape (modes 000/0500, symlinks, deep nesting; overlay work dirs are left 000 by the
    kernel). Only call it when nothing inside the guard runs any more. Never follows symlinks; raises if anything remains."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(st.st_mode):
        os.unlink(path)
        return
    stack = [str(path)]
    while stack:
        d = stack.pop()
        st = os.lstat(d)
        if not stat.S_ISDIR(st.st_mode):
            continue
        os.chmod(d, 0o700)  # a real directory per lstat: no symlink is followed
        with os.scandir(d) as it:
            stack.extend(e.path for e in it if e.is_dir(follow_symlinks=False))
    shutil.rmtree(path)


def _dig(d: Any, path: tuple[str, ...]) -> Any:
    for k in path:
        d = d.get(k) if isinstance(d, dict) else None
    return d


def _set_path(d: dict[str, Any], path: tuple[str, ...], value: Any) -> None:
    for k in path[:-1]:
        nxt = d.get(k)
        if not isinstance(nxt, dict):
            nxt = d[k] = {}
        d = nxt
    d[path[-1]] = value


def _login_changes(lg: LoginCopy, new: Any) -> tuple[dict[tuple[str, ...], Any], str]:
    """(token fields to write back, reason when refused)."""
    old = json.loads(lg.seeded)
    if not isinstance(new, dict):
        return {}, "not a JSON object"
    out: dict[tuple[str, ...], Any] = {}
    for p in lg.spec.tokens:
        nv, ov = _dig(new, p), _dig(old, p)
        if nv == ov or isinstance(nv, bool) or not isinstance(nv, (str, int, float)):
            continue
        if isinstance(nv, float) and not math.isfinite(nv):
            continue
        if ov is not None and type(nv) is not type(ov):
            continue
        out[p] = nv
    if not out:
        return {}, ""
    ids = [_dig(old, p) for p in lg.spec.identity]
    if not ids or all(x is None for x in ids):
        return {}, "the host copy has no account field to check the refreshed tokens against"
    if any(_dig(new, p) != _dig(old, p) for p in lg.spec.identity):
        return {}, "account fields differ from the host copy"
    return out, ""


def sync_logins(plan: GuardPlan, report: Callable[[str], None] | None = None) -> list[str]:
    """Write refreshed model login tokens back to the host (see HOME_LOGINS). Returns the host files written; every refused
    write-back of changed tokens is reported (the host may need a fresh login if the provider rotated its refresh token)."""
    done: list[str] = []

    def refuse(lg: LoginCopy, why: str) -> None:
        if report:
            report(f"delegated guard: refreshed login {lg.host} not written back: {why}")
    for lg in plan.logins:
        try:
            # O_NONBLOCK: the guard may have replaced the copy with a FIFO; O_NOFOLLOW: or with a symlink.
            fd = os.open(lg.copy, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as fh:
                if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                    continue
                raw = fh.read(1_000_000)
            changes, why = _login_changes(lg, json.loads(raw))
        except (OSError, ValueError):
            continue
        if not changes:
            if why:
                refuse(lg, why)
            continue
        old = json.loads(lg.seeded)
        try:
            with open(lg.host.parent / f".{lg.host.name}.ap-guard.lock", "a+b") as lk:
                fcntl.flock(lk, fcntl.LOCK_EX)
                cur = json.loads(lg.host.read_bytes())
                if not isinstance(cur, dict) or any(_dig(cur, p) != _dig(old, p) for p in (*lg.spec.identity, *lg.spec.tokens)):
                    refuse(lg, "the host copy was refreshed meanwhile (kept the host's)")
                    continue
                for p, v in changes.items():
                    _set_path(cur, p, v)
                tmp = lg.host.with_name(f".{lg.host.name}.ap-guard.tmp")
                with open(tmp, "w", encoding="utf-8") as fh:
                    os.fchmod(fh.fileno(), stat.S_IMODE(lg.host.stat().st_mode))
                    json.dump(cur, fh, indent=2, allow_nan=False)
                os.replace(tmp, lg.host)
                done.append(str(lg.host))
        except (OSError, ValueError) as exc:
            refuse(lg, f"write failed: {exc}")
            continue
    return done


def _recover_logins(state_dir: Path, home: Path, report: Callable[[str], None] | None) -> None:
    """A run that was killed outright never reached discard_plan(): write its refreshed logins back before the copies are reset."""
    journal = state_dir / _LOGIN_JOURNAL
    try:
        seeds = json.loads(journal.read_text(encoding="utf-8"))
        logins = tuple(LoginCopy(host=home / rel, copy=state_dir / "fresh" / "home" / rel, seeded=str(seeded), spec=HOME_LOGINS[rel])
                       for rel, seeded in seeds.items())
    except FileNotFoundError:
        return
    except (OSError, ValueError, KeyError, AttributeError):
        logins = ()
    with contextlib.suppress(Exception):
        sync_logins(GuardPlan(argv=[], env={}, logins=logins), report)
    with contextlib.suppress(OSError):
        journal.unlink()


def discard_plan(plan: GuardPlan, report: Callable[[str], None] | None = None) -> None:
    """After the run: write back refreshed logins, then remove the per-run scratch."""
    with contextlib.suppress(Exception):
        sync_logins(plan, report)
    for p in plan.scratch:
        with contextlib.suppress(Exception):
            _rmtree(p)


def _scrub_json(obj: Any, parent: str = "") -> Any:
    if isinstance(obj, dict):
        if parent.lower() == "env":  # tool environment: only known behaviour switches, never secrets or connection strings
            return {k: v for k, v in obj.items() if _CONFIG_ENV_KEEP.fullmatch(k) and not _ENV_SECRET.search(k) and not isinstance(v, (dict, list))}
        return {k: _scrub_json(v, k) for k, v in obj.items()
                if not (_SECRET_KEY.search(k) or (k.lower() in _CONFIG_DROP_TABLES and not (k.lower() == "env" and isinstance(v, dict))))}
    if isinstance(obj, list):
        return [_scrub_json(v, parent) for v in obj]
    return obj


def _toml_key(k: str) -> str:
    return k if re.fullmatch(r"[A-Za-z0-9_-]+", k) else json.dumps(k, ensure_ascii=False)


def _toml_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(f"{_toml_key(k)} = {_toml_value(x)}" for k, x in v.items()) + "}"
    return v.isoformat()  # date/time/datetime


def _toml_dump(d: dict[str, Any], prefix: tuple[str, ...] = ()) -> str:
    out = [f"{_toml_key(k)} = {_toml_value(v)}\n" for k, v in d.items() if not isinstance(v, dict)]
    for k, v in d.items():
        if isinstance(v, dict):
            path = (*prefix, k)
            out.append("\n[" + ".".join(_toml_key(x) for x in path) + "]\n")
            out.append(_toml_dump(v, path))
    return "".join(out)


def _scrub_toml(text: str) -> str:
    """Parse, drop MCP server tables, env/header tables and key-like entries at any depth, write back. Unparsable -> empty."""
    import tomllib
    try:
        data = _scrub_json(tomllib.loads(text))
        out = _toml_dump(data)
        if tomllib.loads(out) == data:
            return out
    except (tomllib.TOMLDecodeError, ValueError, TypeError, AttributeError):
        pass
    return ""


def _write_config_copy(src: Path, dst: Path) -> None:
    raw = src.read_text(encoding="utf-8", errors="replace")
    if src.suffix == ".json":
        try:
            raw = json.dumps(_scrub_json(json.loads(raw)), indent=2)
        except ValueError:
            raw = "{}"
    elif src.suffix == ".toml":
        raw = _scrub_toml(raw)
    dst.write_text(raw, encoding="utf-8")
    dst.chmod(0o600)


def _login_env(home: Path) -> dict[str, str]:
    """PATH and toolchain directories as the owner's login shell sets them. The profile runs out here; only plain absolute paths
    get into the guard, nothing else it exports."""
    try:
        r = subprocess.run(["/bin/bash", "-lc", "printf '\\0'; env -0"], capture_output=True, timeout=20, stdin=subprocess.DEVNULL,
                           cwd=str(home), env={"HOME": str(home), "USER": home.name, "LOGNAME": home.name, "SHELL": "/bin/bash",
                                               "LANG": "C.UTF-8", "PATH": "/usr/local/bin:/usr/bin:/bin"})
    except (OSError, subprocess.TimeoutExpired):
        return {}
    out: dict[str, str] = {}
    for item in (r.stdout or b"").decode(errors="replace").split("\0")[1:]:
        k, _, v = item.partition("=")
        if _LOGIN_ENV_KEEP.fullmatch(k) and not _LOGIN_ENV_DROP.fullmatch(k) and not _ENV_SECRET.search(k) and _LOGIN_PATHS.fullmatch(v):
            out[k] = v
    return out


def _gitconfig_copy(src: Path) -> str:
    try:
        r = subprocess.run(["git", "config", "--file", str(src), "--no-includes", "--list", "-z"], capture_output=True, timeout=20,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    out: list[str] = []
    for item in (r.stdout or b"").decode(errors="replace").split("\0"):
        key, _, value = item.partition("\n")
        if not _GITCONFIG_KEEP.fullmatch(key) or _URL_USERINFO.search(value):
            continue
        section, _, name = key.rpartition(".")
        top, _, subsection = section.partition(".")
        if not re.fullmatch(r"[A-Za-z0-9_./@+-]+", value):
            value = '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\t", "\\t") + '"'
        out.append(f"[{top}" + (f' "{subsection}"' if subsection else "") + f']\n\t{name}' + (f" = {value}\n" if "\n" in item else "\n"))
    return "".join(out)


def _drop_userinfo(obj: Any) -> Any:
    """Without any string holding a URL with a user or password in it."""
    def bad(v: Any) -> bool:
        return isinstance(v, str) and bool(_URL_USERINFO.search(v))
    if isinstance(obj, dict):
        return {k: _drop_userinfo(v) for k, v in obj.items() if not bad(v) and not bad(k)}
    if isinstance(obj, list):
        return [_drop_userinfo(v) for v in obj if not bad(v)]
    return obj


def _cargo_config_copy(src: Path) -> str:
    import tomllib
    try:
        data = tomllib.loads(src.read_text(encoding="utf-8"))
        return _scrub_toml(_toml_dump(_drop_userinfo({k: v for k, v in data.items() if k in _CARGO_TABLES})))
    except (OSError, ValueError, TypeError, AttributeError):
        return ""


def check_host_support() -> None:
    """Refuse up front, with the reason, on a host where the guard cannot run or would hold less than it promises."""
    try:
        r = subprocess.run(["bwrap", "--help"], capture_output=True, timeout=20, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GuardError(f"cannot run bwrap: {exc}") from exc
    if b"--overlay-src" not in r.stdout + r.stderr:
        raise GuardError("bwrap has no overlay support (need bubblewrap 0.11 or newer; Ubuntu 24.04 ships 0.9)")
    if (abi := landlock_guard.abi()) < landlock_guard.MIN_ABI:
        raise GuardError(f"kernel Landlock ABI {abi} is too old (need {landlock_guard.MIN_ABI}, Linux 6.12 or newer)")


def _binaries(name: str) -> list[Path]:
    out: list[Path] = []
    for cand in (shutil.which(name), f"/usr/bin/{name}", f"/usr/local/bin/{name}"):
        if cand and Path(cand).is_file():
            for p in (Path(cand), Path(cand).resolve()):
                if p.is_file() and p not in out and str(p).startswith(("/usr/", "/opt/")):
                    out.append(p)
    return out


def check_workspace_exclusive(rw_paths: tuple[str, ...]) -> None:
    """Refuse a workspace whose .git also serves a worktree outside the guard (read from files: no git runs in the workspace)."""
    roots = [Path(p) for p in rw_paths]
    for p in roots:
        gd = p / ".git"
        if gd.is_symlink():
            raise GuardError(f"{p}/.git is a symlink; the delegated workspace must be a repository of its own")
        if gd.is_file():
            ref = gd.read_text(encoding="utf-8", errors="replace").strip()
            target = Path(ref[len("gitdir:"):].strip()) if ref.startswith("gitdir:") else None
            if target is None or not target.is_absolute() or not any(_within(Path(os.path.normpath(target)), r) for r in roots):
                raise GuardError(f"{p} is a linked worktree of a repository outside the guard; the delegated workspace must be "
                                 f"a repository of its own")
            continue
        if (gd / "commondir").exists():
            raise GuardError(f"{p}/.git points at a shared common dir; the delegated workspace must be a repository of its own")
        wt_dir = gd / "worktrees"
        if not gd.is_dir() or not wt_dir.is_dir():
            continue
        for ent in sorted(wt_dir.iterdir()):
            try:
                target = Path((ent / "gitdir").read_text(encoding="utf-8").strip()).parent
            except OSError:
                continue
            if not any(_within(target, r) for r in roots):
                raise GuardError(
                    f"{p}/.git also serves the worktree {target}, outside the guard; git there would obey whatever the guard writes "
                    f"into the shared .git. Give the delegated project a clone of its own (or remove that worktree)."
                )


def check_keys_cannot_log_in_here(keys: tuple[str, ...], home: Path) -> None:
    """TCP 22 is open from the guard and Landlock cannot tell 127.0.0.1 from the testbed: a handed-over key that this host's own sshd
    accepts would be a way straight out of the guard."""
    ak = home / ".ssh" / "authorized_keys"
    if not ak.is_file():
        return
    allowed = {tok for line in ak.read_text(encoding="utf-8", errors="replace").splitlines() for tok in line.split() if len(tok) > 60}
    for k in keys:
        r = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", k], capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
        parts = r.stdout.decode(errors="replace").split()
        if r.returncode != 0 or len(parts) < 2:
            raise GuardError(f"cannot read the public half of SSH key {k} (passphrase-protected keys are not supported)")
        if parts[1] in allowed:
            raise GuardError(f"SSH key {k} can log into this host itself (it is in {ak}); the guard would not hold")


def _overlay(argv: list[str], lower: Path, root: Path, name: str) -> None:
    upper = root / "overlay" / name / "upper"
    work = root / "overlay" / name / "work"
    upper.mkdir(parents=True, exist_ok=True, mode=0o700)
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    upper.chmod(0o700)  # a run may chmod the overlay root (copied up to the upper dir)
    argv += ["--overlay-src", str(lower), "--overlay", str(upper), str(work), str(lower)]


def build_delegated_bwrap(
    *,
    settings: GuardSettings,
    shell_cmd: str,
    run_dir: Path,
    broker_url: str,
    broker_port: int,
    state_dir: Path,
    home: Path | None = None,
    base_env: dict[str, str] | None = None,
    report: Callable[[str], None] | None = None,
) -> GuardPlan:
    """`state_dir` (host-only, per project) holds the overlay upper dirs and the private history/cache dirs."""
    hhome = (home or Path.home()).resolve()
    check_workspace_exclusive(settings.rw_paths)
    run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if _within(state_dir.resolve(), hhome) and any(_within(state_dir.resolve(), Path(p)) for p in settings.rw_paths):
        raise GuardError("the guard's state dir must not be inside a writable path")
    # Host-only side files live NEXT TO the run dir (the run dir itself is writable inside).
    side = run_dir.parent / f"{run_dir.name}.guard"
    side.mkdir(exist_ok=True, mode=0o700)
    here = Path(__file__).resolve().parent
    for src, dst in (("gh_shim.py", "gh"), ("landlock_guard.py", "bwrap"), ("landlock_guard.py", "landlock_guard")):
        shutil.copyfile(here / src, side / dst)
        (side / dst).chmod(0o755)
    empty = side / "empty"
    empty.mkdir(exist_ok=True, mode=0o755)

    argv: list[str] = ["bwrap", "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
                       "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/run"]
    for rp in ("/run/systemd/resolve", "/run/resolvconf", "/run/NetworkManager"):
        # Only the resolver files: these dirs also hold daemon sockets (systemd-resolved's varlink API).
        with contextlib.suppress(OSError):
            for f in sorted(Path(rp).iterdir()):
                if f.is_file() and not f.is_symlink():
                    argv += ["--ro-bind", str(f), str(f)]
    # /var holds user-readable private data outside home (crash dumps of the owner's processes, the user journal, spool, backups):
    # a fresh tmpfs with only package state and caches bound back.
    argv += ["--tmpfs", "/var"]
    with contextlib.suppress(OSError):
        for ent in sorted(Path("/var").iterdir()):
            if ent.is_symlink():
                argv += ["--symlink", os.readlink(ent), str(ent)]
            elif ent.name in _VAR_RO and ent.is_dir():
                argv += ["--ro-bind", str(ent), str(ent)]
    argv += ["--perms", "1777", "--dir", "/var/tmp"]
    argv += ["--tmpfs", str(hhome)]
    ro_rel = list(HOME_RO_ALLOW) + [str(Path(p).relative_to(hhome)) for p in settings.ro_paths]
    ro_rel += [str(p.relative_to(hhome)) for p in sorted((hhome / ".local").glob("node*")) if p.is_dir()]
    for rel in ro_rel:
        p = hhome / rel
        if p.is_symlink():
            argv += ["--symlink", os.readlink(p), str(p)]
        elif p.exists():
            argv += ["--ro-bind", str(p), str(p)]
    login_env = _login_env(hhome)
    src_env = base_env if base_env is not None else dict(os.environ)
    path_parts = [str(p / "bin") for p in sorted((hhome / ".local").glob("node*")) if (p / "bin").is_dir()]
    path_parts += [str(hhome / ".local" / "bin"), str(hhome / ".cargo" / "bin")]
    path_parts += [p for raw in (login_env.pop("PATH", ""), src_env.get("PATH", "")) for p in raw.split(":") if p]
    path = ":".join(dict.fromkeys([*path_parts, "/usr/local/bin", "/usr/bin", "/bin"]))
    # /etc/profile sets PATH (and may set others) again in the login shell the command runs in; the owner's values win there too.
    exports = {k: v for k, v in login_env.items() if k not in src_env} | {"PATH": path}
    rebuilt = {".profile": "".join(f"export {k}={shlex.quote(v)}\n" for k, v in exports.items())}
    if (hhome / ".gitconfig").is_file():
        rebuilt[".gitconfig"] = _gitconfig_copy(hhome / ".gitconfig")
    if (hhome / ".cargo" / "config.toml").is_file():
        rebuilt[".cargo/config.toml"] = _cargo_config_copy(hhome / ".cargo" / "config.toml")
    for rel, text in rebuilt.items():
        f = side / ("home_" + rel.replace("/", "_"))
        f.write_text(text, encoding="utf-8")
        f.chmod(0o600)
        argv += ["--ro-bind", str(f), str(hhome / rel)]
    priv = state_dir / "private"
    cache = priv / "cache"
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    cache.chmod(0o700)  # persistent and writable inside: undo a previous run's chmod
    argv += ["--bind", str(cache), str(hhome / ".cache")]
    # The run dir usually sits under ~/.cache: a fresh tmpfs over its top component there, so a run cannot leave files in the
    # private cache where a later run's dir gets mounted.
    if _within(run_dir.resolve(), hhome / ".cache") and run_dir.resolve() != hhome / ".cache":
        top_c = run_dir.resolve().relative_to(hhome / ".cache").parts[0]
        if (cache / top_c).is_symlink() or ((cache / top_c).exists() and not (cache / top_c).is_dir()):
            (cache / top_c).unlink()
        argv += ["--tmpfs", str(hhome / ".cache" / top_c)]
    for rel in HOME_OVERLAYS:
        p = hhome / rel
        if p.is_dir() and not p.is_symlink():
            if rel.startswith(".cache/"):
                mp = cache / rel.removeprefix(".cache/")
                if mp.is_symlink() or (mp.exists() and not mp.is_dir()):
                    mp.unlink()
            _overlay(argv, p, state_dir, rel.replace("/", "_"))
    fresh = state_dir / "fresh"
    _recover_logins(state_dir, hhome, report)
    try:
        _rmtree(fresh)
        fresh.mkdir(mode=0o700)
    except OSError as exc:
        raise GuardError(f"cannot reset the per-run dir {fresh}: {exc}") from exc
    logins: list[LoginCopy] = []
    for top in MODEL_DIRS:
        hd = hhome / top
        if not hd.is_dir() or hd.is_symlink():
            continue
        fd = fresh / "home" / top
        fd.mkdir(parents=True, mode=0o700)
        for rel in MODEL_CONFIG_FILES:
            src = hhome / rel
            if not rel.startswith(top + "/") or not src.is_file():
                continue
            if src.is_symlink() and not any(_within(src.resolve(), hhome / m) for m in MODEL_DIRS):
                continue
            _write_config_copy(src, fresh / "home" / rel)
        for rel, spec in HOME_LOGINS.items():
            src = hhome / rel
            if not rel.startswith(top + "/") or not src.is_file() or src.is_symlink():
                continue
            try:
                raw = src.read_bytes()
                data = json.loads(raw)
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            view = {k: v for k, v in data.items() if spec.keep is None or k in spec.keep}
            seeded_login = json.dumps(view)
            (fresh / "home" / rel).write_text(seeded_login, encoding="utf-8")
            (fresh / "home" / rel).chmod(0o600)
            logins.append(LoginCopy(host=src, copy=fresh / "home" / rel, seeded=seeded_login, spec=spec))
        argv += ["--bind", str(fd), str(hd)]
        for rel in MODEL_CONFIG_DIRS:
            src = hhome / rel
            if rel.startswith(top + "/") and src.is_dir() and not src.is_symlink():
                _overlay(argv, src, fresh, rel.replace("/", "_"))
    journal = state_dir / _LOGIN_JOURNAL
    journal.touch(mode=0o600)
    journal.write_text(json.dumps({str(lg.host.relative_to(hhome)): lg.seeded for lg in logins}), encoding="utf-8")
    for rel in HOME_PRIVATE_DIRS:
        if (hhome / rel.split("/", 1)[0]).is_dir():
            d = priv / rel.replace("/", "_")
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
            d.chmod(0o700)
            argv += ["--bind", str(d), str(hhome / rel)]
    for rel in HOME_PRIVATE_FILES:
        if (hhome / rel.split("/", 1)[0]).is_dir():
            f = priv / rel.replace("/", "_")
            f.touch(mode=0o600, exist_ok=True)
            f.chmod(0o600)
            argv += ["--bind", str(f), str(hhome / rel)]
    cj = hhome / ".claude.json"
    if cj.is_file() and not cj.is_symlink():
        try:
            data = json.loads(cj.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        seeded = fresh / "claude.json"
        seeded.write_text(json.dumps(_scrub_json({k: v for k, v in data.items() if not _CLAUDE_JSON_DROP.search(k)})), encoding="utf-8")
        seeded.chmod(0o600)
        argv += ["--bind", str(seeded), str(cj)]
    for p in settings.rw_paths:
        argv += ["--bind", p, p]
    argv += ["--bind", str(run_dir), str(run_dir)]
    if settings.ssh_hosts:
        text, keys = extract_ssh_host_blocks((hhome / ".ssh" / "config").read_text(encoding="utf-8"), settings.ssh_hosts, home=hhome)
        conf = side / "ssh_config"
        conf.write_text(text, encoding="utf-8")
        conf.chmod(0o600)
        argv += ["--ro-bind", str(conf), str(hhome / ".ssh" / "config")]
        for k in keys:
            if not Path(k).is_file():
                raise GuardError(f"SSH identity file {k} named by an allowed alias does not exist")
            argv += ["--ro-bind", k, k]
        check_keys_cannot_log_in_here(keys, hhome)
        kh = hhome / ".ssh" / "known_hosts"
        if kh.is_file():
            argv += ["--ro-bind", str(kh), str(kh)]
    if Path("/etc/ssh/ssh_config.d").is_dir():
        # Root-owned files show up as `nobody` inside the user namespace and ssh refuses such include files.
        argv += ["--ro-bind", str(empty), "/etc/ssh/ssh_config.d"]
    for gh_path in _binaries("gh"):
        argv += ["--ro-bind", str(side / "gh"), str(gh_path)]
    for bw in _binaries("bwrap"):
        argv += ["--ro-bind", str(side / "bwrap"), str(bw)]
    argv += ["--ro-bind", str(side / "landlock_guard"), "/run/ap-guard/landlock_guard"]

    git_base = broker_url.rstrip("/") + "/git/"
    env: dict[str, str] = login_env | {k: v for k, v in src_env.items() if _ENV_ALLOW.fullmatch(k) and not _ENV_SECRET.search(k)}
    env.update({
        "HOME": str(hhome),
        "PATH": path,
        "AP_GH_BROKER": broker_url,
        "GIT_TERMINAL_PROMPT": "0",
        "GH_PROMPT_DISABLED": "1",
        # Only this repo goes through the broker; other GitHub URLs (public dependencies) are fetched directly, anonymously.
        "GIT_CONFIG_COUNT": "3",
        "GIT_CONFIG_KEY_0": f"url.{git_base}{settings.repo}.insteadOf",
        "GIT_CONFIG_VALUE_0": f"https://github.com/{settings.repo}",
        "GIT_CONFIG_KEY_1": f"url.{git_base}{settings.repo}.insteadOf",
        "GIT_CONFIG_VALUE_1": f"git@github.com:{settings.repo}",
        "GIT_CONFIG_KEY_2": f"url.{git_base}{settings.repo}.insteadOf",
        "GIT_CONFIG_VALUE_2": f"ssh://git@github.com/{settings.repo}",
    })
    argv += ["--clearenv"]
    for k, v in env.items():
        argv += ["--setenv", k, v]
    argv += ["--chdir", settings.rw_paths[0] if settings.rw_paths else str(run_dir)]
    ports = ",".join(str(p) for p in sorted({*settings.tcp_ports, broker_port}))
    argv += ["--", "/run/ap-guard/landlock_guard", "--ports", ports, "--", "/bin/bash", "-lc", shell_cmd]
    # bwrap itself gets a minimal environment; the guarded command's comes from --setenv above.
    return GuardPlan(argv=argv, env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}, scratch=(journal, side, fresh), logins=tuple(logins))
