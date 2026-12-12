"""The doctor (SPEC §6.5): what must be true on this host and in each repository before the gate may merge by itself.

Zero model tokens. Every finding is one line: pass or fail, what it is about, and the exact fix. Host checks
(the agents' programs and logins, the code host token, where the gate's folders are) and per-repository checks
(the base branch requires checks, and reviews when the policy asks for them; the host's merge queue; workflows
that deploy production when the base branch is pushed, with nothing between the push and production).

A repository with a *blocking* failure has its merges wait for the owner until it is fixed. The verdict is kept
in the ledger, read again once a day and when the gate starts. A look that cannot be completed (the code host
did not answer) keeps the previous verdict; a repository never looked at is looked at on the next pass, and
until it has a verdict its merges wait ("not checked yet"): no verdict is not a clean one. A repository that stays
unchecked for several passes is told to the owner once.
"""

from __future__ import annotations

import contextlib
import fnmatch
import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from autopilot.kernel.interfaces import BranchProtection, ForgeRejected, ForgeTemporaryError, Notice, Notifier
from autopilot.kernel.ledger import EventKind, Ledger

KEY = "doctor"
HOST = f"{KEY}:host"  # the host's own findings (a repository's are under doctor:<owner/name>)
LOGIN_WARN_DAYS = 14  # a login that runs out sooner than this is in the daily report
MAX_HOST_PROBLEMS = 20
CLI_SYNC_MAX_AGE = 3600  # room CLI version sync timer runs every 5 min; stale after 1 hour
REFRESH_SECONDS = 24 * 3600
UNCHECKED_PASSES = 3  # passes without a verdict before the owner is told
WORKFLOWS = ".github/workflows"
MEMORY_DISK_TYPES = frozenset({"tmpfs", "ramfs"})
MEMORY_PATHS = ("/tmp", "/var/tmp", "/dev/shm", "/run")


@dataclass(frozen=True)
class Finding:
    ok: bool
    what: str
    fix: str = ""  # what to do, when it is not ok
    blocking: bool = False  # not ok and merging waits for the owner

    def line(self) -> str:
        if self.ok:
            return f"PASS  {self.what}"
        return f"{'FAIL' if self.blocking else 'WARN'}  {self.what}\n      fix: {self.fix}"


# -- workflows that deploy production on a push to the base ----------------------------------------------------------

_PROD_CD_ACTION = re.compile(
    r"(kubectl\s+(?:apply|set|rollout)|helm\s+(?:upgrade|install)|argocd\s+app\s+sync|terraform\s+apply|"
    r"aws\s+ecs\s+update-service|fly(?:ctl)?\s+deploy|vercel\s+[^\n]*--prod|wrangler\s+(?:deploy|publish)|"
    r"npm\s+publish|gh\s+release\s+create|deploy-prod|deploy_prod|production\s+deploy)",
    re.IGNORECASE,
)
_PROD_WORD = re.compile(r"\b(prod|production|live|release)\b", re.IGNORECASE)
_NON_PROD_NAME = re.compile(r"\b(dev|staging|preview|validation|test|ci)\b", re.IGNORECASE)


def environments(text: str) -> list[str]:
    """The deployment environments a workflow names (``environment: x``, or ``environment:`` then ``name: x``)."""
    lines = [ln.split("#", 1)[0].rstrip() for ln in text.splitlines()]
    found = []
    for number, line in enumerate(lines):
        match = re.match(r"^\s*environment\s*:\s*(.*)$", line)
        if not match:
            continue
        value = match.group(1).strip().strip("'\"")
        if not value:
            indent = len(line) - len(line.lstrip())
            for later in lines[number + 1 :]:  # the block: every deeper line, `name:` may follow `url:`
                if later.strip() and len(later) - len(later.lstrip()) <= indent:
                    break
                named = re.match(r"^\s+name\s*:\s*(.*)$", later)
                if named:
                    value = named.group(1).strip().strip("'\"")
                    break
        if value and not value.startswith(("{", "$")):
            found.append(value)
    return found


def pushes_to(text: str, branch: str) -> bool:
    """Whether a workflow starts when ``branch`` is pushed. Conservative: when unsure it says yes."""
    inline = re.search(r"(?m)^(?:on|\"on\"|'on')[ \t]*:[ \t]*([^\r\n#]+)", text)
    if inline and inline.group(1).strip():
        return bool(re.search(r"\bpush\b", inline.group(1)))
    header = re.search(r"(?m)^(?:on|\"on\"|'on')[ \t]*:[ \t]*(?:#[^\r\n]*)?$", text)
    if not header:
        return False
    block: list[str] = []
    for line in text[header.end() :].splitlines():
        if line.strip() and not line.lstrip().startswith("#") and not line[0].isspace():
            break
        block.append(line)
    lines = [ln.split("#", 1)[0].rstrip() for ln in block]
    for number, line in enumerate(lines):
        if re.match(r"^\s*-\s*(?:push|\"push\"|'push')\s*$", line):
            return True  # `on:` as a block list: a bare push, every branch
        if re.match(r"^\s+(?:push|\"push\"|'push')\s*:", line):
            indent = len(line) - len(line.lstrip())
            body = []
            for later in lines[number + 1 :]:
                if later.strip() and len(later) - len(later.lstrip()) <= indent:
                    break
                body.append(later)
            return _push_filter_allows(line.split(":", 1)[1], body, branch)
    return False


def _push_filter_allows(rest: str, body: Sequence[str], branch: str) -> bool:
    if not any(ln.strip() for ln in body) and not rest.strip().strip("{}"):
        return True  # a bare push: every branch
    keys: dict[str, list[str]] = {}
    current = ""
    for line in body:
        match = re.match(r"^\s+([\w-]+)\s*:\s*(.*)$", line)
        if match:
            current = match.group(1)
            keys[current] = [p.strip(" '\"") for p in match.group(2).strip("[]").split(",") if p.strip(" '\"")]
        elif current and line.strip().startswith("-"):
            keys[current].append(line.strip()[1:].strip(" '\""))
    if "tags" in keys and "branches" not in keys and "branches-ignore" not in keys:
        return False
    if "branches" in keys:
        return any(_glob(p, branch) for p in keys["branches"])
    if "branches-ignore" in keys:
        return not any(_glob(p, branch) for p in keys["branches-ignore"])
    return True  # only paths: it still runs for the base branch


def _glob(pattern: str, branch: str) -> bool:
    return fnmatch.fnmatchcase(branch, pattern.replace("**", "*"))


@dataclass(frozen=True)
class ProdDeploy:
    file: str
    environment: str = ""  # "": no environment is named, so nothing can ask anybody


def jobs_of(text: str) -> dict[str, str]:
    """The text of each job under ``jobs:`` (empty when the file has no readable ``jobs`` block)."""
    lines = text.splitlines()
    start = next((n + 1 for n, ln in enumerate(lines) if re.match(r"^jobs\s*:\s*(#.*)?$", ln)), None)
    if start is None:
        return {}
    jobs: dict[str, list[str]] = {}
    current, indent = "", None
    for line in lines[start:]:
        if line.strip() and not line.lstrip().startswith("#") and not line[0].isspace():
            break
        if not line.strip() or line.lstrip().startswith("#"):
            if current:
                jobs[current].append(line)
            continue
        here = len(line) - len(line.lstrip())
        indent = here if indent is None else indent
        named = re.match(r"^\s*([\w.-]+|\"[^\"]+\"|'[^']+')\s*:", line)
        if here == indent and named:
            current = named.group(1).strip("'\"")
            jobs[current] = [line]
        elif current:
            jobs[current].append(line)
    return {name: "\n".join(body) for name, body in jobs.items()}


def _prod_environment(text: str) -> str:
    env = ""
    for named in environments(text):
        if _PROD_WORD.search(named):
            env = named
    return env


def prod_deploys(files: Mapping[str, str], branch: str) -> list[ProdDeploy]:
    """Workflows that deploy production when ``branch`` is pushed (a name, a command or an environment says so).
    GitHub applies an environment's approval to the job that names it, so when a file has such a job, every other
    job of the file that deploys production is judged on its own."""
    found = []
    for name, text in sorted(files.items()):
        if not pushes_to(text, branch):
            continue
        jobs = jobs_of(text)
        if any(_prod_environment(body) for body in jobs.values()):
            for job, body in jobs.items():
                env = _prod_environment(body)
                if env:
                    found.append(ProdDeploy(name, env))
                elif _PROD_CD_ACTION.search(body) and _PROD_WORD.search(job + "\n" + body) \
                        and not (_NON_PROD_NAME.search(job) and not _PROD_WORD.search(job)):  # fmt: skip
                    found.append(ProdDeploy(name, ""))
            continue
        env = _prod_environment(text)
        deploys = bool(_PROD_CD_ACTION.search(text))
        prodish = bool(_PROD_WORD.search(name)) or bool(_PROD_WORD.search(text))
        dev_only = bool(_NON_PROD_NAME.search(name)) and not _PROD_WORD.search(name)
        if env or (deploys and prodish and not dev_only):
            found.append(ProdDeploy(name, env))
    return found


# -- where the gate keeps its files ----------------------------------------------------------------------------------


def renews_itself(login: object) -> bool:
    """Whether a seed's login is a copy of a login that renews itself: it holds a refresh token entry (blanked or
    dropped from what runs get, see install/sync_logins.py), so the sync copies a fresh access token every few minutes
    and its short expiry says nothing about the login running out. A long-lived token the owner made once has no
    such entry: it runs out when its expiry says."""
    if isinstance(login, dict):
        return any(("refresh" in str(k).lower() and "token" in str(k).lower()) or renews_itself(v)
                   for k, v in login.items())  # fmt: skip
    if isinstance(login, list):
        return any(renews_itself(v) for v in login)
    return False


def memory_disk(path: Path, mounts: Sequence[tuple[str, str]]) -> bool:
    """Whether ``path`` is on a memory disk: under a well-known memory folder or on a tmpfs mount."""
    text = str(path)
    if any(text == p or text.startswith(p + "/") for p in MEMORY_PATHS):
        return True
    best = ("", "")
    for mount, kind in mounts:
        if (text == mount or text.startswith(mount.rstrip("/") + "/")) and len(mount) >= len(best[0]):
            best = (mount, kind)
    return best[1] in MEMORY_DISK_TYPES


def hidden(path: Path) -> bool:
    return any(part.startswith(".") and part not in (".", "..") for part in path.parts)


def read_mounts(source: Path = Path("/proc/self/mountinfo")) -> list[tuple[str, str]]:
    """(mount point, file system type) of every mount; empty when the table cannot be read."""
    mounts = []
    try:
        for line in source.read_text(encoding="utf-8", errors="replace").splitlines():
            left, _, right = line.partition(" - ")
            fields, after = left.split(), right.split()
            if len(fields) > 4 and after:
                mounts.append((fields[4].replace("\\040", " "), after[0]))
    except OSError:
        return []
    return mounts


# -- the doctor ------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class RepoSpec:
    repo: str
    base_branch: str
    reviews_required: int = 0  # the policy asks for reviews on the host's side too (0: not required)
    gate_merges: bool = True  # option doctor.gate_merges
    owner_merges: bool = False  # option merge.by_owner: the owner merges, so the host's approvals are theirs to give
    admin_merge: bool = False  # [repos."x".doctor] admin_merge: the owner allows the gate's token to merge past them
    required_checks: tuple[str, ...] = ()  # option checks.required: gate-enforced status check names


@dataclass
class Doctor:
    ledger: Ledger
    repos: Callable[[], Sequence[RepoSpec]]
    notifier: Notifier
    # -- host side ----------------------------------------------------------
    programs: Sequence[str] = ()  # the agents' programs
    logins: Mapping[str, str] = field(default_factory=dict)  # agent -> login name its room needs
    which: Callable[[str], str | None] = lambda name: None
    login_problem: Callable[[str], str] = lambda name: ""  # "" good; else what is wrong (empty: cannot tell)
    login_expires: Callable[[str], float | None] = lambda name: None  # when a login's copy runs out (None: unknown)
    # whether a login's copy is renewed by the sync from the owner's own login (``renews_itself``); one that is not
    # (a long-lived token) is warned about two weeks ahead, one that is only once it has run out
    login_renews: Callable[[str], bool] = lambda name: False
    token_file: Path | None = None
    paths: Mapping[str, Path] = field(default_factory=dict)  # what the gate keeps where: label -> folder or file
    # where the gate looks for the launcher's dependency cache (None: no project keeps one)
    deps_cache: Path | None = None
    cli_versions: Path | None = None  # JSON written by install/model_clis.sh refresh
    mounts: Callable[[], list[tuple[str, str]]] = read_mounts
    # -- code host side (None: the code host cannot say) --------------------------------
    protection: Callable[[str, str], BranchProtection] | None = None
    environment_protected: Callable[[str, str], bool] | None = None
    workflows: Callable[[str, str], Mapping[str, str]] = lambda repo, branch: {}
    clock: Callable[[], float] = time.time
    _unchecked_streak: dict[str, int] = field(default_factory=dict)

    # -- findings -----------------------------------------------------------

    def host_findings(self) -> list[Finding]:
        out = []
        for program in sorted(set(self.programs)):
            ok = self.which(program) is not None
            out.append(Finding(ok, f"agent program {program!r} is on this host's PATH",
                               f"install {program} for the gate's user, or drop its agent from agents.toml"))
        for agent, login in sorted(self.logins.items()):
            problem = self.login_problem(login)
            out.append(Finding(not problem, f"login {login!r} for agent {agent!r} is present and not expired",
                               f"{problem or 'sign in as the owner'}; then run install/sync_logins.py"))  # fmt: skip
        if self.token_file is not None:
            out.append(self._token())
        if self.deps_cache is not None:
            out.append(Finding(self.deps_cache.is_dir(), f"the dependency cache folder ({self.deps_cache}) exists",
                               "set [gate] deps_cache to the folder the launcher keeps it in (launcher.json: "
                               "deps_cache.dir, /var/cache/PREFIX-deps), or every test installs from scratch"))
        mounts = self.mounts()
        for label, path in sorted(self.paths.items()):
            where = [f"{label} ({path})"]
            if memory_disk(path, mounts):
                out.append(Finding(False, f"{where[0]} is not on a memory disk",
                                   "move it to disk, not /tmp, /dev/shm or a tmpfs (they fill up and are cleaned)"))
            elif hidden(path):
                out.append(Finding(False, f"{where[0]} is not under a hidden folder",
                                   "use a folder whose path has no component starting with '.'"))
            else:
                out.append(Finding(True, f"{where[0]} is on disk, in a visible folder"))
        if self.cli_versions is not None:
            out += self._cli_versions()
        return out

    def _cli_versions(self) -> list[Finding]:
        assert self.cli_versions is not None
        fix_refresh = "run: sudo /usr/local/libexec/autopilot-refresh-clis refresh"
        try:
            data = json.loads(self.cli_versions.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return [Finding(False, f"room CLI versions file ({self.cli_versions}) is readable", fix_refresh)]
        if not isinstance(data, dict) or not isinstance(data.get("clis"), dict):
            return [Finding(False, f"room CLI versions file ({self.cli_versions}) is valid", fix_refresh)]
        out: list[Finding] = []
        checked_at = data.get("checked_at")
        if isinstance(checked_at, (int, float)):
            age = self.clock() - float(checked_at)
            if age > CLI_SYNC_MAX_AGE:
                mins = int(age // 60)
                out.append(Finding(
                    False,
                    f"room CLI version sync ran recently (last checked {mins}m ago)",
                    "check: systemctl status autopilot-refresh-clis.timer autopilot-refresh-clis.service",
                ))
        for cli, entry in sorted(data["clis"].items()):
            if not isinstance(entry, dict):
                continue
            user_ver = str(entry.get("user") or "").strip()
            room_ver = str(entry.get("rooms") or "").strip()
            if not user_ver or user_ver == "none":
                continue
            if user_ver == "error":
                out.append(Finding(
                    False,
                    f"room CLI {cli!r} version could be read from host user",
                    f"check the host user's {cli} binary; then {fix_refresh}",
                ))
            elif user_ver != room_ver:
                out.append(Finding(
                    False,
                    f"room CLI {cli!r} matches host user version (rooms={room_ver or 'none'}, user={user_ver})",
                    fix_refresh,
                ))
            else:
                out.append(Finding(True, f"room CLI {cli!r} matches host user version ({room_ver})"))
        return out

    def _token(self) -> Finding:
        assert self.token_file is not None
        # In the gate's own process (never a room): readable and holding more than blanks.
        try:
            ok = bool(self.token_file.read_text(encoding="utf-8").strip())
        except OSError:
            ok = False
        return Finding(ok, f"the code host token file ({self.token_file}) is readable and not empty",
                       "write the token into that file, readable by the gate's user only")  # fmt: skip

    def repo_findings(self, spec: RepoSpec) -> list[Finding] | None:
        """Findings for one repository, or ``None`` when the code host could not be asked (try again later)."""
        out: list[Finding] = []
        base = spec.base_branch
        if self.protection is not None:
            try:
                rules = self.protection(spec.repo, base)
            except ForgeTemporaryError:
                return None
            except ForgeRejected as error:
                out.append(Finding(False, f"{spec.repo}: the rules of {base} can be read with the gate's token",
                                   f"give the token read access to branch protection ({str(error)[:80]})",
                                   blocking=spec.gate_merges))  # fmt: skip
                rules = None
            if rules is not None:
                out += self._protection(spec, rules)
        try:
            files = self.workflows(spec.repo, base)
            out += self._deploys(spec, files)
        except (OSError, ForgeTemporaryError):
            return None  # an environment that cannot be read right now is a look not finished, not a pass
        return out

    def _protection(self, spec: RepoSpec, rules: BranchProtection) -> list[Finding]:
        base = spec.base_branch
        has_checks = bool(rules.required_checks or spec.required_checks)
        out = [Finding(has_checks, f"{spec.repo}: {base} requires status checks",
                       f"in the repository's branch protection or ruleset for {base}, require the CI checks "
                       "(the gate merges only what the host says passed)",
                       blocking=spec.gate_merges and not spec.owner_merges)]  # fmt: skip
        if spec.reviews_required:
            out.append(Finding(rules.required_reviews >= spec.reviews_required,
                               f"{spec.repo}: {base} requires {spec.reviews_required} approving review(s)",
                               f"set required approving reviews to {spec.reviews_required} on {base}"))  # fmt: skip
        if rules.required_reviews > 0 and not (spec.owner_merges or spec.admin_merge):
            out.append(Finding(False, f"{spec.repo}: {base} requires approving reviews, and the gate's account is the "
                                      "owner's (it cannot approve its own change, so every merge would be refused)",
                               f"remove the required reviews on {base}, set merge.by_owner = true (you merge), or "
                               f'allow the gate to merge past them with admin_merge = true in [repos."{spec.repo}"'
                               ".doctor]", blocking=spec.gate_merges))  # fmt: skip
        queue = " (the gate's merge call enqueues; it follows the queue)" if rules.merge_queue else ""
        out.append(Finding(True, f"{spec.repo}: merge queue is {'on' if rules.merge_queue else 'off'}{queue}"))
        return out

    def _deploys(self, spec: RepoSpec, files: Mapping[str, str]) -> list[Finding]:
        out = []
        deploys = prod_deploys(files, spec.base_branch)
        for deploy in deploys:
            if deploy.environment:
                guarded = self._environment(spec.repo, deploy.environment)
                if guarded is True:
                    out.append(Finding(True, f"{spec.repo}: {deploy.file} deploys through the protected environment"
                                             f" {deploy.environment!r}"))  # fmt: skip
                    continue
                how = ("requires no approval" if guarded is False else "could not be checked")
                out.append(Finding(False, f"{spec.repo}: {deploy.file} deploys production when {spec.base_branch} is"
                                          f" pushed, and its environment {deploy.environment!r} {how}",
                                   f"in the repository settings, give environment {deploy.environment!r} required "
                                   "reviewers (the owner)",
                                   blocking=spec.gate_merges))  # fmt: skip  # unverified is not protected
                continue
            out.append(Finding(False, f"{spec.repo}: {deploy.file} deploys production on every push to "
                                      f"{spec.base_branch} with no environment approval: merging would release",
                               f"make {deploy.file} deploy only through a GitHub environment that requires the owner's "
                               "approval (or trigger it by hand), then run doctor again",
                               blocking=spec.gate_merges))  # fmt: skip
        if not deploys:
            out.append(Finding(True, f"{spec.repo}: no workflow deploys production when {spec.base_branch} is pushed"
                                     " (deployment outside the workflows is not visible here)"))  # fmt: skip
        return out

    def _environment(self, repo: str, name: str) -> bool | None:
        if self.environment_protected is None:
            return None
        try:
            return self.environment_protected(repo, name)
        except ForgeRejected:
            return None

    # -- the verdict kept in the ledger ---------------------------------------

    def report(self) -> tuple[list[str], bool]:
        """Run every check now (the command line): the lines, and whether nothing blocks."""
        lines, clean = [], True
        host = self.host_findings()
        lines += ["host:"] + [f"  {f.line()}" for f in host]
        clean = clean and all(f.ok or not f.blocking for f in host)
        for spec in self.repos():
            try:
                found = self.repo_findings(spec)
            except Exception as error:  # noqa: BLE001 - e.g. a mirror that cannot be read: said, not a traceback
                lines += [f"{spec.repo}:", f"  FAIL  could not be checked: {type(error).__name__}: {str(error)[:120]}"]
                clean = False
                continue
            lines.append(f"{spec.repo}:")
            if found is None:
                lines.append("  WARN  the code host did not answer; not checked")
                continue
            lines += [f"  {f.line()}" for f in found]
            clean = clean and not any(f.blocking and not f.ok for f in found)
        return lines, clean

    def blocked(self, repo: str) -> str:
        """Why merges in ``repo`` wait for the owner because of the doctor, or "" when they do not."""
        spec = next((s for s in self.repos() if s.repo == repo), None)
        if spec is None or not spec.gate_merges:
            return ""  # a repository the doctor does not gate is never held by it
        try:
            stored = self.ledger.facts(f"{KEY}:{repo}").get(KEY)
        except Exception:  # noqa: BLE001 - an unreadable verdict is no verdict: merging waits for the next look
            stored = None
        if not isinstance(stored, dict) or not isinstance(stored.get("blocking"), list):
            return "doctor: not checked yet (merging waits for the first look; autopilot doctor shows why)"
        problems = stored["blocking"]
        if not problems:
            return ""
        return "doctor: " + "; ".join(str(p) for p in problems[:3])[:300] + " (autopilot doctor shows the fix)"

    def host_once(self, *, force: bool = False) -> None:
        """Once a day (and with ``force``), what is wrong on this host, kept for the daily report only: the host
        findings that do not pass, and logins that run out: one that cannot renew itself (a long-lived token) within
        ``LOGIN_WARN_DAYS``, one that renews itself only once its copy has run out (a failing host finding: its access
        token lasts an hour or a few days and is renewed by the sync, so its expiry is no warning). Reads files and the
        mount table; runs no agent and holds nothing."""
        stored = self.ledger.facts(HOST).get(KEY)
        at = stored.get("at") if isinstance(stored, dict) else None
        now = self.clock()
        if not force and isinstance(at, (int, float)) and now - at < REFRESH_SECONDS:
            return
        problems = [f.what for f in self.host_findings() if not f.ok and not self._runs_anyway(f.what, now)]
        for agent, login in sorted(self.logins.items()):
            expires = self.login_expires(login)  # one that has run out is a failing host finding already
            if expires is not None and now < expires < now + LOGIN_WARN_DAYS * 86400 and not self.login_renews(login):
                problems.append(f"login {login!r} for agent {agent!r} expires in {int((expires - now) // 86400)} days")
        self.ledger.record(EventKind.FACT, HOST, {KEY: {"at": now, "problems": problems[:MAX_HOST_PROBLEMS]}})

    def _runs_anyway(self, what: str, now: float) -> bool:
        """Whether the finding ``what`` says a program is missing from this user's PATH although an agent of that
        program ran in the last week. Agents may be started by the launcher as another user, so the gate user's
        PATH proves nothing then; a warning that is there every day teaches the owner to skip the report."""
        for program in set(self.programs):
            if what != f"agent program {program!r} is on this host's PATH":
                continue
            for event in self.ledger.events(kind=EventKind.COST):
                agent = str(event.payload.get("agent", ""))
                if event.ts >= now - 7 * 86400 and (agent == program or agent.startswith(f"{program}-")):
                    return True
        return False

    def run_once(self, *, force: bool = False) -> list[str]:
        """Look again at every repository whose verdict is older than a day (or has none), and at the host."""
        notes = []
        now = self.clock()
        with contextlib.suppress(Exception):  # the host look only feeds the report; the repositories hold merges
            self.host_once(force=force)
        for spec in self.repos():
            try:
                stored = self.ledger.facts(f"{KEY}:{spec.repo}").get(KEY)
            except Exception:  # noqa: BLE001 - cannot read the old verdict: look again
                stored = None
            at = stored.get("at") if isinstance(stored, dict) else None
            if not force and isinstance(at, (int, float)) and now - at < REFRESH_SECONDS:
                continue
            try:
                found = self.repo_findings(spec)
            except Exception:  # noqa: BLE001 - failure to evaluate keeps the previous verdict
                found = None
            if found is None:
                if stored is None or not isinstance(stored, dict):
                    self._unchecked(spec.repo)
                continue
            self._unchecked_streak.pop(spec.repo, None)
            blocking = sorted(f.what for f in found if f.blocking and not f.ok)
            self.ledger.record(EventKind.FACT, f"{KEY}:{spec.repo}", {KEY: {"at": now, "blocking": blocking}})
            before = stored.get("blocking") if isinstance(stored, dict) else None
            if blocking != (before or []) and (blocking or before):
                notes.append(f"doctor {spec.repo}: " + ("; ".join(blocking) if blocking else "nothing blocks now"))
                self._tell(spec.repo, blocking, found, int(now))
        return notes

    def _unchecked(self, repo: str) -> None:
        passes = self._unchecked_streak[repo] = self._unchecked_streak.get(repo, 0) + 1
        if passes == UNCHECKED_PASSES:
            body = (f"The doctor could not check {repo} on {passes} passes in a row (the code host did not answer, or "
                    "the mirror could not be fetched), so the gate does not merge there yet. Run `autopilot doctor`.")
            with contextlib.suppress(Exception):
                self.notifier.notify(Notice(f"doctor:{repo}:unchecked", f"{repo}: doctor could not check", body, True))

    def _tell(self, repo: str, blocking: list[str], found: Sequence[Finding], stamp: int) -> None:
        if blocking:
            fixes = "\n".join(f"- {f.what}: {f.fix}" for f in found if f.blocking and not f.ok)
            body = f"The gate will not merge in {repo} until this is fixed:\n{fixes}"
        else:
            body = f"The doctor finds nothing that blocks merging in {repo} now."
        with contextlib.suppress(Exception):  # the verdict is stored; telling is best effort
            self.notifier.notify(Notice(f"doctor:{repo}:{stamp}", f"{repo}: doctor", body, bool(blocking)))
