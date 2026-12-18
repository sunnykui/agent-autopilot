"""GitHub as the code host (implements ``Forge``). Only the gate runs this; only it holds the token.

* REST calls use the standard library. The token is read from a file named in
  host configuration at each call and is never logged or put on a command line.
* Pushes and fetches use git from the gate's bare mirror. The token reaches git
  through environment variables (readable only by the gate's own user), the
  repository's hooks and configuration are switched off, and a push carries the
  expected current head as a lease, so a race is refused instead of applied.
* Errors: 5xx, timeouts, network errors and rate limits are temporary; 4xx
  answers to writes are refusals (nothing was written).
* Merging: GitHub checks the head as part of the merge (``sha``). It cannot do
  the same for the target branch, so the target is read immediately before.
  Only accounts with write access can retarget a pull request; the writer has none.
"""

from __future__ import annotations

import base64
import json
import mimetypes
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from autopilot.kernel.interfaces import (
    BranchProtection,
    ChangedFile,
    CheckState,
    ClaimRef,
    Comment,
    Download,
    FailedCheck,
    ForgeNotMergeable,
    ForgeRejected,
    ForgeTemporaryError,
    Issue,
    IssueView,
    PullRequest,
    ReviewNote,
)

_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_CLAIMS = "refs/autopilot/claims/"
TRUSTED_REVIEW_BOTS = frozenset({"github-actions[bot]", "github-actions"})
_LESSONS = "refs/autopilot/lessons/"
_MEMORY_REF = "refs/autopilot/memory/v2"
_MEMORY_TEXT_LIMIT = 128_000
_HOST_KEY = re.compile(r"^[a-z0-9][a-z0-9._-]{0,39}$")
_LESSON_TEXT_LIMIT = 32_000
_EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$")
_TIMEOUT = 30
_PAGES = 20
# Where an issue's uploads live. Only these hosts are ever read for an attachment; the token goes to
# github.com alone, and the short-lived signed address it answers with is fetched without it.
_UPLOAD_HOSTS = ("github.com", "private-user-images.githubusercontent.com", "user-images.githubusercontent.com")
_SIGNED_HOST_SUFFIXES = (".githubusercontent.com", ".amazonaws.com")
_UPLOAD_PATH = re.compile(r"^/(user-attachments/|[\w.-]+/[\w.-]+/assets/)")
_FAILED_CHECKS = 5  # failing checks reported to the writer
# How long a failed required check reads pending while another check run of its commit still runs (a later round
# of the workflow may replace it). Past this it is a failure, so a run that never completes cannot hold it forever.
FAILURE_SETTLE_SECONDS = 20 * 60
_LOG_TAIL = 6000  # what of a failing job is handed on: its error lines with context, then its end (error_excerpt)
_LOG_BYTES = 300_000  # the most of a CI log that is ever read: the end of it
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


@dataclass(frozen=True)
class Response:
    status: int
    body: object
    headers: Mapping[str, str]


Transport = Callable[[str, str, Mapping[str, str], bytes | None], Response]
#: (url, headers, most bytes wanted) -> (status, headers, body); redirects are answered, never followed.
RawTransport = Callable[[str, Mapping[str, str], int], tuple[int, Mapping[str, str], bytes]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are answered, not followed: following one would carry the token to wherever it points."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def urllib_transport(method: str, url: str, headers: Mapping[str, str], data: bytes | None) -> Response:
    request = urllib.request.Request(url, data=data, method=method, headers=dict(headers))
    try:
        with _OPENER.open(request, timeout=_TIMEOUT) as reply:  # noqa: S310 - fixed https base
            raw = reply.read()
            return Response(reply.status, _body(raw), dict(reply.headers))
    except urllib.error.HTTPError as error:
        raw = error.read()
        try:
            body = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            body = None
        return Response(error.code, body, dict(error.headers))
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise ForgeTemporaryError(f"{method} {url.split('?')[0]}: {type(error).__name__}") from error


def urllib_raw(url: str, headers: Mapping[str, str], limit: int) -> tuple[int, Mapping[str, str], bytes]:
    request = urllib.request.Request(url, headers=dict(headers))
    try:
        with _OPENER.open(request, timeout=_TIMEOUT) as reply:  # noqa: S310 - https, a fixed host list
            return reply.status, dict(reply.headers), reply.read(limit + 1)
    except urllib.error.HTTPError as error:
        try:
            return error.code, dict(error.headers), error.read(limit + 1)
        finally:
            error.close()
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise ForgeTemporaryError(f"GET {url.split('?')[0]}: {type(error).__name__}") from error
def _body(raw: bytes) -> object:
    """A reply's JSON, or its text when it is not JSON (a job log)."""
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw.decode("utf-8", "replace")


@dataclass
class GitHubForge:
    """``mirrors`` maps a repository to the gate's bare mirror of it (where pushed commits live)."""

    token_file: Path
    mirrors: Callable[[str], Path]
    api: str = "https://api.github.com"
    web: str = "https://github.com"
    transport: Transport = urllib_transport
    raw: RawTransport = urllib_raw
    git: str = "git"
    name: str = "github"
    clock: Callable[[], float] = time.time  # seconds since the epoch: how long ago a required check failed
    extra_required_checks: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    pr_only_checks: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    immediate_pr_checks: Mapping[str, bool] = field(default_factory=dict)
    cache_ttl: float = 300.0  # seconds to cache branch required-checks and write-permission lookups
    _claim_texts: dict[str, str] = field(default_factory=dict, repr=False)  # claim commit -> its message
    _lesson_texts: dict[str, str] = field(default_factory=dict, repr=False)  # lesson commit -> its message
    _req_checks_cache: dict[tuple[str, str], tuple[float, frozenset[str]]] = field(default_factory=dict, repr=False)
    _may_write_cache: dict[tuple[str, str], tuple[float, bool]] = field(default_factory=dict, repr=False)
    _etag_cache: dict[str, tuple[str, Response]] = field(default_factory=dict, repr=False)
    _rate_limit_until: float = field(default=0.0, repr=False)

    # -- plumbing ---------------------------------------------------------

    def _token(self) -> str:
        token = self.token_file.read_text(encoding="utf-8").strip()
        if not token or any(c.isspace() for c in token):
            raise ForgeTemporaryError("the token file is empty or malformed")
        return token

    def _call(self, method: str, path: str, payload: object | None = None) -> Response:
        now = self.clock()
        if self._rate_limit_until > now:
            raise ForgeTemporaryError(
                f"rate limit: {method} {path.split('?')[0]} paused until {int(self._rate_limit_until)}"
            )
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._token()}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "autopilot",
        }
        if method == "GET" and path in self._etag_cache:
            headers["If-None-Match"] = self._etag_cache[path][0]
        data = None
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        reply = self.transport(method, f"{self.api}{path}", headers, data)
        if method == "GET" and reply.status == 304 and path in self._etag_cache:
            return self._etag_cache[path][1]
        if reply.status == 429 or _rate_limited(reply):
            hdrs = {k.lower(): v for k, v in reply.headers.items()}
            try:
                reset_at = float(hdrs.get("x-ratelimit-reset") or 0)
            except ValueError:
                reset_at = 0.0
            if reset_at > now:
                self._rate_limit_until = max(self._rate_limit_until, reset_at + 2.0)
            raise ForgeTemporaryError(f"rate limit: {method} {path.split('?')[0]}: {reply.status}")
        if reply.status >= 500:
            raise ForgeTemporaryError(f"{method} {path.split('?')[0]}: {reply.status}")
        if method == "GET" and reply.status == 200:
            etag = next((v for k, v in reply.headers.items() if k.lower() == "etag"), "")
            if etag:
                if len(self._etag_cache) >= 512 and path not in self._etag_cache:
                    self._etag_cache.pop(next(iter(self._etag_cache)))
                self._etag_cache[path] = (etag, reply)
        return reply

    def _get(self, path: str) -> object | None:
        return self._get_page(path)[0]

    def _get_page(self, path: str) -> tuple[object | None, bool]:
        """The answer, and whether GitHub may have a next page (it says so in ``Link``; no ``Link``: unknown)."""
        reply = self._call("GET", path)
        links = [v for k, v in reply.headers.items() if k.lower() == "link"]
        more = not links or 'rel="next"' in links[0]
        if reply.status in (404, 422):  # 422: GitHub's answer for an unknown commit
            return None, False
        if reply.status in (301, 302, 307, 308, 401, 403):
            # Moved, or not allowed: waiting will not fix it, the owner has to look.
            raise ForgeRejected(f"GET {path.split('?')[0]}: {reply.status}")
        if reply.status != 200:
            raise ForgeTemporaryError(f"GET {path.split('?')[0]}: {reply.status}")
        return reply.body, more

    def _get_all(self, path: str) -> list[object]:
        """Every item of a paged list, or an error: never a list cut short without saying so."""
        out: list[object] = []
        joiner = "&" if "?" in path else "?"
        for page in range(1, _PAGES + 1):
            body, more = self._get_page(f"{path}{joiner}per_page=100&page={page}")
            if body is None and page == 1:
                # GitHub answers 404 for a repository the token cannot see: "nothing there" would be a lie.
                raise ForgeRejected(f"GET {path.split('?')[0]}: not found or not visible to the token")
            if not isinstance(body, list):
                raise ForgeTemporaryError(f"GET {path.split('?')[0]}: page {page} is not a list")
            out += body
            if len(body) < 100 or not more:
                return out
        raise ForgeTemporaryError(f"GET {path.split('?')[0]}: more than {_PAGES * 100} items; the list is cut")

    def _get_pages(self, path: str, key: str) -> list[dict[str, object]]:
        """Every item of a paged object answer such as ``{"check_runs": [...]}``."""
        out: list[dict[str, object]] = []
        for page in range(1, _PAGES + 1):
            items = _list_of(self._get(f"{path}?per_page=100&page={page}"), key)
            out += items
            if len(items) < 100:
                break
        return out

    def _write(self, method: str, path: str, payload: object) -> object:
        reply = self._call(method, path, payload)
        if reply.status in (200, 201):
            return reply.body
        message = reply.body.get("message", "") if isinstance(reply.body, dict) else ""
        raise ForgeRejected(f"{method} {path.split('?')[0]}: {reply.status} {message}"[:300])

    def _run_git(self, git_dir: Path, *args: str, identity: bool = False) -> subprocess.CompletedProcess[bytes]:
        basic = base64.b64encode(f"x-access-token:{self._token()}".encode()).decode()
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_DIR": str(git_dir),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
            # Only through the environment: never on a command line others can read.
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"http.{self.web}/.extraheader",
            "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}",
        }
        if identity:  # a claim commit (gate/claims.py): who made it is the gate, never a person
            people = (("NAME", "autopilot"), ("EMAIL", "autopilot@example.invalid"))
            env.update({f"GIT_{who}_{what}": value for who in ("AUTHOR", "COMMITTER") for what, value in people})
        command = [self.git, "-c", f"core.hooksPath={os.devnull}", "-c", "credential.helper=", *args]
        try:
            return subprocess.run(command, env=env, capture_output=True, input=b"", timeout=300, check=False)
        except subprocess.TimeoutExpired as error:
            raise ForgeTemporaryError(f"git {args[0]} timed out") from error

    def _url(self, repo: str) -> str:
        return f"{self.web}/{_repo(repo)}.git"

    # -- reads ------------------------------------------------------------

    def branch_head(self, repo: str, branch: str) -> str | None:
        body = self._get(f"/repos/{_repo(repo)}/git/ref/heads/{_quote(_branch(branch))}")
        if not isinstance(body, dict):
            return None
        sha = body.get("object", {}).get("sha") if isinstance(body.get("object"), dict) else None
        # A prefix match returns a list instead of the exact ref; that is "absent".
        return sha if isinstance(sha, str) and body.get("ref") == f"refs/heads/{branch}" else None

    def fetch(self, repo: str, branch: str, git_dir: Path) -> str:
        ref = f"refs/heads/{_branch(branch)}"
        done = self._run_git(git_dir, "fetch", "--quiet", "--no-tags", self._url(repo), f"+{ref}:{ref}")
        if done.returncode != 0:
            raise ForgeTemporaryError(f"fetch {repo} {branch}: {_tail(done.stderr)}")
        head = self._run_git(git_dir, "rev-parse", "--verify", f"{ref}^{{commit}}")
        sha = head.stdout.decode().strip()
        if head.returncode != 0 or not _SHA.match(sha):
            raise ForgeTemporaryError(f"fetch {repo} {branch}: no commit")
        return sha

    def find_pull_request(self, repo: str, head_branch: str) -> PullRequest | None:
        found = self._pulls(repo, head_branch, "open")
        return found[0] if found else None

    def pull_request(self, repo: str, number: int) -> PullRequest | None:
        body = self._get(f"/repos/{_repo(repo)}/pulls/{int(number)}")
        return _pull(body) if isinstance(body, dict) else None

    def pull_requests(self, repo: str, head_branch: str) -> Sequence[PullRequest]:
        return self._pulls(repo, head_branch, "all")

    def _pulls(self, repo: str, head_branch: str, state: str) -> tuple[PullRequest, ...]:
        owner = _repo(repo).split("/")[0]
        head = urllib.parse.quote(f"{owner}:{_branch(head_branch)}", safe="")
        items = self._get_all(f"/repos/{repo}/pulls?state={state}&head={head}")
        pulls = (_pull(item) for item in items if isinstance(item, dict))
        # The list endpoint does not say "merged"; ``merged_at`` does.
        return tuple(p for p in pulls if p is not None and p.head_branch == head_branch)

    def pull_files(self, repo: str, number: int) -> tuple[ChangedFile, ...]:
        """The files a pull request changes, renames with both paths (read only). The whole list or an error:
        GitHub stops at 3000 files, and a cut list would hide paths."""
        items = self._get_all(f"/repos/{_repo(repo)}/pulls/{int(number)}/files")
        if len(items) >= 3000:
            raise ForgeTemporaryError(f"pull request #{number} lists 3000 files or more; GitHub cuts the list there")
        out = []
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("filename"), str):
                raise ForgeTemporaryError(f"pull request #{number}: a file entry without a name")
            patch = item.get("patch")
            previous = str(item.get("previous_filename") or "")
            out.append(ChangedFile(item["filename"], previous, patch if isinstance(patch, str) else None))
        return tuple(out)

    def comments(self, repo: str, number: int) -> Sequence[str]:
        items = self._get_all(f"/repos/{_repo(repo)}/issues/{int(number)}/comments")
        return tuple(str(item.get("body") or "") for item in items if isinstance(item, dict))

    def issue_comments(self, repo: str, number: int) -> Sequence[Comment]:
        items = self._get_all(f"/repos/{_repo(repo)}/issues/{int(number)}/comments")
        return tuple(
            Comment(str((item.get("user") or {}).get("login") or ""), str(item.get("body") or ""))
            for item in items
            if isinstance(item, dict)
        )

    def issue_view(self, repo: str, number: int) -> IssueView | None:
        item = self._get(f"/repos/{_repo(repo)}/issues/{int(number)}")
        if not isinstance(item, dict) or not isinstance(item.get("number"), int):
            return None
        return IssueView(
            number=item["number"],
            title=str(item.get("title") or ""),
            body=str(item.get("body") or ""),
            state="closed" if item.get("state") == "closed" else "open",
            is_pull="pull_request" in item,
            labels=frozenset(_names(item.get("labels"), "name")),
            assignees=frozenset(_names(item.get("assignees"), "login")),
            author=str((item.get("user") or {}).get("login", "")),
        )

    def file_text(self, repo: str, path: str, ref: str, *, max_bytes: int) -> str | None:
        if not path or ".." in path.split("/") or not ref or ref.startswith("-"):
            return None
        body = self._get(f"/repos/{_repo(repo)}/contents/{_quote(path)}?ref={urllib.parse.quote(ref, safe='')}")
        if not isinstance(body, dict) or body.get("type") != "file":
            return None  # a directory, a link or a submodule
        size, content = body.get("size"), body.get("content")
        if not isinstance(size, int) or size > max_bytes or body.get("encoding") != "base64":
            return None
        try:
            return base64.b64decode(str(content or "")).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None  # binary

    def file_bytes(self, repo: str, path: str, ref: str, *, max_bytes: int) -> Download | None:
        if not path or ".." in path.split("/") or not ref or ref.startswith("-"):
            return None
        body = self._get(f"/repos/{_repo(repo)}/contents/{_quote(path)}?ref={urllib.parse.quote(ref, safe='')}")
        if not isinstance(body, dict) or body.get("type") != "file":
            return None
        size = body.get("size")
        if not isinstance(size, int) or size > max_bytes or body.get("encoding") != "base64":
            return None  # over a megabyte GitHub sends no content here: not read, and said so by the caller
        try:
            data = base64.b64decode(str(body.get("content") or ""))
        except ValueError:
            return None
        kind = mimetypes.guess_type(path)[0] or "application/octet-stream"
        return Download(kind, data, False)

    def download(self, url: str, *, max_bytes: int) -> Download | None:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.scheme != "https" or host not in _UPLOAD_HOSTS or parts.port not in (None, 443) or parts.username:
            return None
        if host == "github.com" and not _UPLOAD_PATH.match(parts.path):
            return None
        headers = {"User-Agent": "autopilot", "Accept": "*/*"}
        if host == "github.com":
            headers["Authorization"] = f"Bearer {self._token()}"
        status, reply, data = self.raw(url, headers, max_bytes)
        if status in (301, 302, 303, 307, 308):
            where = {k.lower(): v for k, v in reply.items()}.get("location", "")
            target = urllib.parse.urlsplit(urllib.parse.urljoin(url, where))
            if target.scheme != "https" or target.username or not (target.hostname or "").lower().endswith(
                _SIGNED_HOST_SUFFIXES
            ):
                return None
            # The signed address carries its own permission; the token stays behind.
            status, reply, data = self.raw(target.geturl(), {"User-Agent": "autopilot", "Accept": "*/*"}, max_bytes)
        if status >= 500 or status == 429:
            raise ForgeTemporaryError(f"GET {host}: {status}")
        if status != 200:
            return None
        kind = {k.lower(): v for k, v in reply.items()}.get("content-type", "")
        return Download(kind.split(";")[0].strip().lower(), data[:max_bytes], len(data) > max_bytes)

    def issues(self, repo: str, *, assignee: str) -> Sequence[Issue]:
        who = urllib.parse.quote(assignee, safe="")
        items = self._get_all(f"/repos/{_repo(repo)}/issues?state=open&assignee={who}")
        out = []
        for item in items:
            if not isinstance(item, dict) or "pull_request" in item or not isinstance(item.get("number"), int):
                continue
            out.append(
                Issue(
                    number=item["number"],
                    title=str(item.get("title") or ""),
                    body=str(item.get("body") or ""),
                    labels=frozenset(_names(item.get("labels"), "name")),
                    assignees=frozenset(_names(item.get("assignees"), "login")),
                    author=str((item.get("user") or {}).get("login", "")),
                )
            )
        return tuple(out)

    def may_write(self, repo: str, actor: str) -> bool:
        return self._may_write(_repo(repo), actor)

    def held(self, repo: str, number: int, label: str) -> bool:
        repo = _repo(repo)
        issue = self._get(f"/repos/{repo}/issues/{int(number)}")
        if not isinstance(issue, dict):
            raise ForgeTemporaryError(f"no issue #{number}")
        # Label names ignore case on GitHub (one repository cannot have both "Hold" and "hold").
        if label.casefold() not in {name.casefold() for name in _names(issue.get("labels"), "name")}:
            return False
        events = self._get_all(f"/repos/{repo}/issues/{int(number)}/events")
        if len(events) >= _PAGES * 100:
            raise ForgeTemporaryError(f"too many events on #{number} to tell who added {label}")
        actor = ""
        for event in events:  # oldest first: the last one that added the label counts
            if (
                isinstance(event, dict)
                and event.get("event") == "labeled"
                and str((event.get("label") or {}).get("name") or "").casefold() == label.casefold()
            ):
                actor = str((event.get("actor") or {}).get("login") or "")
        if not actor:
            raise ForgeTemporaryError(f"cannot tell who added {label} to #{number}")
        return self._may_write(repo, actor)  # unknown: held

    def _may_write(self, repo: str, actor: str, *, unknown_is_no: bool = False) -> bool:
        """Whether ``actor`` has write access to ``repo``; raises when GitHub does not say. ``unknown_is_no``: an
        account GitHub knows nothing about (a deleted user, some bot logins: the lookup answers 404 or 422) is
        simply not a writer; errors of the host itself still raise."""
        now = self.clock()
        key = (repo, actor)
        if self.cache_ttl > 0:
            cached = self._may_write_cache.get(key)
            if cached is not None and now - cached[0] < self.cache_ttl:
                return cached[1]
        who = urllib.parse.quote(actor, safe="")
        access = self._get(f"/repos/{repo}/collaborators/{who}/permission")
        if access is None and unknown_is_no:
            return False  # never cache an unknown lookup as False: strict callers (hold labels) must still fail closed
        if not isinstance(access, dict) or not isinstance(access.get("permission"), str):
            raise ForgeTemporaryError(f"cannot tell whether {actor} may write to {repo}")
        ok = access["permission"] in ("admin", "write")
        if self.cache_ttl > 0:
            self._may_write_cache[key] = (now, ok)
        return ok

    def review_notes(self, repo: str, number: int) -> Sequence[ReviewNote]:
        repo = _repo(repo)
        reviews = self._get_all(f"/repos/{repo}/pulls/{int(number)}/reviews")
        inline = self._get_all(f"/repos/{repo}/pulls/{int(number)}/comments")
        found: list[ReviewNote] = []
        for kind, items in (("review", reviews), ("line", inline)):
            for item in items:
                if not isinstance(item, dict) or not isinstance(item.get("id"), int):
                    continue
                body = str(item.get("body") or "")
                if not body.strip() or str(item.get("state") or "") in ("PENDING", "APPROVED", "DISMISSED"):
                    continue  # no text, a draft nobody has submitted, an approval (words of approval ask for no change)
                found.append(ReviewNote(f"{kind}:{item['id']}", str((item.get("user") or {}).get("login") or ""), body,
                                        str(item.get("commit_id") or ""), str(item.get("path") or "")))
        allowed: dict[str, bool] = {}
        for note in found:
            if note.author and note.author not in allowed:
                allowed[note.author] = (
                    note.author in TRUSTED_REVIEW_BOTS or self._may_write(repo, note.author, unknown_is_no=True)
                )
        return tuple(n for n in found if allowed.get(n.author))

    def changes_requested(self, repo: str, number: int, head_sha: str) -> list[ReviewNote]:
        """Active CHANGES_REQUESTED reviews on ``head_sha`` from writers or trusted GitHub Actions bots."""
        repo = _repo(repo)
        reviews = self._get_all(f"/repos/{repo}/pulls/{int(number)}/reviews")
        latest: dict[str, dict[str, object]] = {}
        allowed: dict[str, bool] = {}
        for item in reviews:
            if not isinstance(item, dict) or not isinstance(item.get("id"), int):
                continue
            state = str(item.get("state") or "")
            if state not in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
                continue
            author = str((item.get("user") or {}).get("login") or "")
            if not author:
                continue
            if author not in allowed:
                allowed[author] = author in TRUSTED_REVIEW_BOTS or self._may_write(repo, author, unknown_is_no=True)
            if allowed[author]:
                latest[author] = item
        blocking: list[ReviewNote] = []
        for author, item in latest.items():
            if str(item.get("state") or "") != "CHANGES_REQUESTED":
                continue
            commit = str(item.get("commit_id") or "")
            if commit and commit != head_sha:
                continue
            body = str(item.get("body") or "").strip() or "Changes requested."
            blocking.append(ReviewNote(f"review:{item['id']}", author, body, commit or head_sha, ""))
        return blocking

    def unresolved_review_threads(self, repo: str, number: int) -> list[dict[str, object]]:
        """Unresolved GraphQL review threads started by writers or trusted bots."""
        owner, name = _repo(repo).split("/", 1)
        query = (
            "query($owner: String!, $name: String!, $number: Int!) {"
            " repository(owner: $owner, name: $name) {"
            " pullRequest(number: $number) {"
            " reviewThreads(first: 50) { nodes { id isResolved path line"
            " comments(first: 5) { nodes { databaseId body author { __typename login } } } } } } } }"
        )
        variables = {"owner": owner, "name": name, "number": int(number)}
        reply = self._call("POST", "/graphql", {"query": query, "variables": variables})
        if reply.status >= 400 or not isinstance(reply.body, dict):
            return []
        pr = (((reply.body.get("data") or {}).get("repository") or {}).get("pullRequest")) or {}
        nodes = (pr.get("reviewThreads") or {}).get("nodes") or []
        out: list[dict[str, object]] = []
        allowed: dict[str, bool] = {}
        for node in nodes:
            if not isinstance(node, dict) or node.get("isResolved"):
                continue
            tid = str(node.get("id") or "")
            comments = (node.get("comments") or {}).get("nodes") or []
            if not tid or not comments or not isinstance(comments[0], dict):
                continue
            first = comments[0]
            author_obj = first.get("author") or {}
            login = str(author_obj.get("login") or "") if isinstance(author_obj, dict) else ""
            if not login:
                continue
            is_bot = login in TRUSTED_REVIEW_BOTS or (
                isinstance(author_obj, dict) and author_obj.get("__typename") == "Bot"
            )
            if login not in allowed:
                allowed[login] = login in TRUSTED_REVIEW_BOTS or self._may_write(repo, login, unknown_is_no=True)
            if not allowed[login]:
                continue
            out.append({
                "id": tid,
                "path": str(node.get("path") or ""),
                "line": node.get("line"),
                "author": login,
                "body": str(first.get("body") or ""),
                "is_bot": is_bot,
            })
        return out

    def resolve_review_threads(self, repo: str, thread_ids: Sequence[str]) -> None:
        """Resolve addressed GitHub review threads via GraphQL, failing if any thread could not be resolved."""
        _repo(repo)
        mutation = (
            "mutation($threadId: ID!) {"
            " resolveReviewThread(input: {threadId: $threadId}) { thread { id isResolved } } }"
        )
        failed: list[str] = []
        for tid in thread_ids:
            if not tid:
                continue
            reply = self._call("POST", "/graphql", {"query": mutation, "variables": {"threadId": str(tid)}})
            body = reply.body if isinstance(reply.body, dict) else {}
            thread = (((body.get("data") or {}).get("resolveReviewThread") or {}).get("thread")) or {}
            if reply.status >= 400 or body.get("errors") or not (
                isinstance(thread, dict) and thread.get("isResolved") is True
            ):
                failed.append(str(tid))
        if failed:
            raise ForgeTemporaryError(f"could not resolve {len(failed)} review thread(s)")

    def check_state(self, repo: str, sha: str, base_branch: str, *, settle: bool = True) -> CheckState:
        repo = _repo(repo)
        if not _SHA.match(sha):
            raise ValueError("bad commit id")
        required = self._required_checks(repo, base_branch)
        if not settle:
            required = required - {c for c in self.pr_only_checks.get(repo, ()) if c}
        if not required:
            return CheckState.NONE_REQUIRED
        # A check run and a commit status of one name are two things GitHub counts: a required name needs both
        # to pass when both exist, so they are told apart here.
        runs: dict[str, str] = {}
        failed_at: list[object] = []  # when each failed required check failed, as GitHub wrote it
        latest = _latest_runs(self._get_pages(f"/repos/{repo}/commits/{sha}/check-runs", "check_runs"))
        for run in latest:
            name = str(run.get("name", ""))
            if run.get("status") != "completed":
                state = "pending"
            else:
                # A skipped required job did not test a PR head, so it is not green. On the base branch itself
                # (settle=False), PR-only required checks (e.g. ai-review) complete as skipped on push events and
                # must not falsely mark the base branch red.
                ok = ("success", "neutral", "skipped") if not settle else ("success", "neutral")
                state = "passed" if run.get("conclusion") in ok else "failed"
            if state == "failed" and name in required:
                failed_at.append(run.get("completed_at"))
            # Two apps may report one name: the worse stands (failed, then pending, then passed), whatever the order
            # (2026-12-09 review: a passed run hid another app's pending one).
            earlier = runs.get(name, "passed")
            runs[name] = state if _CHECK_RANK[state] >= _CHECK_RANK[earlier] else earlier
        statuses: dict[str, str] = {}
        for status in self._get_pages(f"/repos/{repo}/commits/{sha}/status", "statuses"):
            status_state = status.get("state")
            verdict = {"success": "passed", "pending": "pending"}.get(str(status_state), "failed")
            context = str(status.get("context", ""))
            if context not in statuses and verdict == "failed" and context in required:
                failed_at.append(_status_time(status))
            statuses.setdefault(context, verdict)
        states = []
        for name in sorted(required):
            told = [d[name] for d in (runs, statuses) if name in d]
            states.append("failed" if "failed" in told else "pending" if "pending" in told or not told else "passed")
        if "failed" in states:
            held = settle and self._held(latest, failed_at)
            return CheckState.PENDING if held else CheckState.FAILED
        return CheckState.PENDING if "pending" in states else CheckState.PASSED

    def unstarted_pr_checks(self, repo: str, sha: str, base_branch: str) -> Sequence[str]:
        repo = _repo(repo)
        if not _SHA.match(sha):
            raise ValueError("bad commit id")
        asked = self._required_checks(repo, base_branch) & {c for c in self.pr_only_checks.get(repo, ()) if c}
        if not asked:
            return ()
        allowed = (
            (CheckState.PASSED, CheckState.NONE_REQUIRED, CheckState.PENDING)
            if self.immediate_pr_checks.get(repo)
            else (CheckState.PASSED, CheckState.NONE_REQUIRED)
        )
        if self.check_state(repo, sha, base_branch, settle=False) not in allowed:
            return ()  # nothing PR-only is required, or the rest is not green (or already red): nothing to ask for
        reported = {str(run.get("name", "")) for run in self._get_pages(f"/repos/{repo}/commits/{sha}/check-runs",
                                                                          "check_runs")}
        reported |= {str(s.get("context", "")) for s in self._get_pages(f"/repos/{repo}/commits/{sha}/status",
                                                                         "statuses")}
        return tuple(sorted(asked - reported))

    def _held(self, latest: Iterable[Mapping[str, object]], failed_at: Sequence[object]) -> bool:
        """Whether the required failures of a commit are not judged yet: some check run of the commit, required
        or not, still runs (a later round of the same workflow may be under way, and its run of the failed name
        appears only when its jobs before it end), and every failure is younger than ``FAILURE_SETTLE_SECONDS``.
        A run that never completes (a deployment awaiting approval, a dead runner) holds nothing past that, and a
        failure whose time cannot be read is never held."""
        if not _running(latest):
            return False
        times = [_epoch(when) for when in failed_at]
        known = [when for when in times if when is not None]
        if not known or len(known) < len(times):
            return False
        now = self.clock()
        return all(now - when < FAILURE_SETTLE_SECONDS for when in known)

    def _required_checks(self, repo: str, base_branch: str) -> set[str]:
        """The checks ``base_branch`` requires: classic branch protection and the active rulesets that apply to
        it (both count on GitHub). Raises when either cannot be read, so a check is never taken as not required
        for want of reading the rule."""
        now = self.clock()
        key = (repo, base_branch)
        if self.cache_ttl > 0:
            cached = self._req_checks_cache.get(key)
            if cached is not None and now - cached[0] < self.cache_ttl:
                return set(cached[1]) | {c for c in self.extra_required_checks.get(repo, ()) if c}
        branch = _quote(_branch(base_branch))
        required: set[str] = set()
        protection = self._get(f"/repos/{repo}/branches/{branch}/protection/required_status_checks")
        if isinstance(protection, dict):
            required |= set(_names(protection.get("checks"), "context"))
            required |= {c for c in protection.get("contexts", []) if isinstance(c, str)}
        rules = self._get(f"/repos/{repo}/rules/branches/{branch}")
        for rule in rules if isinstance(rules, list) else []:
            if isinstance(rule, dict) and rule.get("type") == "required_status_checks":
                given = rule.get("parameters")
                if isinstance(given, dict):
                    required |= set(_names(given.get("required_status_checks"), "context"))
        if self.cache_ttl > 0:
            self._req_checks_cache[key] = (now, frozenset(required))
        return required | {c for c in self.extra_required_checks.get(repo, ()) if c}

    def branch_protection(self, repo: str, branch: str) -> BranchProtection:
        """What is enforced on ``branch``: classic protection and the active rulesets that apply to it. Raises
        ``ForgeRejected`` when the token may not read it (the doctor then says so; it never guesses)."""
        repo, name = _repo(repo), _quote(_branch(branch))
        checks: set[str] = set()
        reviews, queue, protected = 0, False, False
        classic = self._get(f"/repos/{repo}/branches/{name}/protection")
        if isinstance(classic, dict):
            protected = True
            required = classic.get("required_status_checks")
            if isinstance(required, dict):
                checks |= set(_names(required.get("checks"), "context"))
                checks |= {c for c in required.get("contexts", []) if isinstance(c, str)}
            pull = classic.get("required_pull_request_reviews")
            if isinstance(pull, dict):
                count = pull.get("required_approving_review_count")
                reviews = max(reviews, count if isinstance(count, int) and count > 0 else 0)
        rules = self._get(f"/repos/{repo}/rules/branches/{name}")
        for rule in rules if isinstance(rules, list) else []:
            if not isinstance(rule, dict):
                continue
            protected = True
            given = rule.get("parameters")
            parameters: dict[str, object] = given if isinstance(given, dict) else {}
            kind = rule.get("type")
            if kind == "required_status_checks":
                checks |= set(_names(parameters.get("required_status_checks"), "context"))
            elif kind == "pull_request":
                count = parameters.get("required_approving_review_count")
                reviews = max(reviews, count if isinstance(count, int) and count > 0 else 0)
            elif kind == "merge_queue":
                queue = True
        return BranchProtection(tuple(sorted(checks)), reviews, queue, protected)

    def environment_protected(self, repo: str, environment: str) -> bool:
        """Whether a deployment environment makes someone approve each deployment (required reviewers). An
        environment that does not exist protects nothing."""
        body = self._get(f"/repos/{_repo(repo)}/environments/{_quote(environment)}")
        rules = body.get("protection_rules") if isinstance(body, dict) else None
        return any(isinstance(r, dict) and r.get("type") == "required_reviewers" for r in rules or [])

    def failed_checks(self, repo: str, sha: str, base_branch: str) -> Sequence[FailedCheck]:
        repo = _repo(repo)
        if not _SHA.match(sha):
            raise ValueError("bad commit id")
        required = self._required_checks(repo, base_branch)
        failed: dict[str, tuple[Mapping[str, object], object]] = {}  # name -> the failed run, and when it failed
        sibling_failures: dict[str, list[Mapping[str, object]]] = {}
        latest = _latest_runs(self._get_pages(f"/repos/{repo}/commits/{sha}/check-runs", "check_runs"))
        for run in latest:
            name = str(run.get("name", ""))
            done = run.get("status") == "completed" and run.get("conclusion") not in ("success", "neutral")
            if name in required and done:
                failed[name] = (run, run.get("completed_at"))
            elif name and name not in required and done and run.get("conclusion") not in ("skipped", "cancelled"):
                group = _run_group(run)
                if group:
                    sibling_failures.setdefault(group, []).append(run)
        said: dict[str, str] = {}
        for status in self._get_pages(f"/repos/{repo}/commits/{sha}/status", "statuses"):
            name = str(status.get("context", ""))
            if name in required and name not in failed and status.get("state") in ("failure", "error"):
                said[name] = f"{status.get('description') or ''} {status.get('target_url') or ''}".strip()
                failed[name] = (status, _status_time(status))
        if self._held(latest, [when for _, when in failed.values()]):
            return ()  # as in ``check_state``: the failures are not judged yet
        out: list[FailedCheck] = []
        for name in sorted(failed)[:_FAILED_CHECKS]:
            if name in said:
                out.append(FailedCheck(name, said[name][-_LOG_TAIL:]))
            else:
                job = failed[name][0]
                own_log = self._job_log(repo, job.get("id")) or _run_output(job)
                siblings = sorted(
                    sibling_failures.get(_run_group(job), ()), key=lambda r: str(r.get("name", ""))
                )[:2]
                sib_parts = [
                    (str(s.get("name", "")), slog)
                    for s in siblings
                    if (slog := (self._job_log(repo, s.get("id")) or _run_output(s)))
                ]
                if sib_parts:
                    # A required check that only sums up other jobs ("quality did not succeed") says nothing the
                    # writer can act on: the failing jobs it summed up are where the errors are. They go last, so a
                    # reader that keeps the end of the text keeps them (2026-12-17: 76 reworks got the summing job's
                    # own script and environment, and not one line of the real error).
                    own_keep = min(len(own_log), _LOG_TAIL // 6)
                    sib_budget = max(0, _LOG_TAIL - own_keep - (2 if own_log else 0))
                    per_sib = max(200, sib_budget // len(sib_parts))
                    sib_text = "\n\n".join(
                        f"[{sname}]\n{error_excerpt(slog, max(1, per_sib - len(sname) - 4))}"
                        for sname, slog in sib_parts
                    )[:sib_budget]
                    own_tail = error_excerpt(own_log, own_keep) if own_keep else ""
                    combined = f"{own_tail}\n\n{sib_text}" if (sib_text and own_tail) else (sib_text or own_tail)
                    out.append(FailedCheck(name, combined[-_LOG_TAIL:]))
                else:
                    out.append(FailedCheck(name, error_excerpt(own_log, _LOG_TAIL)))
        return tuple(out)

    def _job_log(self, repo: str, job: object) -> str:
        """The end of a job's log, or empty (no log, expired, not reachable). GitHub answers with a redirect to
        a signed address; that address is fetched without the token."""
        if not isinstance(job, int) or isinstance(job, bool):
            return ""
        try:
            reply = self._call("GET", f"/repos/{repo}/actions/jobs/{job}/logs")
            where = next((v for k, v in reply.headers.items() if k.lower() == "location"), "")
            if reply.status not in (301, 302, 307, 308) or not where.startswith("https://"):
                return ""
            # Only the end of the log is wanted: ask for it, and never read more than the cap (a log can be huge).
            status, _, data = self.raw(where, {"User-Agent": "autopilot", "Range": f"bytes=-{_LOG_BYTES}"}, _LOG_BYTES)
        except (ForgeTemporaryError, ForgeRejected):
            return ""
        if status not in (200, 206):
            return ""
        return _ANSI.sub("", data[:_LOG_BYTES].decode("utf-8", "replace")).strip()

    # -- writes -----------------------------------------------------------

    def push(self, repo: str, branch: str, sha: str, *, expected_head: str | None) -> None:
        git_dir = self.mirrors(repo)
        if not _SHA.match(sha) or (expected_head is not None and not _SHA.match(expected_head)):
            raise ValueError("bad commit id")
        ref = f"refs/heads/{_branch(branch)}"
        lease = f"--force-with-lease={ref}:{expected_head or ''}"
        done = self._run_git(git_dir, "push", "--quiet", "--no-verify", lease, self._url(repo), f"{sha}:{ref}")
        if done.returncode == 0:
            return
        said = _tail(done.stderr)
        if re.search(r"stale info|\[rejected\]|non-fast-forward|protected branch|denied|403", said):
            raise ForgeRejected(f"push {branch}: {said}")
        raise ForgeTemporaryError(f"push {branch}: {said}")

    def open_pull_request(self, repo: str, head_branch: str, base_branch: str, title: str, body: str) -> PullRequest:
        reply = self._write(
            "POST",
            f"/repos/{_repo(repo)}/pulls",
            {"title": title, "body": body, "head": _branch(head_branch), "base": _branch(base_branch)},
        )
        pull = _pull(reply) if isinstance(reply, dict) else None
        if pull is None:
            raise ForgeTemporaryError("the code host answered without a pull request")
        return pull

    def update_pull_request(self, repo: str, number: int, body: str) -> None:
        self._write("PATCH", f"/repos/{_repo(repo)}/pulls/{int(number)}", {"body": body})

    def rerun_failed_checks(self, repo: str, sha: str) -> int:
        """Re-run failed GitHub Actions workflow runs for ``sha`` (e.g. after updating a PR body,
        which does not automatically re-trigger ``pull_request`` workflows). Best-effort per run."""
        slug = _repo(repo)
        data = self._get(f"/repos/{slug}/actions/runs?head_sha={_quote(sha)}&per_page=30")
        runs = data.get("workflow_runs") if isinstance(data, dict) else None
        if not isinstance(runs, list):
            return 0
        reran = 0
        for run in runs:
            if not isinstance(run, dict):
                continue
            if run.get("status") != "completed" or run.get("conclusion") != "failure":
                continue
            run_id = run.get("id")
            if not isinstance(run_id, int):
                continue
            try:
                self._write("POST", f"/repos/{slug}/actions/runs/{run_id}/rerun-failed-jobs", {})
                reran += 1
            except (ForgeRejected, ForgeTemporaryError):
                continue
        return reran

    def comment(self, repo: str, number: int, body: str) -> None:
        self._write("POST", f"/repos/{_repo(repo)}/issues/{int(number)}/comments", {"body": body})

    def merge(self, repo: str, number: int, *, expected_head: str, expected_base: str) -> str:
        current = self.pull_request(repo, number)
        if current is None or current.merged or current.base_branch != expected_base:
            raise ForgeRejected(f"#{number} is not an open pull request into {expected_base}")
        try:
            reply = self._write(
                "PUT", f"/repos/{_repo(repo)}/pulls/{int(number)}/merge",
                {"sha": expected_head, "merge_method": "squash"},
            )  # fmt: skip
        except ForgeRejected as error:
            if re.search(r": (405|409)\b", str(error)):  # not mergeable: out of date or conflicting
                again = self._get(f"/repos/{_repo(repo)}/pulls/{int(number)}")
                if isinstance(again, dict) and "mergeable" in again and again["mergeable"] is None:
                    # The host works the answer out in the background: neither a conflict nor out of date yet.
                    raise ForgeTemporaryError(f"#{number}: mergeability is not worked out yet") from error
                raise ForgeNotMergeable(str(error)) from error
            raise
        if not isinstance(reply, dict) or reply.get("merged") is not True or not isinstance(reply.get("sha"), str):
            raise ForgeTemporaryError("the code host did not confirm the merge")
        return str(reply["sha"])

    def close_issue(self, repo: str, number: int) -> None:
        self._write("PATCH", f"/repos/{_repo(repo)}/issues/{int(number)}", {"state": "closed"})

    def reopen_issue(self, repo: str, number: int) -> None:
        self._write("PATCH", f"/repos/{_repo(repo)}/issues/{int(number)}", {"state": "open"})

    # -- claims (gate/claims.py): refs/autopilot/claims/<issue> -------------------------------------------------

    def claim_refs(self, repo: str) -> Mapping[int, ClaimRef]:
        # Every work-ticket is its own process (an empty cache) on one shared bare mirror. So a read never writes a ref
        # there: the objects a fetch brings are enough, and a ref update would race the others' (cannot lock ref).
        git_dir = self.mirrors(repo)
        trouble = ""
        for _ in range(2):
            refs = self._list_claims(repo, git_dir)
            missing = [oid for oid in refs.values() if not self._read_claim(git_dir, oid)]
            if missing:  # fetched by id: the objects come, no ref and no FETCH_HEAD is written
                done = self._run_git(git_dir, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
                                     "--no-auto-gc", "--no-auto-maintenance", self._url(repo), *missing)  # fmt: skip
                trouble = _tail(done.stderr) if done.returncode != 0 else ""
                missing = [oid for oid in missing if not self._read_claim(git_dir, oid)]
            if not missing:
                return {n: ClaimRef(oid, self._claim_texts[oid]) for n, oid in refs.items()}
            # A claim listed and then replaced (a heartbeat) before the fetch is not on the code host any more: list
            # again, once. Never a guess: a claim that still cannot be read is not someone's old claim (it may be live).
            trouble = trouble or f"commit {missing[0][:12]} could not be read"
        raise ForgeTemporaryError(f"claims of {repo}: {trouble}")

    def _list_claims(self, repo: str, git_dir: Path) -> dict[int, str]:
        listed = self._run_git(git_dir, "ls-remote", self._url(repo), f"{_CLAIMS}*")
        if listed.returncode != 0:
            raise ForgeTemporaryError(f"claims of {repo}: {_tail(listed.stderr)}")
        refs: dict[int, str] = {}
        for line in listed.stdout.decode("utf-8", "replace").splitlines():
            oid, _, name = line.partition("\t")
            number = name[len(_CLAIMS):]
            if _SHA.match(oid) and name.startswith(_CLAIMS) and re.fullmatch(r"[1-9][0-9]{0,8}", number):
                refs[int(number)] = oid
        return refs

    def _read_claim(self, git_dir: Path, oid: str) -> bool:
        """Whether the claim commit's message is known: cached, or read from the mirror's objects (no network)."""
        if oid in self._claim_texts:
            return True
        shown = self._run_git(git_dir, "cat-file", "commit", oid)
        text = shown.stdout.decode("utf-8", "replace").partition("\n\n")[2][:2000]  # after the header
        if shown.returncode != 0:
            if self._run_git(git_dir, "cat-file", "-e", oid).returncode != 0:
                return False  # not here (yet): fetched by id, or listed again
            text = ""  # here, but no commit (a blob, a tree): a claim nobody can read
        # An empty or unreadable claim is read as "" (an old claim of an unknown host, taken over by compare-and-swap)
        # rather than not read: one such ref stopped claiming for the whole repository (2026-12-09 review).
        self._claim_texts[oid] = text
        return True

    def put_claim(self, repo: str, issue: int, text: str, *, expected: str | None) -> str:
        if expected is not None and not _SHA.match(expected):
            raise ValueError("bad commit id")
        git_dir = self.mirrors(repo)
        ref = f"{_CLAIMS}{int(issue)}"
        made = self._run_git(git_dir, "commit-tree", _EMPTY_TREE, "-m", text, identity=True)
        oid = made.stdout.decode().strip()
        if made.returncode != 0 or not _SHA.match(oid):
            self._run_git(git_dir, "hash-object", "-t", "tree", "-w", "--stdin")  # the empty tree, once per mirror
            made = self._run_git(git_dir, "commit-tree", _EMPTY_TREE, "-m", text, identity=True)
            oid = made.stdout.decode().strip()
            if made.returncode != 0 or not _SHA.match(oid):
                raise ForgeTemporaryError(f"claim {issue}: {_tail(made.stderr)}")
        self._claim_ref_push(repo, git_dir, f"--force-with-lease={ref}:{expected or ''}", f"{oid}:{ref}")
        self._claim_texts[oid] = text
        return oid

    def drop_claim(self, repo: str, issue: int, *, expected: str) -> None:
        if not _SHA.match(expected):
            raise ValueError("bad commit id")
        ref = f"{_CLAIMS}{int(issue)}"
        self._claim_ref_push(repo, self.mirrors(repo), f"--force-with-lease={ref}:{expected}", f":{ref}")

    # -- shared lessons (gate/retro.py): refs/autopilot/lessons/<host_id> ---------------------------------------

    def lesson_refs(self, repo: str) -> Mapping[str, ClaimRef]:
        git_dir = self.mirrors(repo)
        trouble = ""
        for _ in range(2):
            refs = self._list_lessons(repo, git_dir)
            missing = [oid for oid in refs.values() if not self._read_lesson(git_dir, oid)]
            if missing:
                done = self._run_git(git_dir, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
                                     "--no-auto-gc", "--no-auto-maintenance", self._url(repo), *missing)  # fmt: skip
                trouble = _tail(done.stderr) if done.returncode != 0 else ""
                missing = [oid for oid in missing if not self._read_lesson(git_dir, oid)]
            if not missing:
                return {host: ClaimRef(oid, self._lesson_texts[oid]) for host, oid in refs.items()}
            trouble = trouble or f"commit {missing[0][:12]} could not be read"
        raise ForgeTemporaryError(f"lessons of {repo}: {trouble}")

    def _list_lessons(self, repo: str, git_dir: Path) -> dict[str, str]:
        listed = self._run_git(git_dir, "ls-remote", self._url(repo), f"{_LESSONS}*")
        if listed.returncode != 0:
            raise ForgeTemporaryError(f"lessons of {repo}: {_tail(listed.stderr)}")
        refs: dict[str, str] = {}
        for line in listed.stdout.decode("utf-8", "replace").splitlines():
            oid, _, name = line.partition("\t")
            host = name[len(_LESSONS):]
            if _SHA.match(oid) and name.startswith(_LESSONS) and _HOST_KEY.fullmatch(host):
                refs[host] = oid
        return refs

    def _read_lesson(self, git_dir: Path, oid: str) -> bool:
        if oid in self._lesson_texts:
            return True
        shown = self._run_git(git_dir, "cat-file", "commit", oid)
        text = shown.stdout.decode("utf-8", "replace").partition("\n\n")[2][:_LESSON_TEXT_LIMIT]
        if shown.returncode != 0:
            if self._run_git(git_dir, "cat-file", "-e", oid).returncode != 0:
                return False
            text = ""
        self._lesson_texts[oid] = text
        return True

    def put_lesson_ref(self, repo: str, host: str, text: str, *, expected: str | None) -> str:
        if not _HOST_KEY.fullmatch(host):
            raise ValueError(f"bad host id: {host!r}")
        if expected is not None and not _SHA.match(expected):
            raise ValueError("bad commit id")
        git_dir = self.mirrors(repo)
        ref = f"{_LESSONS}{host}"
        made = self._run_git(git_dir, "commit-tree", _EMPTY_TREE, "-m", text, identity=True)
        oid = made.stdout.decode().strip()
        if made.returncode != 0 or not _SHA.match(oid):
            self._run_git(git_dir, "hash-object", "-t", "tree", "-w", "--stdin")
            made = self._run_git(git_dir, "commit-tree", _EMPTY_TREE, "-m", text, identity=True)
            oid = made.stdout.decode().strip()
            if made.returncode != 0 or not _SHA.match(oid):
                raise ForgeTemporaryError(f"lessons {host}: {_tail(made.stderr)}")
        self._claim_ref_push(repo, git_dir, f"--force-with-lease={ref}:{expected or ''}", f"{oid}:{ref}")
        self._lesson_texts[oid] = text
        return oid

    def memory_ref(self, repo: str) -> ClaimRef | None:
        git_dir = self.mirrors(repo)
        listed = self._run_git(git_dir, "ls-remote", self._url(repo), _MEMORY_REF)
        if listed.returncode != 0:
            raise ForgeTemporaryError(f"memory of {repo}: {_tail(listed.stderr)}")
        oid = ""
        for line in listed.stdout.decode("utf-8", "replace").splitlines():
            cand_oid, _, name = line.partition("\t")
            if name == _MEMORY_REF and _SHA.match(cand_oid):
                oid = cand_oid
                break
        if not oid:
            return None
        for _ in range(2):
            shown = self._run_git(git_dir, "cat-file", "commit", oid)
            if shown.returncode == 0:
                text = shown.stdout.decode("utf-8", "replace").partition("\n\n")[2][:_MEMORY_TEXT_LIMIT]
                return ClaimRef(oid, text)
            self._run_git(
                git_dir, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
                "--no-auto-gc", "--no-auto-maintenance", self._url(repo), oid,
            )
        raise ForgeTemporaryError(f"memory of {repo}: commit {oid[:12]} could not be read")

    def put_memory_ref(self, repo: str, text: str, *, expected: str | None) -> str:
        if expected is not None and not _SHA.match(expected):
            raise ValueError("bad commit id")
        git_dir = self.mirrors(repo)
        made = self._run_git(git_dir, "commit-tree", _EMPTY_TREE, "-m", text, identity=True)
        oid = made.stdout.decode().strip()
        if made.returncode != 0 or not _SHA.match(oid):
            self._run_git(git_dir, "hash-object", "-t", "tree", "-w", "--stdin")
            made = self._run_git(git_dir, "commit-tree", _EMPTY_TREE, "-m", text, identity=True)
            oid = made.stdout.decode().strip()
            if made.returncode != 0 or not _SHA.match(oid):
                raise ForgeTemporaryError(f"memory {repo}: {_tail(made.stderr)}")
        lease = f"--force-with-lease={_MEMORY_REF}:{expected or ''}"
        self._claim_ref_push(repo, git_dir, lease, f"{oid}:{_MEMORY_REF}")
        return oid

    def _claim_ref_push(self, repo: str, git_dir: Path, lease: str, refspec: str) -> None:
        done = self._run_git(git_dir, "push", "--quiet", "--no-verify", lease, self._url(repo), refspec)
        if done.returncode == 0:
            return
        said = _tail(done.stderr)
        # Only a failed compare is a claim lost to another host. A rule or permission that refuses the ref is the
        # code host's configuration: it is reported as trouble (and told), never taken for a race lost.
        if re.search(r"stale info|already exists|fetch first", said) or (
            "[rejected]" in said and "remote rejected" not in said
        ):
            raise ForgeRejected(f"claim {refspec}: {said}")
        raise ForgeTemporaryError(f"claim {refspec}: {said}")

    def add_label(self, repo: str, number: int, label: str) -> None:
        self._write("POST", f"/repos/{_repo(repo)}/issues/{int(number)}/labels", {"labels": [label]})

    def issue_closed(self, repo: str, number: int) -> bool:
        body = self._get(f"/repos/{_repo(repo)}/issues/{int(number)}")
        if not isinstance(body, dict) or body.get("state") not in ("open", "closed"):
            raise ForgeTemporaryError(f"no state for issue #{number}")
        return bool(body["state"] == "closed")


def _pull(body: dict[str, object]) -> PullRequest | None:
    head, base, number = body.get("head"), body.get("base"), body.get("number")
    if not isinstance(head, dict) or not isinstance(base, dict) or not isinstance(number, int):
        return None
    merged = body.get("merged") is True or body.get("merged_at") is not None
    merge_sha = body.get("merge_commit_sha") if merged else ""
    return PullRequest(
        number, str(head.get("ref", "")), str(head.get("sha", "")), merged, str(base.get("ref", "")),
        merge_sha if isinstance(merge_sha, str) and _SHA.match(merge_sha) else "",
        closed=(not merged and body.get("state") == "closed"),
        mergeable=mergeable if isinstance(mergeable := body.get("mergeable"), bool) else None,
        body=text.replace("\r\n", "\n") if isinstance(text := body.get("body"), str) else None,
    )  # fmt: skip


def _rate_limited(reply: Response) -> bool:
    if reply.status != 403:
        return False
    remaining = {k.lower(): v for k, v in reply.headers.items()}.get("x-ratelimit-remaining")
    message = reply.body.get("message", "") if isinstance(reply.body, dict) else ""
    return remaining == "0" or "rate limit" in str(message).lower()


_WORKFLOW_RUN_URL = re.compile(r"/actions/runs/(\d+)(?:/|$)")


_ERROR_LINE = re.compile(
    r"##\[error\]|\berror\b|\bERROR\b|\bError:|\bFAIL(?:ED)?\b|\bfailed\b|Traceback|\bexception\b|✖|✗|"
    r"\b429\b|\brate.?limit|\bquota\b|exit code [1-9]",
    re.IGNORECASE,
)
_TIMESTAMP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z\s?")


def error_excerpt(log: str, budget: int) -> str:
    """What of a CI job log a writer can act on, in ``budget`` characters: the end of the log, then the lines that
    report an error, each with the two lines before it. The errors of a job are rarely its last lines (the runner's
    clean-up follows them), and a long log cut from its end loses them."""
    if len(log) <= budget:
        return log
    lines = [_TIMESTAMP.sub("", line) for line in log.splitlines()]
    keep: list[int] = []
    for i, line in enumerate(lines):
        if _ERROR_LINE.search(line):
            keep += [j for j in range(max(0, i - 2), i + 1) if not keep or j > keep[-1]]
    if not keep:
        return "\n".join(lines)[-budget:]
    picked, last = [], -2
    for j in keep:
        if j != last + 1:
            picked.append("...")
        picked.append(lines[j])
        last = j
    errors = "\n".join(picked)[-(budget * 2 // 3):]
    room = min(budget // 4, budget - len(errors) - 60)
    # The errors go last: whoever keeps only the end of the text keeps them.
    tail = "\n".join(lines)[-room:] if room > 40 else ""
    text = f"(end of the log)\n{tail}\n(the lines that report errors, in order)\n{errors}" if tail else errors
    return text[-budget:]


def _run_group(run: Mapping[str, object]) -> str:
    """Identifier shared by sibling check runs of the same workflow run or check suite, or empty."""
    for key in ("details_url", "html_url"):
        url = run.get(key)
        if isinstance(url, str):
            found = _WORKFLOW_RUN_URL.search(url)
            if found:
                return f"run:{found.group(1)}"
    suite = run.get("check_suite")
    if isinstance(suite, Mapping):
        sid = suite.get("id")
        if isinstance(sid, int) and not isinstance(sid, bool):
            return f"suite:{sid}"
    return ""


def _run_output(run: Mapping[str, object]) -> str:
    """What a check run says about itself (title, summary, text), when its log cannot be had."""
    output = run.get("output")
    if not isinstance(output, dict):
        return ""
    parts = [str(output[k]) for k in ("title", "summary", "text") if isinstance(output.get(k), str) and output[k]]
    return "\n".join(parts).strip()[-_LOG_TAIL:]


def _names(items: object, key: str) -> list[str]:
    if not isinstance(items, list):
        return []
    return [str(item[key]) for item in items if isinstance(item, dict) and key in item]


def _list_of(body: object, key: str) -> list[dict[str, object]]:
    items = body.get(key) if isinstance(body, dict) else None
    return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []


def _repo(repo: str) -> str:
    if not _REPO.match(repo) or ".." in repo:
        raise ValueError(f"bad repository name: {repo!r}")
    return repo


def _branch(branch: str) -> str:
    if not _BRANCH.match(branch) or ".." in branch or branch.endswith((".lock", "/", ".")):
        raise ValueError(f"bad branch name: {branch!r}")
    return branch


def _quote(text: str) -> str:
    return urllib.parse.quote(text, safe="/")


def _tail(data: bytes) -> str:
    return data.decode("utf-8", "replace").strip()[-400:]


_CHECK_RANK = {"passed": 0, "pending": 1, "failed": 2}


def _latest_runs(runs: Iterable[dict[str, object]]) -> list[dict[str, object]]:
    """The newest check run of each (name, app): GitHub lists a run cancelled by a newer one of the same workflow
    (concurrency) or replaced by a re-run next to it, and only the newest counts (app #304, 2026-12-08: a cancelled
    `jp-ci-ok` beside its green successor held a green pull request for the owner)."""
    newest: dict[tuple[str, object], dict[str, object]] = {}
    for run in runs:
        app = run.get("app")
        key = (str(run.get("name", "")), app.get("id") if isinstance(app, dict) else None)
        kept = newest.get(key)
        if kept is None or _run_id(run) > _run_id(kept):
            newest[key] = run
    return list(newest.values())


def _running(runs: Iterable[Mapping[str, object]]) -> bool:
    """Whether any of these check runs, required or not, has not completed yet."""
    return any(run.get("status") != "completed" for run in runs)


def _status_time(status: Mapping[str, object]) -> object:
    """When a commit status was last set: its update time, else its creation time."""
    return status.get("updated_at") or status.get("created_at")


def _epoch(stamp: object) -> float | None:
    """A GitHub time (``2026-12-09T10:00:00Z``) as seconds since the epoch; ``None`` when it cannot be read."""
    if not isinstance(stamp, str):
        return None
    try:
        when = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    return when.timestamp() if when.tzinfo is not None else None


def _run_id(run: Mapping[str, object]) -> int:
    value = run.get("id")
    return value if isinstance(value, int) and not isinstance(value, bool) else -1
