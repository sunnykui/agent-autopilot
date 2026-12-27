"""Core kernel protocols and value types."""

from __future__ import annotations

import enum
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

# -- shared value types ------------------------------------------------------


class Role(enum.Enum):
    """Isolated identities the gate may start work under (SPEC §4.1)."""

    WORK = "work"  # writer; holds only its own model login
    EXEC = "exec"  # runs candidate code; holds no credentials
    REVIEW = "review"  # judges; never runs candidate code
    CUSTODIAN = "custodian"  # keeps model login seeds; runs no repo code, no model session


@dataclass(frozen=True)
class Budget:
    max_seconds: float
    max_cost_usd: float | None = None


@dataclass(frozen=True)
class Usage:
    """What a model call consumed. ``known`` is False when the CLI did not report it."""

    known: bool
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None
    source: str = ""
    total_tokens: int = 0  # for CLIs that only report one number
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    cost_source: str = ""


def cost_fields(usage: Usage) -> dict[str, object]:
    """What a ledger cost event records about one model call (one shape for every stage)."""
    fields: dict[str, object] = {"tokens": usage.total_tokens, "usd": usage.cost_usd}
    if usage.cost_source:
        fields["cost_source"] = usage.cost_source
    if usage.cache_read_tokens or usage.cache_write_tokens:
        fields["cache_read"], fields["cache_write"] = usage.cache_read_tokens, usage.cache_write_tokens
    return fields


# -- coding-agent adapter ----------------------------------------------------


@dataclass(frozen=True)
class TaskPackage:
    """Everything a writer or reviewer gets. Hints are reference data, not instructions."""

    ticket_id: str
    instructions: str
    hints: tuple[str, ...] = ()
    read_only: bool = False
    workdir: str = "repo"  # relative to the room's home


class EndReason(enum.Enum):
    COMPLETED = "completed"
    TIMEOUT = "timeout"
    QUOTA = "quota"
    CANCELLED = "cancelled"
    TOOL_DENIED = "tool_denied"
    NOT_LOGGED_IN = "not_logged_in"
    CRASHED = "crashed"


@dataclass(frozen=True)
class AgentResult:
    """``detail`` is diagnostic text for the ledger (never fed back to a model as instructions)."""

    end_reason: EndReason
    usage: Usage
    final_text: str = ""
    detail: str = ""


@dataclass(frozen=True)
class AgentCapabilities:
    family: str  # model family, used for "review by a different family"
    can_resume: bool = False
    reports_usage: bool = False
    read_only_mode: bool = False
    config: str = ""


@runtime_checkable
class AgentAdapter(Protocol):
    """Task package + room + budget → end reason + usage + final text."""

    @property
    def name(self) -> str: ...

    def capabilities(self) -> AgentCapabilities: ...

    def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult: ...


# -- isolation ---------------------------------------------------------------


@dataclass(frozen=True)
class RunOutcome:
    """Read by the gate as the parent process; nothing self-reported by the run counts."""

    exit_code: int
    timed_out: bool
    stdout: bytes
    stderr: bytes


class IsolationError(Exception):
    """The backend itself failed. Never to be read as a verdict about the command."""


class SandboxBusy(IsolationError):
    """The role allows one run at a time and one exists. Record as waiting for a resource."""


class Interrupted(BaseException):  # noqa: N818 - it is not an error: the gate is being stopped
    """The gate is stopping (its service restarts) while this process works."""


class LoginUnavailable(Exception):
    """The model login is missing or does not stay valid long enough. Record as waiting for a resource."""


class Sandbox(Protocol):
    """One run: a throw-away home directory under one isolated identity."""

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout_seconds: int,
        env: Mapping[str, str] | None = None,
        stdin: bytes = b"",
    ) -> RunOutcome: ...

    def login(self, name: str, *, min_valid_seconds: int) -> None:
        """Put the named model login into this run's home. The content never passes through the gate."""
        ...

    def close(self) -> None: ...


@runtime_checkable
class IsolationBackend(Protocol):
    @property
    def name(self) -> str: ...

    def open(self, role: Role) -> Sandbox:
        """Raises ``SandboxBusy`` or ``IsolationError``."""
        ...


# -- notifications and routines ----------------------------------------------


@dataclass(frozen=True)
class Notice:
    """``dedupe_key`` identifies the cause; the same cause is notified once."""

    dedupe_key: str
    title: str
    body: str
    urgent: bool = False
    html: str = ""


@runtime_checkable
class Notifier(Protocol):
    @property
    def name(self) -> str: ...

    def notify(self, notice: Notice) -> None: ...


# -- code hosting (the forge) -------------------------------------------------


@dataclass(frozen=True)
class PullRequest:
    number: int
    head_branch: str
    head_sha: str
    merged: bool = False
    base_branch: str = ""
    merge_sha: str = ""  # the commit the merge put on the target branch; empty while unmerged
    closed: bool = False  # closed without being merged (someone shut it); a merged request is never "closed"
    mergeable: bool | None = None
    body: str | None = field(default=None, compare=False)


@dataclass(frozen=True)
class BranchProtection:
    """What the code host enforces on a branch, for the doctor (read only)."""

    required_checks: tuple[str, ...] = ()
    required_reviews: int = 0
    merge_queue: bool = False  # merging goes through the host's queue (the gate's own merge call only enqueues)
    protected: bool = False  # some rule (classic protection or ruleset) applies to the branch


@dataclass(frozen=True)
class Issue:
    """An issue as the intake sees it. ``body`` is untrusted text (SPEC §3)."""

    number: int
    title: str
    body: str
    labels: frozenset[str] = frozenset()
    assignees: frozenset[str] = frozenset()
    author: str = ""


@dataclass(frozen=True)
class Comment:
    """One comment on an issue or pull request, with its author's login. ``body`` is untrusted text (SPEC §3)."""

    author: str
    body: str


@dataclass(frozen=True)
class ReviewNote:
    """A review (its text) or an inline comment a person left on a pull request."""

    key: str
    author: str
    body: str
    head_sha: str = ""
    path: str = ""  # the file an inline comment is about


@dataclass(frozen=True)
class IssueView:
    """An issue or pull request as read by number (any state). ``body`` is untrusted text (SPEC §3)."""

    number: int
    title: str
    body: str
    state: str  # "open" | "closed"
    is_pull: bool = False
    labels: frozenset[str] = frozenset()
    assignees: frozenset[str] = frozenset()
    author: str = ""


@dataclass(frozen=True)
class ClaimRef:
    """A ref under ``refs/autopilot/claims/``: the commit it points at and that commit's message (gate/claims.py)."""

    oid: str
    text: str


@dataclass(frozen=True)
class Download:
    """A file read from the code host: its media type and its bytes (at most the limit asked for)."""

    content_type: str
    data: bytes
    truncated: bool = False


class CheckState(enum.Enum):
    PASSED = "passed"  # every required check finished and passed
    PENDING = "pending"  # something required has not finished
    FAILED = "failed"  # something required failed
    NONE_REQUIRED = "none_required"  # the target branch requires no checks: not evidence of anything


@dataclass(frozen=True)
class FailedCheck:
    """A required check that failed on a commit, and the end of its log (for the writer to read)."""

    name: str
    log_tail: str = ""


class ForgeTemporaryError(Exception):
    """Timeout, 5xx, rate limit, eventual consistency: retry with back-off (SPEC §5.4 rule 12)."""


class ForgeRejected(Exception):
    """The forge refused the write (precondition failed, not allowed). Nothing was written."""


class ForgeNotMergeable(ForgeRejected):
    """The forge refused a merge because the branch is out of date or conflicts with its base (405/409)."""


@runtime_checkable
class Forge(Protocol):
    """The code host as the gate uses it. Only the gate holds its credentials."""

    @property
    def name(self) -> str: ...

    def branch_head(self, repo: str, branch: str) -> str | None: ...

    def fetch(self, repo: str, branch: str, git_dir: Path) -> str:
        """Fetch ``branch`` into the bare repository ``git_dir``; returns the commit it points at."""
        ...

    def issues(self, repo: str, *, assignee: str) -> Sequence[Issue]:
        """Open issues (not pull requests) assigned to ``assignee``."""
        ...

    def held(self, repo: str, number: int, label: str) -> bool:
        """Issue ``number`` (open or closed, whoever it is assigned to) carries ``label``, last added by an..."""
        ...

    def check_state(self, repo: str, sha: str, base_branch: str, *, settle: bool = True) -> CheckState:
        """The checks ``base_branch`` requires, as reported for commit ``sha``."""
        ...

    def unstarted_pr_checks(self, repo: str, sha: str, base_branch: str) -> Sequence[str]:
        """The required PR-only checks (option checks.pr_only) nothing reported for commit ``sha`` yet, nam..."""
        ...

    def failed_checks(self, repo: str, sha: str, base_branch: str) -> Sequence[FailedCheck]:
        """The required checks of ``base_branch`` that failed for commit ``sha``, each with the end of its..."""
        ...

    def push(self, repo: str, branch: str, sha: str, *, expected_head: str | None) -> None:
        """Set ``branch`` to ``sha`` if it currently is at ``expected_head`` (``None`` = absent)."""
        ...

    def find_pull_request(self, repo: str, head_branch: str) -> PullRequest | None:
        """The open pull request for ``head_branch``, if there is one."""
        ...

    def pull_request(self, repo: str, number: int) -> PullRequest | None:
        """The pull request with this number, open or not."""
        ...

    def pull_requests(self, repo: str, head_branch: str) -> Sequence[PullRequest]:
        """Every pull request ever opened from ``head_branch``, open or not."""
        ...

    def open_pull_request(
        self, repo: str, head_branch: str, base_branch: str, title: str, body: str
    ) -> PullRequest: ...

    def update_pull_request(self, repo: str, number: int, body: str) -> None:
        """Replace the text of an open pull request (what the owner's acceptance command reads). Idempotent."""
        ...

    def comments(self, repo: str, number: int) -> Sequence[str]: ...

    def comment(self, repo: str, number: int, body: str) -> None: ...

    def issue_comments(self, repo: str, number: int) -> Sequence[Comment]:
        """Every comment on an issue or pull request, oldest first, with its author. Raises when it cannot tell."""
        ...

    def review_notes(self, repo: str, number: int) -> Sequence[ReviewNote]:
        """The reviews with a text and the inline comments on pull request ``number``, only from accounts w..."""
        ...

    def may_write(self, repo: str, actor: str) -> bool:
        """Whether account ``actor`` has write access to ``repo``. Raises when it cannot tell."""
        ...

    def issue_view(self, repo: str, number: int) -> IssueView | None:
        """The issue or pull request ``number`` in any state; ``None`` when it does not exist or the token..."""
        ...

    def file_text(self, repo: str, path: str, ref: str, *, max_bytes: int) -> str | None:
        """A text file of ``repo`` at ``ref``; ``None`` when there is no such file, or it is binary or larg..."""
        ...

    def file_bytes(self, repo: str, path: str, ref: str, *, max_bytes: int) -> Download | None:
        """Any file of ``repo`` at ``ref`` (an image a ticket links as ``.../blob/REF/PATH?raw=true``), by..."""
        ...

    def download(self, url: str, *, max_bytes: int) -> Download | None:
        """A file attached to an issue (GitHub's upload hosts only), fetched with the token when it is priv..."""
        ...

    def merge(self, repo: str, number: int, *, expected_head: str, expected_base: str) -> str:
        """Merge the pull request if its head still is ``expected_head`` and it still goes into ``expected_..."""
        ...

    def close_issue(self, repo: str, number: int) -> None: ...

    def open_issue(self, repo: str, title: str, body: str, assignee: str, labels: Sequence[str] = ()) -> int:
        """Open an issue (assigned to ``assignee`` unless it is "", with ``labels``); its number."""
        ...

    def issue_titled(self, repo: str, title: str) -> int | None:
        """An issue of the repository, open or closed, with exactly this title; ``None`` when there is none."""
        ...

    def reopen_issue(self, repo: str, number: int) -> None:
        """Open issue ``number`` again (a closed issue whose merged change failed its live acceptance). Idempotent."""
        ...

    def add_label(self, repo: str, number: int, label: str) -> None:
        """Put ``label`` on issue ``number`` (created on the repository if it has none of that name). Idempotent."""
        ...

    def claim_refs(self, repo: str) -> Mapping[int, ClaimRef]:
        """Every ``refs/autopilot/claims/<issue>`` of ``repo``: issue -> ref. Raises when it cannot tell."""
        ...

    def put_claim(self, repo: str, issue: int, text: str, *, expected: str | None) -> str:
        """Point the claim ref of ``issue`` at a new commit with message ``text`` if the ref is at ``expect..."""
        ...

    def drop_claim(self, repo: str, issue: int, *, expected: str) -> None:
        """Delete the claim ref of ``issue`` if it is at ``expected``. ``ForgeRejected`` when it is elsewhere."""
        ...

    def issue_closed(self, repo: str, number: int) -> bool: ...


class OwnerRunError(Exception):
    """The owner-command helper refused or failed: the command did not start, or its state is unknown."""


@dataclass(frozen=True)
class RunState:
    """An owner command's run: ``running``, ``done`` (with ``exit``) or ``lost`` (gone without an exit code)."""

    state: str
    exit: int | None = None
    tail: str = ""
    files: Mapping[str, str] = field(default_factory=dict)  # *.json the run wrote into its run directory


def new_run_id() -> str:
    import secrets

    return secrets.token_hex(8)


@runtime_checkable
class OwnerCommands(Protocol):
    """The owner's allow-listed commands, run as the owner (routines, acceptance after merge)."""

    def start(self, name: str, run_id: str, env: Mapping[str, str] | None = None) -> None: ...

    def status(self, name: str, run_id: str) -> RunState: ...

    def stop(self, name: str, run_id: str) -> None: ...

