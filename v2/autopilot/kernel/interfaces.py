"""Plugin interfaces (SPEC §4.4). This module is the only thing plugins may import.

Adding a coding-agent CLI, a check, a delivery driver, a verification method,
an isolation backend, a notification channel or a routine means adding a plugin
that implements one of these protocols — the kernel does not change.

Each interface has a version. Changing an interface means bumping its version
and writing a migration note.
"""

from __future__ import annotations

import enum
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

INTERFACE_VERSIONS: Mapping[str, int] = {
    "AgentAdapter": 2,  # 2: runs inside a room (``run(sandbox, ...)``) instead of a host directory
    "Check": 1,
    "DeliveryDriver": 2,  # 2: per-instance observation, migration record; Builder added
    "Verifier": 2,  # 2: the verifier says which version answered
    "Builder": 1,
    "IsolationBackend": 2,  # 2: ``Sandbox.login``
    "Notifier": 1,
    "Routine": 1,
    # 3: merge_sha, close_issue. 4: context, not-mergeable, failed_checks. 5: review_notes. 6: add_label. 7: claim refs.
    # (2: fetch, issues, checks)
    "Forge": 7,
    "Pipeline": 1,
}


# -- shared value types ------------------------------------------------------


class Role(enum.Enum):
    """Isolated identities the gate may start work under (SPEC §4.1)."""

    WORK = "work"  # writer; holds only its own model login
    EXEC = "exec"  # runs candidate code; holds no credentials
    REVIEW = "review"  # judges; never runs candidate code
    VERIFY_DEV = "verify_dev"
    VERIFY_PROD = "verify_prod"
    CUSTODIAN = "custodian"  # keeps model login seeds; runs no repo code, no model session


class Outcome(enum.Enum):
    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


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
    # "reported": ``cost_usd`` is the CLI's own number; "list_price": the gate's estimate from tokens and the
    # configured public list prices (subscription runs have no bill); "": none.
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
    # How the agent is configured (its commands, so its model), as a short digest: a bench for a model that cannot
    # be used ends when the operator changes it.
    config: str = ""


@runtime_checkable
class AgentAdapter(Protocol):
    """Task package + room + budget → end reason + usage + final text.

    The agent runs inside ``sandbox`` (SPEC §4.1): the adapter asks the room for
    the model login it needs, starts the CLI there in ``task.workdir`` and reads
    the result from the run's output. It must report the real end reason — a
    denied tool is not "not logged in". ``LoginUnavailable`` and
    ``IsolationError`` pass through to the caller.
    """

    name: str

    def capabilities(self) -> AgentCapabilities: ...

    def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult: ...


# -- gates and checks --------------------------------------------------------


class Severity(enum.Enum):
    REDLINE = "redline"  # cannot be switched off by configuration
    QUALITY = "quality"


class Mode(enum.Enum):
    BLOCK = "block"
    REPORT = "report"


@dataclass(frozen=True)
class ChangeSet:
    """A candidate change as the gate sees it (from its own mirror, never from the workspace)."""

    base_sha: str
    head_sha: str
    paths: tuple[str, ...]
    patch: str = ""


@dataclass(frozen=True)
class Finding:
    path: str
    message: str


@dataclass(frozen=True)
class CheckResult:
    outcome: Outcome
    findings: tuple[Finding, ...] = ()


@runtime_checkable
class Check(Protocol):
    """One check per plugin. A check that errors is treated as blocking (SPEC §5.4 rule 15)."""

    name: str
    severity: Severity
    mode: Mode

    def applies(self, change: ChangeSet) -> bool: ...

    def run(self, change: ChangeSet) -> CheckResult: ...


# -- delivery ----------------------------------------------------------------


@dataclass(frozen=True)
class TargetVersion:
    """What a deploy target declares: artifact digest and release generation."""

    digest: str
    release_generation: int


@dataclass(frozen=True)
class TargetObservation:
    """What a target declares and what each of its instances serves (``None``: that instance did not answer).

    ``converged`` only when every instance answered and serves the declared digest."""

    declared: TargetVersion | None
    serving: Mapping[str, str | None] = field(default_factory=dict)

    @property
    def converged(self) -> bool:
        return (
            self.declared is not None
            and bool(self.serving)
            and all(digest == self.declared.digest for digest in self.serving.values())
        )


@dataclass(frozen=True)
class DeliveryCapabilities:
    """``conditional_write`` False means automatic rollback is off for this driver (SPEC §6.3)."""

    conditional_write: bool


class PreconditionFailed(Exception):
    """The target no longer declares the expected version; nothing was written."""


class DeliveryUnavailable(Exception):
    """The target or its declaration could not be reached; nothing is known to have been written."""


@runtime_checkable
class DeliveryDriver(Protocol):
    name: str

    def capabilities(self) -> DeliveryCapabilities: ...

    def observe(self, target: str) -> TargetObservation: ...

    def write(self, target: str, new: TargetVersion, *, expected: TargetVersion | None) -> None:
        """Set the declared version. Raises ``PreconditionFailed`` if ``expected`` does not match."""
        ...

    def applied_migrations(self, target: str) -> frozenset[str] | None:
        """The migrations the target's database records as applied; ``None`` if it cannot be read."""
        ...


@runtime_checkable
class Builder(Protocol):
    """Turns a commit into a deployable artifact. The same commit gives the same digest."""

    name: str

    def build(self, repo: str, sha: str) -> str:
        """Build (or find) the artifact of ``sha``; returns its digest."""
        ...


# -- verification ------------------------------------------------------------


@dataclass(frozen=True)
class VerifyRequest:
    feature: str
    environment: str
    expected_digest: str
    script_ref: str
    parameters: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class VerifyResult:
    """``served_digest``: the version that answered. A pass without it counts as inconclusive."""

    outcome: Outcome
    served_digest: str | None = None
    detail: str = ""


@runtime_checkable
class Verifier(Protocol):
    name: str

    def verify(self, request: VerifyRequest) -> VerifyResult: ...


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
    """The gate is stopping (its service restarts) while this process works. Not a failure of what ran:
    whatever was counted for the interrupted step is handed back, and the step runs again after the restart."""


class LoginUnavailable(Exception):
    """The model login is missing or does not stay valid long enough. Record as waiting for a resource."""


class Sandbox(Protocol):
    """One run: a throw-away home directory under one isolated identity.

    Files go in and out as streams handled inside the sandbox (``stdin`` /
    ``stdout``), never by the gate reading the sandbox's files. When ``run``
    returns, every process the command started is gone. ``close`` destroys the
    home; nothing carries over to the next run.
    """

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout_seconds: int,
        env: Mapping[str, str] | None = None,
        stdin: bytes = b"",
    ) -> RunOutcome: ...

    def login(self, name: str, *, min_valid_seconds: int) -> None:
        """Put the named model login into this run's home. The content never passes through the gate.

        Raises ``LoginUnavailable`` when there is none, it is not meant for this
        role, or it expires sooner than ``min_valid_seconds`` from now.
        """
        ...

    def close(self) -> None: ...


@runtime_checkable
class IsolationBackend(Protocol):
    name: str

    def open(self, role: Role) -> Sandbox:
        """Raises ``SandboxBusy`` or ``IsolationError``."""
        ...


# -- notifications and routines ----------------------------------------------


@dataclass(frozen=True)
class Notice:
    """``dedupe_key`` identifies the cause; the same cause is notified once. ``html`` is an optional e-mail version
    of ``body`` (the reports); a channel that cannot show it uses ``body``, which always says the same."""

    dedupe_key: str
    title: str
    body: str
    urgent: bool = False
    html: str = ""


@runtime_checkable
class Notifier(Protocol):
    name: str

    def notify(self, notice: Notice) -> None: ...


@runtime_checkable
class Routine(Protocol):
    name: str

    def due(self, now: float) -> bool: ...

    def run(self, now: float) -> None: ...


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
    # The host says the change cannot merge into its base as it stands (conflicts): no CI runs on it then.
    # ``None``: the host has not worked it out (or did not say); only ``False`` is acted on.
    mergeable: bool | None = None
    # The description the pull request has on the host now (line ends as "\n"); ``None``: the host did not say.
    # It is not part of what a pull request is, so two reads of one request compare equal whatever their bodies.
    body: str | None = field(default=None, compare=False)


@dataclass(frozen=True)
class BranchProtection:
    """What the code host enforces on a branch, for the doctor (read only). ``None`` for a field means the host
    did not say; a branch with no rule at all is ``required_checks == ()``, ``required_reviews == 0``."""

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
    """A review (its text) or an inline comment a person left on a pull request. ``body`` is untrusted text (SPEC §3).
    ``key`` is stable and unique per note on the pull request; ``head_sha`` is the commit it was left on (or "")."""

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


@dataclass(frozen=True)
class ChangedFile:
    """One file a pull request changes. ``previous`` is the old path of a rename ("" otherwise); ``patch``
    is GitHub's diff text for the file, None when GitHub left it out (binary or too large)."""

    path: str
    previous: str = ""
    patch: str | None = None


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
    """The forge refused a merge because the branch is out of date or conflicts with its base (405/409).
    The remedy is to bring the branch up to date, not to wait for the owner."""


@runtime_checkable
class Forge(Protocol):
    """The code host as the gate uses it. Only the gate holds its credentials.

    Every write takes the expected current state, so a write that raced with
    someone else is refused instead of applied. The read methods are what
    reconciliation uses to find out whether a write went through.
    """

    name: str

    def branch_head(self, repo: str, branch: str) -> str | None: ...

    def fetch(self, repo: str, branch: str, git_dir: Path) -> str:
        """Fetch ``branch`` into the bare repository ``git_dir``; returns the commit it points at."""
        ...

    def issues(self, repo: str, *, assignee: str) -> Sequence[Issue]:
        """Open issues (not pull requests) assigned to ``assignee``."""
        ...

    def held(self, repo: str, number: int, label: str) -> bool:
        """Issue ``number`` (open or closed, whoever it is assigned to) carries ``label``, last added by an
        account with write access to ``repo`` (SPEC §3: only they may tighten). Raises when it cannot tell."""
        ...

    def check_state(self, repo: str, sha: str, base_branch: str, *, settle: bool = True) -> CheckState:
        """The checks ``base_branch`` requires, as reported for commit ``sha``. ``settle``: a failed one reads
        pending while any check of that commit, required or not, still runs (a later round of the workflow may
        replace it), but only for a while after it failed, so a run that never ends cannot hold it forever.
        ``settle=False``: any failed required check is a failure at once (the base branch's own head)."""
        ...

    def unstarted_pr_checks(self, repo: str, sha: str, base_branch: str) -> Sequence[str]:
        """The required PR-only checks (option checks.pr_only) nothing reported for commit ``sha`` yet, named only
        once every other required check passed there; empty otherwise."""
        ...

    def failed_checks(self, repo: str, sha: str, base_branch: str) -> Sequence[FailedCheck]:
        """The required checks of ``base_branch`` that failed for commit ``sha``, each with the end of its log
        where the host has one. Empty when none failed or nothing can be told."""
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
        """The reviews with a text and the inline comments on pull request ``number``, only from
        accounts with write access to ``repo`` (SPEC §3: the same people who may tighten). Raises when it cannot
        tell."""
        ...

    def may_write(self, repo: str, actor: str) -> bool:
        """Whether account ``actor`` has write access to ``repo`` (SPEC §3: only they may steer a ticket).
        Raises when it cannot tell."""
        ...

    def issue_view(self, repo: str, number: int) -> IssueView | None:
        """The issue or pull request ``number`` in any state; ``None`` when it does not exist or the token cannot
        see it. Raises when it cannot tell."""
        ...

    def file_text(self, repo: str, path: str, ref: str, *, max_bytes: int) -> str | None:
        """A text file of ``repo`` at ``ref``; ``None`` when there is no such file, or it is binary or larger
        than ``max_bytes``. Raises when it cannot tell."""
        ...

    def file_bytes(self, repo: str, path: str, ref: str, *, max_bytes: int) -> Download | None:
        """Any file of ``repo`` at ``ref`` (an image a ticket links as ``.../blob/REF/PATH?raw=true``), by its
        extension's media type; ``None`` when there is no such file or it is larger than ``max_bytes``."""
        ...

    def download(self, url: str, *, max_bytes: int) -> Download | None:
        """A file attached to an issue (GitHub's upload hosts only), fetched with the token when it is private;
        ``None`` when it is not readable (missing, not allowed, a host the code host does not own)."""
        ...

    def merge(self, repo: str, number: int, *, expected_head: str, expected_base: str) -> str:
        """Merge the pull request if its head still is ``expected_head`` and it still goes into
        ``expected_base``; returns the merge commit. The head is checked by the code host as
        part of the merge; where the code host cannot do the same for the target, the
        implementation checks it immediately before and says so."""
        ...

    def close_issue(self, repo: str, number: int) -> None: ...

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
        """Point the claim ref of ``issue`` at a new commit with message ``text`` if the ref is at ``expected``
        (``None``: absent); returns the new commit. ``ForgeRejected`` when the ref is elsewhere."""
        ...

    def drop_claim(self, repo: str, issue: int, *, expected: str) -> None:
        """Delete the claim ref of ``issue`` if it is at ``expected``. ``ForgeRejected`` when it is elsewhere."""
        ...

    def issue_closed(self, repo: str, number: int) -> bool: ...


# -- the pipeline is data ----------------------------------------------------


class PipelineError(ValueError):
    pass


#: Where a failed stage may send the ticket besides another stage.
FAILURE_EXITS = frozenset({"waiting_human", "waiting_resource", "exhausted", "released"})


@dataclass(frozen=True)
class StageSpec:
    name: str
    executor: str
    enabled: bool = True
    timeout_seconds: float = 600.0
    retries: int = 0
    max_cost_usd: float | None = None
    on_failure: str = "waiting_human"


@dataclass(frozen=True)
class Pipeline:
    """An ordered list of stages. Adding, removing or reordering stages is a config change."""

    stages: tuple[StageSpec, ...]

    def __post_init__(self) -> None:
        names = [s.name for s in self.stages]
        if len(set(names)) != len(names):
            raise PipelineError("stage names must be unique")
        for stage in self.stages:
            if stage.timeout_seconds <= 0 or stage.retries < 0:
                raise PipelineError(f"{stage.name}: timeout must be positive and retries non-negative")
            if stage.on_failure not in FAILURE_EXITS and stage.on_failure not in names:
                raise PipelineError(f"{stage.name}: unknown on_failure target {stage.on_failure!r}")

    def active(self) -> tuple[StageSpec, ...]:
        return tuple(s for s in self.stages if s.enabled)

    def executors(self) -> frozenset[str]:
        return frozenset(s.executor for s in self.active())


def check_executors(pipeline: Pipeline, available: Sequence[str]) -> None:
    """Every enabled stage must name an executor that is actually registered."""
    missing = sorted(pipeline.executors() - set(available))
    if missing:
        raise PipelineError(f"no executor registered for: {', '.join(missing)}")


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

