"""Shared constants, prompts, value types, and stateless helpers for TicketFlow."""

from __future__ import annotations

import base64
import enum
import fnmatch
import re
from collections.abc import Set as AbstractSet, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from autopilot.gate import checklist, diagnosis, e2e, irreversible, quota
from autopilot.gate.analysis import Analysis, Analyst
from autopilot.gate.approvals import Request, approve_hint
from autopilot.gate.broker import Broker, ReviewPolicy
from autopilot.gate.claims import Claim, ClaimBook
from autopilot.gate.executor import (
    BUILT_IN_PROTECTED,
    Candidate,
    WriteExecutor,
    is_protected,
)
from autopilot.gate.local_review import LocalReviewSpec
from autopilot.gate.mirror import Change, Mirror, TooLarge
from autopilot.gate.pagefetch import PageFetcher
from autopilot.gate.review import (
    Finding,
    FixForward,
    Prior,
    Reviewer,
    locate,
)
from autopilot.gate.rooms import collect_patch
from autopilot.gate.testcheck import TestChecker
from autopilot.gate.text import closing_keyword
from autopilot.gate.workers import Workers
from autopilot.kernel.interfaces import (
    AgentAdapter,
    AgentResult,
    EndReason,
    Forge,
    IsolationBackend,
    IsolationError,
    Issue,
    IssueView,
    Notifier,
    OwnerCommands,
    ReviewNote,
    Sandbox,
    TaskPackage,
)
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.kernel.options import HIGH_RISK_DIRS
from autopilot.kernel.redact import redact
from autopilot.kernel.states import State

CHECKS = "checks"
PYTHON_TESTS = "Python unittest, a file named test_*.py"
# A ticket's prerequisites (option intake.prerequisite_patterns, default options.PREREQUISITE_PATTERNS): each
# pattern is a lead-in that "#N" (or "#N, #M and #K") follows directly. Only a bare "#N" counts, so another
# repository's "owner/name#N" never does.
PREREQUISITE_RECHECK_SECONDS = 300  # how often a prerequisite's issue is read again while a ticket waits for it
_PREREQUISITE_LIST = re.compile(
    r"[ \t]*[:：]?[ \t]*(#\d+(?:[ \t]*(?:,|，|、|/|&|\band\b|和|及|与)?[ \t]*#\d+)*)(?![A-Za-z0-9_/])"
)
# Words that turn a lead-in around: "不再依赖 #N", "no longer depends on #N" (before it), "须在 #N 之前" (after
# the list).
_PREREQUISITE_NEGATED = re.compile(r"(?:不再|不|无需|无须|不用|不必|\bno\s+longer|\bnot|\bnever)[ \t]*$", re.I)
_PREREQUISITE_BEFORE = re.compile(r"[ \t]*(?:之前|以前)")
REOPEN_GRACE_SECONDS = 600  # a finished ticket's issue counts as reopened only this long after the gate's last move
MAX_FAULT_RETRIES = 2  # automatic retries of a ticket paused by a gate fault, each after a new gate version
HOLD_LABEL = "autopilot-hold"  # on a ticket's issue: nothing is written, pushed or merged for it until removed
HIGH_RISK_PATHS = (
    "setup.py", "setup.cfg", "pyproject.toml", "requirements*.txt", "package.json", "*lock*", "Makefile",
    "go.mod", "go.sum", "pnpm-workspace.yaml",
    "Dockerfile", "*.toml", "*.cfg", "*.ini", "conftest.py", "tox.ini", "noxfile.py",
)  # fmt: skip


# Keeping up with the base (SPEC §5.1): the gate merges the moved base into a ticket's change itself, at most this
# many times per ticket (an owner's resume allows as many again); after that the owner is asked.
MAX_BASE_SYNCS = 5
# A check that fails on the base branch as well is the base's fault: the ticket waits (not sent back to the
# writer) this many times, each for ``Limits.base_red_wait_seconds``, and then goes to the owner.
MAX_BASE_RED_WAITS = 3
SEED_MAX_BYTES = 100_000  # the largest unfinished edit kept as the starting point of the next writer run
# A backup writer whose edits would leave no configured review family that wrote none of the head is not handed the
# work while the writer before it is back within this time: the run would end with the owner asked to configure
# more reviewers (meme-sticker#1849/#1870/#1871, 2026-12-10); a short wait keeps the review independent.
HANDOVER_WAIT_MAX = 6 * 3600
# The writer room's exit gate (a project's verify command run in the writer's room) sends a patch back while the
# candidate has had fewer refusals of it in a row (``writer_verify_refusals``, not the writer's failures) than this;
# from then on the patch goes on to the test runs, which decide.
WRITER_VERIFY_TRIES = 2
DIFF_HINT_BYTES = 60_000  # how much of the earlier change a writer is shown when its change must be redone

LARGE_CHANGE_FILES = 25  # v1 never merged more than this by itself; v2 has two families review it
# A login that is missing or ends too soon is usually renewed on the host within minutes and copied over
# every 5 minutes (install/logins.sh): look again after one copy. Each look stages a room before the
# agent checks its login, so after an hour the general resource wait applies and the owner hears once.
LOGIN_WAIT_SECONDS = 300
LOGIN_QUICK_TRIES = 12


def is_high_risk(paths: Sequence[str], dirs: Sequence[str]) -> bool:
    """High risk by mechanical rules only (SPEC §5 rule 14): a build, dependency or test-configuration file,
    any path running through a directory the configuration names (``paths.high_risk_dirs``), or a change
    to more than ``LARGE_CHANGE_FILES`` files."""
    if len(set(paths)) > LARGE_CHANGE_FILES:
        return True
    wanted = {d.lower() for d in dirs}
    for path in paths:
        *folders, name = path.split("/")
        if any(fnmatch.fnmatchcase(name, pattern) for pattern in HIGH_RISK_PATHS):
            return True
        if any(folder.lower() in wanted for folder in folders):
            return True
    return False


MAX_REVIEWER_FAULTS = 3
MAX_PR_NOTES = 20  # human review comments given to the writer in one go
PR_NOTE_CHARS = 2000
_BOT_REVIEWERS = frozenset({"github-actions[bot]", "github-actions"})
_PR_BODY_TAG = re.compile(r"<pr-body>\s*(.*?)\s*</pr-body>", re.DOTALL | re.IGNORECASE)
_CLOSING_WORD = re.compile(
    r"(?i)\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\b"
    r"(?=\s*:?\s*(?:#\d+|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#\d+|https?://\S+/issues/\d+))"
)
PR_BODY_MAX_CHARS = 12000
PR_BODY_ONLY_MAX_EDITS = 2
CI_RETRY_SETTLE_SECONDS = 60  # grace window for a retried CI workflow or comment-triggered check to register
PR_BODY_SETTLE_SECONDS = 30.0
PR_BODY_RECHECK_SECONDS = 600.0
PR_NOTES_KEPT = 500  # how many comment ids are remembered as handed over
PR_NOTES_BACKLOG = 200  # how many comments that did not fit in a batch are kept for the next one
OUTSIDE_REPOSITORY = "not in this repository:"  # a blocked analysis that found the cause elsewhere (investigate.py)
WRITER_FAMILY_RESET = "writer_family_reset"  # gate decision: another family rewrites from the base
ROOM_WAIT = 30  # a local room that is busy (SandboxBusy) frees in seconds: look again soon (2026-12-08: was 300)
WRITER_LESSONS = 3  # default earlier lessons handed to a writer per round (option retro.writer_lessons)
STUCK_ROUNDS = 3  # review rounds in a row that block on the same file and category: the rework does not converge
# A review that does not converge is triaged once (per ticket, and again after each owner resume or fix-forward) by an
# independent architect before the owner is asked (``_triage_stuck``); ``stuck_triage_done`` is that bound.
DEFERRED_NOTE = (
    "Edge items outside this ticket's core path, recorded as follow-ups after an independent triage of a review that"
    " did not converge (以下超出本单核心路径的边缘项已记录为后续跟进):"
)
MAX_DEFERRED = 10  # deferred follow-ups kept for the pull request and the report
TRIAGE_RESET_NOTE = (
    " An independent architect looked at the review rounds that did not converge and found that the patches so far"
    " did not fix the root cause. Its redesign is first in the reference material: rebuild that part as it says,"
    " then check every finding against it. This is your last round before the owner decides."
)
# What the writer is told on its one retry after a run that changed nothing and disputed nothing.
NO_CHANGE_NOTE = (
    "Your last run changed no file and wrote no DISPUTE: line. Either change the code or tests as the feedback asks,"
    " or, if you are sure a point of the feedback is wrong or the code already meets it, end your reply with one line"
    " per point, exactly: DISPUTE: <the disputed point> - <evidence: the file and line numbers that show it>. An"
    " independent reader then judges each one."
)
# A blocking finding whose path or words touch security, access, data, money or a migration is never deferred by a
# model (SPEC §3). Reviewers file such findings as ``correctness`` too, so this is deliberately broad: a word it
# catches wrongly only sends the ticket to the owner, as it went before the triage existed.
_NOT_DEFERRABLE = re.compile(
    r"secur|auth|login|log in|sign in|password|passwd|credential|secret|api key|token|session|cookie|permission|"
    r"privilege|tenant|\bidor|access control|\bacl\b|rbac|pii|personal data|leak|expos|inject|xss|csrf|ssrf|"
    r"delet|\bdrop|truncat|\bwipe|overwrit|purge|"
    r"remov\w*\W+(?:\w+\W+){0,3}?(?:rows?|records?|tables?|columns?|buckets?|files?|data)\b|"
    r"data loss|los(?:e|es|t|ing) (?:the |user |their )?data|corrupt|\blost\b|destroy|"
    r"(?:duplicat|double|twice)\w*\W+(?:\w+\W+){0,4}?(?:charg|deduct|credit|pay)|"
    r"credit|quota|billing|charg|deduct|payment|refund|invoice|price|pricing|money|balance|wallet|"
    r"migrat|irreversib|"
    r"权限|鉴权|越权|未授权|认证|登录|泄露|泄漏|密钥|令牌|删除|清空|覆盖|丢失|损坏|扣|积分|计费|支付|退款|余额|金额|迁移|不可逆",
    re.I,
)
# The review categories a triage may defer; ``security``, ``other`` and any category not known here never are.
DEFERRABLE_CATEGORIES = frozenset({"correctness", "tests", "scope", "edge_cases", "complexity"})
REVIEW_NOTE = "Reviewers found problems; they are listed in the reference material."
NOTICE_CHARS = 1500  # how much of the open feedback and findings an owner notice carries
OPEN_FINDINGS_NOTE = (
    "Reviewers found problems earlier; they are listed in the reference material and still have to be fixed."
)
QUOTA_KEY = "quota"  # the ledger key (with the family) of the time a model family's quota is back: shared by tickets
# The ledger key (with the role and the agent's name) of an agent's faults in a row and the time its bench ends: shared
# by tickets like QUOTA_KEY. Roles: who reviews, who analyses before work.
BENCH_KEY, BENCH_REVIEW, BENCH_ANALYSIS, BENCH_WORK = "bench", "review", "analysis", "work"
BENCH_SECONDS = 24 * 3600  # how long a bench lasts, and the window its faults in a row must fall in
MAX_RETRO_TRIES = 3
KIND_LABELS: Mapping[str, str] = {
    "bug": "fix",
    "bugfix": "fix",
    "fix": "fix",
    "enhancement": "feature",
    "feature": "feature",
    "refactor": "refactor",
    "chore": "refactor",
    "documentation": "refactor",
    "docs": "refactor",
}

WRITER_PROMPT = """You are working on a ticket in the repository in your working directory.

Ticket: {title}

{instructions}

Rules:
- Make the change with the smallest correct edit. Do not touch files the ticket does not need.
- Before you reply, check your change against every case the analysis lists (when one is given) and against
  every path that does the same job in parallel: history replay, streaming (SSE), reconnect, timeout and error
  endings. The reviewers try each one. Then run the type check and the unit tests related to your change in each
  subproject you changed, with what the room already has installed (for example node_modules/.bin/tsc and the
  test files next to the code), and fix what fails before you reply.
- For a bug fix, add or change a unit test ({tests}) that fails
  without your fix and passes with it. For a new feature, add tests for it. Run the tests if you can; when the
  room cannot (dependencies not installed, no network for a package registry), still make the change and its
  tests: the gate runs every test itself afterwards, in a separate room with the dependencies installed.
- Change CI configuration, .autopilot/, agent instruction files, install-time scripts, credentials or
  anything else that decides how the work is checked only when the ticket asks for exactly that change;
  such a change waits for the owner's approval.
- Git tag `autopilot-base` in your working directory holds the unmodified base tree: before your final reply,
  run an adversarial self-check with `git diff autopilot-base` to inspect your complete cumulative diff, use
  `git checkout autopilot-base -- <path>` to restore any unintentionally touched file or deleted comment
  byte-for-byte (never reconstruct base text from memory), verify cross-file/contract sync (such as regenerated
  schemas/OpenAPI/SDKs) and every applicable lesson in the reference material, and if a pull request template
  has governance/guard provenance sections, fill them accurately whenever a governance doc or rubric file is touched.
- Do not commit, push or open pull requests; just leave your edits in the working tree.
- When done, reply with a two-line summary of what you changed.
- If the ticket cannot be done without a decision only the owner can make (a product choice the ticket and its
  comments leave open), change nothing and end your message with one line: NEEDS_HUMAN_DECISION: <the question>
- If you could not edit the files at all because of the room itself (no disk space, the files cannot be written),
  change nothing and end your message with one line: ENVIRONMENT: <what was missing>. Tests or tools that cannot
  run here are never a reason for this line.
- If a piece of the feedback you were given (a reviewer's finding) is wrong, because it is not a real defect, the code
  already handles it, or it contradicts the ticket or another rule: change nothing for that point, and end your
  message with one line per disputed point: DISPUTE: <short quote of the feedback> - <why it is wrong, with
  evidence: file, line, command output>. Fix the points that are right as usual. A second reader checks every
  dispute against the code. Failing tests and CI results are facts: do not dispute them, make them pass.
  Use these lines only when true; each must be one of the last lines of your message, spelled exactly.
"""


# Always told to the writer (2026-12-08): a rule change waits for the owner's signature, so it is made only when
# the ticket asks for it or nothing else can work.
WRITER_PROTECTED = (
    "Do not change the repository's protected rule files ({paths}: CI workflows, the gate's own files) unless the"
    " ticket explicitly asks for it, or an existing CI workflow hard-codes the old behaviour so that the change"
    " cannot pass without it. Solve the problem in the product and test code; a change to a protected file waits"
    " for the owner's signed approval before anything is pushed."
)
PROTECTED_UNASKED = (
    "This ticket does not ask for a change to the protected files {paths}. Take those changes back and solve it in"
    " the product or test code. Keep them only if an existing CI workflow or build hard-codes the old behaviour so"
    " that the change must fail without them; kept, they wait for the owner's signed approval."
)

# Option autonomy.decide_ambiguities: added to the writer's instructions.
WRITER_TESTS_RULE = (
    "- For a bug fix, add or change a unit test ({tests}) that fails\n"
    "  without your fix and passes with it. For a new feature, add tests for it. Run the tests if you can; when the\n"
    "  room cannot (dependencies not installed, no network for a package registry), still make the change and its\n"
    "  tests: the gate runs every test itself afterwards, in a separate room with the dependencies installed."
)
WRITER_NO_TESTS_RULE = (
    "- This repository does not have a unit test suite; do not add test files or a test harness unless the ticket\n"
    "  explicitly asks for them. Run the type check (for example node_modules/.bin/tsc) in each subproject you\n"
    "  changed and fix what fails before you reply."
)

WRITER_DECIDE = (
    "The owner asked you to decide reversible details yourself: do NOT end with NEEDS_HUMAN_DECISION for an"
    " implementation, UI or UX detail the ticket leaves open; follow the code around it. Keep that line for data,"
    " money and access questions. When you make a notable product or design choice the ticket does not spell out,"
    " end your message with up to 3 lines, each: ASSUMPTION: <the choice> - <one sentence why>"
)

# A fix forward (``fix_forwards`` > 0): the ticket's change is merged and failed live acceptance.
FIX_FORWARD_WRITER = (
    "This is a fix forward: the ticket's main change is already merged into the base branch (merge {merged}), and"
    " after that merge the acceptance run on the live environment failed. Fixing that failure is the only goal of"
    " this change; what the run reported is in the reference material. The analysis there describes the merged"
    " change: it is background and the invariants you must keep, not work still to do. Do not redo merged code that"
    " works, and never change it only to make a unit test fail on the base branch: here no new test has to fail on"
    " the base (the next acceptance run on the live environment proves the fix). Every existing test, the type check"
    " and CI must still pass; add or update tests where the fix changes tested behaviour."
)
FIX_FORWARD_BACKGROUND = "Background: the change already merged and the invariants it must keep.\n"
FIX_FORWARD_SPECS = (
    "The end-to-end specs of the merged change are on the base branch already ({specs}): the acceptance run drives"
    " them again after this fix is merged. Change them only when the failure shows that a spec itself is wrong or"
    " misses a step."
)


class Step(enum.Enum):
    """What a call to the flow ended with (for the scheduler and the tests)."""

    IDLE = "idle"
    CLAIMED = "claimed"
    PUBLISHED = "published"
    MERGED = "merged"
    PENDING = "pending"
    REWORK = "rework"
    WAITING = "waiting"
    EXHAUSTED = "exhausted"
    APPROVED = "approved"  # the owner's signed approval sent a waiting ticket on
    STARTED = "started"  # handed to a ticket worker of its own
    CRASHED = "crashed"  # its worker died or hung
    RELEASED = "released"  # its issue was closed or taken from the owner: the ticket was let go
    AGAIN = "again"  # internal: back to the writer within the same pass


@dataclass(frozen=True)
class RepoConfig:
    repo: str
    assignee: str
    base_branch: str = "main"
    require_label: str = ""
    protected: tuple[str, ...] = BUILT_IN_PROTECTED
    high_risk_dirs: tuple[str, ...] = HIGH_RISK_DIRS
    limits: Limits | None = None  # this repository's limits (host and its policy); None: the flow's own
    paused: str = ""  # why the repository takes no new tickets (for example, an unconfirmed policy)
    hold: str = ""  # why nothing at all moves in the repository (its policy is not known): no work, push or merge
    limits_high_risk: Limits | None = None  # limits resolved for high-risk tickets (risk overrides)
    delivers: bool = False  # merged work goes on to deployment and verification; tickets close there
    migration_dirs: tuple[str, ...] = ()  # a change touching these is merged and released by the owner (SPEC §6.4)
    hold_labels: tuple[str, ...] = ()  # more labels that hold a ticket like HOLD_LABEL (v1's skip labels)
    read_hosts: tuple[str, ...] = ()  # web hosts whose public pages a ticket links to may be read (intake.read_hosts)
    read_repos: tuple[str, ...] = ()  # more repositories a ticket may link into (intake.read_repos)
    test_hint: str = PYTHON_TESTS  # how tests are written here, for the writer
    snapshot_bytes: int = 200_000_000  # the largest snapshot handed to any room (option snapshot.max_bytes)
    owner_merges: bool = False  # option merge.by_owner: every change waits for the owner to merge it
    owner_comments: bool = False  # option notify.issue_comments: a ticket waiting for the owner says so on its issue
    trigger_comments: tuple[str, ...] = ()  # option checks.trigger_comments: asks for PR-only checks nothing started
    trigger_immediately: bool = False  # option checks.trigger_immediately: post trigger_comments in parallel
    pr_only_checks: tuple[str, ...] = ()  # option checks.pr_only: required checks that only run on PRs
    context_rules: tuple[str, ...] = ("AGENTS.md", "CLAUDE.md")  # option context.rules: the repository's rule files
    context_rubrics: tuple[str, ...] = ()  # option context.rubrics: the files its CI review judges a change by
    e2e_rules: e2e.E2eConfig = field(default_factory=lambda: e2e.E2eConfig())  # end-to-end specs for browser cases
    handoff: bool = False  # another host accepts its merged tickets ([repos."x".acceptance] handoff = true)
    decide_ambiguities: bool = False  # option autonomy.decide_ambiguities
    release_outside_repo: bool = False  # option autonomy.release_outside_repo
    rules_auto: str = "off"  # option autonomy.rules_auto (gate/autonomy.py; this version: off or shadow)
    owner_waits: str = "off"  # option autonomy.owner_waits (gate/autonomy.py; this version: off or shadow)
    shadow_daily_limit: int = 10  # option autonomy.shadow_daily_limit
    auto_apply_checklist: bool = False  # option retro.auto_apply_checklist
    writer_lessons: int = WRITER_LESSONS  # option retro.writer_lessons
    # options intake.prerequisites (+ _patterns, _patterns_extra): the phrases that name a ticket's prerequisites;
    # empty, no ticket ever waits for one
    prerequisite_patterns: tuple[str, ...] = ()
    prerequisite_notify_after: int = 86400  # option intake.prerequisite_notify_after: the owner hears of a long wait

    def holds(self) -> tuple[str, ...]:
        """Every label that holds a ticket of this repository."""
        return (HOLD_LABEL, *(label for label in self.hold_labels if label.casefold() != HOLD_LABEL))

    def hold_on(self, labels: frozenset[str] | set[str]) -> list[str]:
        """The hold labels among an issue's ``labels`` (label names ignore case, as on the code host)."""
        present = {label.casefold() for label in labels}
        return [label for label in self.holds() if label.casefold() in present]


class ResumeError(Exception):
    """The ticket is not paused for the owner."""


def resume_hint(ticket: str) -> str:
    """How the owner sends a paused ticket back to work: a signed approval (SPEC §3)."""
    return approve_hint("resume", ticket)


ANALYSIS_TRIES = 2  # an analysis that gives no answer this many times is given up for that text
TEXT_REFRESH_SECONDS = 300  # how often the texts of tickets being worked are compared with their issues
INTAKE_TROUBLE_PASSES = 6  # intake that failed this many passes in a row (or ...
INTAKE_TROUBLE_SECONDS = 1800  # ... for this long) is news for the owner, once; so is its recovery
# Where a ticket's issue is looked at again: not once its change is on the main branch (the gate closes the issue then).
_AFTER_MERGE = frozenset({State.MERGED, State.DEPLOYED, State.VERIFIED, State.ROLLED_BACK, State.REVERTING,
                          State.CLOSED, State.RELEASED})  # fmt: skip
_BEFORE_MERGE = frozenset({State.CLAIMED, State.RUNNING, State.PUBLISHED, State.ENQUEUED})


@dataclass(frozen=True)
class Limits:
    slots: int = 1
    ramp: bool = True  # earn slots one at a time (gate/ramp.py); off: always ``slots``
    max_published_open: int = 3
    review_families: int = 1
    review_families_high_risk: int = 2
    review_parallel: bool = False
    allow_same_family_on_quota: bool = False
    max_rounds: int = 6
    max_writer_runs: int = 10
    max_resumes: int = 0
    rounds_on_resume: int = 3
    max_base_syncs: int = 3
    work_timeout: int = 3600
    resource_wait_seconds: int = 1800
    ci_pending_notice_seconds: int = 7200  # remote checks pending this long: the owner hears once (no state change)
    base_red_wait_seconds: int = 3600  # a check red on the base branch too: how long the ticket waits each time
    # A reviewer or analyst that failed this many runs in a row within a day is benched for a day in that role
    # (0: never).
    bench_after_faults: int = 3
    # A ticket not merged yet that has cost this much (USD) goes to the owner; a resume gives the same again (0: off).
    ticket_cost_stop_usd: float = 0.0


@dataclass

class _FlowBase:
    ledger: Ledger
    forge: Forge
    broker: Broker
    rooms: IsolationBackend
    mirrors: Callable[[str], Mirror]
    executors: Callable[[str], WriteExecutor]
    checkers: Callable[[str], TestChecker]
    reviewers: Callable[[str], Reviewer]
    writer: AgentAdapter
    review_agents: Sequence[AgentAdapter]
    repos: Mapping[str, RepoConfig]
    notifier: Notifier
    clock: Callable[[], float]
    limits: Limits = field(default_factory=Limits)
    backup_writers: Sequence[AgentAdapter] = ()  # tried in turn when the writer's login or quota is out
    retro_agent: AgentAdapter | None = None  # asks for lessons after rework (SPEC §7); None: numbers only
    retro_seconds: int = 300
    merge_hold: Callable[[str], str] = lambda repo: ""  # why merges in a repository wait (set by delivery)
    workers: Workers | None = None  # None: tickets are worked in this process, one after another
    code_version: str = ""  # the gate's own code; a fault pause is retried once this changes ("": never)
    # Analysis before work (gate/analysis.py): the strongest models first; none: the writer starts at once.
    analysts: Sequence[AgentAdapter] = ()
    analyst_routers: Sequence[AgentAdapter] = ()  # fast pre-analysis routers (simple|medium|complex)
    analyst_tiers: Mapping[str, Sequence[AgentAdapter]] = field(default_factory=dict)
    triagers: Sequence[AgentAdapter] = ()  # independent models for stuck-review triage and dispute adjudication
    analyst: Callable[[str], Analyst] | None = None
    pages: Callable[[tuple[str, ...]], PageFetcher] = PageFetcher  # reads the web pages a ticket links to
    # Why a CPU-heavy room (a writer) should not start now (host load, steal, disk, an install; gate/pressure.py),
    # "" when it may; ``light_pressure`` the same for analysis, review and test rooms (disk and an install only:
    # they mostly wait on a remote model, and test runs are already limited by their execution lanes).
    pressure: Callable[[], str] = lambda: ""
    light_pressure: Callable[[], str] = lambda: ""
    pressure_wait_seconds: int = 30  # 2026-12-08: a local room frees in seconds, not minutes
    claims: ClaimBook | None = None  # several hosts share the repositories (gate/claims.py); None: this host alone
    ticket_files: Path | None = None  # where the images attached to tickets are saved (None: they are not fetched)
    owner: OwnerCommands | None = None  # the owner's allow-listed commands (a repository's local review)
    # Repositories whose pull-request-only check their own review releases, run locally (gate/local_review.py).
    local_reviews: Mapping[str, LocalReviewSpec] = field(default_factory=dict)
    _texts_seen: dict[str, float] = field(default_factory=dict, init=False, repr=False)  # repo -> last refresh
    _context_seen: dict[str, float] = field(default_factory=dict, init=False, repr=False)  # ticket -> last refresh
    # ticket -> when its linked material was last read, when that read changed nothing and so was not written
    _context_read: dict[str, float] = field(default_factory=dict, init=False, repr=False)
    _views: dict[tuple[str, int], IssueView | None] = field(default_factory=dict, init=False, repr=False)
    # repo -> [first failure at, failed passes, told (0 or 1)]
    _trouble: dict[str, list[float]] = field(default_factory=dict, init=False, repr=False)
    _holds: dict[tuple[str, int], bool] = field(default_factory=dict, repr=False)
    # (repo, prerequisite) -> (open, when read, its title and body); (repo, issue) -> (the set waited for, since,
    # owner told)
    _prerequisites: dict[tuple[str, int], tuple[bool, float, str]] = field(default_factory=dict, init=False,
                                                                           repr=False)  # fmt: skip
    _prerequisites_told: dict[tuple[str, int], tuple[tuple[int, ...], float, bool]] = field(
        default_factory=dict, init=False, repr=False)
    # (base, head) -> the dependency-file signals of that change
    _chain: dict[tuple[str, str], list[str]] = field(default_factory=dict, init=False, repr=False)

    # -- scheduler ----------------------------------------------------------

    if TYPE_CHECKING:
        def run_once(self) -> list[tuple[str, Step]]:
            ...
        def _owned(self, ticket: str, step: Callable[[str], Step]) -> Step:
            ...
        def _begin(self, ticket: str) -> Step:
            ...
        def work_owned(self, ticket: str, prepare: Callable[[], None] = lambda: None) -> Step:
            ...
        def _park_held(self, ticket: str) -> Step:
            ...
        def worker_failed(self, ticket: str, why: str) -> None:
            ...
        def ramp_step(self) -> None:
            ...
        def reap_workers(self) -> list[tuple[str, Step]]:
            ...
        def _stop_halted_workers(self) -> None:
            ...
        def _confirmed_held(self, ticket: str) -> bool:
            ...
        def _ramp(self) -> None:
            ...
        def _held(self, ticket: str) -> bool:
            ...
        def _label_held(self, cfg: RepoConfig, ticket: str) -> bool:
            ...
        def _issue_held(self, cfg: RepoConfig, number: int, labels: Sequence[str]) -> bool:
            ...
        def _retrospect_one(self) -> None:
            ...
        def _guarded(self, ticket: str, step: Callable[[str], Step]) -> Step:
            ...
        def _fault_fixed(self, ticket: str) -> bool:
            ...
        def _retry_fault(self, ticket: str) -> Step:
            ...
        def _try_wait(self, ticket: str, wait: Callable[[], Step]) -> Step:
            ...
        def _wake_due(self) -> None:
            ...
        def intake(self, cfg: RepoConfig) -> str | None:
            ...
        def _peer_scopes(self, cfg: RepoConfig, issues: Sequence[Issue]) -> list[frozenset[str]]:
            ...
        def _open_prerequisites(self, cfg: RepoConfig, number: int, title: str, body: str) -> list[int]:
            ...
        def _prerequisite_news(self, cfg: RepoConfig, number: int, waiting: tuple[int, ...]) -> None:
            ...
        def _waits_for_prerequisites(self, cfg: RepoConfig, number: int, title: str, body: str) -> bool:
            ...
        def _prerequisite_wait(self, ticket: str, cfg: RepoConfig, facts: Mapping[str, object]) -> Step | None:
            ...
        def _unclaim_remote(self, cfg: RepoConfig, number: int) -> None:
            ...
        def _reopened(self, cfg: RepoConfig, ticket: str, issue: Issue) -> bool:
            ...
        def _handed_back(self, ticket: str, pull: PullRequest) -> bool:
            ...
        def _reopen(self, ticket: str, issue: Issue) -> None:
            ...
        def _finish_merged(self) -> None:
            ...
        def _repo_held(self, ticket: str) -> bool:
            ...
        def _issue_closed_on_host(self, cfg: RepoConfig, ticket: str) -> bool:
            ...
        def _close_owner_settled(self, ticket: str) -> Step:
            ...
        def _peer_claims(self, cfg: RepoConfig) -> int:
            ...
        def _claim_remote(self, cfg: RepoConfig, number: int) -> bool:
            ...
        def _sync_claims(self) -> None:
            ...
        def _sync_repo_claims(self, cfg: RepoConfig) -> None:
            ...
        def _claims_failed(self, cfg: RepoConfig, error: Exception) -> None:
            ...
        def _sync_ticket_claim(self, cfg: RepoConfig, number: int, ticket: str, claim: Claim | None,
                               accepts: bool) -> None:
            ...
        def _adopt_if_due(self, cfg: RepoConfig, number: int, claim: Claim, known: str | None) -> None:
            ...
        def _claimed_elsewhere(self, ticket: str, claim: Claim, state: State) -> None:
            ...
        def _foreign_claim(self, ticket: str, cfg: RepoConfig) -> Claim | None:
            ...
        def _adopt_merged(self, cfg: RepoConfig, number: int, claim: Claim) -> None:
            ...
        def _hand_off(self, ticket: str) -> Step:
            ...
        def _finish_undelivered(self, ticket: str) -> Step:
            ...
        def work(self, ticket: str) -> Step:
            ...
        def _ticket_cost(self, ticket: str) -> float:
            ...
        def _remaining_cost_allowance(self, ticket: str, cfg: RepoConfig) -> float | None:
            ...
        def _cost_stop(self, ticket: str, cfg: RepoConfig) -> Step | None:
            ...
        def _pressure_why(self, heavy: bool = False) -> str:
            ...
        def _protected_unasked(self, cfg: RepoConfig, facts: Mapping[str, object], paths: Sequence[str]) -> list[str]:
            ...
        def _no_room_left(self, ticket: str, cfg: RepoConfig) -> bool:
            ...
        def _draining_why(self) -> str:
            ...
        def _ready_without_room(self, ticket: str) -> bool:
            ...
        def _park_drain(self, ticket: str, why: str) -> Step:
            ...
        def _wait_drain(self, ticket: str, why: str) -> Step:
            ...
        def _host_busy(self, ticket: str, heavy: bool = False) -> Step | None:
            ...
        def _analyse(self, ticket: str, cfg: RepoConfig) -> Step | None:
            ...
        def _release_outside(self, ticket: str, cfg: RepoConfig, key: str, why: str) -> Step:
            ...
        def _edited_since_block(self, ticket: str) -> bool:
            ...
        def _wake_edited(self, ticket: str) -> Step:
            ...
        def _unanalysed_edit(self, ticket: str, key: str) -> Step:
            ...
        def _key(self, facts: Mapping[str, object]) -> str:
            ...
        def _context_text(self, facts: Mapping[str, object]) -> str:
            ...
        def _image_dir(self, ticket: str) -> Path | None:
            ...
        def _images(self, ticket: str, facts: Mapping[str, object]) -> dict[str, bytes]:
            ...
        def _decide_arg(self, cfg: RepoConfig) -> dict[str, Any]:
            ...
        def _prior_arg(self, facts: Mapping[str, object]) -> dict[str, Any]:
            ...
        def _files_arg(self, ticket: str, facts: Mapping[str, object]) -> dict[str, Any]:
            ...
        def _writer_scope(self, facts: Mapping[str, object], mirror: Mirror, cfg: RepoConfig) -> list[str]:
            ...
        def _analysts_ran(self, ticket: str, mark: int, *, answered: bool) -> None:
            ...
        def _analysis(self, facts: Mapping[str, object]) -> Analysis | None:
            ...
        def _unanalysed(self, facts: Mapping[str, object]) -> bool:
            ...
        def _write(self, ticket: str, cfg: RepoConfig, facts: Mapping[str, object]) -> Step | None:
            ...
        def _write_with(
            self, ticket: str, cfg: RepoConfig, facts: Mapping[str, object], task: TaskPackage, mirror: Mirror,
            start: str, runs: int,
        ) -> Step | None:
            ...
        def _refused_in_room(
            self, ticket: str, facts: Mapping[str, object], start: str, patch: bytes, made_by: set[str], why: str
        ) -> Step:
            ...
        def _judge(self, ticket: str, cfg: RepoConfig) -> Step | None:
            ...
        def _review(
            self, ticket: str, cfg: RepoConfig, base: str, head: str, required: int, family: str, paths: Sequence[str]
        ) -> Step | None:
            ...
        def _review_parallel(
            self,
            ticket: str,
            cfg: RepoConfig,
            facts: Mapping[str, object],
            base: str,
            head: str,
            required: int,
            family: str,
            paths: Sequence[str],
            asked: Sequence[checklist.Entry],
            risks: Sequence[str],
            everyone: Sequence[Prior],
            earlier_rounds: Sequence[Any],
            late: bool,
            raised: tuple[Prior, ...],
        ) -> Step | None:
            ...
        def _late_adjudicator(self, facts: Mapping[str, object], reviewer: AgentAdapter) -> AgentAdapter | None:
            ...
        def _rework_since_base(self, ticket: str, since: str, family: str, base: str, head: str = "") -> str:
            ...
        def _rework_only(self, ticket: str, since: str, family: str, base: str, head: str = "") -> bool:
            ...
        def _adjudicate(
            self, ticket: str, cfg: RepoConfig, facts: Mapping[str, object], writer: AgentAdapter, disputes: Sequence[str]  # noqa: E501
        ) -> Step | None:
            ...
        def _withdraw(self, ticket: str, head: str, gone: Sequence[Prior]) -> None:
            ...
        def _owner_context(self, ticket: str) -> str:
            ...
        def _wait_unfixable(self, ticket: str, cfg: RepoConfig, blocked: Sequence[Finding], paths: Sequence[str]) -> Step:  # noqa: E501
            ...
        def _supply_chain(self, cfg: RepoConfig, base: str, head: str) -> list[str]:
            ...
        def _publish(self, ticket: str, cfg: RepoConfig, candidate: Candidate, required: int, writer_family: str) -> Step:  # noqa: E501
            ...
        def _push_and_open(
            self, ticket: str, cfg: RepoConfig, candidate: Candidate, policy: ReviewPolicy, title: str, number: int,
            required: int, writer_family: str,
        ) -> Step:
            ...
        def _verify_specs(self, cfg: RepoConfig, candidate: Candidate) -> list[str]:
            ...
        def _fix_forward_of(self, facts: Mapping[str, object]) -> FixForward | None:
            ...
        def _fix_forward_arg(self, facts: Mapping[str, object], cfg: RepoConfig, paths: Sequence[str]) -> dict[str, Any]:  # noqa: E501
            ...
        def _acceptance_assets(self, facts: Mapping[str, object], cfg: RepoConfig, paths: Sequence[str]) -> list[str]:
            ...
        def _merged_specs(self, cfg: RepoConfig, ticket: str, facts: Mapping[str, object], commit: str) -> list[str]:
            ...
        def settle(self, ticket: str) -> Step:
            ...
        def _people_asked(
            self, ticket: str, cfg: RepoConfig, number: int, head: str, *, allow_bots: bool = True
        ) -> Step | None:
            ...
        def _rework_from_notes(
            self,
            ticket: str,
            cfg: RepoConfig,
            number: int,
            current: Sequence[ReviewNote],
            seen: set[str],
            *,
            remembered: list[str] | None = None,
            backlog: list[dict[str, str]] | None = None,
        ) -> Step:
            ...
        def _has_tests(self, cfg: RepoConfig) -> bool:
            ...
        def _rubric_paths(
            self, cfg: RepoConfig, mirror: Mirror, commit: str, chosen: Sequence[str] = ()
        ) -> list[str]:
            ...
        def _writer_rubric_hint(self, mirror: Mirror, commit: str, paths: Sequence[str]) -> str:
            ...
        def _finding_context_hint(self, mirror: Mirror, commit: str, finding_lines: Sequence[str]) -> str:
            ...
        def _pr_template(self, mirror: Mirror, commit: str) -> str:
            ...
        def _resolve_pending_threads(self, ticket: str, cfg: RepoConfig, facts: Mapping[str, object]) -> None:
            ...
        def _refresh_pr_body_only(
            self, ticket: str, cfg: RepoConfig, facts: Mapping[str, object], pr_body: str
        ) -> Step:
            ...
        def _owner_merged(self, ticket: str) -> Step:
            ...
        def _delivers(self, ticket: str) -> bool:
            ...
        def _rework(self, ticket: str, feedback: list[str], hints: Sequence[str] = ()) -> Step:
            ...
        def _local_review(self, ticket: str, cfg: RepoConfig, number: int, head: str, *, red: bool) -> Step | None:
            ...

        def _trigger_checks(self, ticket: str, cfg: RepoConfig, number: int, head: str) -> None:
            ...
        def _post_trigger_comments(
            self, ticket: str, cfg: RepoConfig, number: int, tag_suffix: str, *, waiting: Sequence[str] = ()
        ) -> bool:
            ...
        def _retry_failed_ci(
            self, ticket: str, cfg: RepoConfig, number: int, head: str, facts: Mapping[str, object]
        ) -> bool:
            ...
        def _ci_pending(self, ticket: str, head: str) -> None:
            ...
        def _base_checks_failed(self, cfg: RepoConfig) -> bool:
            ...
        def _wait_base_red(self, ticket: str, cfg: RepoConfig, counter: str, why: str, *, running: bool) -> Step:
            ...
        def _catch_up_base(self, ticket: str, cfg: RepoConfig, facts: Mapping[str, object]) -> Step | None:
            ...
        def _base_moved(self, ticket: str, cfg: RepoConfig) -> bool:
            ...
        def _sync_base(self, ticket: str, cfg: RepoConfig, *, running: bool, why: str, keep_findings: bool = False) -> Step:  # noqa: E501
            ...
        def _refresh_merge_suite(
            self,
            ticket: str,
            cfg: RepoConfig,
            mirror: Mirror,
            base: str,
            old_head: str,
            facts: Mapping[str, object],
            running: bool,
        ) -> Step:
            ...
        def _adopt(self, ticket: str, update: dict[str, object], reason: str, running: bool) -> Step:
            ...
        def _redo_on_base(
            self, ticket: str, mirror: Mirror, new_base: str, running: bool, what: str, keep_findings: bool = False,
            *, merged_tree: str = "", conflicts: Sequence[str] = (),
        ) -> Step:
            ...
        def _carry_rules_signature(
            self, ticket: str, cfg: RepoConfig, mirror: Mirror, old: tuple[str, str], new: tuple[str, str],
            before: Mapping[str, tuple[object, object]], after: Mapping[str, tuple[object, object]],
        ) -> None:
            ...
        def _approval_of(self, ticket: str, head: str, category: str) -> Mapping[str, object] | None:
            ...
        def _carry_reviews(self, ticket: str, old_head: str, head: str) -> None:
            ...
        def _sync_delta(self, ticket: str, head: str, family: str) -> tuple[str, str] | None:
            ...
        def _ci_feedback(self, ticket: str, cfg: RepoConfig, head: str) -> tuple[list[str], list[str]]:
            ...
        def _ci_feedback_with_reasons(
            self, ticket: str, cfg: RepoConfig, head: str
        ) -> tuple[list[str], list[str], list[str]]:
            ...
        def _verify_feedback(self, ticket: str, head: str) -> tuple[list[str], list[str]]:
            ...
        def _review_rounds(self, ticket: str, *, after: int = 0) -> list[ReviewRound]:
            ...
        def _follow_ups(self, ticket: str, head: str) -> list[str]:
            ...
        def _resume_seq(self, ticket: str, *, fresh: bool = False) -> int:
            ...
        def _earlier_round(self, ticket: str, head: str, family: str = "") -> tuple[str, tuple[Prior, ...]]:
            ...
        def _open_findings(self, ticket: str, head: str) -> list[str]:
            ...
        def _stuck_spots(
            self, ticket: str, rounds_in_a_row: int, *, skip: int = 0
        ) -> tuple[list[ReviewRound], set[tuple[str, str]]]:
            ...
        def _head_at(self, ticket: str, seq: int) -> str:
            ...
        def _family_reset(self, ticket: str, facts: Mapping[str, object], findings: Sequence[str]) -> Step | None:
            ...
        def _stuck(self, ticket: str) -> str:
            ...
        def _triage_stuck(
            self, ticket: str, cfg: RepoConfig, base: str, head: str, paths: Sequence[str], stuck: str
        ) -> Step:
            ...
        def _involved_agents(self, ticket: str, heads: set[str]) -> set[str]:
            ...
        def _defer_stuck(self, ticket: str, head: str, family: str, priors: Sequence[Prior], reason: str) -> bool:
            ...
        def _blocked_after_triage_reset(self, ticket: str, facts: Mapping[str, object], head: str) -> str:
            ...
        def _not_deferrable(
            self, cfg: RepoConfig, paths: Sequence[str], found: Sequence[Finding], risks: Sequence[str] = ()
        ) -> list[str]:
            ...
        def _ask_for_dispute(self, ticket: str) -> None:
            ...
        def _allow_same_family(
            self, cfg: RepoConfig, facts: Mapping[str, object], head: str, family: str, wrote_all: frozenset[str]
        ) -> bool:
            ...
        def _agents_to_ask(
            self, ticket: str, cfg: RepoConfig, head: str, required: int, family: str, asked: Sequence[checklist.Entry],
            findings: Sequence[str], unavailable: AbstractSet[str] = frozenset(),
        ) -> Iterator[AgentAdapter]:
            ...
        def _with_stand_ins(
            self, ticket: str, cfg: RepoConfig, head: str, required: int, family: str, asked: Sequence[checklist.Entry],
            unavailable: AbstractSet[str] = frozenset(),
        ) -> list[AgentAdapter]:
            ...
        def _leaves_no_reviewer(self, contributors: set[str], family: str) -> bool:
            ...
        def _quota_back(self, family: str) -> float:
            ...
        def _quota_out(self, family: str, said: str) -> float:
            ...
        def _all_agents(self) -> tuple[AgentAdapter, ...]:
            ...
        def _agent_config(self, name: str) -> str:
            ...
        def _benched(self, name: str, role: str = "") -> float:
            ...
        def _agent_fault(self, ticket: str, name: str, role: str, why: str) -> float:
            ...
        def _bench_model(self, ticket: str, name: str, role: str, said: str) -> float:
            ...
        def _agent_ok(self, name: str, role: str) -> None:
            ...
        def _seconds_until(self, moment: float) -> int:
            ...
        def _high_risk(self, paths: Sequence[str], cfg: RepoConfig, risks: Sequence[str] = ()) -> bool:
            ...
        def _required_families(
            self, paths: Sequence[str], cfg: RepoConfig, risks: Sequence[str] = (), *,
            facts: Mapping[str, object] | None = None,
        ) -> int:
            ...
        def _lim(self, cfg: RepoConfig) -> Limits:
            ...
        def _wrote(self, facts: Mapping[str, object]) -> str:
            ...
        def _wrote_all(self, facts: Mapping[str, object]) -> frozenset[str]:
            ...
        def _pick_reviewers(
            self, required: int, writer_family: str, also: frozenset[str] = frozenset()
        ) -> list[AgentAdapter]:
            ...
        def _reviewed(self, ticket: str, head: str, family: str, asked: Sequence[checklist.Entry]) -> bool:
            ...
        def _used_up(self, ticket: str, cfg: RepoConfig, facts: Mapping[str, object]) -> bool:
            ...
        def _rounds(self, ticket: str) -> int:
            ...
        def _reviewer_fault(self, ticket: str, why: str) -> Step:
            ...
        def _retry_or_human(
            self, ticket: str, facts: Mapping[str, object], why: str, *, runs: int | None = None, detail: str = ""
        ) -> Step:
            ...
        def _wait_environment(self, ticket: str, kind: diagnosis.FailureClass, why: str) -> Step:
            ...
        def _wait_login(self, ticket: str, agent: str, why: str) -> Step:
            ...
        def _login_ok(self, ticket: str, agent: str) -> None:
            ...
        def _wait_resource(self, ticket: str, why: str, *, seconds: int | None = None) -> Step:
            ...
        def resume_subject(self, ticket: str) -> str:
            ...
        def resume(self, ticket: str, *, fresh: bool = False, approval: str = "", automated: bool = False) -> State:
            ...
        def _refresh_text(self, ticket: str, issue: Issue) -> None:
            ...
        def _refresh_context(self, ticket: str, body: str, *, force: bool = False) -> None:
            ...
        def _refresh_running(self, cfg: RepoConfig) -> None:
            ...
        def _reread(self, ticket: str) -> None:
            ...
        def _gone(self, cfg: RepoConfig, ticket: str, *, fresh: bool) -> str:
            ...
        def _let_go(self) -> None:
            ...
        def issue_gone(self, ticket: str) -> str:
            ...
        def _on_main(self, ticket: str) -> bool:
            ...
        def _release_if_gone(self, ticket: str) -> Step:
            ...
        def _merge_may_have_landed(self, ticket: str) -> bool:
            ...
        def _release(self, ticket: str, why: str) -> Step:
            ...
        def hold_and_release(self, ticket: str, why: str = "taken over by the owner") -> Step:
            ...
        def _halt(self, ticket: str, cfg: RepoConfig) -> Step | None:
            ...
        def _intake_failed(self, cfg: RepoConfig, error: Exception) -> None:
            ...
        def _intake_worked(self, cfg: RepoConfig) -> None:
            ...
        def _mark_rules(self, ticket: str, cfg: RepoConfig, head: str, paths: Sequence[str]) -> bool:
            ...
        def _needs_approval(self, ticket: str, head: str, category: str) -> bool:
            ...
        def _wait_approval(self, ticket: str, category: str, head: str, why: str) -> Step:
            ...
        def merge_subject(self, ticket: str) -> tuple[str, str, str, str]:
            ...
        def grant(self, request: Request) -> None:
            ...
        def _approved(self, ticket: str) -> bool:
            ...
        def _carry_on(self, ticket: str) -> Step:
            ...
        def _wait_human(self, ticket: str, why: str, along: Sequence[tuple[EventKind, Mapping[str, object]]] = ()) -> Step:  # noqa: E501
            ...
        def _epoch(self, ticket: str) -> int:
            ...
        def _notify(self, ticket: str, cause: str, text: str, *, urgent: bool, report_only: bool = False) -> None:
            ...
        def _comment_owner(self, ticket: str, key: str, text: str) -> None:
            ...
        def _retry_comments(self) -> None:
            ...
        def _retry_comment(self, ticket: str) -> Step:
            ...
        def _send_comment(self, ticket: str, cfg: RepoConfig) -> None:
            ...
        def _fact(self, ticket: str, **values: object) -> None:
            ...



@dataclass(frozen=True)
class ReviewRound:
    """One candidate head with a review verdict, and the blocking findings the families gave it."""

    head: str
    findings: tuple[Prior, ...]
    families: frozenset[str] = frozenset()  # every family that gave this head a verdict (findings or not)

    def spots(self) -> set[tuple[str, str]]:
        """The (file, category) places its blocking findings are about."""
        return {(locate(p.finding.path)[0], p.finding.category) for p in self.findings}


FOLLOWUPS_MAX, FOLLOWUP_CHARS = 10, 200  # the ``followups`` fact: at most this many lines of this many characters


def _followups_fact(lines: Sequence[str]) -> list[str]:
    """The ``followups`` fact of a published head: the late review round's lowered findings and the deferred items,
    masked, inert (no mention, link or closing keyword) and bounded, each once, in order."""
    out: list[str] = []
    for line in lines:
        shown = _inert(redact(line.replace("\u200b", "")))[:FOLLOWUP_CHARS]  # inert once, also for inert lines
        if closing_keyword(shown):
            shown = "(a follow-up whose words are in the ledger)"
        if shown and shown not in out:
            out.append(shown)
    return out[:FOLLOWUPS_MAX]


def _falling_to_one(rounds: Sequence[ReviewRound]) -> bool:
    """The blocking findings of ``rounds`` fell strictly from each round to the next, and the newest has one."""
    counts = [len(r.findings) for r in rounds]
    return bool(counts) and counts[-1] == 1 and all(a > b for a, b in zip(counts, counts[1:], strict=False))


def _when(moment: float) -> str:
    return datetime.fromtimestamp(moment, UTC).strftime("%Y-%m-%d %H:%M UTC")


def _shown(text: str) -> str:
    """``text`` as an issue comment shows it as written: ``<host file>`` is not taken for a tag."""
    return text.replace("<", "&lt;").replace(">", "&gt;")


def _irreversible(mirror: Mirror, changes: Sequence[Change]) -> list[str]:
    """Irreversible lines the change adds; a change too large to read through counts as one."""
    try:
        return irreversible.unreadable(changes) + irreversible.scan(irreversible.added_lines(mirror, changes))
    except TooLarge:
        return ["the change is too large to scan for irreversible lines"]


_PATH_SHAPE = re.compile(r"^[\w@+.~\-/\[\]()]+$")


def writer_cannot_fix(finding: Finding, protected: Sequence[str], changed: Sequence[str]) -> str:
    """Why the writer may not make the change a finding asks for, or "": the file is outside the repository, or it
    is a protected file the change does not already touch (a change that touches protected files waits for the
    owner's signed approval anyway, so there the existing flow goes on). Only a plain path counts; prose never does."""
    file = locate(finding.path)[0].strip().strip("`'\"")
    if not file or _PATH_SHAPE.match(file) is None:
        return ""
    if file.startswith(("/", "~")) or ".." in file.split("/"):
        return "outside the repository"
    file = file.removeprefix("./")
    if is_protected(file, protected) and file.casefold() not in {c.casefold() for c in changed}:
        return "protected"
    return ""


def owner_side_note(files: Sequence[str]) -> str:
    """What the writer is told about findings on files it may not change."""
    return (
        "These files are not yours to change: " + ", ".join(files) + ". Do not edit them and do not work around "
        "them elsewhere; the findings on them go to the owner. Say so in your summary."
    )


_FINISH_WALK = (State.MERGED, State.DEPLOYED, State.VERIFIED, State.CLOSED)  # the state machine's way to the end
# The way to ``MERGED`` for a ticket the owner merged by hand, from where it waited (the state machine has no
# shortcut, so the walk names every step; ``MERGED`` itself is moved to by the caller with the merge recorded).
_OWNER_MERGE_WALK = (State.RUNNING, State.PUBLISHED, State.ENQUEUED)
_PROOF_FIRST = ("fix", "feature", "refactor")  # when labels disagree, the kind that demands proof wins


_TRAILING_MARKER = re.compile(r"(?:\A|\n)<!-- op:[0-9a-f]{32} -->\s*\Z")


def _own_note(body: str) -> bool:
    """A note the gate wrote: its tag is the last thing it writes, on a line of its own. A quote-reply carries the
    tag inside a "> " line, in the middle of the owner's own words."""
    return _TRAILING_MARKER.search(body) is not None


def _claimed_why(claim: Claim) -> str:
    return (f"host {claim.host} claims this ticket too (since {claim.claimed_at}); this host stopped working it so "
            "that two hosts never write for one ticket. Resume it here only if the other host no longer works it")



_SCOPE_CONVENTIONAL = re.compile(r"^[a-z]+\(([a-z0-9._/-]{2,40})\):", re.IGNORECASE)
_SCOPE_PATH = re.compile(r"\b((?:apps|packages)/[a-z0-9._-]+(?:/[a-z0-9._-]+)?|features/[a-z0-9._-]+)\b", re.IGNORECASE)


def prerequisites(text: str, patterns: Sequence[str], *, own: int = 0) -> list[int]:
    """The issue numbers ``text`` names as prerequisites: each "#N" that directly follows a match of one of
    ``patterns`` (case ignored, ``^`` at any line start), in the order written, without ``own``."""
    found: dict[int, int] = {}
    for pattern in patterns:
        for lead in re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE):
            listed = _PREREQUISITE_LIST.match(text, lead.end())
            if listed is None or _PREREQUISITE_NEGATED.search(text, max(0, lead.start() - 12), lead.start()):
                continue
            if _PREREQUISITE_BEFORE.match(text, listed.end()):
                continue  # "须在 #N 之前": this ticket comes first
            for number in re.finditer(r"#(\d+)", listed.group(1)):
                n = int(number.group(1))
                if n != own and n not in found:
                    found[n] = listed.start(1) + number.start()
    return sorted(found, key=found.__getitem__)


_SCOPE_FILE = re.compile(r"(?<![\w./:-])((?:[\w-]+/)+[\w.-]+\.[a-z0-9]{1,6})(?![\w/-])", re.IGNORECASE)
_SCOPE_I18N = re.compile(r"(?:\bi18n\b|\blocales?/|\btranslations?\b|多语言|国际化)", re.IGNORECASE)
_SCOPE_OPENAPI = re.compile(r"(?:\bopenapi\b|\bswagger\.json\b)", re.IGNORECASE)
MAX_SCOPE_FILES = 8  # more named files than this: the issue is broad, so only its coarse scope counts


def _scope_tokens(title: str, body: str) -> frozenset[str]:
    """Deterministic module/directory scope tokens for an issue, used to serialize overlapping work on one repo
    while allowing distinct modules (e.g. frontend vs backend) to run in full parallel. Files the issue names
    explicitly (``file:`` tokens, at most ``MAX_SCOPE_FILES``) let two issues that each name different files of
    the same module run side by side, unless both also touch a shared cross-cutting catalog (``hotspot:i18n`` or
    ``hotspot:openapi``) within that module (see ``_scopes_conflict``)."""
    tokens: set[str] = set()
    m = _SCOPE_CONVENTIONAL.match(title.strip())
    if m:
        tokens.add("scope:" + m.group(1).lower())
    sample = f"{title}\n{body[:2000]}"
    for hit in _SCOPE_PATH.findall(sample):
        tokens.add("path:" + hit.lower().rstrip("/"))
    if tokens:
        if 0 < len(files := {hit.lower() for hit in _SCOPE_FILE.findall(sample)}) <= MAX_SCOPE_FILES:
            tokens.update("file:" + f for f in files)
        if _SCOPE_I18N.search(sample):
            tokens.add("hotspot:i18n")
        if _SCOPE_OPENAPI.search(sample):
            tokens.add("hotspot:openapi")
    return frozenset(tokens)


def _scopes_conflict(new: frozenset[str], active: Sequence[frozenset[str]]) -> bool:
    """Whether ``new`` overlaps the scope of any active ticket. Two issues that both name explicit files conflict
    when they share a file OR share a cross-cutting hotspot (e.g. locale JSON or OpenAPI catalog) within the same
    coarse module/directory scope; otherwise (one names no files) the coarse module/directory tokens decide."""
    new_files = {t for t in new if t.startswith("file:")}
    new_hotspots = {t for t in new if t.startswith("hotspot:")}
    new_coarse = new - new_files - new_hotspots
    for other in active:
        other_files = {t for t in other if t.startswith("file:")}
        other_hotspots = {t for t in other if t.startswith("hotspot:")}
        other_coarse = other - other_files - other_hotspots
        if (new_coarse & other_coarse) and (new_hotspots & other_hotspots):
            return True
        if new_files and other_files:
            if new_files & other_files:
                return True
            continue
        if new_coarse & other_coarse:
            return True
    return False


def _kind(issue: Issue) -> str:
    kinds = {KIND_LABELS[label.lower()] for label in issue.labels if label.lower() in KIND_LABELS}
    return next((k for k in _PROOF_FIRST if k in kinds), "fix")


def _collect(room: Sandbox, baseline: str, result: AgentResult) -> bytes:
    """What the writer left in its room. A run that ended early (its own timeout, no quota left, a crash that says
    the quota is used up) is collected too, as far as the room still answers: its unfinished edits are not
    thrown away (SPEC §5.4 rule 9)."""
    end = result.end_reason
    if end is EndReason.COMPLETED:
        return collect_patch(room, baseline)
    if end in (EndReason.TIMEOUT, EndReason.QUOTA) or quota.hit(result):
        try:
            return collect_patch(room, baseline)
        except IsolationError:
            return b""
    return b""


def _seed_of(facts: Mapping[str, object], start: str) -> bytes:
    """The unfinished edits kept from an earlier run, if they were made on the commit this run starts from."""
    raw = facts.get("seed_patch")
    if not isinstance(raw, str) or not raw or facts.get("seed_start") != start:
        return b""
    try:
        return base64.b64decode(raw, validate=True)
    except ValueError:
        return b""


def _list_of_dicts(value: object) -> list[Mapping[str, object]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _inert(text: str) -> str:
    """A reviewer's words made safe for a pull request body: one line, no mention, issue reference, link or markup
    (an ``@name`` would notify, ``fixes #12`` would make the code host refuse the body: broker.open_pull_request)."""
    text = " ".join(text.split())
    for raw, safe in (("@", "@\u200b"), ("#", "#\u200b"), ("://", ":/\u200b/"), ("`", "'"), ("[", "("), ("]", ")"),
                      ("<", "\u2039"), (">", "\u203a"), ("GH-", "GH\u200b-")):  # fmt: skip
        text = text.replace(raw, safe)
    return text


def _texts(value: object) -> list[str]:
    return [str(x) for x in value] if isinstance(value, list) else []


def _env_reset() -> dict[str, object]:
    """The facts that start every environment wait count over (the owner resumed, or the writer made progress)."""
    return {f"env_waits.{kind.value}": 0 for kind in diagnosis.FailureClass}


def _with_evidence(why: str) -> str:
    """``why`` with the end of the failure, unless that is all ``why`` is."""
    shown = diagnosis.evidence(why)
    return why if shown == why.strip() else f"{why[:300]}. The end of the failure: {shown}"


def _reviewers_only(feedback: Sequence[str]) -> bool:
    """The writer's feedback is the reviewers' findings alone (one line that starts with ``REVIEW_NOTE``): the only
    feedback an adjudicator judges, so the only feedback a writer is asked to dispute."""
    return len(feedback) == 1 and feedback[0].startswith(REVIEW_NOTE)


def _one_line_long(text: str, limit: int) -> str:
    return " ".join(str(text).split())[:limit]


def _one_line(text: str) -> str:
    return " ".join(text.split())[:200]


def parse_pr_body(text: str) -> str:
    """Extract and sanitize the last ``<pr-body>...</pr-body>`` block from a writer reply."""
    matches = list(_PR_BODY_TAG.finditer(text or ""))
    if not matches:
        return ""
    raw = redact(matches[-1].group(1).strip())[:PR_BODY_MAX_CHARS]
    if not raw:
        return ""
    clean = _CLOSING_WORD.sub("Refs", raw)
    if closing_keyword(clean):
        clean = re.sub(r"(?i)\b(close[sd]?|fix(?:e[sd])?|resolve[sd]?)\b", "ref", clean)
    return clean
