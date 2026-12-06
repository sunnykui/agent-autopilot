"""Fake implementations of every plugin interface, for testing modules in isolation."""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from autopilot.kernel.interfaces import (
    AgentCapabilities,
    AgentEvent,
    AgentResult,
    Budget,
    ChangeSet,
    CheckResult,
    DeliveryCapabilities,
    EndReason,
    Finding,
    Mode,
    Notice,
    Outcome,
    PreconditionFailed,
    Role,
    RunOutcome,
    Severity,
    TargetObservation,
    TargetVersion,
    TaskPackage,
    Usage,
    VerifyRequest,
    VerifyResult,
)


@dataclass
class FakeSession:
    script: tuple[AgentEvent, ...]
    outcome: AgentResult
    cancelled: bool = False

    def events(self) -> Iterator[AgentEvent]:
        for event in self.script:
            if self.cancelled:
                return
            yield event

    def cancel(self) -> None:
        self.cancelled = True

    def result(self) -> AgentResult:
        if self.cancelled:
            return AgentResult(EndReason.CANCELLED, self.outcome.usage)
        return self.outcome


@dataclass
class FakeAgent:
    name: str = "fake-agent"
    family: str = "fake-family"
    script: tuple[AgentEvent, ...] = (AgentEvent("message", "done"),)
    end_reason: EndReason = EndReason.COMPLETED
    started: list[TaskPackage] = field(default_factory=list)

    def capabilities(self) -> AgentCapabilities:
        return AgentCapabilities(family=self.family, reports_usage=True, read_only_mode=True)

    def start(self, task: TaskPackage, workdir: Path, budget: Budget) -> FakeSession:
        self.started.append(task)
        usage = Usage(known=True, input_tokens=1, output_tokens=1, cost_usd=0.0, source="fake")
        return FakeSession(self.script, AgentResult(self.end_reason, usage, "done"))


@dataclass
class FakePathCheck:
    """Flags changes touching any path under ``prefix``."""

    prefix: str
    name: str = "fake-path-check"
    severity: Severity = Severity.REDLINE
    mode: Mode = Mode.BLOCK

    def applies(self, change: ChangeSet) -> bool:
        return bool(change.paths)

    def run(self, change: ChangeSet) -> CheckResult:
        hits = tuple(Finding(p, f"touches {self.prefix}") for p in change.paths if p.startswith(self.prefix))
        return CheckResult(Outcome.FAIL if hits else Outcome.PASS, hits)


@dataclass
class FakeDelivery:
    """In-memory deploy targets with conditional writes."""

    name: str = "fake-delivery"
    conditional: bool = True
    targets: dict[str, TargetVersion] = field(default_factory=dict)

    def capabilities(self) -> DeliveryCapabilities:
        return DeliveryCapabilities(conditional_write=self.conditional)

    def observe(self, target: str) -> TargetObservation:
        declared = self.targets.get(target)
        serving = frozenset({declared.digest}) if declared else frozenset()
        return TargetObservation(declared, serving, converged=True)

    def write(self, target: str, new: TargetVersion, *, expected: TargetVersion | None) -> None:
        if self.conditional and self.targets.get(target) != expected:
            raise PreconditionFailed(target)
        self.targets[target] = new


@dataclass
class FakeVerifier:
    name: str = "fake-verifier"
    outcome: Outcome = Outcome.PASS
    seen: list[VerifyRequest] = field(default_factory=list)

    def verify(self, request: VerifyRequest) -> VerifyResult:
        self.seen.append(request)
        return VerifyResult(self.outcome, served_digest=request.expected_digest)


@dataclass
class FakeSandbox:
    role: Role
    exit_code: int
    commands: list[tuple[str, ...]] = field(default_factory=list)
    closed: bool = False

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout_seconds: int,
        env: Mapping[str, str] | None = None,
        stdin: bytes = b"",
    ) -> RunOutcome:
        if self.closed:
            raise RuntimeError("sandbox is closed")
        self.commands.append(tuple(argv))
        return RunOutcome(self.exit_code, timed_out=False, stdout=stdin, stderr=b"")

    def close(self) -> None:
        self.closed = True


@dataclass
class FakeIsolation:
    name: str = "fake-isolation"
    exit_code: int = 0
    opened: list[FakeSandbox] = field(default_factory=list)

    def open(self, role: Role) -> FakeSandbox:
        sandbox = FakeSandbox(role, self.exit_code)
        self.opened.append(sandbox)
        return sandbox


@dataclass
class FakeNotifier:
    """Delivers each cause once, like a real channel must."""

    name: str = "fake-notifier"
    sent: list[Notice] = field(default_factory=list)

    def notify(self, notice: Notice) -> None:
        if all(n.dedupe_key != notice.dedupe_key for n in self.sent):
            self.sent.append(notice)


@dataclass
class FakeRoutine:
    name: str = "fake-routine"
    every_seconds: float = 60.0
    last_run: float | None = None

    def due(self, now: float) -> bool:
        return self.last_run is None or now - self.last_run >= self.every_seconds

    def run(self, now: float) -> None:
        self.last_run = now
