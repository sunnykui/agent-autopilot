"""Delivery: from the main branch to verified production (SPEC §4.2, §5.2, §6).

One controller pass per repository, after the ticket flow's pass. Targets are promoted in order (Dev,
then production). For each target there is at most one batch in flight: a release (deploy a digest,
wait for every instance to serve it, verify) or a rollback (back to the last verified digest).

Rules carried by the code, not by configuration:

* Every write to a target is an intent first (kind ``deliver``, one key per target, so a deploy and a
  rollback can never be in flight together), with the version the gate itself last wrote as the
  precondition. A target whose declaration differs from what the gate wrote was changed by someone
  else: it is frozen until the owner adopts what is there.
* The batch is recorded before its write is sent and carried to its end after a restart: an accepted
  write is never left unverified, a rejected one is never assumed to have landed.
* Production verification passes only when every instance serves the digest before and after, and
  each template request names the version that answered.
* Migrations are a release boundary and the database never goes backwards: a digest is written to a
  target only when the migrations it carries are exactly those the target's database records.
* A failed or unverified digest is not picked again; a failure is charged to a ticket only when the
  batch holds exactly one change that can explain it, a ticket of this gate; otherwise the target
  and the repository's merges freeze for the owner.
* Merging is held while a failed release is being withdrawn; tickets close only after the issue is
  confirmed closed on the code host.
"""

from __future__ import annotations

import contextlib
import functools
import json
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from autopilot.gate.approvals import approve_hint
from autopilot.gate.broker import CHECKS, PURE_REVERT, Broker, OutcomeUnknown, Refused, revert_branch_of
from autopilot.gate.features import Feature, FeatureMapError, affected, load
from autopilot.gate.mirror import GitError, Identity, Mirror, PatchDoesNotApply
from autopilot.gate.verify import Environment, FeatureVerifier, TemplateRefused, check_template
from autopilot.kernel.interfaces import (
    Builder,
    CheckState,
    DeliveryDriver,
    Forge,
    ForgeTemporaryError,
    Notice,
    Notifier,
    Outcome,
    PreconditionFailed,
    TargetVersion,
    VerifyResult,
)
from autopilot.kernel.ledger import EventKind, IntentStatus, Ledger, LedgerError, Payload, Verdict
from autopilot.kernel.states import State, TransitionError

DELIVER = "deliver"
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"  # git's id of the empty tree
DAY = 86_400.0
MAX_REVERTS = 2  # SPEC §6.2: the same ticket withdrawn twice after merging goes to the owner
HISTORY = 50
HISTORY_KEPT = 1000  # older verified versions kept while a later target still needs them
STALL_SECONDS = 3600  # a later target behind with nothing to do for this long: the owner hears of it


@dataclass(frozen=True)
class Target:
    name: str
    environment: Environment
    converge_seconds: int = 300


@dataclass(frozen=True)
class DeliveryConfig:
    repo: str
    base_branch: str
    targets: tuple[Target, ...]  # in promotion order
    builder: Builder
    driver: DeliveryDriver
    migration_dirs: tuple[str, ...] = ()
    inconclusive_retry_seconds: int = 300
    inconclusive_limit_seconds: int = 1800  # SPEC §6.1: default 30 minutes
    max_rollbacks_per_day: int = 2
    settle_seconds: float = 30.0  # "not on the target" is believed only this long after sending
    max_reconcile_tries: int = 5
    max_write_tries: int = 5


Version = dict[str, Any]  # {"digest", "generation", "sha"}


def target_id(repo: str, target: str) -> str:
    return f"delivery:{repo}:{target}"


def repo_id(repo: str) -> str:
    return f"delivery:{repo}"


@dataclass
class Delivery:
    ledger: Ledger
    forge: Forge
    broker: Broker
    mirrors: Callable[[str], Mirror]
    verifiers: Callable[[str], FeatureVerifier]
    repos: Mapping[str, DeliveryConfig]
    notifier: Notifier
    identity: Identity
    clock: Callable[[], float] = time.time
    slots: int = 1
    new_id: Callable[[], str] = field(default=lambda: uuid.uuid4().hex)
    held: Callable[[str], str] = lambda repo: ""  # why nothing may move in a repository (its policy is unknown)

    def landed(self, repo: str) -> str:
        """The commit the repository's first target last verified live ("" if none): what acceptance after merge
        watches, so that a round deferred for "not deployed yet" runs when the deployment lands."""
        cfg = self.repos.get(repo)
        if cfg is None or not cfg.targets:
            return ""
        version = _version(self._facts(target_id(repo, cfg.targets[0].name)).get("verified"))
        return str(version["sha"]) if version is not None else ""

    # -- pass ---------------------------------------------------------------

    def run_once(self) -> None:
        self._owner_requests()
        for cfg in self.repos.values():
            if not self.held(cfg.repo):
                self._guarded(cfg, "pass", functools.partial(self._repo, cfg))

    def _guarded(self, cfg: DeliveryConfig, where: str, step: Callable[[], None]) -> None:
        """One step's trouble stops neither the other steps nor the other repositories; the owner hears of a
        fault that persists (once a day per kind, so a lasting fault is not forgotten)."""
        try:
            step()
        except ForgeTemporaryError:
            return  # the code host is busy; nothing was decided
        except Exception as error:  # noqa: BLE001
            why = f"{where}: {type(error).__name__}: {error}"[:300]
            self.ledger.record(
                EventKind.GATE_DECISION, None, {"gate": DELIVER, "repo": cfg.repo, "decision": "fault", "note": why}
            )
            day = int(self.clock() // DAY)
            self._notify(
                f"{cfg.repo}:fault:{where}:{type(error).__name__}:{day}", f"{cfg.repo}: delivery fault", why, True
            )

    def merge_hold(self, repo: str) -> str:
        """Why merges in ``repo`` wait, or "" (read by the ticket flow before every merge). Derived from the
        freezes and the revert under way, never kept separately, so it cannot drift from them."""
        cfg = self.repos.get(repo)
        if cfg is None:
            return ""
        reasons = [
            f"{target.name} frozen: {reason}"
            for target in cfg.targets
            for reason, entry in self._freezes(target_id(repo, target.name)).items()
            if isinstance(entry, dict) and entry.get("hold")
        ]
        for target in cfg.targets:
            batch = self._facts(target_id(repo, target.name)).get("batch")
            if isinstance(batch, dict) and (batch.get("phase") == "failed" or batch.get("blame")):
                reasons.append(f"a failed release on {target.name} is being handled")
        revert = self._facts(repo_id(repo)).get("revert")
        if isinstance(revert, dict):
            reasons.append(f"withdrawing {revert.get('ticket')} after a failed release")
        return "; ".join(reasons)

    def _repo(self, cfg: DeliveryConfig) -> None:
        mirror = self.mirrors(cfg.repo)
        main = mirror.fetch(self.forge, cfg.repo, cfg.base_branch)
        self._guarded(cfg, "merge-shas", lambda: self._fill_merge_shas(cfg))
        self._guarded(cfg, "revert", lambda: self._revert_step(cfg, main))
        for index, target in enumerate(cfg.targets):
            self._guarded(cfg, target.name, functools.partial(self._target, cfg, target, index, main))
        self._guarded(cfg, "tickets", lambda: self._advance_tickets(cfg))

    # -- one target -----------------------------------------------------------

    def _target(self, cfg: DeliveryConfig, target: Target, index: int, main: str) -> None:
        tid = target_id(cfg.repo, target.name)
        for reason, entry in self._freezes(tid).items():  # first, whatever happens below
            if isinstance(entry, dict):
                self._freeze_notice(cfg, target, reason, entry)
        if not self._reconcile(cfg, target):
            return
        facts = self._facts(tid)
        batch = facts.get("batch")
        if isinstance(batch, dict):
            self._advance(cfg, target, batch)
            return
        if facts.get("freezes"):
            self._check_migration_freeze(cfg, target)
            return
        observed = cfg.driver.observe(target.name)
        known = _version(facts.get("known"))
        if not _same(observed.declared, known):
            self._freeze(
                cfg,
                target,
                "outside",
                "the target declares a version the gate did not write "
                f"({_show(observed.declared)}; the gate wrote {_show(known)}). To accept it as the gate's record: "
                + approve_hint("adopt", cfg.repo, target.name),
            )
            return
        sha = self._candidate(cfg, target, index, main, facts)
        started = self._release(cfg, target, index, facts, known, sha)
        if index > 0:
            self._watch_stall(cfg, target, index, facts, moving=started)

    def _release(
        self,
        cfg: DeliveryConfig,
        target: Target,
        index: int,
        facts: Mapping[str, object],
        known: Version | None,
        sha: str | None,
    ) -> bool:
        """Start a release of ``sha`` if everything allows it. True when a release started."""
        tid = target_id(cfg.repo, target.name)
        if sha is None or (known is not None and known["sha"] == sha):
            return False
        digest = cfg.builder.build(cfg.repo, sha)
        failed = facts.get("failed")
        if isinstance(failed, list) and digest in failed:
            return False  # SPEC §6.1: a failed or unverified digest is not deployed again by itself
        if index > 0 and not self._same_artifact(cfg, target, index, sha, digest):
            return False
        if target.environment.kind == "prod" and not self._production_checks(cfg, target, sha):
            return False
        if known is not None and known["digest"] == digest:
            self._save(tid, known={**known, "sha": sha})  # a change that did not change the artifact
            verified = _version(facts.get("verified"))
            if verified is not None and verified["digest"] == digest:
                self._verified(cfg, target, {**verified, "sha": sha})
            return True
        if not self._migrations_ok(cfg, target, sha, rollback=False):
            return False
        self._start(cfg, target, "release", {"digest": digest, "sha": sha}, _version(facts.get("verified")))
        return True

    def _watch_stall(self, cfg: DeliveryConfig, target: Target, index: int, facts: Mapping[str, object],
                     *, moving: bool) -> None:  # fmt: skip
        """A later target that stays behind what the target before it verified, with nothing frozen and
        nothing under way, is a wedge the owner hears about (once per verified version)."""
        tid = target_id(cfg.repo, target.name)
        verified = _version(self._facts(target_id(cfg.repo, cfg.targets[index - 1].name)).get("verified"))
        known = _version(facts.get("known"))
        behind = (
            verified is not None
            and (known is None or known.get("sha") != verified["sha"])
            and not moving
            and not self._facts(repo_id(cfg.repo)).get("revert")
        )
        if not behind:
            if facts.get("stalled_since"):
                self._save(tid, stalled_since=None)
            return
        assert verified is not None
        since = _float(facts.get("stalled_since"))
        if not since:
            self._save(tid, stalled_since=self.clock())
        elif self.clock() - since >= STALL_SECONDS:
            self._notify(
                f"{cfg.repo}:{target.name}:stalled:{verified['sha']}",
                f"{cfg.repo}: {target.name} is not catching up",
                f"{cfg.targets[index - 1].name} verified {str(verified['sha'])[:12]} "
                f"{int((self.clock() - since) // 60)} minutes ago and {target.name} has nothing it may release "
                f"(it runs {str((known or {}).get('sha') or 'an unknown commit')[:12]}). The owner looks: "
                "autopilot delivery status shows both.",
                True,
            )

    def _same_artifact(self, cfg: DeliveryConfig, target: Target, index: int, sha: str, digest: str) -> bool:
        """SPEC §6.1: a later target gets the very artifact the target before it verified."""
        source = cfg.targets[index - 1]
        history = _list(self._facts(target_id(cfg.repo, source.name)).get("history"))
        verified = {str(v.get("sha")): str(v.get("digest")) for v in history if isinstance(v, dict)}
        if verified.get(sha, digest) == digest:
            return True
        self._freeze(
            cfg,
            target,
            "artifact",
            f"building {sha[:12]} again gave {digest[:19]}, but {source.name} verified {verified[sha][:19]}; "
            "only the verified artifact may be promoted. The build is not reproducible; the owner looks.",
        )
        return False

    def _production_checks(self, cfg: DeliveryConfig, target: Target, sha: str) -> bool:
        """Production is verified by at least one signed check on every release: the map needs a baseline
        entry with a production template (SPEC §6.2), or nothing would be checked at all."""
        try:
            features = load(self.mirrors(cfg.repo), sha)
        except FeatureMapError as error:
            why = f"the feature map at {sha[:12]} cannot be used: {error}"
        else:
            if any(f.baseline and _runnable(f, target.environment) for f in features):
                return True
            why = (
                f"the feature map at {sha[:12]} has no baseline entry with a production check, so a release to "
                f"{target.name} could not be verified"
            )
        self._notify(
            f"{cfg.repo}:{target.name}:no-checks:{sha}",
            f"{cfg.repo}: {target.name} waits for production checks",
            f"{why}. Nothing is promoted until the map on {cfg.base_branch} has one.",
            True,
        )
        return False

    def _candidate(
        self, cfg: DeliveryConfig, target: Target, index: int, main: str, facts: Mapping[str, object]
    ) -> str | None:
        """What this target should run next. Dev follows the main branch, later targets follow what the
        target before them verified; a migration commit is always released on its own (SPEC §6.2)."""
        mirror = self.mirrors(cfg.repo)
        known = _version(facts.get("known"))
        start = known["sha"] if known is not None else None
        if index == 0:
            # First contact, or adopted from an unknown commit: the main branch as it is.
            line = [main] if not start else mirror.first_parents(start, main) if mirror.is_ancestor(start, main) else []
            ready = set(line)
        else:
            source = self._facts(target_id(cfg.repo, cfg.targets[index - 1].name))
            history = [v["sha"] for v in _list(source.get("history")) if isinstance(v, dict)]
            verified = _version(source.get("verified"))
            if verified is None:
                return None
            if not start:
                if _float(verified.get("at")) <= _float(facts.get("adopted_at")):
                    return None  # adopted without knowing its commit: wait for a newer verified version
                line = [verified["sha"]]
            elif mirror.is_ancestor(start, verified["sha"]):
                line = mirror.first_parents(start, verified["sha"])
            else:
                return None
            ready = set(history)
            if self._facts(repo_id(cfg.repo)).get("revert"):
                return None  # a failed change is being withdrawn: nothing is promoted meanwhile
        if not line:
            return None
        limit = line
        applied: frozenset[str] | None = None
        read = False
        for position, commit in enumerate(line):
            if not self._touches_migrations(cfg, commit):
                continue
            if not read:
                applied, read = cfg.driver.applied_migrations(target.name), True
            # The migration commit ends a batch. Code before it goes first, unless this database already
            # records the migration: then that code would be older than the database, so the batch runs up
            # to the migration commit itself.
            ahead = position == 0 or self._already_applied(cfg, commit, applied)
            # Nothing before the migration was verified upstream (the target before this one went straight
            # to the migration commit): the migration commit itself is the next step, or this target would
            # wait for something that can never come.
            if not ahead and not any(c in ready for c in line[:position]):
                ahead = True
            limit = line[: position + 1] if ahead else line[:position]
            break
        choices = [c for c in limit if c in ready]
        return choices[-1] if choices else None

    def _touches_migrations(self, cfg: DeliveryConfig, commit: str) -> bool:
        if not cfg.migration_dirs:
            return False
        return any(_migration(path, cfg.migration_dirs) for path in self._own_paths(cfg, commit))

    def _already_applied(self, cfg: DeliveryConfig, commit: str, applied: frozenset[str] | None) -> bool:
        """The commit only adds migrations, and the target's database records every one of them."""
        if applied is None:
            return False
        parent = self.mirrors(cfg.repo).parent(commit)
        before = self._migrations_at(cfg, parent) if parent else {}
        names = {
            _migration_name(path, cfg.migration_dirs)
            for path in self._own_paths(cfg, commit)
            if _migration(path, cfg.migration_dirs)
        }
        return bool(names) and not (names & set(before)) and names <= applied

    def _own_paths(self, cfg: DeliveryConfig, commit: str) -> list[str]:
        """What one commit changed against its first parent (everything it holds, for a root commit)."""
        mirror = self.mirrors(cfg.repo)
        return mirror.changed_paths(mirror.parent(commit) or EMPTY_TREE, commit)

    def _migrations_at(self, cfg: DeliveryConfig, sha: str) -> dict[str, str]:
        mirror = self.mirrors(cfg.repo)
        found: dict[str, str] = {}
        for folder in cfg.migration_dirs:
            for path, blob in mirror.files_under(sha, folder).items():
                name = path[len(folder.rstrip("/")) + 1 :]
                if not name.startswith("."):
                    found[name] = blob
        return found

    def _migrations_ok(self, cfg: DeliveryConfig, target: Target, sha: str, *, rollback: bool) -> bool:
        """SPEC §6.4: the digest's migrations must be exactly what the target's database records."""
        if not cfg.migration_dirs:
            return True
        carried = frozenset(self._migrations_at(cfg, sha))
        applied = cfg.driver.applied_migrations(target.name)
        if applied is None:
            self._notify(
                f"{cfg.repo}:{target.name}:migrations-unreadable:{int(self.clock() // 3600)}",
                f"{cfg.repo}: {target.name} migration record unreadable",
                "Deployment waits until the target's migration record can be read.",
                False,
            )
            return False
        missing, extra = carried - applied, applied - carried
        if extra:
            # The database is ahead of this code: never deployed automatically (SPEC §6.4 "只进不退").
            self._freeze(
                cfg,
                target,
                "migration-ahead",
                f"{target.name} has migrations {sorted(extra)} that "
                f"{sha[:12]} does not carry; {'rolling back' if rollback else 'deploying'} it could break "
                "the database. The owner decides.",
            )
            return False
        if missing:
            self._freeze(
                cfg,
                target,
                "migration",
                f"waiting for the owner to apply {sorted(missing)} on "
                f"{target.name}; deployment resumes by itself once its migration record shows them.",
                extra={"sha": sha},
            )
            return False
        return True

    def _check_migration_freeze(self, cfg: DeliveryConfig, target: Target) -> None:
        """The migration freeze lifts by itself when the record shows every migration of the waiting digest."""
        tid = target_id(cfg.repo, target.name)
        freezes = self._facts(tid).get("freezes")
        if not isinstance(freezes, dict) or "migration" not in freezes:
            return
        detail = freezes["migration"]
        sha = str(detail.get("sha", "")) if isinstance(detail, dict) else ""
        applied = cfg.driver.applied_migrations(target.name)
        if sha and applied is not None and frozenset(self._migrations_at(cfg, sha)) <= applied:
            self._unfreeze(cfg, target, "migration", "the migration record now shows the migrations")

    # -- batches --------------------------------------------------------------

    def _start(
        self,
        cfg: DeliveryConfig,
        target: Target,
        kind: str,
        new: Mapping[str, str],
        previous: Version | None,
        *,
        blame: Mapping[str, object] | None = None,
    ) -> None:
        tid = target_id(cfg.repo, target.name)
        known = _version(self._facts(tid).get("known"))
        generation = (int(known["generation"]) if known else 0) + 1
        batch: dict[str, Any] = {
            "id": self.new_id(),
            "kind": kind,
            "phase": "write",
            "op": None,
            "started": self.clock(),
            "new": {"digest": new["digest"], "sha": new["sha"], "generation": generation},
            "expected": known,
            "previous": previous,
            "blame": dict(blame or {}),
        }
        if kind == "release":
            batch["manifest"] = self._manifest(cfg, target, previous, new["sha"])
        self._save(tid, batch=batch)
        self._write(cfg, target, batch)

    def _write(self, cfg: DeliveryConfig, target: Target, batch: dict[str, Any]) -> None:
        tid = target_id(cfg.repo, target.name)
        new, expected = batch["new"], batch["expected"]
        op = self.ledger.prepare_intent(
            DELIVER,
            f"{cfg.repo}:{target.name}",
            generation=self.ledger.generation(),
            precondition=json.dumps(expected, sort_keys=True),
            detail={"repo": cfg.repo, "env": target.name, "batch": batch["id"], "new": new, "expected": expected},
        )
        batch["op"] = op
        self._save(tid, batch=batch)
        self.ledger.begin_send(op)
        try:
            cfg.driver.write(target.name, _tv(new), expected=_tv(expected) if expected else None)
        except PreconditionFailed:
            self.ledger.fail_intent(op, {"rejected": "the target no longer declares the expected version"})
            self._save(tid, batch=None)
            self._freeze(
                cfg,
                target,
                "outside",
                f"{target.name} was changed by someone else before the gate's "
                f"{batch['kind']} could be written; nothing was written. The owner looks.",
            )
            return
        except Exception:  # noqa: BLE001 - outcome unknown: reconciliation against the target settles it
            return
        self.ledger.complete_intent(op, {"written": True})
        self._written(cfg, target, batch)
        self._advance(cfg, target, batch)  # instances may already serve it

    def _written(self, cfg: DeliveryConfig, target: Target, batch: dict[str, Any]) -> None:
        batch.update(phase="converge", deadline=self.clock() + target.converge_seconds)
        if batch["kind"] == "rollback":
            # Counted in the same write that records the rollback, so a crash cannot lose the count.
            recent = [*self._recent_rollbacks(cfg, target), self.clock()]
            self._save(target_id(cfg.repo, target.name), known=batch["new"], batch=batch, rollbacks=recent)
            self._check_rollbacks(cfg, target)
        else:
            self._save(target_id(cfg.repo, target.name), known=batch["new"], batch=batch)

    def _reconcile(self, cfg: DeliveryConfig, target: Target) -> bool:
        """Settle this target's open write against the target itself. True when nothing is open."""
        key = f"{cfg.repo}:{target.name}"
        for intent in self.ledger.unresolved_intents():
            if intent.kind != DELIVER or intent.target != key:
                continue
            if intent.status is IntentStatus.NEEDS_HUMAN:
                self._freeze(
                    cfg,
                    target,
                    "unknown-write",
                    f"whether a write to {target.name} landed cannot be determined; the owner looks.",
                )
                return False
            if intent.status is IntentStatus.PREPARED:
                self.ledger.fail_intent(intent.op_id, {"reason": "never sent"})
                continue
            detail = self.ledger.intent_detail(intent.op_id)
            declared = cfg.driver.observe(target.name).declared
            if _same(declared, _version(detail.get("new"))):
                self.ledger.complete_intent(intent.op_id, {"found_on_target": True})
            elif _same(declared, _version(detail.get("expected"))):
                if (self.ledger.seconds_since_send(intent.op_id) or 0.0) < cfg.settle_seconds:
                    return False
                self.ledger.fail_intent(intent.op_id, {"reason": "not on the target"})
            else:
                self.ledger.reconcile_undecided(intent.op_id, max_tries=cfg.max_reconcile_tries)
                return False
        return True

    def _advance(self, cfg: DeliveryConfig, target: Target, batch: dict[str, Any]) -> None:
        tid = target_id(cfg.repo, target.name)
        phase = batch["phase"]
        if phase == "failed":
            self._after_failure(cfg, target, batch)
            return
        if phase == "write":
            status = self.ledger.intent(batch["op"]).status if batch.get("op") else IntentStatus.FAILED
            if status is IntentStatus.DONE:
                self._written(cfg, target, batch)
            elif status is IntentStatus.FAILED:
                tries = _int(batch.get("tries")) + (1 if batch.get("op") else 0)
                if tries >= cfg.max_write_tries:
                    self._freeze(
                        cfg,
                        target,
                        "write",
                        f"the {batch['kind']} of {batch['new']['digest'][:19]} to {target.name} could not be "
                        f"written in {tries} tries; nothing was written. The owner looks.",
                    )
                    self._save(tid, batch=None)
                    return
                batch = {**batch, "tries": tries}
                self._save(tid, batch=batch)
                self._write(cfg, target, batch)  # provably not written: send it again
            return
        observed = cfg.driver.observe(target.name)
        if not _same(observed.declared, batch["new"]):
            self._save(tid, batch=None)
            self._freeze(
                cfg,
                target,
                "outside",
                f"{target.name} was changed by someone else during the gate's "
                f"{batch['kind']} of {batch['new']['digest'][:19]}; the owner looks.",
            )
            return
        if phase == "converge":
            if observed.converged:
                if batch["kind"] == "rollback":
                    self._rolled_back(cfg, target, batch)
                    return
                batch["phase"] = "verify"
                self._save(tid, batch=batch)
                self._verify(cfg, target, batch, converged=True)
            elif self.clock() > float(batch["deadline"]):
                serving = ", ".join(f"{k}={str(v)[:19]}" for k, v in sorted(observed.serving.items()))
                why = f"{target.name} did not converge on {batch['new']['digest'][:19]} in time (serving: {serving})"
                if batch["kind"] == "rollback":
                    self._freeze(
                        cfg,
                        target,
                        "environment",
                        f"{why}. The previous verified version does not "
                        "come up either: an environment fault, charged to no ticket.",
                    )
                    self._save(tid, batch=None, failed=self._failed(tid, batch["new"]["digest"]))
                else:
                    self._fail(cfg, target, batch, why, functional=False)
        elif phase == "verify":
            self._verify(cfg, target, batch, converged=observed.converged)

    def _verify(self, cfg: DeliveryConfig, target: Target, batch: dict[str, Any], *, converged: bool) -> None:
        tid = target_id(cfg.repo, target.name)
        if float(batch.get("next_try", 0)) > self.clock():
            return
        sha, digest = batch["new"]["sha"], batch["new"]["digest"]
        try:
            features = load(self.mirrors(cfg.repo), sha)
        except FeatureMapError as error:
            self._fail(cfg, target, batch, f"the feature map at {sha[:12]} cannot be used: {error}", functional=False)
            return
        env = target.environment
        verifier = self.verifiers(cfg.repo)
        if env.kind == "dev":
            selected: Sequence[Feature] = features
            results = verifier.dev(selected, sha, env)
        else:
            changed = batch.get("manifest", {}).get("changed")
            selected = affected(features, changed) if isinstance(changed, list) else features
            results = verifier.prod(selected, env)
            results = {name: _require_served(result, digest) for name, result in results.items()}
        after = cfg.driver.observe(target.name)
        stable = converged and _same(after.declared, batch["new"]) and after.converged
        if not stable:
            results = {
                n: VerifyResult(Outcome.INCONCLUSIVE, r.served_digest, "the target changed during verification")
                for n, r in results.items()
            }
        self._save(
            tid,
            verification={
                "batch": batch["id"],
                "sha": sha,
                "digest": digest,
                "at": self.clock(),
                "results": {
                    n: {"outcome": r.outcome.value, "served": r.served_digest, "detail": r.detail[-600:]}
                    for n, r in results.items()
                },
            },
        )
        failing = sorted(n for n, r in results.items() if r.outcome is Outcome.FAIL)
        unsure = sorted(n for n, r in results.items() if r.outcome is Outcome.INCONCLUSIVE)
        if failing:
            tails = "; ".join(f"{n}: {results[n].detail[-300:]}" for n in failing)
            self._fail(
                cfg, target, batch, f"verification failed on {target.name}: {tails}", functional=True, failing=failing
            )
        elif unsure or not stable:
            since = float(batch.get("unsure_since") or self.clock())
            if self.clock() - since >= cfg.inconclusive_limit_seconds:
                self._fail(
                    cfg,
                    target,
                    batch,
                    f"{target.name}: could not tell whether {', '.join(unsure)} work "
                    f"for {cfg.inconclusive_limit_seconds // 60} minutes",
                    functional=False,
                    blame=False,
                )
                return
            batch.update(unsure_since=since, next_try=self.clock() + cfg.inconclusive_retry_seconds)
            self._save(tid, batch=batch)
        else:
            self._verified(cfg, target, batch["new"])
            self._save(tid, batch=None)

    def _verified(self, cfg: DeliveryConfig, target: Target, version: Version) -> None:
        tid = target_id(cfg.repo, target.name)
        history = [v for v in _list(self._facts(tid).get("history")) if isinstance(v, dict)]
        entry = {**version, "at": self.clock()}
        self._save(tid, verified=entry, history=self._trim(cfg, target, [*history, entry]))

    def _trim(self, cfg: DeliveryConfig, target: Target, history: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """The recent entries, plus older ones a later target has not passed yet: it can only be given
        what this target verified (a target waiting at a migration needs that exact commit later)."""
        if len(history) <= HISTORY:
            return history
        mirror = self.mirrors(cfg.repo)
        later = cfg.targets[cfg.targets.index(target) + 1 :]
        reached = [str((_version(self._facts(target_id(cfg.repo, t.name)).get("known")) or {}).get("sha") or "")
                   for t in later]  # fmt: skip

        def needed(entry: Mapping[str, Any]) -> bool:
            return any(not sha or not mirror.is_ancestor(str(entry.get("sha")), sha) for sha in reached)

        older = [v for v in history[:-HISTORY] if needed(v)]
        return [*older[-HISTORY_KEPT:], *history[-HISTORY:]]

    def _fail(
        self,
        cfg: DeliveryConfig,
        target: Target,
        batch: dict[str, Any],
        why: str,
        *,
        functional: bool,
        failing: Sequence[str] = (),
        blame: bool = True,
    ) -> None:
        """The release failed or could not be verified: keep the digest from coming back, roll back to the
        last verified version, and charge the failure to a ticket only when that is clear (SPEC §6.2, §6.3)."""
        tid = target_id(cfg.repo, target.name)
        digest = batch["new"]["digest"]
        culprit = self._culprit(cfg, batch, failing, functional=functional) if blame else None
        charge = {"why": why[:1500], "failing": list(failing), "culprit": culprit, "batch": batch["id"]}
        # One write holds the verdict and everything still to do about it; _after_failure works from it, so a
        # crash at any later point repeats the remaining steps instead of losing them.
        failure = {**batch, "phase": "failed", "charge": charge, "functional": functional, "blame_on": blame}
        self._save(tid, failed=self._failed(tid, digest), batch=failure)
        self.ledger.record(
            EventKind.GATE_DECISION,
            None,
            {
                "gate": DELIVER,
                "repo": cfg.repo,
                "target": target.name,
                "decision": "release_failed",
                "digest": digest,
                "note": why[:1000],
            },
        )
        self._after_failure(cfg, target, failure)

    def _after_failure(self, cfg: DeliveryConfig, target: Target, batch: dict[str, Any]) -> None:
        """The rest of a failure, from the persisted batch: charge it (now, or once the rollback converges)
        and roll back to the last verified version; the rollback batch replaces this one."""
        tid = target_id(cfg.repo, target.name)
        charge = batch["charge"]
        functional, blame = bool(batch.get("functional")), bool(batch.get("blame_on"))
        why = str(charge.get("why", ""))
        previous = _version(batch.get("previous"))
        can_roll_back = previous is not None and cfg.driver.capabilities().conditional_write
        if (functional or not can_roll_back) and not batch.get("charged"):
            self._charge(cfg, target, charge if blame else {**charge, "culprit": None}, quiet=not blame)
            batch = {**batch, "charged": True}
            self._save(tid, batch=batch)
        if not functional and not blame and can_roll_back:
            self._notify(
                f"{cfg.repo}:{target.name}:unverified:{batch['id']}",
                f"{cfg.repo}: {target.name} not verified, rolled back",
                why[:600],
                True,
            )
        if can_roll_back and previous is not None and self._migrations_ok(cfg, target, previous["sha"], rollback=True):
            # A release that never came up is charged only once the previous version is back (SPEC §6.1).
            self._start(cfg, target, "rollback", previous, previous, blame=charge if not functional and blame else None)
            return
        if not self._frozen(tid, "migration-ahead"):
            self._freeze(
                cfg,
                target,
                "unverified",
                f"{why}. No automatic rollback is possible "
                f"({'no verified version to go back to' if previous is None else 'the driver cannot'}"
                "); an unverified version is live.",
            )
        self._save(tid, batch=None)

    def _rolled_back(self, cfg: DeliveryConfig, target: Target, batch: dict[str, Any]) -> None:
        tid = target_id(cfg.repo, target.name)
        charge = batch.get("blame")
        if isinstance(charge, dict) and charge:
            self._charge(cfg, target, charge, quiet=False)  # repeatable: a crash before the next line redoes it
        self._check_rollbacks(cfg, target)
        self._save(tid, batch=None)

    def _check_rollbacks(self, cfg: DeliveryConfig, target: Target) -> None:
        recent = self._recent_rollbacks(cfg, target)
        lifted = _float(self._facts(target_id(cfg.repo, target.name)).get("rollbacks_lifted"))
        if len(recent) >= cfg.max_rollbacks_per_day and recent[-1] > lifted:
            self._freeze(
                cfg,
                target,
                "rollbacks",
                f"{target.name} was rolled back "
                f"{len(recent)} times within a day; automatic promotion waits for the owner.",
            )

    def _charge(self, cfg: DeliveryConfig, target: Target, charge: Mapping[str, Any], *, quiet: bool) -> None:
        culprit = charge.get("culprit")
        why = str(charge.get("why", ""))
        if isinstance(culprit, str) and culprit:
            self._begin_revert(cfg, culprit, why)
            return
        if quiet:
            return
        self._freeze(
            cfg,
            target,
            "unclear",
            f"{why[:800]}. The failure cannot be pinned on one ticket of this "
            "gate; automatic promotion and merging wait for the owner.",
            hold=True,
        )

    def _culprit(
        self, cfg: DeliveryConfig, batch: Mapping[str, Any], failing: Sequence[str], *, functional: bool
    ) -> str | None:
        """The one ticket that explains the failure, or None. Clear only when exactly one change in the batch
        could have caused it, that change is a ticket of this gate, nothing else unexplained is in the batch,
        and it carries no migration."""
        manifest = batch.get("manifest")
        if not isinstance(manifest, dict) or manifest.get("external"):
            return None
        changes = manifest.get("tickets")
        if not isinstance(changes, dict) or not changes:
            return None
        if functional:
            features = {f.name: f for f in load(self.mirrors(cfg.repo), batch["new"]["sha"])}
            hits = [
                t
                for t, paths in changes.items()
                if any(features[n].touched_by(paths) for n in failing if n in features)
            ]
        else:
            hits = list(changes)
        if len(hits) != 1:
            return None
        ticket = str(hits[0])
        facts = self.ledger.facts(ticket)
        if facts.get("migration") or any(_migration(p, cfg.migration_dirs) for p in changes[ticket]):
            return None
        return ticket

    def _manifest(self, cfg: DeliveryConfig, target: Target, previous: Version | None, sha: str) -> dict[str, Any]:
        """What the batch holds, kept with it: every change since the last verified version (SPEC §6.2)."""
        mirror = self.mirrors(cfg.repo)
        start = previous["sha"] if previous is not None else None
        # First release to a target: no history to blame, so nothing in it can be charged to one ticket.
        commits = mirror.first_parents(start, sha) if start else [sha]
        by_merge = self._merges(cfg)
        tickets: dict[str, list[str]] = {}
        external: list[str] = []
        for commit in commits:
            paths = self._own_paths(cfg, commit)
            if commit in by_merge and start:
                tickets[by_merge[commit]] = paths
            elif commit not in self._revert_commits(cfg):
                external.append(commit)  # on a first release: everything before it counts as unexplained
        changed = mirror.changed_paths(start, sha) if start else None
        return {"from": start, "commits": commits, "tickets": tickets, "external": external, "changed": changed}

    def _merges(self, cfg: DeliveryConfig) -> dict[str, str]:
        out: dict[str, str] = {}
        for ticket in self.ledger.tickets():
            if self.ledger.ticket_repo(ticket) == cfg.repo:
                sha = self.ledger.facts(ticket).get("merge_sha")
                if isinstance(sha, str) and sha:
                    out[sha] = ticket
        return out

    def _revert_commits(self, cfg: DeliveryConfig) -> set[str]:
        done = self._facts(repo_id(cfg.repo)).get("reverted")
        return {str(v.get("sha")) for v in done if isinstance(v, dict)} if isinstance(done, list) else set()

    # -- reverts (SPEC §6.3) --------------------------------------------------

    def _begin_revert(self, cfg: DeliveryConfig, ticket: str, why: str) -> None:
        rid = repo_id(cfg.repo)
        current = self._facts(rid).get("revert")
        if isinstance(current, dict) and current.get("ticket") == ticket:
            return  # already under way (a repeated step after a crash)
        if current:
            self._freeze(
                cfg, cfg.targets[0], "unclear", f"another failure while a revert is under way: {why[:600]}", hold=True
            )
            return
        merge_sha = str(self.ledger.facts(ticket).get("merge_sha", ""))
        state = self.ledger.ticket(ticket).state
        if not merge_sha or state not in (State.MERGED, State.DEPLOYED, State.VERIFIED, State.ROLLED_BACK):
            self._freeze(
                cfg, cfg.targets[0], "unclear", f"{ticket} cannot be withdrawn automatically ({state.value})", hold=True
            )
            return
        # The record first: it holds merging by itself, and the revert step moves the ticket if a crash
        # comes before the move below.
        self._save(rid, revert={"ticket": ticket, "merge_sha": merge_sha, "why": why[:1500], "phase": "build"})
        self._mark_rolled_back(ticket, why)
        self._notify(
            f"{cfg.repo}:revert:{ticket}:{merge_sha}",
            f"{cfg.repo}: withdrawing {ticket}",
            f"{why[:600]}\nThe gate takes the change back out of {cfg.base_branch} and gives the ticket a new attempt.",
            False,
        )

    def _revert_step(self, cfg: DeliveryConfig, main: str) -> None:
        rid = repo_id(cfg.repo)
        revert = self._facts(rid).get("revert")
        if not isinstance(revert, dict):
            # A ticket the owner sent back after a revert was given up: try to withdraw it again.
            for ticket in self.ledger.tickets(State.ROLLED_BACK):
                if self.ledger.ticket_repo(ticket) == cfg.repo:
                    self._begin_revert(cfg, ticket, "sent back by the owner to be withdrawn")
                    return
            return
        ticket = str(revert["ticket"])
        mirror = self.mirrors(cfg.repo)
        phase = revert["phase"]
        if phase != "merged":
            self._mark_rolled_back(ticket, str(revert["why"]))
        if phase == "build":
            try:
                tree = mirror.revert_tree(main, str(revert["merge_sha"]))
            except (PatchDoesNotApply, GitError) as error:
                self._abandon_revert(cfg, ticket, f"{ticket} cannot be withdrawn cleanly: {error}")
                return
            issue = self.ledger.facts(ticket).get("issue", "?")
            message = (
                f"Revert {ticket} after a failed release\n\nTakes {str(revert['merge_sha'])[:12]} back out.\n\n"
                f"Refs #{issue}"
            )
            head = mirror.commit(tree, main, message, self.identity, when=int(self.clock()))
            # The light gate's mechanical half: this commit's tree is exactly main minus that change.
            self.ledger.record_evidence(
                ticket,
                PURE_REVERT,
                head,
                Verdict.PASS,
                detail={"onto": main, "reverts": revert["merge_sha"], "tree": tree},
            )
            generation = self.ledger.generation()
            self.broker.push_revert(cfg.repo, ticket, head, generation=generation)
            opened = self.broker.open_pull_request(
                cfg.repo,
                revert_branch_of(ticket),
                cfg.base_branch,
                ticket_id=ticket,
                issue=_int(issue),
                title=f"Revert {ticket} after a failed release",
                summary=str(revert["why"])[:3000],
                generation=generation,
                revert=True,
            )
            if self.ledger.ticket(ticket).state is State.ROLLED_BACK:
                self.ledger.move_ticket(ticket, State.REVERTING, reason=f"revert pull request #{opened.number}")
            self._save(rid, revert={**revert, "phase": "checks", "onto": main, "head": head, "pull": opened.number})
        elif phase == "checks":
            pull = self.forge.pull_request(cfg.repo, int(revert["pull"]))
            if pull is not None and pull.merged and pull.merge_sha:
                self._save(rid, revert={**revert, "phase": "merged", "sha": pull.merge_sha})
                return
            if main != revert["onto"] or pull is None or pull.head_sha != revert["head"]:
                self._save(rid, revert={**revert, "phase": "build"})  # main moved: build it again on the new tip
                return
            checks = self.forge.check_state(cfg.repo, str(revert["head"]), cfg.base_branch)
            if checks is CheckState.PENDING:
                return
            if checks is not CheckState.PASSED:
                self._abandon_revert(
                    cfg, ticket, f"the revert of {ticket} did not pass the required checks ({checks.value})"
                )
                return
            self.ledger.record_evidence(ticket, CHECKS, str(revert["head"]), Verdict.PASS)
            if self.forge.branch_head(cfg.repo, cfg.base_branch) != revert["onto"]:
                self._save(rid, revert={**revert, "phase": "build"})
                return
            try:
                sha = self.broker.merge_revert(
                    cfg.repo,
                    int(revert["pull"]),
                    cfg.base_branch,
                    ticket_id=ticket,
                    generation=self.ledger.generation(),
                )
            except OutcomeUnknown:
                return
            except Refused as error:
                self._abandon_revert(cfg, ticket, f"merging the revert of {ticket} was refused: {error}")
                return
            self._save(rid, revert={**revert, "phase": "merged", "sha": sha})
        elif phase == "merged":
            self._reverted(cfg, ticket, revert)

    def _mark_rolled_back(self, ticket: str, why: str) -> None:
        if self.ledger.ticket(ticket).state in (State.MERGED, State.DEPLOYED, State.VERIFIED):
            self.ledger.move_ticket(ticket, State.ROLLED_BACK, reason=why[:300])

    def _abandon_revert(self, cfg: DeliveryConfig, ticket: str, why: str) -> None:
        """The gate cannot take the change out by itself: merging stays held (by the freeze), the ticket waits
        for the owner, and the revert record goes last, so a crash in between repeats these steps."""
        self._freeze(cfg, cfg.targets[0], "unclear", f"{why}; the owner looks.", hold=True)
        state = self.ledger.ticket(ticket)
        if state.state in (State.ROLLED_BACK, State.REVERTING):
            self.ledger.move_ticket(
                ticket, State.WAITING_HUMAN, wake=f"owner:{ticket}", reason=f"cannot be withdrawn: {why}"[:300]
            )
        self._save(repo_id(cfg.repo), revert=None)

    def _reverted(self, cfg: DeliveryConfig, ticket: str, revert: Mapping[str, Any]) -> None:
        rid = repo_id(cfg.repo)
        facts = self.ledger.facts(ticket)
        count = _int(facts.get("reverts")) + 1
        state = self.ledger.ticket(ticket).state
        if state is State.ROLLED_BACK:
            self.ledger.move_ticket(ticket, State.REVERTING, reason="reverted")
            state = State.REVERTING
        if state is State.REVERTING and facts.get("merge_sha"):
            feedback = [
                f"Your change was merged, then failed after release and was taken back out: "
                f"{str(revert['why'])[:1500]} Fix the cause; the verification that failed must pass."
            ]
            self.ledger.record(
                EventKind.FACT,
                ticket,
                {
                    "reverts": count,
                    "merge_sha": "",
                    "head": "",
                    "base": "",
                    "pull": "",
                    "feedback": feedback,
                    "hints": [],
                    "writer_failures": 0,
                    "writer_verify_refusals": 0,
                },
            )
        if state is State.REVERTING:
            count = _int(self.ledger.facts(ticket).get("reverts"))
            try:
                if count >= MAX_REVERTS:
                    self.ledger.move_ticket(
                        ticket,
                        State.WAITING_HUMAN,
                        wake=f"owner:{ticket}",
                        reason=f"withdrawn {count} times after merging (SPEC §6.2)",
                    )
                else:
                    self.ledger.move_ticket(
                        ticket, State.RUNNING, reason="new attempt after revert", slot_limit=self.slots
                    )
            except LedgerError:
                return  # no free slot yet: try again next pass
        done = self._facts(rid).get("reverted")
        record = {"ticket": ticket, "sha": revert.get("sha"), "of": revert["merge_sha"], "at": self.clock()}
        self._save(rid, revert=None, reverted=[*(done if isinstance(done, list) else []), record][-HISTORY:])

    # -- tickets --------------------------------------------------------------

    def _fill_merge_shas(self, cfg: DeliveryConfig) -> None:
        """Tickets merged before merge commits were recorded: read the commit from the code host once."""
        for ticket in self.ledger.tickets(State.MERGED, State.DEPLOYED, State.VERIFIED):
            if self.ledger.ticket_repo(ticket) != cfg.repo:
                continue
            facts = self.ledger.facts(ticket)
            if facts.get("merge_sha") or not facts.get("pull"):
                continue
            pull = self.forge.pull_request(cfg.repo, _int(facts["pull"]))
            if pull is not None and pull.merged and pull.merge_sha:
                self.ledger.record(EventKind.FACT, ticket, {"merge_sha": pull.merge_sha})

    def _advance_tickets(self, cfg: DeliveryConfig) -> None:
        """Ticket states follow what the targets verified (derived again on every pass, so a crash loses nothing)."""
        mirror = self.mirrors(cfg.repo)
        first = self._facts(target_id(cfg.repo, cfg.targets[0].name))
        last = self._facts(target_id(cfg.repo, cfg.targets[-1].name))
        deployed, dev_ok, done = (
            _version(first.get("known")),
            _version(first.get("verified")),
            _version(last.get("verified")),
        )
        for ticket in self.ledger.tickets(State.MERGED, State.DEPLOYED, State.VERIFIED):
            if self.ledger.ticket_repo(ticket) != cfg.repo:
                continue
            facts = self.ledger.facts(ticket)
            sha = str(facts.get("merge_sha", ""))
            if not sha or facts.get("fix_forward_wait"):
                continue  # a failed live acceptance waits for a slot to be fixed: it is not carried on meanwhile
            state = self.ledger.ticket(ticket).state

            def contains(version: Version | None, sha: str = sha) -> bool:
                return version is not None and mirror.is_ancestor(sha, str(version["sha"]))

            try:
                if state is State.MERGED and contains(deployed) and not first.get("batch"):
                    self.ledger.move_ticket(ticket, State.DEPLOYED, reason=f"on {cfg.targets[0].name}")
                    state = State.DEPLOYED
                if state is State.DEPLOYED and contains(dev_ok):
                    self.ledger.move_ticket(ticket, State.VERIFIED, reason=f"verified on {cfg.targets[0].name}")
                    state = State.VERIFIED
                if state is State.VERIFIED and contains(done):
                    self._close(cfg, ticket)
            except TransitionError:
                continue

    def _close(self, cfg: DeliveryConfig, ticket: str) -> None:
        """Close the issue on the code host first, then the ticket (SPEC §4.2: only the gate closes)."""
        issue = self.ledger.facts(ticket).get("issue")
        if issue is not None:
            try:
                self.broker.close_issue(cfg.repo, _int(issue), ticket_id=ticket, generation=self.ledger.generation())
            except (OutcomeUnknown, LedgerError):
                return  # reconciliation settles it; the ticket closes on a later pass
            if not self.forge.issue_closed(cfg.repo, _int(issue)):
                return
        self.ledger.move_ticket(ticket, State.CLOSED, reason=f"verified on {cfg.targets[-1].name}")

    # -- freezes and holds (SPEC §6.3) ---------------------------------------

    def _freeze(
        self,
        cfg: DeliveryConfig,
        target: Target,
        reason: str,
        why: str,
        *,
        hold: bool = False,
        extra: Mapping[str, object] | None = None,
    ) -> None:
        tid = target_id(cfg.repo, target.name)
        freezes = dict(self._freezes(tid))
        if reason in freezes:
            return
        entry: dict[str, Any] = {"why": why[:1500], "since": self.clock(), "hold": hold, **(extra or {})}
        batch = self._facts(tid).get("batch")
        freezes[reason] = entry
        self._save(tid, freezes=freezes)
        self.ledger.record(
            EventKind.GATE_DECISION,
            None,
            {
                "gate": DELIVER,
                "repo": cfg.repo,
                "target": target.name,
                "decision": "freeze",
                "reason": reason,
                "note": why[:500],
                "batch": batch.get("id") if isinstance(batch, dict) else None,
            },
        )
        self._freeze_notice(cfg, target, reason, entry)

    def _freeze_notice(self, cfg: DeliveryConfig, target: Target, reason: str, entry: Mapping[str, Any]) -> None:
        """Same key every time, so sending it again on each pass reaches the owner once even after a crash."""
        release = (
            "It lifts by itself."
            if reason == "migration"
            else approve_hint("release", cfg.repo, target.name, reason)
        )
        self._notify(
            f"{cfg.repo}:{target.name}:freeze:{reason}:{int(_float(entry.get('since')))}",
            f"{cfg.repo}: {target.name} frozen ({reason})",
            f"{entry.get('why', '')}\n{release}",
            True,  # every freeze waits for someone: a migration for the owner to apply, the rest for a look
        )

    def _unfreeze(
        self, cfg: DeliveryConfig, target: Target, reason: str, why: str, *, receipt: Payload | None = None,
        changes: Payload | None = None,
    ) -> None:  # fmt: skip
        """Lift one freeze; ``receipt`` (the owner's release) is recorded in the same transaction, so the
        freeze is never gone without it."""
        tid = target_id(cfg.repo, target.name)
        freezes = dict(self._freezes(tid))
        events: list[tuple[EventKind, str | None, Payload]] = [(EventKind.FACT, tid, changes)] if changes else []
        if freezes.pop(reason, None) is not None:
            decision = {"gate": DELIVER, "repo": cfg.repo, "target": target.name, "decision": "unfreeze",
                        "reason": reason, "note": why}  # fmt: skip
            events += [(EventKind.FACT, tid, {"freezes": freezes}), (EventKind.GATE_DECISION, None, decision)]
        if receipt is not None:
            events.append((EventKind.HUMAN_ACTION, None, receipt))
        if events:
            self.ledger.record_all(events)

    def release_subject(self, repo: str, target: str, reason: str, *, adopt: bool = False) -> str:
        """What the owner's approval to lift a freeze binds (SPEC §6.3): this freeze (when it began), the head
        of the base branch now, and for ``adopt`` the exact version the target declares now."""
        return self._release_view(repo, target, reason, adopt=adopt)[0]

    def _release_view(self, repo: str, target: str, reason: str, *, adopt: bool) -> tuple[str, Any, str]:
        """The subject, the one observation of the target it was made from, and the head of the base branch."""
        cfg = self.repos[repo]
        if target not in [t.name for t in cfg.targets]:
            raise KeyError(f"{repo} has no target {target}")
        freezes = self._freezes(target_id(repo, target))
        if reason not in freezes:
            raise KeyError(f"{target} is not frozen for {reason!r} (frozen for: {sorted(freezes) or 'nothing'})")
        since = repr(_float(freezes[reason].get("since")))  # whole: a freeze within the same second differs
        main = self.mirrors(repo).resolve(f"refs/heads/{cfg.base_branch}")
        declared = cfg.driver.observe(target).declared
        if not adopt:
            return f"{since} {main}", declared, main
        version = "nothing" if declared is None else f"{declared.digest}@{declared.release_generation}"
        return f"{since} {main} {version}", declared, main

    def release(
        self, repo: str, target: str, reason: str, *, adopt: bool = False, subject: str | None = None,
        approval: str = "",
    ) -> str:  # fmt: skip
        """The owner lifts a freeze (recorded as their action). ``adopt``: accept what the target declares now
        as the gate's own record (after someone else deployed). ``subject``: what the owner approved; the
        release happens only if that still holds."""
        cfg = self.repos[repo]
        chosen = next((t for t in cfg.targets if t.name == target), None)
        if chosen is None:
            raise KeyError(f"{repo} has no target {target}")
        tid = target_id(repo, target)
        if reason not in self._freezes(tid):
            raise KeyError(
                f"{target} is not frozen for {reason!r} (frozen for: {sorted(self._freezes(tid)) or 'nothing'})"
            )
        # One observation of the target: what is checked against the approval is what gets adopted.
        now, declared, main = self._release_view(repo, target, reason, adopt=adopt)
        if subject is not None and now != subject:
            raise KeyError("things moved since the approval was asked for (freeze, base branch or declared version)")
        for intent in self.ledger.unresolved_intents():
            if (
                intent.kind == DELIVER
                and intent.target == f"{repo}:{target}"
                and intent.status is IntentStatus.NEEDS_HUMAN
            ):
                landed = _same(declared, _version(self.ledger.intent_detail(intent.op_id).get("new")))
                close = self.ledger.complete_intent if landed else self.ledger.fail_intent
                close(intent.op_id, {"settled_by_owner": True, "landed": landed})
        changes: dict[str, object] = {}  # written with the unfreeze and the receipt: all of it or none
        if adopt:
            known = _version(self._facts(tid).get("known"))
            sha = (
                known["sha"]
                if known is not None and declared is not None and known["digest"] == declared.digest
                else self._sha_of(cfg, declared.digest) if declared is not None else ""
            )
            adopted = (
                None
                if declared is None
                else {"digest": declared.digest, "generation": declared.release_generation, "sha": sha}
            )
            # A version of unknown content is replaced only by what the target before it verifies from now on,
            # never by something it verified earlier: that could be older than what the target now runs.
            if sha:
                changes.update(known=adopted, batch=None, adopted_at=None)
            else:
                # The last verified version may be older than what now runs: it is no rollback point any more.
                changes.update(known=adopted, batch=None, adopted_at=self.clock(), verified=None)
        # Release-time re-verification (SPEC §6.3): the failed digests may be tried again.
        changes["failed"] = []
        if reason == "rollbacks":  # the rollbacks the owner has seen do not freeze the target again
            changes["rollbacks_lifted"] = max(self._recent_rollbacks(cfg, chosen), default=0.0)
        receipt = {"action": "delivery_release", "repo": repo, "target": target, "reason": reason, "adopt": adopt,
                   "main": main, "approval": approval}  # fmt: skip
        self._unfreeze(cfg, chosen, reason, "released by the owner", receipt=receipt, changes=changes)
        return f"{repo} {target}: {reason} lifted"

    def _sha_of(self, cfg: DeliveryConfig, digest: str) -> str:
        """The commit the gate built ``digest`` from, if any target of this repository has run it."""
        for target in cfg.targets:
            facts = self._facts(target_id(cfg.repo, target.name))
            for version in [facts.get("known"), facts.get("verified"), *_list(facts.get("history"))]:
                if isinstance(version, dict) and version.get("digest") == digest and version.get("sha"):
                    return str(version["sha"])
        return ""

    def request(
        self, repo: str, target: str, reason: str, *, adopt: bool = False, subject: str | None = None,
        approval: str = "",
    ) -> None:  # fmt: skip
        """The owner's approved request to lift a freeze. Recorded now, applied by the scheduler on its next
        pass (if ``subject`` still holds then), so the ledger keeps a single writer of delivery state."""
        cfg = self.repos[repo]
        if target not in [t.name for t in cfg.targets]:
            raise KeyError(f"{repo} has no target {target}")
        self.ledger.record(
            EventKind.HUMAN_ACTION,
            None,
            {
                "action": "delivery_request",
                "id": self.new_id(),
                "repo": repo,
                "target": target,
                "reason": reason,
                "adopt": adopt,
                "subject": subject,
                "approval": approval,
            },
        )

    def _owner_requests(self) -> None:
        facts = self._facts("delivery")
        events = self.ledger.events(kind=EventKind.HUMAN_ACTION)
        if facts.get("handled_seq") is None:
            # Earlier versions kept ids and applied requests in order: everything up to the last one they
            # handled was handled, even if its id has since been dropped from their list.
            done = set(_list(facts.get("handled")))
            seqs = [
                e.seq for e in events if e.payload.get("action") == "delivery_request" and e.payload.get("id") in done
            ]
            self._save("delivery", handled_seq=max(seqs, default=0))
            facts = self._facts("delivery")
        after = _int(facts.get("handled_seq"))
        for event in events:
            payload = event.payload
            if event.seq <= after or payload.get("action") != "delivery_request":
                continue
            try:
                note = self.release(
                    str(payload["repo"]),
                    str(payload["target"]),
                    str(payload["reason"]),
                    adopt=bool(payload.get("adopt")),
                    subject=None if payload.get("subject") is None else str(payload.get("subject")),
                )
            except Exception as error:  # noqa: BLE001 - told to the owner; the next request is not held up
                note = f"not applied: {type(error).__name__}: {error}"[:500]
            self._notify(f"delivery-request:{payload.get('id')}", "owner request applied", note, False)
            # Consumed in ledger order, after the owner was told (a crash in between repeats the request,
            # which then reports that there is nothing to lift), so an old request never lifts a later freeze.
            self._save("delivery", handled_seq=event.seq)

    def status(self) -> list[dict[str, Any]]:
        out = []
        for cfg in self.repos.values():
            for target in cfg.targets:
                facts = self._facts(target_id(cfg.repo, target.name))
                out.append(
                    {
                        "repo": cfg.repo,
                        "target": target.name,
                        "known": facts.get("known"),
                        "verified": facts.get("verified"),
                        "batch": facts.get("batch"),
                        "freezes": facts.get("freezes") or {},
                        "failed": facts.get("failed") or [],
                    }
                )
            out.append(
                {
                    "repo": cfg.repo,
                    "holds": self.merge_hold(cfg.repo),
                    "revert": self._facts(repo_id(cfg.repo)).get("revert"),
                }
            )
        return out

    def _freezes(self, tid: str) -> Mapping[str, Any]:
        freezes = self._facts(tid).get("freezes")
        return freezes if isinstance(freezes, dict) else {}

    def _frozen(self, tid: str, reason: str) -> bool:
        return reason in self._freezes(tid)

    # -- small helpers ----------------------------------------------------------

    def _recent_rollbacks(self, cfg: DeliveryConfig, target: Target) -> list[float]:
        stamps = self._facts(target_id(cfg.repo, target.name)).get("rollbacks")
        now = self.clock()
        return [float(s) for s in stamps if now - float(s) < DAY] if isinstance(stamps, list) else []

    def _failed(self, tid: str, digest: str) -> list[str]:
        failed = self._facts(tid).get("failed")
        current = [str(d) for d in failed] if isinstance(failed, list) else []
        return current if digest in current else [*current, digest][-HISTORY:]

    def _facts(self, key: str) -> dict[str, object]:
        return self.ledger.facts(key)

    def _save(self, key: str, **values: object) -> None:
        self.ledger.record(EventKind.FACT, key, values)

    def _notify(self, key: str, title: str, body: str, urgent: bool) -> None:
        with contextlib.suppress(Exception):  # a notice that cannot be sent must not undo a decision
            self.notifier.notify(Notice(key, title, body, urgent))


def _version(value: object) -> Version | None:
    if isinstance(value, dict) and isinstance(value.get("digest"), str) and "generation" in value:
        return dict(value)
    return None


def _tv(version: Mapping[str, Any]) -> TargetVersion:
    return TargetVersion(str(version["digest"]), int(version["generation"]))


def _same(declared: TargetVersion | None, version: Mapping[str, Any] | None) -> bool:
    if declared is None or version is None:
        return declared is None and version is None
    return declared.digest == version["digest"] and declared.release_generation == int(version["generation"])


def _show(version: object) -> str:
    if isinstance(version, TargetVersion):
        return f"{version.digest[:19]} generation {version.release_generation}"
    if isinstance(version, dict):
        return f"{str(version.get('digest'))[:19]} generation {version.get('generation')}"
    return "nothing"


def _require_served(result: VerifyResult, digest: str) -> VerifyResult:
    """A production check counts only when the instance that answered names the expected version."""
    if result.served_digest == digest or result.outcome is Outcome.FAIL and result.served_digest in (None, digest):
        return result
    return VerifyResult(
        Outcome.INCONCLUSIVE,
        result.served_digest,
        f"answered by {result.served_digest or 'an unnamed version'}, not {digest[:19]}: {result.detail}",
    )


def _runnable(feature: Feature, environment: Environment) -> bool:
    """The feature has a production check the verification room will actually run."""
    if not feature.prod_template:
        return False
    try:
        check_template(feature, environment)
    except TemplateRefused:
        return False
    return True


def _migration_name(path: str, folders: Sequence[str]) -> str:
    """The migration's name as the database records it: its path below the migration folder."""
    for folder in folders:
        prefix = folder.rstrip("/") + "/"
        if path.startswith(prefix):
            return path[len(prefix) :]
    return path


def _migration(path: str, folders: Sequence[str]) -> bool:
    """A migration file: under a migration folder, not a dot file (``.keep`` and the like)."""
    return _under(path, folders) and not path.rsplit("/", 1)[-1].startswith(".")


def _under(path: str, folders: Sequence[str]) -> bool:
    return any(path.startswith(folder.rstrip("/") + "/") for folder in folders)


def _list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _int(value: object) -> int:
    try:
        return int(str(value))
    except ValueError:
        return 0


def _float(value: object) -> float:
    try:
        return float(str(value)) if value is not None else 0.0
    except ValueError:
        return 0.0
