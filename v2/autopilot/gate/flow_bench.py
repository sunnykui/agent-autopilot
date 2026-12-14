"""Model quota windows and agent/model benching extracted from TicketFlow."""

from __future__ import annotations

import math

from autopilot.gate import diagnosis, quota
from autopilot.gate.flow_types import (
    BENCH_ANALYSIS,
    BENCH_KEY,
    BENCH_REVIEW,
    BENCH_SECONDS,
    BENCH_WORK,
    QUOTA_KEY,
    _FlowBase,
    _one_line,
    _when,
)
from autopilot.kernel import locks
from autopilot.kernel.interfaces import (
    AgentAdapter,
    Notice,
)
from autopilot.kernel.ledger import EventKind
from autopilot.kernel.redact import redact


class FlowBenchMixin(_FlowBase):
    # -- quota --------------------------------------------------------------

    def _quota_back(self, family: str) -> float:
        """When a model family that is out of quota is back (recorded by whichever ticket found it out), or 0."""
        until = self.ledger.facts(f"{QUOTA_KEY}:{family}").get(QUOTA_KEY)
        if isinstance(until, bool) or not isinstance(until, (int, float)):
            return 0.0
        return float(until) if until > self.clock() else 0.0

    def _quota_out(self, family: str, said: str) -> float:
        """Record, for every ticket on this host, that ``family`` is out of quota until the reset time in ``said``
        (the fixed resource wait when it names none); returns when it is back."""
        with locks.held(self.ledger.lock_path(QUOTA_KEY)):
            now = self.clock()
            until = max(
                quota.reset_time(said, now) or now + self.limits.resource_wait_seconds,
                self._quota_back(family),
            )
            self.ledger.record(EventKind.FACT, f"{QUOTA_KEY}:{family}", {QUOTA_KEY: until, "said": said[-300:]})
            return until

    # -- agents that keep failing ------------------------------------------------

    def _all_agents(self) -> tuple[AgentAdapter, ...]:
        """Every agent configured on this host across all roles."""
        return (
            self.writer, *self.backup_writers, *self.review_agents, *self.analysts, *self.analyst_routers,
            *(a for group in self.analyst_tiers.values() for a in group), *self.triagers,
            *((self.retro_agent,) if self.retro_agent is not None else ()),
        )

    def _agent_config(self, name: str) -> str:
        """Current configuration digest of agent ``name`` (empty when not configured here)."""
        for agent in self._all_agents():
            if agent.name == name:
                return agent.capabilities().config
        return ""

    def _benched(self, name: str, role: str = "") -> float:
        """When agent ``name``'s bench in ``role`` (any role when "") ends, or 0 when it is not benched."""
        out = 0.0
        for one in (role,) if role else (BENCH_REVIEW, BENCH_ANALYSIS, BENCH_WORK):
            fact = self.ledger.facts(f"{BENCH_KEY}:{one}:{name}")
            until = fact.get("until")
            cfg = fact.get("config")
            if isinstance(cfg, str) and cfg != self._agent_config(name):
                continue  # its configuration changed since the model bench (operator fixed agents.toml and restarted)
            if not isinstance(until, bool) and isinstance(until, (int, float)) and until > self.clock():
                out = max(out, float(until))
        return out

    def _agent_fault(self, ticket: str, name: str, role: str, why: str) -> float:
        """Count one failed run of agent ``name`` in ``role`` (a timeout, a crash, no usable answer); the caller counts
        one attempt once, its retry included. The environment's trouble (``diagnosis.classify``: the network, a room,
        a login) is not the model's fault and is not counted. The ``bench_after_faults``-th fault in a row within
        ``BENCH_SECONDS`` benches it for ``BENCH_SECONDS``, for every ticket on this host, with a gate decision
        ``agent_benched``, but only when those faults come from at least two tickets (one hard ticket is not the
        model's fault either); returns when the bench ends (0: not benched). Only the last ``bench_after_faults``
        faults are kept, so the record stays small. The record is shared by the ticket workers: it is read and written
        under the bench lock, so one worker's success is never overwritten by another's older list."""
        limit = self.limits.bench_after_faults
        if limit <= 0 or diagnosis.classify(why).environment:
            return 0.0
        now, key = self.clock(), f"{BENCH_KEY}:{role}:{name}"
        with locks.held(self.ledger.lock_path(BENCH_KEY)):
            raw = self.ledger.facts(key).get("faults")
            kept = [f for f in (raw if isinstance(raw, list) else []) if isinstance(f, dict)
                    and not isinstance(at := f.get("at"), bool) and isinstance(at, (int, float))
                    and now - at < BENCH_SECONDS]  # fmt: skip
            window = max(limit, 2)
            faults = [*kept, {"at": now, "ticket": ticket}][-window:]
            if len(faults) < limit or len({str(f.get("ticket")) for f in faults}) < 2:
                self.ledger.record(EventKind.FACT, key, {"faults": faults})
                return 0.0
            until = now + BENCH_SECONDS
            self.ledger.record_all([
                (EventKind.FACT, key, {"faults": [], "until": until, "config": None}),
                (EventKind.GATE_DECISION, ticket, {"gate": "flow", "decision": "agent_benched", "agent": name,
                                                   "role": role, "until": until, "faults": len(faults),
                                                   "note": redact(why)[:300]}),
            ])  # fmt: skip
        return until

    def _bench_model(self, ticket: str, name: str, role: str, said: str) -> float:
        """Agent ``name``'s configured model cannot be used (``diagnosis.model_unavailable``): benched in ``role`` at
        once for ``BENCH_SECONDS``, for every ticket on this host, and the owner is told once per agent and model
        (the fix is in the agents file, not in any ticket). Returns when the bench ends."""
        model = diagnosis.model_unavailable(said) or "?"
        cfg = self._agent_config(name)
        now, key = self.clock(), f"{BENCH_KEY}:{role}:{name}"
        with locks.held(self.ledger.lock_path(BENCH_KEY)):
            until = self._benched(name, role)
            if until:
                return until
            until = now + BENCH_SECONDS
            self.ledger.record_all([
                (EventKind.FACT, key, {"faults": [], "until": until, "model": model, "config": cfg}),
                (EventKind.GATE_DECISION, ticket, {"gate": "flow", "decision": "agent_benched", "agent": name,
                                                   "role": role, "until": until, "faults": 0,
                                                   "note": redact(f"model {model} cannot be used: {said}")[:300]}),
            ])  # fmt: skip
        dedupe = f"model-unavailable:{name}:{model}:{cfg}" if cfg else f"model-unavailable:{name}:{model}"
        self.notifier.notify(Notice(
            dedupe, f"agent {name}: model {model} cannot be used",
            f"Agent {name} cannot use its model {model}: {_one_line(redact(said))[:300]}. It is benched in the {role} "
            f"role until {_when(until)} and the other agents take its work. Change its model in the agents file "
            f"(agents.toml) and restart the gate to use it again.", urgent=True))  # fmt: skip
        return until

    def _agent_ok(self, name: str, role: str) -> None:
        """Agent ``name`` gave a usable answer in ``role``: its faults in a row start again from none (under the bench
        lock, like ``_agent_fault``)."""
        key = f"{BENCH_KEY}:{role}:{name}"
        with locks.held(self.ledger.lock_path(BENCH_KEY)):
            if self.ledger.facts(key).get("faults"):
                self.ledger.record(EventKind.FACT, key, {"faults": []})

    def _seconds_until(self, moment: float) -> int:
        return max(1, math.ceil(moment - self.clock()))
