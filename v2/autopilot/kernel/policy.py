"""Repo policy handling: pure data in, a decision out.

The repo policy file is untrusted input written by whoever can merge to the
repo. Rules (SPEC §4.3):

* It is data only. Unknown fields and host-only options (anything that would be
  executed) are errors.
* When it changes, pure tightenings take effect at once; loosenings keep the
  previously confirmed, stricter value until the owner confirms.
* If a change cannot be classified, or there is no confirmed version yet, the
  repo stops taking tickets and the owner is asked.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .config import Change, Layer, LayerInput, Resolved, Schema, Value, digest_of


@dataclass(frozen=True)
class PolicyDecision:
    """What to run with while a repo policy change awaits confirmation.

    ``effective`` holds the values to run with. ``pending`` lists options whose
    proposed (looser) value is held back. ``paused`` means the repo must not
    take new tickets; ``reasons`` says why in plain words.
    """

    effective: Mapping[str, Value]
    pending: tuple[str, ...]
    paused: bool
    reasons: tuple[str, ...]
    proposed_digest: str

    @property
    def needs_owner(self) -> bool:
        return self.paused or bool(self.pending)


def policy_digest(raw_policy: Mapping[str, object]) -> str:
    return digest_of(raw_policy)


def decide(
    schema: Schema,
    base_layers: Sequence[LayerInput],
    confirmed: Mapping[str, object] | None,
    proposed: Mapping[str, object],
    *,
    label: str = "repo policy",
) -> PolicyDecision:
    """Compare the proposed repo policy with the owner-confirmed one.

    ``base_layers`` are the layers below the repo policy (host config). Raises
    ``ConfigError`` when the proposed policy is not valid data.
    """
    new = _resolve(schema, base_layers, proposed, label)
    digest = policy_digest(proposed)
    if confirmed is None:
        # Nothing from an unconfirmed policy takes effect: run on the lower layers only.
        return PolicyDecision(
            effective=schema.resolve(list(base_layers)).values,
            pending=(),
            paused=True,
            reasons=("no owner-confirmed version of the repo policy yet",),
            proposed_digest=digest,
        )
    old = _resolve(schema, base_layers, confirmed, f"{label} (confirmed)")
    effective: dict[str, Value] = {}
    pending: list[str] = []
    reasons: list[str] = []
    for key in sorted(new.values):
        change = schema.classify(key, old.values[key], new.values[key])
        if change in (Change.SAME, Change.TIGHTER):
            effective[key] = new.values[key]
        elif change is Change.LOOSER:
            effective[key] = old.values[key]
            pending.append(key)
        else:
            effective[key] = old.values[key]
            reasons.append(f"{key}: cannot tell whether the change tightens or loosens")
    return PolicyDecision(
        effective=effective,
        pending=tuple(pending),
        paused=bool(reasons),
        reasons=tuple(reasons),
        proposed_digest=digest,
    )


def _resolve(
    schema: Schema, base_layers: Sequence[LayerInput], policy: Mapping[str, object], label: str
) -> Resolved:
    return schema.resolve([*base_layers, LayerInput(Layer.REPO, label, policy)])
