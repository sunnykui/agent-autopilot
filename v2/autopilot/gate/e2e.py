"""End-to-end specs for browser cases (SPEC §4.0, §4.3).

A ticket whose analysis has ``[browser]`` cases is only really accepted when a browser drives the deployed site
through the full user flow. For a repository that names where its end-to-end specs live
(``[repos."x".acceptance] e2e_specs``), the writer therefore has to add or extend such a spec for every
browser case; the gate checks that the candidate holds one before any review round is spent, and the pull
request body names each spec in a ``Verify-E2E-Spec:`` line, which the owner's acceptance command reads to run
exactly those specs after the merge.

Everything here is a pure function of the configuration and the candidate's paths.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache

from autopilot.gate.analysis import Analysis


@dataclass(frozen=True)
class E2eConfig:
    specs: tuple[str, ...] = ()  # globs of the spec files; empty: the requirement is off
    examples: tuple[str, ...] = ()
    note: str = ""
    strip_prefix: str = ""  # taken off a spec's path in its Verify-E2E-Spec line

    @property
    def on(self) -> bool:
        return bool(self.specs)


@lru_cache(maxsize=64)
def _glob(pattern: str) -> re.Pattern[str]:
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def matching(paths: Sequence[str], globs: Sequence[str]) -> list[str]:
    """The paths that match any of the globs (``**`` crosses directories, ``*`` does not), in order."""
    return [p for p in paths if any(_glob(g).match(p) for g in globs)]


def spec_dirs(config: E2eConfig) -> list[str]:
    """The folders the spec globs fix before their first wildcard (``apps/web/e2e/**/*.spec.ts``: ``apps/web/e2e/``),
    each once, in order; a glob that starts with a wildcard fixes none."""
    found: list[str] = []
    for pattern in config.specs:
        fixed = re.split(r"[*?\[]", pattern, maxsplit=1)[0]
        folder = fixed[: fixed.rfind("/") + 1]
        if folder and folder not in found:
            found.append(folder)
    return found


SUITE_FOLDERS = frozenset({"e2e", "playwright", "uat", "cypress"})


def _names_suite(folder: str) -> bool:
    """Whether a folder's path has a segment that names an end-to-end suite: ``e2e``, ``playwright``, ``uat`` or
    ``cypress`` exactly, or one that starts with ``e2e-`` or ends with ``-e2e``."""
    return any(s in SUITE_FOLDERS or s.startswith("e2e-") or s.endswith("-e2e")
               for s in folder.lower().strip("/").split("/"))  # fmt: skip


def suite_files(paths: Sequence[str], globs: Sequence[str], roots: Sequence[str] = ()) -> list[str]:
    """The paths that belong to the end-to-end suite, in order: the specs (matching ``globs``) and every other file
    under the folders the globs fix (``spec_dirs``: the suite's fixtures, seed scripts, helpers and notes), which
    the unit runners never collect either. Only a folder whose path names a test suite (``_names_suite``:
    ``apps/web/tests/e2e/``) counts whole; ``apps/web/src/**/*.e2e.ts`` fixes ``apps/web/src/``, product code, so
    there only the specs themselves count; with the project at the top (``.``) that rule alone decides. A folder
    that is one of ``roots`` or holds one (a test project's own directory) is no suite folder either, so a broad
    glob never takes a whole project out of its unit run."""
    if not globs:
        return []
    homes = [r.rstrip("/") + "/" for r in roots if r and r != "."]
    folders = [d for d in spec_dirs(E2eConfig(tuple(globs)))
               if _names_suite(d) and not any(h.startswith(d) for h in homes)]  # fmt: skip
    specs = set(matching(paths, globs))
    return [p for p in paths if p in specs or any(p.startswith(d) for d in folders)]


def needs_spec(
    analysis: Analysis | None, config: E2eConfig, *, unanalysed: bool = False, changed: Sequence[str] | None = None
) -> bool:
    """Whether the requirement applies: it is on and the analysis has a browser case. ``unanalysed``: the analysis
    could not be made for the ticket's text, so nobody can say there is no browser case; the requirement stays
    instead of being dropped silently, but only for a change that touches the site the specs drive (the files
    under ``strip_prefix``; ``changed`` unknown or no prefix: it stays). A back-end change is never held for a
    browser spec it cannot have."""
    if not config.on:
        return False
    if analysis is None:
        if not unanalysed:
            return False
        if changed is None or not config.strip_prefix:
            return True
        return any(path.startswith(config.strip_prefix) for path in changed)
    return any(c.check == "browser" for c in analysis.cases)


def writer_text(config: E2eConfig) -> str:
    """What the writer is told when the requirement applies (without an analysis: for every user-visible case)."""
    lines = [
        "End-to-end tests are required. For EVERY case marked [browser] in the analysis (with no analysis: every "
        "user-visible behaviour the change touches), add or extend an "
        f"end-to-end spec (files matching: {', '.join(config.specs)}) that drives the DEPLOYED site in a real "
        "browser through the whole user flow, starting at the entry point the user starts from, with the "
        "repository's existing test accounts and fixtures. One spec may hold several cases, but every browser "
        "case needs its own steps and assertions on what the user sees; never assert only on code internals. "
        "You cannot run them (there is no network here): they must type-check and follow the existing specs "
        "exactly (fixtures, helpers, login, waiting and selector style).",
    ]
    if config.examples:
        lines.append("Follow these existing specs: " + ", ".join(config.examples) + ".")
    if config.note:
        lines.append(config.note.strip())
    lines.append(
        "After the merge the owner's acceptance run executes these specs on the live site; a ticket whose browser "
        "case was never driven end to end is not accepted."
    )
    return "\n".join(lines)


def touched_features_text() -> str:
    """Always told to the writer: the change must not break what it touches."""
    return (
        "Every feature your change touches must keep its existing tests passing, and changed behaviour needs "
        "tests of its own (update the tests that described the old behaviour; do not delete them to make "
        "things pass)."
    )


def reviewer_text() -> str:
    return (
        "The repository requires an end-to-end spec for browser cases: each [browser] case must map to steps in an "
        "end-to-end spec added or changed by this change, driving the deployed site from the user's entry point "
        "to the visible result. Judge that from the spec's code (you cannot run it): a [browser] case with no "
        "matching steps, or a spec that asserts nothing the user would see, is a defect."
    )


def missing_feedback(config: E2eConfig, analysis: Analysis | None) -> str:
    """Why the candidate goes back to the writer when it holds no spec (not a review round)."""
    if analysis is None:
        return (
            "The analysis before work could not be made, so the gate cannot tell whether a case only a browser shows "
            f"is affected, and the change adds or modifies no end-to-end spec (files matching "
            f"{', '.join(config.specs)}). Add one that drives the deployed site through the full user flow for each "
            "user-visible behaviour the change touches."
        )
    cases = [c.case for c in analysis.cases if c.check == "browser"]
    return (
        f"The analysis has {len(cases)} browser case(s) but the change adds or modifies no end-to-end spec "
        f"(files matching {', '.join(config.specs)}). Add one that drives the deployed site through the full "
        "user flow for each of them:\n- " + "\n- ".join(cases)
    )


def verify_lines(paths: Sequence[str], config: E2eConfig) -> list[str]:
    """One ``Verify-E2E-Spec:`` line per spec the change holds (path as the acceptance script expects it)."""
    lines = []
    for path in matching(paths, config.specs):
        rel = path[len(config.strip_prefix) :] if config.strip_prefix and path.startswith(config.strip_prefix) else path
        lines.append(f"Verify-E2E-Spec: {rel}")
    return lines
