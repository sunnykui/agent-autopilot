"""Read-only bridge to an external private context repository (catalog + daily pulse).

The public engine never embeds personal repositories, hostnames, or chat history.
When a private context root is supplied explicitly by the operator, this module
reads ``projects/catalog.json`` and optional ``pulse/latest.json`` in read-only mode
to power project routing, ambiguity detection, and daily pulse cards.
"""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_URL_RE = re.compile(r"https?://[^\s<>，。；、“”‘’（）【】]+", re.I)
_REF_TOKEN_RE = re.compile(r"\bref:([A-Za-z0-9_-]{6,})")


@dataclass(frozen=True)
class ProjectEntry:
    """Normalized read-only metadata for one repository or topic from the private brain."""

    key: str
    group: str
    repo_slug: str
    visibility: str  # "public" | "private" | "company"
    aliases: tuple[str, ...]
    shared_aliases: tuple[str, ...]
    goal: str
    check: str
    recent_rev: str
    recent_change: str
    recent_day: str
    is_repo: bool = True
    my_repo: bool = False


@dataclass(frozen=True)
class PulseItem:
    """One sanitized daily pulse or to-read digest item produced by the collector."""

    item_id: str
    kind: str  # "chat" | "agent" | "doc_written" | "doc_read" | "doc_toread"
    title: str
    summary: str
    project_keys: tuple[str, ...]
    source_label: str
    observed_at: str
    recommended_action: str  # "create_issue" | "clarify" | "digest_only"
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class RouteMatch:
    """Result of matching a natural-language owner message against the project catalog."""

    status: str  # "matched" | "ambiguous" | "unmatched"
    candidates: tuple[ProjectEntry, ...]
    matched_alias: str
    related_pulse: tuple[PulseItem, ...]


def _infer_visibility(group: str, entry: dict[str, Any]) -> str:
    explicit = entry.get("visibility")
    if isinstance(explicit, str) and explicit in {"public", "private", "company"}:
        return explicit
    lower = group.casefold()
    if any(token in lower for token in ("个人", "personal", "研究", "research")):
        return "private"
    return "company"


def _infer_repo_slug(key: str, entry: dict[str, Any], host_origins: dict[str, str]) -> str:
    explicit = entry.get("repo_slug") or entry.get("origin")
    if isinstance(explicit, str) and "/" in explicit:
        return explicit.strip()
    if key in host_origins:
        return host_origins[key]
    return key


class ContextBridge:
    """Read-only view over an optional external private context directory."""

    def __init__(
        self,
        projects: tuple[ProjectEntry, ...] = (),
        pulse_items: tuple[PulseItem, ...] = (),
        pulse_updated_at: str = "",
        source_root: Path | None = None,
        live_pulse_path: Path | None = None,
        mtimes: tuple[int, int, int] = (0, 0, 0),
    ) -> None:
        self.projects = projects
        self.pulse_items = pulse_items
        self.pulse_updated_at = pulse_updated_at
        self.source_root = source_root
        self.live_pulse_path = live_pulse_path
        self._mtimes = mtimes
        self._lock = threading.Lock()
        self._by_key = {p.key: p for p in projects}

    @staticmethod
    def _file_mtime_ns(path: Path | None) -> int:
        if path is None:
            return 0
        try:
            return path.stat().st_mtime_ns
        except OSError:
            return 0

    @classmethod
    def load(cls, root: Path | None, *, live_pulse_path: Path | None = None) -> ContextBridge:
        if root is None:
            return cls(live_pulse_path=live_pulse_path)
        resolved = root.resolve()
        resolved_live = live_pulse_path.resolve() if live_pulse_path is not None else None
        catalog_path = resolved / "projects/catalog.json"
        latest_path = resolved / "pulse/latest.json"
        mtimes = (
            cls._file_mtime_ns(catalog_path),
            cls._file_mtime_ns(latest_path),
            cls._file_mtime_ns(resolved_live),
        )
        if not catalog_path.is_file():
            return cls(source_root=resolved, live_pulse_path=resolved_live, mtimes=mtimes)

        host_origins = cls._load_host_origins(resolved / "projects/hosts")
        raw_catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        entries: list[ProjectEntry] = []
        if isinstance(raw_catalog, dict):
            for key, item in raw_catalog.items():
                if not isinstance(item, dict):
                    continue
                group = str(item.get("group", "")).strip() or "default"
                aliases = tuple(str(a).strip() for a in item.get("aliases", []) if str(a).strip())
                shared = tuple(str(a).strip() for a in item.get("shared_aliases", []) if str(a).strip())
                slug = _infer_repo_slug(str(key), item, host_origins)
                is_repo = bool(item.get("is_repo", "/" in slug or "repo_slug" not in item))
                my_repo = bool(item.get("my_repo", False))
                entries.append(
                    ProjectEntry(
                        key=str(key),
                        group=group,
                        repo_slug=slug,
                        visibility=_infer_visibility(group, item),
                        aliases=aliases,
                        shared_aliases=shared,
                        goal=str(item.get("goal", "")).strip(),
                        check=str(item.get("check", "")).strip(),
                        recent_rev=str(item.get("rev", "")).strip(),
                        recent_change=str(item.get("change", "")).strip(),
                        recent_day=str(item.get("day", "")).strip(),
                        is_repo=is_repo,
                        my_repo=my_repo,
                    )
                )

        repo_pulse, repo_updated = cls._load_pulse(latest_path)
        live_pulse, live_updated = cls._load_pulse(resolved_live) if resolved_live is not None else ((), "")
        merged_pulse: list[PulseItem] = []
        seen_ids: set[str] = set()
        seen_sigs: set[str] = set()
        for item in (*live_pulse, *repo_pulse):
            if item.item_id in seen_ids:
                continue
            ref_m = _REF_TOKEN_RE.search(" ".join(item.evidence))
            sig = f"ref:{ref_m.group(1)}" if ref_m else f"{item.kind}|{item.observed_at}|{item.title}"
            if sig in seen_sigs:
                continue
            seen_ids.add(item.item_id)
            seen_sigs.add(sig)
            merged_pulse.append(item)
        updated_at = max(live_updated, repo_updated)
        return cls(
            projects=tuple(entries),
            pulse_items=tuple(merged_pulse),
            pulse_updated_at=updated_at,
            source_root=resolved,
            live_pulse_path=resolved_live,
            mtimes=mtimes,
        )

    def reload_if_changed(self) -> bool:
        """Hot-reload catalog and pulse JSON files when their disk mtime changes."""
        if self.source_root is None:
            return False
        current = (
            self._file_mtime_ns(self.source_root / "projects/catalog.json"),
            self._file_mtime_ns(self.source_root / "pulse/latest.json"),
            self._file_mtime_ns(self.live_pulse_path),
        )
        if current == self._mtimes:
            return False
        with self._lock:
            if current == self._mtimes:
                return False
            fresh = self.load(self.source_root, live_pulse_path=self.live_pulse_path)
            self.projects = fresh.projects
            self.pulse_items = fresh.pulse_items
            self.pulse_updated_at = fresh.pulse_updated_at
            self._by_key = fresh._by_key
            self._mtimes = fresh._mtimes
            return True

    @staticmethod
    def _load_host_origins(hosts_dir: Path) -> dict[str, str]:
        origins: dict[str, str] = {}
        if not hosts_dir.is_dir():
            return origins
        for path in sorted(hosts_dir.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            repos = data.get("repos") or data.get("checkouts") or []
            if isinstance(repos, list):
                for row in repos:
                    if not isinstance(row, dict):
                        continue
                    name = str(row.get("name") or row.get("project") or "").strip()
                    origin = str(row.get("origin") or row.get("repo") or "").strip()
                    if name and "/" in origin and name not in origins:
                        origins[name] = origin
        return origins

    @staticmethod
    def _load_pulse(path: Path) -> tuple[tuple[PulseItem, ...], str]:
        if not path.is_file():
            return (), ""
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return (), ""
        if not isinstance(data, dict):
            return (), ""
        updated_at = str(data.get("updated_at", "")).strip()
        raw_items = data.get("items", [])
        parsed: list[PulseItem] = []
        if isinstance(raw_items, list):
            for idx, row in enumerate(raw_items):
                if not isinstance(row, dict):
                    continue
                item_id = str(row.get("id") or f"pulse-{idx + 1}").strip()
                title = str(row.get("title", "")).strip()
                if not title:
                    continue
                parsed.append(
                    PulseItem(
                        item_id=item_id,
                        kind=str(row.get("kind", "agent")).strip(),
                        title=title,
                        summary=str(row.get("summary", "")).strip(),
                        project_keys=tuple(str(k).strip() for k in row.get("projects", []) if str(k).strip()),
                        source_label=str(row.get("source_label", "")).strip(),
                        observed_at=str(row.get("observed_at", "")).strip(),
                        recommended_action=str(row.get("recommended_action", "clarify")).strip(),
                        evidence=tuple(str(e).strip() for e in row.get("evidence", []) if str(e).strip()),
                    )
                )
        return tuple(parsed), updated_at

    def get_project(self, key: str) -> ProjectEntry | None:
        return self._by_key.get(key)

    def get_pulse(self, item_id: str) -> PulseItem | None:
        for item in self.pulse_items:
            if item.item_id == item_id:
                return item
        return None

    def _expand_real_repos(self, hits: tuple[ProjectEntry, ...]) -> tuple[ProjectEntry, ...]:
        resolved: list[ProjectEntry] = []
        seen: set[str] = set()
        for proj in hits:
            if proj.is_repo:
                if proj.key not in seen:
                    seen.add(proj.key)
                    resolved.append(proj)
            else:
                siblings = [p for p in self.projects if p.is_repo and p.group == proj.group]
                siblings.sort(key=lambda p: (not p.my_repo, p.key))
                for sib in siblings[:5]:
                    if sib.key not in seen:
                        seen.add(sib.key)
                        resolved.append(sib)
        return tuple(resolved)

    def match(self, text: str) -> RouteMatch:
        """Match natural owner text against project keys, aliases, and shared aliases.

        URLs are stripped before alias matching so pasted links cannot hijack project routing.
        """
        cleaned = _URL_RE.sub(" ", text).casefold()
        direct_hits: list[tuple[int, str, ProjectEntry]] = []
        shared_hits: list[tuple[int, str, ProjectEntry]] = []

        for proj in self.projects:
            best_direct = ""
            for term in (proj.key, proj.repo_slug, *proj.aliases):
                t = term.strip().casefold()
                if len(t) >= 2 and t in cleaned and len(t) > len(best_direct):
                    best_direct = term
            if best_direct:
                direct_hits.append((len(best_direct), best_direct, proj))
                continue
            best_shared = ""
            for term in proj.shared_aliases:
                t = term.strip().casefold()
                if len(t) >= 2 and t in cleaned and len(t) > len(best_shared):
                    best_shared = term
            if best_shared:
                shared_hits.append((len(best_shared), best_shared, proj))

        if direct_hits:
            direct_hits.sort(key=lambda row: (-row[0], row[2].key))
            kept: list[tuple[int, str, ProjectEntry]] = []
            for length, alias, proj in direct_hits:
                alias_cf = alias.casefold()
                if any(
                    other_len > length and alias_cf in other_alias.casefold()
                    for other_len, other_alias, _ in kept
                ):
                    continue
                kept.append((length, alias, proj))
            unique = self._expand_real_repos(tuple(row[2] for row in kept))
            top_alias = kept[0][1]
            status = "matched" if len(unique) == 1 else ("ambiguous" if unique else "unmatched")
            return RouteMatch(status, unique, top_alias, self._related_pulse(unique))

        if shared_hits:
            shared_hits.sort(key=lambda row: (-row[0], row[2].key))
            unique = self._expand_real_repos(tuple(row[2] for row in shared_hits))
            top_alias = shared_hits[0][1]
            status = "matched" if len(unique) == 1 else ("ambiguous" if unique else "unmatched")
            return RouteMatch(status, unique, top_alias, self._related_pulse(unique))

        return RouteMatch("unmatched", (), "", ())

    def _related_pulse(self, projects: tuple[ProjectEntry, ...]) -> tuple[PulseItem, ...]:
        keys = {p.key for p in projects}
        return tuple(item for item in self.pulse_items if keys.intersection(item.project_keys))

    def snapshot(self) -> dict[str, Any]:
        real_projects = [p for p in self.projects if p.is_repo]
        real_projects.sort(key=lambda p: (not p.my_repo, p.group, p.key))
        return {
            "connected": self.source_root is not None and bool(self.projects),
            "project_count": len(real_projects),
            "pulse_updated_at": self.pulse_updated_at,
            "projects": [
                {
                    "key": p.key,
                    "group": p.group,
                    "repo_slug": p.repo_slug,
                    "visibility": p.visibility,
                    "my_repo": p.my_repo,
                    "goal": p.goal,
                    "recent_rev": p.recent_rev,
                    "recent_change": p.recent_change,
                    "recent_day": p.recent_day,
                }
                for p in real_projects
            ],
            "pulse": [
                {
                    "id": item.item_id,
                    "kind": item.kind,
                    "title": item.title,
                    "summary": item.summary,
                    "projects": list(item.project_keys),
                    "source_label": item.source_label,
                    "observed_at": item.observed_at,
                    "recommended_action": item.recommended_action,
                    "evidence": list(item.evidence),
                }
                for item in self.pulse_items
            ],
        }
