"""Strict owner routing. No interpretation of fetched content runs here."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date

_ISSUE = re.compile(r"https://github\.com/([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)/issues/([1-9]\d{0,9})/?")
_URL = re.compile(r"https?://[^\s<>，。；、“”‘’（）【】]+", re.I)
_LIMIT = re.compile(r"(三|3)\s*(条|个|项)\s*风险")
_NAME = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}"


@dataclass(frozen=True)
class Repository:
    name: str
    sha: str
    files: tuple[str, ...]

    def __post_init__(self) -> None:
        if not re.fullmatch(_NAME + "/" + _NAME, self.name) or not re.fullmatch("[a-f0-9]{40}", self.sha):
            raise ValueError("an exact repository name and immutable commit are required")
        if not 1 <= len(self.files) <= 6 or len(set(self.files)) != len(self.files):
            raise ValueError("approve one to six source files")
        for path in self.files:
            if (
                len(path) > 200
                or not all(re.fullmatch(_NAME, p) for p in path.split("/"))
                or not path.endswith(
                    (".py", ".go", ".java", ".c", ".rs", ".ts", ".tsx", ".js", ".md", ".rb", ".kt", ".swift")
                )
            ):
                raise ValueError("not an approved source path")

    def issue_number(self, url: str) -> int | None:
        m = _ISSUE.fullmatch(url)
        return int(m[2]) if m and m[1] == self.name else None


@dataclass(frozen=True)
class Project:
    name: str
    aliases: tuple[str, ...]
    goal: str
    principle: str
    version: str
    valid_until: str
    repo: Repository | None = None
    reference: str = ""
    replaces: str = ""

    def __post_init__(self) -> None:
        date.fromisoformat(self.valid_until)
        if not all(
            s.strip() and len(s) <= 250 for s in (self.name, *self.aliases, self.goal, self.principle, self.version)
        ):
            raise ValueError("incomplete project snapshot")

    def guidance(self, today: date) -> str:
        goal = self.goal if date.fromisoformat(self.valid_until) >= today else "阶段目标已过期，按本次要求初读"
        return f"{self.name} {self.version}（复核期限 {self.valid_until}） · {self.principle} · {goal}"


@dataclass(frozen=True)
class Route:
    kind: str = "research"
    project: Project | None = None
    urls: tuple[str, ...] = ()
    paste: str = ""
    question: str = ""
    risks_only: bool = False
    request: str = ""


def owner_edits(instruction: str) -> list[str]:
    """Only owner revisions, never URLs or the separately marked pasted lines."""
    return [_URL.sub("", s).strip() for s in instruction.splitlines() if not s.startswith(("补充", "追加", "补文"))]


def route(source: str, instruction: str, projects: tuple[Project, ...]) -> Route:
    # Only a first-line owner request and owner revisions may identify a project.
    first, _, rest = source.strip().partition("\n")
    top = _URL.sub("", first).strip()
    changes = instruction.splitlines()
    additions = [
        re.sub(r"^(?:补充|追加|补文)[ ：:]*", "", _URL.sub("", s))
        for s in changes
        if s.startswith(("补充", "追加", "补文"))
    ]
    edits = owner_edits(instruction)
    # The latest explicit change controls the deliverable. A later unambiguous
    # project selection resolves an earlier ambiguous reference.
    current = next((s for s in reversed(edits) if s.strip()), "")
    request = current or top
    aliases = []
    for line in reversed([top, *edits]):
        aliases = [p for p in projects if any(a.casefold() in line.casefold() for a in p.aliases)]
        if aliases:
            break
    urls = tuple(x.rstrip(".,;，。)）】") for x in _URL.findall(source + "\n" + instruction))
    if len(urls) > 6:
        return Route(question="一次最多读六个链接，请保留哪六个？")
    if len(aliases) > 1:
        return Route(question="这次以哪个项目的目标为准？")
    project = aliases[0] if aliases else None
    issues = [u for u in urls if re.match(r"https?://(?:www\.)?github\.com/[^/]+/[^/]+/issues(?:/|$)", u, re.I)]
    if issues:
        options = [p for p in projects if p.repo and p.repo.issue_number(issues[0]) is not None]
        if len(urls) != 1 or len(options) != 1 or (project and project != options[0]):
            return Route(question="请指定一个与已批准仓库对应的工单原链接，可以吗？")
        project = options[0]
    paste = "\n".join(s.strip() for s in [_URL.sub("", rest), *additions] if s.strip())
    if not urls and not paste and len(top) >= 12:
        paste = top
        request = "根据所给文本做初读" if not edits else " ".join(edits)
    if not urls and not paste:
        return Route(question="请补一段正文或一个公开链接，可以吗？")
    return Route("issue" if issues else "research", project, urls, paste, "", bool(_LIMIT.search(request)), request)
