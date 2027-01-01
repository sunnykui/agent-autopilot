"""Unified natural-intake thread, interactive clarification, outbound privacy gate, and GitHub Issue lifecycle."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from autopilot.coordinator.context_bridge import ContextBridge, ProjectEntry, PulseItem

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
)
_LOCAL_PATH_RE = re.compile(r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+)[^\s)\"'>`]*")
_PERSONAL_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@(?:gmail\.com|qq\.com|163\.com|icloud\.com|outlook\.com|hotmail\.com)\b",
    re.I,
)
_PAUSE_RE = re.compile(r"(暂停|先停|挂起|hold|block)", re.I)
_RESUME_RE = re.compile(r"(恢复|继续|放行|resume|unblock)", re.I)
_CLOSE_RE = re.compile(r"(关单|关闭\s*issue|取消这单|close\s*issue)", re.I)
_URL_RE = re.compile(r"https?://[^\s<>\"'`\)\]]+", re.I)
_AT_TAG_RE = re.compile(r"<at\b[^>]*>(.*?)</at>", re.I | re.S)
_AT_ALL_RE = re.compile(r"@_all\b", re.I)
_IMG_TOKEN_RE = re.compile(r"!\[[^\]]*\]\((?:img_v\d+[^)]*)\)")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")


def clean_intake_text(text: str) -> str:
    """Normalize raw IM/Markdown markup (<at>, ![Image](img_v3_...), duplicate [url](url)) into readable text."""
    def _at(m: re.Match[str]) -> str:
        inner = m.group(1).strip()
        if inner:
            return f"@{inner}"
        tag = m.group(0).casefold()
        return "@所有人" if 'user_id="all"' in tag or "user_id='all'" in tag else ""

    def _link(m: re.Match[str]) -> str:
        label, url = m.group(1).strip(), m.group(2).strip()
        if label == url or label.rstrip("/") == url.rstrip("/"):
            return url
        return f"{label} ({url})"

    cleaned = _AT_TAG_RE.sub(_at, text)
    cleaned = _AT_ALL_RE.sub("@所有人", cleaned)
    cleaned = _IMG_TOKEN_RE.sub("[图片]", cleaned)
    cleaned = _MD_LINK_RE.sub(_link, cleaned)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in cleaned.splitlines()]
    return "\n".join(ln for ln in lines if ln).strip()

WORKFLOW_LABELS: dict[str, str] = {
    "engineering_issue": "工程 Issue",
    "content_draft": "内容草稿",
    "video_recipe": "视频拆解",
    "knowledge_card": "知识卡",
}
_VALID_WORKFLOWS = frozenset(WORKFLOW_LABELS)


def detect_url_platform(url: str) -> str:
    lower = url.casefold()
    if "youtube.com" in lower or "youtu.be" in lower:
        return "youtube"
    if "x.com/" in lower or "twitter.com/" in lower:
        return "x"
    if "mp.weixin.qq.com" in lower:
        return "wechat"
    if "xiaohongshu.com" in lower or "xhslink.com" in lower:
        return "xiaohongshu"
    if "douyin.com" in lower or "iesdouyin.com" in lower:
        return "douyin"
    if "tiktok.com" in lower:
        return "tiktok"
    if "instagram.com" in lower:
        return "instagram"
    return "web"


def infer_workflow(text: str, *, pulse_action: str = "") -> str:
    if pulse_action in _VALID_WORKFLOWS:
        return pulse_action
    urls = _URL_RE.findall(text)
    lower = text.casefold()
    if urls:
        platform = detect_url_platform(urls[0])
        if platform in {"youtube", "douyin", "tiktok", "instagram"}:
            return "video_recipe"
        if platform in {"x", "wechat", "xiaohongshu"}:
            return "content_draft"
        return "knowledge_card"
    if any(k in lower for k in ("分镜", "剪辑", "视频拆解", "爆款配方", "video recipe")):
        return "video_recipe"
    if any(k in lower for k in ("写篇", "公众号", "小红书", "推文", "内容草稿", "选题")):
        return "content_draft"
    if any(k in lower for k in ("知识卡", "总结归档", "笔记沉淀", "digest_only")):
        return "knowledge_card"
    return "engineering_issue"


@dataclass(frozen=True)
class PrivacyCheck:
    passed: bool
    sanitized_text: str
    redactions: tuple[str, ...]
    blocked_reasons: tuple[str, ...]


@dataclass(frozen=True)
class IssueReceipt:
    repo: str
    number: int
    url: str
    state: str  # "open" | "closed"
    labels: tuple[str, ...]


class IssueBackend(Protocol):
    """Abstract GitHub Issue adapter (dry-run by default; live gh CLI requires explicit opt-in)."""

    def create_issue(self, repo: str, title: str, body: str, labels: tuple[str, ...]) -> IssueReceipt: ...

    def update_issue(
        self,
        repo: str,
        number: int,
        *,
        body: str | None = None,
        add_labels: tuple[str, ...] = (),
        remove_labels: tuple[str, ...] = (),
        state: str | None = None,
    ) -> IssueReceipt: ...


class DryRunIssueBackend:
    """In-memory deterministic issue backend for offline testing and safe local previews."""

    def __init__(self) -> None:
        self._seq = 100
        self.issues: dict[tuple[str, int], dict[str, Any]] = {}

    def create_issue(self, repo: str, title: str, body: str, labels: tuple[str, ...]) -> IssueReceipt:
        self._seq += 1
        num = self._seq
        label_list = list(dict.fromkeys(labels))
        record = {
            "repo": repo,
            "number": num,
            "title": title,
            "body": body,
            "labels": label_list,
            "state": "open",
            "url": f"https://github.com/{repo}/issues/{num}",
        }
        self.issues[(repo, num)] = record
        return IssueReceipt(repo, num, str(record["url"]), "open", tuple(label_list))

    def update_issue(
        self,
        repo: str,
        number: int,
        *,
        body: str | None = None,
        add_labels: tuple[str, ...] = (),
        remove_labels: tuple[str, ...] = (),
        state: str | None = None,
    ) -> IssueReceipt:
        key = (repo, number)
        record = self.issues.get(key)
        if record is None:
            record = {
                "repo": repo,
                "number": number,
                "title": "",
                "body": body or "",
                "labels": [],
                "state": "open",
                "url": f"https://github.com/{repo}/issues/{number}",
            }
            self.issues[key] = record
        if body is not None:
            record["body"] = body
        labels = [lbl for lbl in record["labels"] if lbl not in set(remove_labels)]
        for lbl in add_labels:
            if lbl not in labels:
                labels.append(lbl)
        record["labels"] = labels
        if state in {"open", "closed"}:
            record["state"] = state
        return IssueReceipt(repo, number, str(record["url"]), str(record["state"]), tuple(labels))


class GhCliIssueBackend:
    """Live GitHub CLI backend. Must only be enabled when explicitly authorized by the operator."""

    def __init__(self, *, gh_bin: str = "gh", timeout: int = 30) -> None:
        self.gh_bin = gh_bin
        self.timeout = timeout

    def _run(self, *args: str) -> str:
        proc = subprocess.run(
            [self.gh_bin, *args],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=self.timeout,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"gh command failed ({proc.returncode}): {proc.stderr.strip()[:240]}")
        return proc.stdout.strip()

    def create_issue(self, repo: str, title: str, body: str, labels: tuple[str, ...]) -> IssueReceipt:
        cmd = ["issue", "create", "--repo", repo, "--title", title, "--body", body]
        for lbl in labels:
            cmd.extend(["--label", lbl])
        url = self._run(*cmd)
        m = re.search(r"/issues/(\d+)$", url)
        if not m:
            raise RuntimeError(f"Unexpected gh issue create output: {url}")
        return IssueReceipt(repo, int(m.group(1)), url, "open", labels)

    def update_issue(
        self,
        repo: str,
        number: int,
        *,
        body: str | None = None,
        add_labels: tuple[str, ...] = (),
        remove_labels: tuple[str, ...] = (),
        state: str | None = None,
    ) -> IssueReceipt:
        cmd = ["issue", "edit", str(number), "--repo", repo]
        if body is not None:
            cmd.extend(["--body", body])
        for lbl in add_labels:
            cmd.extend(["--add-label", lbl])
        for lbl in remove_labels:
            cmd.extend(["--remove-label", lbl])
        if len(cmd) > 5:
            self._run(*cmd)
        if state == "closed":
            self._run("issue", "close", str(number), "--repo", repo)
        elif state == "open":
            self._run("issue", "reopen", str(number), "--repo", repo)
        raw = self._run("issue", "view", str(number), "--repo", repo, "--json", "url,state,labels")
        parsed = json.loads(raw)
        final_labels = tuple(str(x["name"]) for x in parsed.get("labels", []) if isinstance(x, dict) and "name" in x)
        final_state = "closed" if str(parsed.get("state", "")).upper() == "CLOSED" else "open"
        return IssueReceipt(repo, number, str(parsed.get("url", "")), final_state, final_labels)


def sanitize_outbound(text: str, *, target_visibility: str, extra_private_terms: tuple[str, ...] = ()) -> PrivacyCheck:
    """Outbound privacy gate applied before any Issue draft leaves the private brain."""
    blocked: list[str] = []
    redactions: list[str] = []
    cleaned = text

    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(cleaned):
            blocked.append(f"secret_detected:{label}")

    if _LOCAL_PATH_RE.search(cleaned):
        cleaned = _LOCAL_PATH_RE.sub("<local-path>", cleaned)
        redactions.append("local_home_path")

    if _PERSONAL_EMAIL_RE.search(cleaned):
        cleaned = _PERSONAL_EMAIL_RE.sub("<redacted-email>", cleaned)
        redactions.append("personal_email")

    if target_visibility == "public":
        lower = cleaned.casefold()
        for term in extra_private_terms:
            t = term.strip().casefold()
            if t and t in lower:
                blocked.append(f"private_term_in_public_target:{t}")

    return PrivacyCheck(
        passed=not blocked,
        sanitized_text=cleaned,
        redactions=tuple(redactions),
        blocked_reasons=tuple(blocked),
    )


class CommandDeckStore:
    """SQLite-backed state machine for Steward Command Deck threads and linked GitHub Issues."""

    def __init__(
        self,
        state_dir: Path,
        context: ContextBridge,
        backend: IssueBackend | None = None,
        *,
        private_terms: tuple[str, ...] = (),
    ) -> None:
        self.state_dir = state_dir.resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.state_dir, 0o700)
        self.db_path = self.state_dir / "command_deck.sqlite3"
        self.context = context
        self.backend: IssueBackend = backend or DryRunIssueBackend()
        self.private_terms = private_terms
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS threads (
                    id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    workflow TEXT NOT NULL DEFAULT 'engineering_issue',
                    project_key TEXT NOT NULL,
                    repo_slug TEXT NOT NULL,
                    visibility TEXT NOT NULL,
                    title TEXT NOT NULL,
                    issue_body TEXT NOT NULL,
                    labels_json TEXT NOT NULL,
                    choices_json TEXT NOT NULL,
                    issue_number INTEGER,
                    issue_url TEXT NOT NULL,
                    privacy_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                """
            )
            cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(threads)").fetchall()}
            if "workflow" not in cols:
                conn.execute("ALTER TABLE threads ADD COLUMN workflow TEXT NOT NULL DEFAULT 'engineering_issue'")

    def _next_id(self, conn: sqlite3.Connection) -> str:
        row = conn.execute("SELECT COUNT(*) AS n FROM threads").fetchone()
        count = int(row["n"]) if row else 0
        return f"D-{count + 1:05d}"

    def _compose_issue_body(
        self,
        request: str,
        project: ProjectEntry | None,
        related: tuple[PulseItem, ...],
        extra_notes: list[str],
        *,
        workflow: str = "engineering_issue",
    ) -> str:
        urls = _URL_RE.findall(request)
        if workflow == "content_draft":
            lines = ["## 内容选题与原始素材", request.strip(), ""]
            if urls:
                lines.append("## 来源链接")
                for u in urls[:3]:
                    lines.append(f"- [{detect_url_platform(u)}] {u}")
                lines.append("")
            if related:
                lines.append("## 关联脉搏参考")
                for item in related[:3]:
                    lines.append(f"- [{item.source_label or item.kind}] {item.title}: {item.summary}")
                lines.append("")
            if extra_notes:
                lines.append("## 补充要求")
                lines.extend(f"- {n}" for n in extra_notes)
                lines.append("")
            lines.extend(
                [
                    "## 创作草稿骨架",
                    "- 核心钩子：提炼 1 句反直觉或高价值结论",
                    "- 实测依据：核对原文/代码/数据边界，不编造未验证细节",
                    "- 分发适配：提炼 X 短帖 / 公众号长文 / 小红书卡片要点",
                ]
            )
            return "\n".join(lines).strip()

        if workflow == "video_recipe":
            lines = ["## 视频拆解对象", request.strip(), ""]
            if urls:
                lines.append("## 视频来源")
                for u in urls[:3]:
                    lines.append(f"- [{detect_url_platform(u)}] {u}")
                lines.append("")
            if extra_notes:
                lines.append("## 补充要求")
                lines.extend(f"- {n}" for n in extra_notes)
                lines.append("")
            lines.extend(
                [
                    "## 拆解配方结构（覆盖度按实际下载字幕/画面诚实标注）",
                    "- [ ] 黄金前 3 秒钩子与冲突点",
                    "- [ ] 镜头节奏、转场与信息密度拆解",
                    "- [ ] 可复刻脚本骨架与自有素材替换点",
                ]
            )
            return "\n".join(lines).strip()

        if workflow == "knowledge_card":
            lines = ["## 知识卡摘要", request.strip(), ""]
            if urls:
                lines.append("## 原始出处")
                for u in urls[:3]:
                    lines.append(f"- [{detect_url_platform(u)}] {u}")
                lines.append("")
            if extra_notes:
                lines.append("## 补充笔记")
                lines.extend(f"- {n}" for n in extra_notes)
                lines.append("")
            lines.extend(
                [
                    "## 沉淀要点",
                    "- 核心结论：待提炼 3 条可复用结论",
                    "- 适用边界与反例：记录什么场景下不适用",
                    "- 关联动作：决定仅存档还是转为后续工程/内容任务",
                ]
            )
            return "\n".join(lines).strip()

        lines = ["## 目标与背景", request.strip(), ""]
        if project is not None:
            lines.append("## 项目上下文")
            if project.goal:
                lines.append(f"- 职责：{project.goal}")
            if project.check:
                lines.append(f"- 核对要点：{project.check}")
            if project.recent_rev and project.recent_change:
                lines.append(f"- 近期提交：`{project.recent_rev}` ({project.recent_day}) {project.recent_change}")
            lines.append("")
        if related:
            lines.append("## 关联脉搏与依据")
            for item in related[:3]:
                lines.append(f"- [{item.source_label or item.kind}] {item.title}: {item.summary}")
            lines.append("")
        if extra_notes:
            lines.append("## 交互澄清与补充")
            for note in extra_notes:
                lines.append(f"- {note}")
            lines.append("")
        lines.extend(["## 验收标准", "- [ ] 补齐覆盖本次变更的自动化测试", "- [ ] 核对边界条件并保持既有行为不退化"])
        return "\n".join(lines).strip()

    def _derive_title(self, text: str, project: ProjectEntry | None) -> str:
        cleaned = clean_intake_text(text)
        first_line = next((ln.strip() for ln in cleaned.splitlines() if ln.strip()), "新建任务")
        first_line = re.sub(r"^(?:\[@我\]\s*|@所有人\s*)+", "", first_line).strip()
        short = first_line[:56].rstrip("，。；,.-:： ")
        if project is not None and project.key.casefold() not in short.casefold():
            return f"[{project.key}] {short}"
        return short

    def create_thread(
        self, text: str, *, pulse_id: str | None = None, workflow: str | None = None
    ) -> dict[str, Any]:
        cleaned = clean_intake_text(text)
        if not cleaned:
            raise ValueError("input text must not be empty")
        now = int(time.time())
        pulse_item = self.context.get_pulse(pulse_id) if pulse_id else None
        resolved_workflow = (
            workflow
            if workflow in _VALID_WORKFLOWS
            else infer_workflow(cleaned, pulse_action=pulse_item.recommended_action if pulse_item else "")
        )
        route = self.context.match(cleaned)
        candidates = route.candidates
        if not candidates and pulse_item is not None:
            candidates = tuple(
                p for k in pulse_item.project_keys if (p := self.context.get_project(k)) is not None
            )
        related = route.related_pulse
        if pulse_item is not None and pulse_item not in related:
            related = (pulse_item, *related)

        choices: list[dict[str, str]] = []
        if resolved_workflow != "engineering_issue":
            project: ProjectEntry | None = candidates[0] if candidates else None
            status = "preview_ready"
            wf_label = WORKFLOW_LABELS[resolved_workflow]
            reply = (
                f"已按「{wf_label}」工作流生成右侧结构化预览卡。"
                "你可以在右侧一键切换其他工作流（工程 Issue / 内容草稿 / 视频拆解 / 知识卡），或继续补充要求。"
            )
        elif len(candidates) == 1:
            matched_project = candidates[0]
            project = matched_project
            if len(cleaned) < 12:
                status = "clarifying"
                choices = [
                    {"id": "scope:bugfix", "label": "按缺陷排查与最小修复建单"},
                    {"id": "scope:feature", "label": "按新需求设计与实现建单"},
                ]
                reply = (
                    f"已识别目标仓库 `{matched_project.repo_slug}`，但当前描述较简短。"
                    "请选一个处理方式，或直接补充验收标准："
                )
            else:
                status = "preview_ready"
                reply = (
                    f"已自动定位到 `{matched_project.repo_slug}` 并生成右侧 GitHub Issue 预览卡。"
                    "确认无误后可直接创建并挂载 `agent:auto`，或继续对话补充边界。"
                )
        elif len(candidates) > 1:
            project = candidates[0]
            status = "clarifying"
            for cand in candidates[:3]:
                choices.append(
                    {
                        "id": f"select_project:{cand.key}",
                        "label": f"在 {cand.repo_slug} 建单（{cand.group}）",
                    }
                )
            names = "、".join(c.repo_slug for c in candidates[:3])
            reply = f"匹配到多个相关项目（{names}）。请先确认本次要在哪个仓库建单："
        else:
            project = None
            status = "clarifying"
            for cand in self.context.projects[:3]:
                choices.append({"id": f"select_project:{cand.key}", "label": f"归入 {cand.repo_slug}"})
            reply = "暂未从这句话里确定目标仓库。请补充项目名称，或直接从下方候选里点选："

        repo_slug = project.repo_slug if project else "unassigned"
        visibility = project.visibility if project else "private"
        title = self._derive_title(cleaned, project)
        raw_body = self._compose_issue_body(cleaned, project, related, [], workflow=resolved_workflow)
        privacy = sanitize_outbound(raw_body, target_visibility=visibility, extra_private_terms=self.private_terms)
        if resolved_workflow != "engineering_issue":
            labels = [f"workflow:{resolved_workflow}"]
        else:
            labels = ["agent:auto"] if status == "preview_ready" else ["needs-clarification"]
        evidence = [f"{item.source_label or item.kind} · {item.title}" for item in related[:3]]
        for url in _URL_RE.findall(cleaned)[:2]:
            evidence.append(f"外部来源 · {detect_url_platform(url)} · {url}")
        if project and project.recent_rev:
            evidence.append(f"项目线索 · {project.key} @ {project.recent_rev} ({project.recent_day})")

        with self._connect() as conn:
            tid = self._next_id(conn)
            conn.execute(
                """
                INSERT INTO threads (
                    id, status, workflow, project_key, repo_slug, visibility, title, issue_body,
                    labels_json, choices_json, issue_number, issue_url, privacy_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, '', ?, ?, ?)
                """,
                (
                    tid,
                    status,
                    resolved_workflow,
                    project.key if project else "",
                    repo_slug,
                    visibility,
                    title,
                    privacy.sanitized_text,
                    json.dumps(labels, ensure_ascii=False),
                    json.dumps(choices, ensure_ascii=False),
                    json.dumps(
                        {
                            "passed": privacy.passed,
                            "redactions": list(privacy.redactions),
                            "blocked_reasons": list(privacy.blocked_reasons),
                        },
                        ensure_ascii=False,
                    ),
                    now,
                    now,
                ),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (tid, "owner", cleaned, "[]", now),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (tid, "steward", reply, json.dumps(evidence, ensure_ascii=False), now),
            )
        return self.get_thread(tid)

    def set_workflow(self, thread_id: str, workflow: str) -> dict[str, Any]:
        if workflow not in _VALID_WORKFLOWS:
            raise ValueError(f"Unsupported workflow: {workflow}")
        thread = self.get_thread(thread_id)
        now = int(time.time())
        first_owner = next((m["content"] for m in thread["messages"] if m["role"] == "owner"), thread["title"])
        project = self.context.get_project(str(thread["project_key"])) if thread["project_key"] else None
        related = self.context.match(str(thread["project_key"] or first_owner)).related_pulse
        raw_body = self._compose_issue_body(first_owner, project, related, [], workflow=workflow)
        privacy = sanitize_outbound(
            raw_body, target_visibility=str(thread["visibility"]), extra_private_terms=self.private_terms
        )
        labels = ["agent:auto"] if workflow == "engineering_issue" else [f"workflow:{workflow}"]
        new_status = thread["status"]
        if thread["issue_number"] is None:
            new_status = "preview_ready" if (workflow != "engineering_issue" or project is not None) else "clarifying"
        reply_msg = f"已切换至「{WORKFLOW_LABELS[workflow]}」工作流，并按对应模板刷新右侧预览卡。"
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE threads
                SET status = ?, workflow = ?, issue_body = ?, labels_json = ?, privacy_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    new_status,
                    workflow,
                    privacy.sanitized_text,
                    json.dumps(labels, ensure_ascii=False),
                    json.dumps(
                        {
                            "passed": privacy.passed,
                            "redactions": list(privacy.redactions),
                            "blocked_reasons": list(privacy.blocked_reasons),
                        },
                        ensure_ascii=False,
                    ),
                    now,
                    thread_id,
                ),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread_id, "steward", reply_msg, now),
            )
        return self.get_thread(thread_id)

    def reply(self, thread_id: str, text: str, *, choice_id: str | None = None) -> dict[str, Any]:
        thread = self.get_thread(thread_id)
        cleaned = text.strip()
        if not cleaned and not choice_id:
            raise ValueError("reply text or choice_id is required")
        now = int(time.time())

        if choice_id and choice_id.startswith("workflow:"):
            wf = choice_id.split(":", 1)[1]
            return self.set_workflow(thread_id, wf)

        if choice_id and choice_id.startswith("select_project:"):
            key = choice_id.split(":", 1)[1]
            chosen = self.context.get_project(key)
            if chosen is None:
                raise ValueError(f"Unknown project key: {key}")
            return self._switch_project(thread, chosen, cleaned or f"选择项目 {chosen.repo_slug}", now)

        if choice_id and choice_id.startswith("scope:"):
            scope_label = "缺陷排查与最小修复" if choice_id.endswith("bugfix") else "新需求设计与实现"
            return self._append_clarification(thread, cleaned or f"按{scope_label}处理", now)

        # Natural-language state control when an issue is already linked.
        if thread["issue_number"] is not None:
            if _CLOSE_RE.search(cleaned):
                return self.transition_issue_state(thread_id, "closed", note=cleaned)
            if _PAUSE_RE.search(cleaned):
                return self.transition_issue_state(thread_id, "paused", note=cleaned)
            if _RESUME_RE.search(cleaned):
                return self.transition_issue_state(thread_id, "active", note=cleaned)

        # Check if user explicitly named another project while clarifying.
        route = self.context.match(cleaned)
        if (
            route.status == "matched"
            and route.candidates[0].key != thread["project_key"]
            and thread["issue_number"] is None
        ):
            return self._switch_project(thread, route.candidates[0], cleaned, now)

        return self._append_clarification(thread, cleaned, now)

    def _switch_project(
        self, thread: dict[str, Any], project: ProjectEntry, owner_text: str, now: int
    ) -> dict[str, Any]:
        first_owner = next((m["content"] for m in thread["messages"] if m["role"] == "owner"), thread["title"])
        related = self.context.match(project.key).related_pulse
        raw_body = self._compose_issue_body(first_owner, project, related, [f"目标仓已确认为 {project.repo_slug}"])
        privacy = sanitize_outbound(
            raw_body, target_visibility=project.visibility, extra_private_terms=self.private_terms
        )
        title = self._derive_title(first_owner, project)
        reply_msg = f"目标仓库已锁定为 `{project.repo_slug}`，右侧 Issue 预览卡已刷新并就绪。"
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE threads
                SET status = ?, project_key = ?, repo_slug = ?, visibility = ?, title = ?,
                    issue_body = ?, labels_json = ?, choices_json = '[]', privacy_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    "preview_ready",
                    project.key,
                    project.repo_slug,
                    project.visibility,
                    title,
                    privacy.sanitized_text,
                    json.dumps(["agent:auto"], ensure_ascii=False),
                    json.dumps(
                        {
                            "passed": privacy.passed,
                            "redactions": list(privacy.redactions),
                            "blocked_reasons": list(privacy.blocked_reasons),
                        },
                        ensure_ascii=False,
                    ),
                    now,
                    thread["id"],
                ),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread["id"], "owner", owner_text, now),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread["id"], "steward", reply_msg, now),
            )
        return self.get_thread(str(thread["id"]))

    def _append_clarification(self, thread: dict[str, Any], owner_text: str, now: int) -> dict[str, Any]:
        updated_body = thread["issue_body"].rstrip() + f"\n\n### 补充要求\n- {owner_text}"
        privacy = sanitize_outbound(
            updated_body,
            target_visibility=str(thread["visibility"]),
            extra_private_terms=self.private_terms,
        )
        new_status = thread["status"]
        labels = list(thread["labels"])
        if thread["issue_number"] is None and thread["project_key"]:
            new_status = "preview_ready"
            labels = ["agent:auto"]
        if thread["issue_number"] is not None:
            if not privacy.passed:
                raise RuntimeError("Outbound privacy gate blocked issue update: " + ", ".join(privacy.blocked_reasons))
            self.backend.update_issue(
                str(thread["repo_slug"]), int(thread["issue_number"]), body=privacy.sanitized_text
            )
            reply_msg = f"已把你的补充要求同步更新到 GitHub Issue `#{thread['issue_number']}` 正文。"
        else:
            reply_msg = "已按你的补充要求刷新右侧 Issue 预览卡，旧稿已作废。"
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE threads
                SET status = ?, issue_body = ?, labels_json = ?, choices_json = '[]', privacy_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    new_status,
                    privacy.sanitized_text,
                    json.dumps(labels, ensure_ascii=False),
                    json.dumps(
                        {
                            "passed": privacy.passed,
                            "redactions": list(privacy.redactions),
                            "blocked_reasons": list(privacy.blocked_reasons),
                        },
                        ensure_ascii=False,
                    ),
                    now,
                    thread["id"],
                ),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread["id"], "owner", owner_text, now),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread["id"], "steward", reply_msg, now),
            )
        return self.get_thread(str(thread["id"]))

    def publish_issue(self, thread_id: str) -> dict[str, Any]:
        thread = self.get_thread(thread_id)
        if not thread["project_key"] or thread["repo_slug"] == "unassigned":
            raise RuntimeError("Cannot create GitHub Issue before a target project is selected")
        if thread["issue_number"] is not None:
            return thread
        privacy = sanitize_outbound(
            str(thread["issue_body"]),
            target_visibility=str(thread["visibility"]),
            extra_private_terms=self.private_terms,
        )
        if not privacy.passed:
            raise RuntimeError("Outbound privacy gate blocked issue creation: " + ", ".join(privacy.blocked_reasons))
        labels = tuple(dict.fromkeys([*thread["labels"], "agent:auto"]))
        labels = tuple(lbl for lbl in labels if lbl != "needs-clarification")
        receipt = self.backend.create_issue(
            str(thread["repo_slug"]),
            str(thread["title"]),
            privacy.sanitized_text,
            labels,
        )
        now = int(time.time())
        reply_msg = (
            f"已创建 GitHub Issue `{receipt.repo}#{receipt.number}` 并挂载 `agent:auto`，"
            "随时可说“暂停”或“补充要求”。"
        )
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE threads
                SET status = 'issue_linked', issue_number = ?, issue_url = ?, labels_json = ?,
                    choices_json = '[]', updated_at = ?
                WHERE id = ?
                """,
                (receipt.number, receipt.url, json.dumps(list(receipt.labels), ensure_ascii=False), now, thread_id),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread_id, "steward", reply_msg, now),
            )
        return self.get_thread(thread_id)

    def transition_issue_state(self, thread_id: str, action: str, *, note: str = "") -> dict[str, Any]:
        thread = self.get_thread(thread_id)
        if thread["issue_number"] is None:
            raise RuntimeError("No GitHub Issue is linked to this thread yet")
        repo = str(thread["repo_slug"])
        num = int(thread["issue_number"])
        now = int(time.time())

        if action == "paused":
            receipt = self.backend.update_issue(
                repo, num, add_labels=("agent:blocked", "needs-decision"), remove_labels=("agent:auto",)
            )
            status = "paused"
            reply_msg = f"已将 `{repo}#{num}` 切换为暂停（`agent:blocked` + `needs-decision`），等待你确认后再恢复。"
        elif action == "active":
            receipt = self.backend.update_issue(
                repo, num, add_labels=("agent:auto",), remove_labels=("agent:blocked", "needs-decision"), state="open"
            )
            status = "issue_linked"
            reply_msg = f"已恢复 `{repo}#{num}` 并挂回 `agent:auto`。"
        elif action == "closed":
            receipt = self.backend.update_issue(
                repo, num, remove_labels=("agent:auto",), state="closed"
            )
            status = "closed"
            reply_msg = f"已关闭 `{repo}#{num}`。"
        else:
            raise ValueError(f"Unsupported issue state action: {action}")

        with self._connect() as conn:
            conn.execute(
                "UPDATE threads SET status = ?, labels_json = ?, updated_at = ? WHERE id = ?",
                (status, json.dumps(list(receipt.labels), ensure_ascii=False), now, thread_id),
            )
            if note:
                conn.execute(
                    "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) "
                    "VALUES (?, ?, ?, '[]', ?)",
                    (thread_id, "owner", note, now),
                )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread_id, "steward", reply_msg, now),
            )
        return self.get_thread(thread_id)

    def list_threads(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT id FROM threads ORDER BY updated_at DESC, id DESC LIMIT 50").fetchall()
        return [self.get_thread(str(r["id"])) for r in rows]

    def get_thread(self, thread_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM threads WHERE id = ?", (thread_id,)).fetchone()
            if row is None:
                raise KeyError(f"Thread not found: {thread_id}")
            msgs = conn.execute(
                "SELECT role, content, evidence_json, created_at FROM messages WHERE thread_id = ? ORDER BY id ASC",
                (thread_id,),
            ).fetchall()
        return {
            "id": str(row["id"]),
            "status": str(row["status"]),
            "workflow": str(row["workflow"]),
            "project_key": str(row["project_key"]),
            "repo_slug": str(row["repo_slug"]),
            "visibility": str(row["visibility"]),
            "title": str(row["title"]),
            "issue_body": str(row["issue_body"]),
            "labels": json.loads(str(row["labels_json"])),
            "choices": json.loads(str(row["choices_json"])),
            "issue_number": row["issue_number"],
            "issue_url": str(row["issue_url"]),
            "privacy": json.loads(str(row["privacy_json"])),
            "created_at": int(row["created_at"]),
            "updated_at": int(row["updated_at"]),
            "messages": [
                {
                    "role": str(m["role"]),
                    "content": str(m["content"]),
                    "evidence": json.loads(str(m["evidence_json"])),
                    "created_at": int(m["created_at"]),
                }
                for m in msgs
            ],
        }
