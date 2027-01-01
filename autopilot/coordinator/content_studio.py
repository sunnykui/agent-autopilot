"""Content Studio file-backed workbench for articles, X posts, and video breakdowns.

Reads and writes YAML-frontmatter Markdown cards directly inside an external
``content-studio/drafts/`` directory (never hardcoded to any personal repo path).
All LLM analysis/revision endpoints are supplied via environment variables
(zero hardcoded private hosts or credentials).
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

LOCAL_TZ = timezone(timedelta(hours=8))
VALID_STATUSES = frozenset({"draft", "ready", "published", "knowledge"})
VALID_CHANNELS = frozenset({"x", "wechat", "xiaohongshu", "video", "knowledge"})
_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9\u4e00-\u9fff_-]+")
_FRONTMATTER_RE = re.compile(r"^---\n(.*?)\n---\n?", re.DOTALL)
_URL_RE = re.compile(r"https?://[^\s<>\"'`\)\]]+", re.IGNORECASE)

CHANNEL_LABELS: dict[str, str] = {
    "x": "X 短帖",
    "wechat": "公众号",
    "xiaohongshu": "小红书",
    "video": "视频配方",
    "knowledge": "知识卡",
}
STATUS_LABELS: dict[str, str] = {
    "draft": "草稿",
    "ready": "可发",
    "published": "已发",
    "knowledge": "已沉淀",
}


def _call_llm(prompt: str, *, max_tokens: int = 900, timeout: int = 25) -> tuple[str, str]:
    """Call operator-configured LLM primary -> fallback endpoint (bypasses proxy for loopback/LAN)."""
    attempts: list[tuple[str, str]] = []
    for u_env, m_env in (
        ("STEWARD_CONTENT_URL", "STEWARD_CONTENT_MODEL"),
        ("STEWARD_TRIAGE_URL", "STEWARD_TRIAGE_MODEL"),
        ("STEWARD_VISION_FALLBACK_URL", "STEWARD_VISION_FALLBACK_MODEL"),
    ):
        u = os.environ.get(u_env, "").strip()
        m = os.environ.get(m_env, "").strip()
        if u and m and (u, m) not in attempts:
            attempts.append((u, m))
    if not attempts:
        return "", "unavailable"

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for url, model in attempts:
        payload = {
            "model": model,
            "temperature": 0.2,
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": prompt}],
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                parsed = json.loads(resp.read().decode("utf-8", errors="replace"))
            text = str(parsed["choices"][0]["message"]["content"]).strip()
            if text:
                return text, model
        except (OSError, urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError):
            continue
    return "", "unavailable"


def _parse_frontmatter(raw: str) -> tuple[dict[str, str], str]:
    m = _FRONTMATTER_RE.match(raw)
    if not m:
        return {}, raw.strip()
    meta: dict[str, str] = {}
    for line in m.group(1).splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        meta[k.strip()] = v.strip().strip('"').strip("'")
    body = raw[m.end() :].strip()
    return meta, body


def _render_frontmatter(meta: dict[str, str], body: str) -> str:
    order = [
        "title",
        "source_url",
        "platform",
        "coverage",
        "channel",
        "status",
        "model",
        "updated_at",
    ]
    lines = ["---"]
    for k in order:
        if k in meta and meta[k]:
            val = str(meta[k]).replace('"', '\\"').replace("\n", " ")
            lines.append(f'{k}: "{val}"')
    for k, v in meta.items():
        if k not in order and v:
            val = str(v).replace('"', '\\"').replace("\n", " ")
            lines.append(f'{k}: "{val}"')
    lines.append("---")
    lines.append("")
    lines.append(body.strip())
    lines.append("")
    return "\n".join(lines)


def _detect_platform(url: str) -> str:
    low = url.casefold()
    if "mp.weixin.qq.com" in low:
        return "wechat"
    if "youtube.com" in low or "youtu.be" in low:
        return "youtube"
    if "x.com/" in low or "twitter.com/" in low:
        return "x"
    if "xiaohongshu.com" in low or "xhslink.com" in low:
        return "xiaohongshu"
    if "douyin.com" in low or "iesdouyin.com" in low:
        return "douyin"
    if "tiktok.com" in low:
        return "tiktok"
    return "web"


def _default_channel(platform: str) -> str:
    if platform in {"youtube", "douyin", "tiktok"}:
        return "video"
    if platform == "xiaohongshu":
        return "xiaohongshu"
    if platform == "x":
        return "x"
    if platform == "wechat":
        return "wechat"
    return "knowledge"


@dataclass(frozen=True)
class StudioCard:
    filename: str
    title: str
    source_url: str
    platform: str
    coverage: str
    channel: str
    status: str
    model: str
    updated_at: str
    body: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "title": self.title,
            "source_url": self.source_url,
            "platform": self.platform,
            "coverage": self.coverage,
            "channel": self.channel,
            "channel_label": CHANNEL_LABELS.get(self.channel, self.channel),
            "status": self.status,
            "status_label": STATUS_LABELS.get(self.status, self.status),
            "model": self.model,
            "updated_at": self.updated_at,
            "body": self.body,
        }


def build_analysis_prompt(title: str, source_url: str, platform: str, coverage: str, raw_content: str) -> str:
    return (
        "你是工程师自媒体编辑助手。基于下面提供的真实内容（严禁编造原文未提到的数字、经历或引用），"
        "生成一张结构清晰、大白话、可直接用于创作判断的 Markdown 拆解卡。\n"
        f"- 标题：{title}\n"
        f"- 平台：{platform}（实际读取范围：`{coverage}`）\n"
        f"- 原链接：{source_url}\n\n"
        "请严格使用以下 5 个二级标题输出（不要包裹 ```markdown）：\n"
        "## 出处与覆盖度\n"
        "说明来源、覆盖范围；若仅为 `metadata_only` 或摘要，诚实写明局限，不要补脑。\n"
        "## 核心观点提炼\n"
        "用 3-5 条列出作者核心主张与依据。\n"
        "## 冷眼看角度（反例与盲点）\n"
        "指出作者默认假设、未实测处、营销水分或最强反例。\n"
        "## 和我的项目与实践连接\n"
        "结合工程自动化、个人上下文库、多模型分诊或自媒体工作流，给出可落地的启发（没有就直说）。\n"
        "## 可发布角度矩阵\n"
        "- **X 短帖钩子**：...\n"
        "- **公众号长文切口**：...\n"
        "- **小红书图文卡片**：...\n"
        "- **视频前 3 秒**：...\n\n"
        f"原始内容：\n{raw_content[:5000]}"
    )


def _fallback_card_body(title: str, source_url: str, platform: str, coverage: str, raw_content: str) -> str:
    excerpt = re.sub(r"\s+", " ", raw_content).strip()[:360]
    return "\n".join(
        [
            "## 出处与覆盖度",
            f"- 平台：`{platform}` ｜ 覆盖度：`{coverage}`",
            f"- 原链接：{source_url}" if source_url else "- 来源：本地草稿",
            "",
            "## 核心观点提炼",
            f"- 摘录：{excerpt or title}",
            "- 注：当前分析模型未响应，先保留原文摘录；可在下方输入框继续让模型拆解。",
            "",
            "## 冷眼看角度（反例与盲点）",
            "- 待核对作者前提假设、实测对照与适用边界。",
            "",
            "## 和我的项目与实践连接",
            "- 待关联个人工程、上下文治理或创作流。",
            "",
            "## 可发布角度矩阵",
            "- **X 短帖钩子**：提炼 1 句反直觉实测结论",
            "- **公众号长文切口**：痛点 → 实测步骤 → 边界",
            "- **小红书图文卡片**：封面 12 字 + 4 页对比",
            "- **视频前 3 秒**：冲突点 + 结果展示",
        ]
    )


class ContentStudioStore:
    """Direct file-backed reader/writer over ``content-studio/drafts/``."""

    def __init__(self, drafts_dir: Path) -> None:
        self.drafts_dir = drafts_dir.resolve()
        self.drafts_dir.mkdir(parents=True, exist_ok=True)

    def _safe_path(self, filename: str) -> Path:
        base = Path(str(filename or "")).name
        if not base.endswith(".md") or base.startswith("."):
            raise ValueError("invalid studio filename")
        dest = (self.drafts_dir / base).resolve()
        if dest.parent != self.drafts_dir:
            raise ValueError("invalid studio path")
        return dest

    def _parse_file(self, path: Path) -> StudioCard:
        raw = path.read_text(encoding="utf-8", errors="replace")
        meta, body = _parse_frontmatter(raw)
        title = meta.get("title") or ""
        if not title:
            h1 = re.search(r"^#\s+(.+)$", body, re.MULTILINE)
            title = h1.group(1).strip() if h1 else path.stem
        source_url = meta.get("source_url") or ""
        if not source_url:
            m_url = _URL_RE.search(body)
            source_url = m_url.group(0) if m_url else ""
        platform = meta.get("platform") or (_detect_platform(source_url) if source_url else "web")
        channel = meta.get("channel") or _default_channel(platform)
        if channel not in VALID_CHANNELS:
            channel = "knowledge"
        status = meta.get("status") or "draft"
        if status not in VALID_STATUSES:
            status = "draft"
        updated_at = meta.get("updated_at") or datetime.fromtimestamp(
            path.stat().st_mtime, tz=LOCAL_TZ
        ).strftime("%Y-%m-%d %H:%M")
        return StudioCard(
            filename=path.name,
            title=title[:110],
            source_url=source_url,
            platform=platform,
            coverage=meta.get("coverage") or "metadata_only",
            channel=channel,
            status=status,
            model=meta.get("model") or "",
            updated_at=updated_at,
            body=body,
        )

    def list_cards(self) -> list[dict[str, Any]]:
        files = sorted(
            (p for p in self.drafts_dir.glob("*.md") if not p.name.startswith(".")),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        return [self._parse_file(p).to_dict() for p in files[:60]]

    def get_card(self, filename: str) -> dict[str, Any]:
        path = self._safe_path(filename)
        if not path.is_file():
            raise FileNotFoundError(f"draft not found: {filename}")
        return self._parse_file(path).to_dict()

    def create_card_from_source(
        self,
        *,
        title: str,
        source_url: str,
        raw_content: str,
        platform: str = "",
        coverage: str = "metadata_only",
        channel: str = "",
        use_llm: bool = True,
    ) -> dict[str, Any]:
        plat = platform or (_detect_platform(source_url) if source_url else "web")
        chan = channel if channel in VALID_CHANNELS else _default_channel(plat)
        now_str = datetime.fromtimestamp(int(time.time()), tz=LOCAL_TZ).strftime("%Y-%m-%d %H:%M")
        date_prefix = datetime.fromtimestamp(int(time.time()), tz=LOCAL_TZ).strftime("%Y-%m-%d")
        clean_title = re.sub(r"\s+", " ", title or "未命名内容卡").strip()[:100]
        slug = _SAFE_SLUG_RE.sub("-", clean_title).strip("-")[:32] or "note"
        filename = f"{date_prefix}-{plat}-{slug}.md"
        dest = self._safe_path(filename)
        if dest.exists():
            filename = f"{date_prefix}-{plat}-{slug}-{int(time.time()) % 10000}.md"
            dest = self._safe_path(filename)

        model_used = "template"
        body = ""
        if use_llm:
            prompt = build_analysis_prompt(clean_title, source_url, plat, coverage, raw_content or clean_title)
            body, model_used = _call_llm(prompt, max_tokens=2400, timeout=45)
        if not body:
            body = _fallback_card_body(clean_title, source_url, plat, coverage, raw_content or clean_title)

        meta = {
            "title": clean_title,
            "source_url": source_url,
            "platform": plat,
            "coverage": coverage,
            "channel": chan,
            "status": "draft",
            "model": model_used,
            "updated_at": now_str,
        }
        dest.write_text(_render_frontmatter(meta, body), encoding="utf-8")
        return self._parse_file(dest).to_dict()

    def update_meta_or_body(
        self,
        filename: str,
        *,
        status: str | None = None,
        channel: str | None = None,
        body: str | None = None,
        title: str | None = None,
    ) -> dict[str, Any]:
        path = self._safe_path(filename)
        if not path.is_file():
            raise FileNotFoundError(f"draft not found: {filename}")
        card = self._parse_file(path)
        new_status = status if (status in VALID_STATUSES) else card.status
        new_channel = channel if (channel in VALID_CHANNELS) else card.channel
        new_title = title.strip()[:110] if (title and title.strip()) else card.title
        new_body = body.strip() if (body and body.strip()) else card.body
        now_str = datetime.fromtimestamp(int(time.time()), tz=LOCAL_TZ).strftime("%Y-%m-%d %H:%M")
        meta = {
            "title": new_title,
            "source_url": card.source_url,
            "platform": card.platform,
            "coverage": card.coverage,
            "channel": new_channel,
            "status": new_status,
            "model": card.model,
            "updated_at": now_str,
        }
        path.write_text(_render_frontmatter(meta, new_body), encoding="utf-8")
        return self._parse_file(path).to_dict()

    def revise_with_llm(self, filename: str, instruction: str) -> dict[str, Any]:
        """Iteratively refine a Content Studio Markdown card via conversation."""
        instr = instruction.strip()
        if not instr:
            raise ValueError("revision instruction is required")
        path = self._safe_path(filename)
        if not path.is_file():
            raise FileNotFoundError(f"draft not found: {filename}")
        card = self._parse_file(path)
        prompt = (
            "你是工程师自媒体编辑助手。请根据用户的修改要求，直接输出更新后的完整 Markdown 正文"
            "（不要输出 YAML frontmatter，不要包裹 ```markdown，不要编造未提供的实测数据）。\n"
            f"目标渠道：{CHANNEL_LABELS.get(card.channel, card.channel)}\n"
            f"标题：{card.title}\n"
            f"用户要求：{instr}\n\n"
            f"当前正文：\n{card.body[:5500]}"
        )
        revised, model_used = _call_llm(prompt, max_tokens=2600, timeout=45)
        if not revised:
            revised = card.body.rstrip() + f"\n\n### 待处理改稿要求\n- {instr}"
            model_used = f"{card.model}|queued"
        now_str = datetime.fromtimestamp(int(time.time()), tz=LOCAL_TZ).strftime("%Y-%m-%d %H:%M")
        meta = {
            "title": card.title,
            "source_url": card.source_url,
            "platform": card.platform,
            "coverage": card.coverage,
            "channel": card.channel,
            "status": card.status,
            "model": model_used,
            "updated_at": now_str,
        }
        path.write_text(_render_frontmatter(meta, revised), encoding="utf-8")
        return self._parse_file(path).to_dict()
