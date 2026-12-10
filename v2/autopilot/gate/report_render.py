"""How the owner's reports look: one structured page, written out as plain Chinese text and as an e-mail HTML page.

The text is what every channel can show (``Notice.body``); the HTML is the same page for the mail (``Notice.html``).
Every string that came from the ledger (titles, reasons, paths, lessons, model output) is masked first and escaped
after: ``html.escape`` with quotes, and ``:`` and ``=`` as character references too, so the notifier's later masking
pass finds nothing in the page it would change and can never cut through a tag. The page has inline styles only:
no script, no external resource, no class name, and no attribute or style word a masking pattern reads as a
credential. A page too long for one mail shows fewer rows per table (and says how many were left out); the text
keeps every row.
"""

from __future__ import annotations

import html
from collections.abc import Sequence
from dataclasses import dataclass

from autopilot.kernel.redact import redact

OK, WARN, ALERT, PLAIN = "ok", "warn", "alert", "plain"
NO_DATA = "暂无数据"
HTML_BUDGET = 60000  # bytes; the mailer passes up to 65536 as they are
ROW_LIMITS = (40, 20, 10, 5, 2)  # rows per table shown in the HTML, tried in turn until the page fits the budget
CELL_CHARS = 240  # characters of one table cell or list line in the HTML

MONO = ";font-family:Menlo,Consolas,monospace;font-size:12px;word-break:break-all"  # a command column
KEEP = ";white-space:nowrap"  # a short column kept on one line
_TONES = {  # background, border, text
    OK: ("#e8f5e9", "#2e7d32", "#1b5e20"),
    WARN: ("#fff4e5", "#b26a00", "#663c00"),
    ALERT: ("#fdecea", "#c62828", "#7f1d1d"),
    PLAIN: ("#f6f8fa", "#d0d7de", "#1f2328"),
}


@dataclass(frozen=True)
class Metric:
    label: str
    value: str
    note: str = ""
    tone: str = PLAIN


@dataclass(frozen=True)
class Table:
    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]
    mono: tuple[int, ...] = ()  # columns shown as commands
    nowrap: tuple[int, ...] = ()  # short columns kept on one line
    own_line: bool = False  # the text version puts the last column on its own line (a long command)


@dataclass(frozen=True)
class Section:
    title: str
    lines: tuple[str, ...] = ()
    table: Table | None = None
    empty: str = "无"  # shown when the section has neither lines nor rows
    note: str = ""  # one line after the rows


@dataclass(frozen=True)
class Module:
    title: str
    sections: tuple[Section, ...]


@dataclass(frozen=True)
class Page:
    title: str  # the notice's title: the mailer puts "[Autopilot 日报]" or "[Autopilot 周报]" before it
    heading: str
    banner: str = ""
    tone: str = PLAIN
    metrics: tuple[Metric, ...] = ()
    modules: tuple[Module, ...] = ()
    footer: str = "本报告由 autopilot 根据账本自动生成；每个数字都来自账本记录，账本没有记录的写作「暂无数据」。"


def section(title: str, lines: Sequence[str] = (), table: Table | None = None, *, empty: str = "无",
            note: str = "") -> Section:  # fmt: skip
    return Section(title, tuple(lines), table, empty, note)


# -- text ------------------------------------------------------------------------------------------------------


def render_text(page: Page) -> str:
    """The page as plain text, every row kept, masked as a whole."""
    out = [page.heading]
    if page.banner:
        out.append(page.banner)
    if page.metrics:
        out += ["", "【核心指标】"]
        out += [f"· {m.label}：{m.value}" + (f"（{m.note}）" if m.note else "") for m in page.metrics]
    for module in page.modules:
        out += ["", f"━━ {module.title} ━━"]
        for part in module.sections:
            out += ["", f"▌{part.title}"]
            out += [_indent(f"- {line}") for line in part.lines]
            if part.table is not None and part.table.rows:
                table = part.table
                heads = table.headers[:-1] if table.own_line else table.headers
                out.append(f"  （{' ｜ '.join(heads)}）")
                for row in table.rows:
                    cells = row[:-1] if table.own_line else row
                    out.append(_indent(f"- {' ｜ '.join(cells)}"))
                    if table.own_line and row[-1]:
                        out.append(f"    {table.headers[-1]}：{row[-1]}")
            if not part.lines and (part.table is None or not part.table.rows):
                out.append(f"  {part.empty}")
            if part.note:
                out.append(f"  {part.note}")
    out += ["", page.footer]
    return redact("\n".join(out) + "\n")


def _indent(text: str) -> str:
    return "\n".join(("  " if n == 0 else "    ") + line for n, line in enumerate(text.splitlines() or [""]))


# -- HTML ------------------------------------------------------------------------------------------------------


def render_html(page: Page) -> str:
    """The page as one ``<div>`` for a mail body, within ``HTML_BUDGET`` bytes when fewer rows make it fit."""
    markup = ""
    for limit in ROW_LIMITS:
        markup = _page_html(page, limit)
        if len(markup.encode("utf-8")) <= HTML_BUDGET:
            break
    return markup


def esc(text: object, limit: int = CELL_CHARS) -> str:
    """A string from the ledger, fit for the page: masked, shortened, escaped (see the module's notes)."""
    words = redact(str(text))
    if len(words) > limit:
        words = words[: limit - 1] + "…"
    return html.escape(words, quote=True).replace(":", "&#58;").replace("=", "&#61;").replace("\n", "<br>")


def _page_html(page: Page, limit: int) -> str:
    parts = [
        '<div style="max-width:760px;margin:0 auto;padding:16px;background:#ffffff;color:#1f2328;font-size:14px;'
        "line-height:1.6;font-family:-apple-system,'PingFang SC','Microsoft YaHei','Segoe UI',sans-serif\">",
        f'<h2 style="margin:0 0 12px;font-size:20px">{esc(page.heading)}</h2>',
    ]
    if page.banner:
        background, border, color = _TONES.get(page.tone, _TONES[PLAIN])
        parts.append(
            f'<div style="margin:0 0 14px;padding:12px 16px;border-radius:8px;border:1px solid {border};'
            f'background:{background};color:{color};font-weight:600;font-size:15px">{esc(page.banner)}</div>'
        )
    if page.metrics:
        parts.append('<div style="margin:0 0 8px">')
        parts += [_metric_html(m) for m in page.metrics]
        parts.append("</div>")
    for module in page.modules:
        parts.append(
            '<h3 style="margin:22px 0 8px;padding:0 0 4px;font-size:17px;border-bottom:2px solid #d0d7de">'
            f"{esc(module.title)}</h3>"
        )
        for part in module.sections:
            parts.append(_section_html(part, limit))
    parts.append(f'<p style="margin:20px 0 0;color:#57606a;font-size:12px">{esc(page.footer)}</p>')
    parts.append("</div>")
    return "\n".join(parts)


def _metric_html(metric: Metric) -> str:
    background, border, color = _TONES.get(metric.tone, _TONES[PLAIN])
    note = f'<div style="font-size:12px;color:#57606a">{esc(metric.note)}</div>' if metric.note else ""
    return (
        f'<div style="display:inline-block;vertical-align:top;width:110px;margin:0 6px 8px 0;padding:8px 10px;'
        f'border:1px solid {border};border-radius:8px;background:{background}">'
        f'<div style="font-size:12px;color:#57606a">{esc(metric.label)}</div>'
        f'<div style="font-size:18px;font-weight:700;color:{color}">{esc(metric.value)}</div>{note}</div>'
    )


def _section_html(part: Section, limit: int) -> str:
    out = [f'<h4 style="margin:14px 0 6px;font-size:15px">{esc(part.title)}</h4>']
    if part.lines:
        shown = part.lines[:limit]
        out.append('<ul style="margin:0 0 6px;padding-left:20px">')
        out += [f'<li style="margin:2px 0">{esc(line)}</li>' for line in shown]
        if len(part.lines) > len(shown):
            left = len(part.lines) - len(shown)
            out.append(f'<li style="margin:2px 0;color:#57606a">另有 {left} 条未在邮件中列出</li>')
        out.append("</ul>")
    table = part.table
    if table is not None and table.rows:
        cell = "padding:6px 8px;border:1px solid #d0d7de;vertical-align:top;text-align:left"
        out.append('<table style="border-collapse:collapse;width:100%;font-size:13px;margin:0 0 6px">')
        heads = [f'<th style="{cell};background:#f6f8fa{KEEP if n in table.nowrap else ""}">{esc(h)}</th>'
                 for n, h in enumerate(table.headers)]  # fmt: skip
        out.append("<tr>" + "".join(heads) + "</tr>")
        for row in table.rows[:limit]:
            cells = []
            for n, value in enumerate(row):
                mono = MONO if n in table.mono else ""
                keep = KEEP if n in table.nowrap else ""
                cells.append(f'<td style="{cell}{mono}{keep}">{esc(value)}</td>')
            out.append("<tr>" + "".join(cells) + "</tr>")
        out.append("</table>")
        if len(table.rows) > limit:
            out.append(f'<p style="margin:0 0 6px;color:#57606a">另有 {len(table.rows) - limit} 行未在邮件中列出'
                       "（文字版与 autopilot report 有全部内容）</p>")  # fmt: skip
    if not part.lines and (table is None or not table.rows):
        out.append(f'<p style="margin:0 0 6px;color:#57606a">{esc(part.empty)}</p>')
    if part.note:
        out.append(f'<p style="margin:0 0 6px;color:#57606a;font-size:12px">{esc(part.note, 600)}</p>')
    return "\n".join(out)
