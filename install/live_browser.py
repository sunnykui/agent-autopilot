#!/usr/bin/python3 -I
"""Drive the deployed site in a real browser, step by step, for the gate (run as the owner, by an owner command).

The gate's models work in rooms that hold no login and reach no test account. When one of them has to see the
real site (to check a merged change against its acceptance cases, or to reproduce a reported bug before any code
is written) it writes down browser steps; the gate hands them to an owner command, which runs this script with
the test account, and gives the model back what the page showed. The model never holds the session, and the
steps can only do what this small language allows on the one site named on the command line.

    live_browser.py --base https://stg.example.com [--storage KEY=ENV_NAME ...] [--forbid REGEX]
                    [--chrome /usr/bin/google-chrome] [--viewport 390x844]

Requests come as with every lookup command (gate/investigate.py): ``AP_Q1`` .. ``AP_Q8``, each the URL-safe base64
of one JSON object ``{"tool": "browser", "steps": "<one step per line>"}``; results go to
``$AP_RUN_DIR/results.json`` as ``{"results": [{"request": ..., "ok": true|false, "text": "..."}]}``. Every
request is one fresh browser session; a screenshot of where it ended is kept as ``$AP_RUN_DIR/flow-N.png``.

Steps, one per line::

    goto /path?query            open a path of the site (never another site)
    click TARGET                click what TARGET finds
    fill TARGET = text          type text into a field
    press Enter                 press a key
    wait 1500                   wait that many milliseconds (at most 5000)
    expect some text            the page shows this text (waits up to the action time limit)
    absent some text            the page does not show this text
    look                        describe the page here (the end of every session is described anyway)

TARGET is one of ``text:visible text``, ``label:aria or field label``, ``role:button:Name``, ``placeholder:text``,
``testid:id``, ``css:selector``. A session stops at its first failed step. ``--storage KEY=ENV_NAME`` puts the
value of the environment variable ENV_NAME into the site's localStorage under KEY before any page script runs
(how a test session is given to a single-page application); the value is never printed. ``--forbid REGEX``
(case ignored) names what must never be clicked or filled, by the element's own text and label: deleting the
test account, signing out, paying. A step that would touch such an element fails instead.

Needs the ``playwright`` Python package and a Chrome on the host; nothing else outside the standard library.
"""

from __future__ import annotations

import argparse
import base64
import importlib
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_REQUESTS = 8
MAX_STEPS = 30
MAX_WAIT_MS = 5000
ACTION_MS = 8000
TEXT_CHARS = 2500  # of the page's visible text in one description
MAX_ELEMENTS = 60  # things a user can act on, listed in one description
RESULT_CHARS = 9000  # one request's whole result
VERBS = ("goto", "click", "fill", "press", "wait", "expect", "absent", "look")
TARGETS = ("text", "label", "role", "placeholder", "testid", "css")
# The words of an element and of every interactive thing it sits in: a click on an icon is a click on its button.
# Only controls count, not the dialog or the region around them: a sheet that holds a forbidden button is not forbidden.
_WORDS_JS = """el => {
  const words = [];
  for (let node = el; node && node.nodeType === 1; node = node.parentElement) {
    const acts = node === el || node.matches('a,button,summary,label,[onclick],[role=button],[role=link],[role=menuitem],[role=tab],'
                                       + '[role=switch],[role=checkbox],[role=option]');
    if (acts) words.push(node.innerText, node.getAttribute('aria-label'), node.getAttribute('title'), node.value);
  }
  return words.filter(w => typeof w === 'string').join(' ');
}"""
_FOCUS_JS = f"() => {{ const el = document.activeElement; return el ? ({_WORDS_JS})(el) : ''; }}"
_ELEMENTS_JS = """
(limit) => {
  const seen = [], out = [];
  const sel = 'a,button,input,select,textarea,[role=button],[role=tab],[role=link],[role=menuitem],[role=switch],'
    + '[role=checkbox],[aria-label],[data-testid]';
  for (const el of document.querySelectorAll(sel)) {
    const box = el.getBoundingClientRect();
    if (box.width < 2 || box.height < 2 || getComputedStyle(el).visibility === 'hidden') continue;
    const name = (el.getAttribute('aria-label') || el.innerText || el.getAttribute('placeholder') || el.value || '')
      .replace(/\\s+/g, ' ').trim().slice(0, 60);
    const role = el.getAttribute('role') || el.tagName.toLowerCase();
    const id = el.getAttribute('data-testid');
    const line = role + ' "' + name + '"' + (id ? ' testid:' + id : '') + (el.disabled ? ' (disabled)' : '');
    if (seen.includes(line)) continue;
    seen.push(line); out.push(line);
    if (out.length >= limit) break;
  }
  return out;
}
"""


@dataclass(frozen=True)
class Step:
    verb: str
    target: tuple[str, ...] = ()  # (kind, value) or (kind, role, name) for click and fill
    text: str = ""  # the path, the key, the milliseconds, the text to type or to look for
    line: str = ""


def parse_target(raw: str) -> tuple[str, ...]:
    kind, colon, rest = raw.strip().partition(":")
    if not colon or kind not in TARGETS or not rest.strip():
        raise ValueError(f"a target is one of {', '.join(k + ':...' for k in TARGETS)}; got {raw.strip()[:80]!r}")
    if kind == "role":
        role, colon, name = rest.partition(":")
        if not role.strip().isalpha():
            raise ValueError(f"role:ROLE:Name needs a role name; got {raw.strip()[:80]!r}")
        return ("role", role.strip(), name.strip()) if colon else ("role", role.strip(), "")
    return (kind, rest.strip())


def parse_steps(text: str) -> list[Step]:
    """The steps of one session; raises ``ValueError`` naming the first line that is not one."""
    steps: list[Step] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        verb, _, rest = line.partition(" ")
        rest = rest.strip()
        if verb not in VERBS:
            raise ValueError(f"unknown step {verb[:30]!r} (steps: {', '.join(VERBS)})")
        if verb == "look":
            steps.append(Step("look", line=line))
        elif verb == "goto":
            if not rest.startswith("/") or rest.startswith("//") or "\\" in rest:
                raise ValueError(f"goto takes a path of the site starting with one '/'; got {rest[:80]!r}")
            steps.append(Step("goto", text=rest, line=line))
        elif verb == "click":
            steps.append(Step("click", parse_target(rest), line=line))
        elif verb == "fill":
            target, equals, value = rest.partition(" = ")
            if not equals:
                raise ValueError("fill is written: fill TARGET = text")
            steps.append(Step("fill", parse_target(target), value, line))
        elif verb == "wait":
            if not rest.isdigit() or not 0 < int(rest) <= MAX_WAIT_MS:
                raise ValueError(f"wait takes milliseconds from 1 to {MAX_WAIT_MS}")
            steps.append(Step("wait", text=rest, line=line))
        else:  # press, expect, absent
            if not rest:
                raise ValueError(f"{verb} needs {'a key' if verb == 'press' else 'the text'}")
            steps.append(Step(verb, text=rest, line=line))
        if len(steps) > MAX_STEPS:
            raise ValueError(f"at most {MAX_STEPS} steps in one session")
    if not steps:
        raise ValueError("no steps")
    return steps


def requests_from_env(env: dict[str, str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for n in range(1, MAX_REQUESTS + 1):
        raw = env.get(f"AP_Q{n}")
        if not raw:
            continue
        try:
            value = json.loads(base64.urlsafe_b64decode(raw.encode()))
        except ValueError:
            value = None
        out.append(value if isinstance(value, dict) else {"unreadable": n})
    return out


def same_site(url: str, base: str) -> bool:
    a, b = urlsplit(url), urlsplit(base)
    return (a.scheme, a.netloc) == (b.scheme, b.netloc) or url in ("about:blank", "")


def _find(page: Any, target: tuple[str, ...]) -> Any:
    kind = target[0]
    if kind == "text":
        return page.get_by_text(target[1]).first
    if kind == "label":
        return page.get_by_label(target[1]).first
    if kind == "role":
        return (page.get_by_role(target[1], name=target[2]) if target[2] else page.get_by_role(target[1])).first
    if kind == "placeholder":
        return page.get_by_placeholder(target[1]).first
    if kind == "testid":
        return page.get_by_test_id(target[1]).first
    return page.locator(target[1]).first


def describe(page: Any) -> str:
    """What a user sees and can act on, as text."""
    where = urlsplit(page.url)
    body = " ".join(str(page.locator("body").inner_text(timeout=ACTION_MS)).split())
    more = " [cut]" if len(body) > TEXT_CHARS else ""
    elements = page.evaluate(_ELEMENTS_JS, MAX_ELEMENTS)
    lines = [f"at {where.path}{'?' + where.query if where.query else ''} (title: {str(page.title())[:80]})",
             f"visible text: {body[:TEXT_CHARS]}{more}", "can act on:"]  # fmt: skip
    return "\n".join(lines + [f"  {item}" for item in elements if isinstance(item, str)])


def _allowed(element: Any, forbid: re.Pattern[str] | None) -> Any:
    """``element`` once it is on the page, unless its text or label is something that must not be touched."""
    element.wait_for(state="visible", timeout=ACTION_MS)
    if forbid is not None:
        _refuse(str(element.evaluate(_WORDS_JS)), forbid)
    return element


def _refuse(words: str, forbid: re.Pattern[str]) -> None:
    if forbid.search(" ".join(words.split())):
        raise RuntimeError("this element must not be touched by a check (the host forbids it)")


def _seen(page: Any, text: str) -> bool:
    """Any match of ``text`` is visible (the first match may be a hidden copy)."""
    return any(item.is_visible() for item in page.get_by_text(text).all())


def run_steps(
    page: Any, steps: list[Step], base: str, forbid: re.Pattern[str] | None = None
) -> tuple[bool, list[str]]:
    """Run ``steps`` on ``page``; whether all of them held, and one line per step (a description after a look)."""
    lines: list[str] = []
    for number, step in enumerate(steps, 1):
        try:
            if not same_site(page.url, base):  # a navigation that landed after the last step
                raise RuntimeError("the page left the site; the session ends here")
            if step.verb == "goto":
                page.goto(base.rstrip("/") + step.text, wait_until="domcontentloaded", timeout=30000)
            elif step.verb == "click":
                _allowed(_find(page, step.target), forbid).click(timeout=ACTION_MS)
            elif step.verb == "fill":
                _allowed(_find(page, step.target), forbid).fill(step.text, timeout=ACTION_MS)
            elif step.verb == "press":
                if forbid is not None:  # a key acts on whatever has the focus
                    _refuse(str(page.evaluate(_FOCUS_JS)), forbid)
                page.keyboard.press(step.text)
            elif step.verb == "wait":
                page.wait_for_timeout(int(step.text))
            elif step.verb == "expect":
                for _ in range(ACTION_MS // 250):
                    if _seen(page, step.text):
                        break
                    page.wait_for_timeout(250)
                else:
                    raise RuntimeError(f"the text did not appear within {ACTION_MS} ms")
            elif step.verb == "absent":
                page.wait_for_timeout(500)
                if _seen(page, step.text):
                    raise RuntimeError("the text is on the page")
            if not same_site(page.url, base):
                raise RuntimeError("the page left the site; the session ends here")
        except Exception as error:  # noqa: BLE001 - whatever the browser raised is what the model has to see
            first = str(error).strip().splitlines()[0][:300] if str(error).strip() else type(error).__name__
            lines.append(f"{number} FAILED {step.line[:200]} -- {first}")
            return False, lines
        lines.append(f"{number} ok {step.line[:200]}")
        if step.verb == "look":
            lines.append(describe(page))
    return True, lines


def run_request(browser: Any, request: dict[str, Any], args: argparse.Namespace, shot: Path) -> dict[str, Any]:
    try:
        if request.get("tool") != "browser" or not isinstance(request.get("steps"), str):
            raise ValueError('a request is {"tool": "browser", "steps": "<one step per line>"}')
        steps = parse_steps(request["steps"])
    except ValueError as error:
        return {"request": request, "ok": False, "text": f"not run: {error}"}
    width, _, height = args.viewport.partition("x")
    context = browser.new_context(viewport={"width": int(width), "height": int(height)})
    try:
        site = urlsplit(args.base)
        origin = json.dumps(f"{site.scheme}://{site.netloc}")
        for item in args.storage:  # only in pages of the site itself: a frame or a redirect elsewhere gets nothing
            key, _, name = item.rpartition("=")
            context.add_init_script(
                f"try {{ if (window.location.origin === {origin}) window.localStorage.setItem("
                f"{json.dumps(key)}, {json.dumps(os.environ[name])}); }} catch (e) {{}}"
            )
        page = context.new_page()
        context.on("page", lambda other: other.close())  # a check has one page: what opens a new one is closed
        errors: list[str] = []
        failed: list[str] = []
        page.on("pageerror", lambda err: errors.append(str(err)[:200]))
        page.on("response", lambda r: failed.append(f"{r.status} {r.request.method} {urlsplit(r.url).path}")
                if r.status >= 400 else None)  # fmt: skip
        ok, lines = run_steps(page, steps, args.base, re.compile(args.forbid, re.IGNORECASE) if args.forbid else None)
        try:
            if not same_site(page.url, args.base):
                lines.append("the session ended outside the site; that page is not described")
            else:
                if not (ok and steps[-1].verb == "look"):  # a session that ends on a look has said it already
                    lines += ["where the session ended:", describe(page)]
                page.screenshot(path=str(shot))
        except Exception as error:  # noqa: BLE001 - a page that cannot be described is still a result
            lines.append(f"the page could not be described: {type(error).__name__}")
        if errors:
            lines.append("script errors on the page: " + " | ".join(dict.fromkeys(errors[:5])))
        if failed:
            lines.append("requests that failed: " + ", ".join(list(dict.fromkeys(failed))[:10]))
        return {"request": request, "ok": ok, "text": "\n".join(lines)[:RESULT_CHARS]}
    finally:
        context.close()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Run the gate's browser steps on one deployed site.")
    parser.add_argument("--base", required=True, help="the site, as https://host (nothing else is opened)")
    parser.add_argument("--storage", action="append", default=[], metavar="KEY=ENV_NAME")
    parser.add_argument("--forbid", default="", metavar="REGEX", help="elements a step must never click or fill")
    parser.add_argument("--chrome", default="/usr/bin/google-chrome")
    parser.add_argument("--viewport", default="390x844")
    args = parser.parse_args(argv)
    site = urlsplit(args.base)
    if site.scheme != "https" or not site.netloc or site.path not in ("", "/"):
        parser.error("--base is https://host")
    try:
        re.compile(args.forbid)
    except re.error as error:
        parser.error(f"--forbid is not a regular expression: {error}")
    for item in args.storage:
        key, equals, name = item.rpartition("=")
        if not key or not equals or not os.environ.get(name):
            parser.error(f"--storage is KEY=ENV_NAME and the variable must be set (a check never runs signed out "
                         f"by accident); got {key[:40]!r}")
    run_dir = Path(os.environ["AP_RUN_DIR"])
    requests = requests_from_env(dict(os.environ))
    results: list[dict[str, Any]] = []
    out = run_dir / "results.json"
    if requests:
        playwright = importlib.import_module("playwright.sync_api")
        with playwright.sync_playwright() as driver:
            browser = driver.chromium.launch(executable_path=args.chrome, headless=True)
            try:
                for number, request in enumerate(requests, 1):
                    results.append(run_request(browser, request, args, run_dir / f"flow-{number}.png"))
                    out.write_text(json.dumps({"results": results}), encoding="utf-8")  # kept if a later one hangs
            finally:
                browser.close()
    out.write_text(json.dumps({"results": results}), encoding="utf-8")
    print(f"{len(results)} session(s), {sum(1 for r in results if r['ok'])} with every step held")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
