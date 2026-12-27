"""install/live_browser.py: the few browser steps the gate may run on a deployed site as the owner."""

from __future__ import annotations

import base64
import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path
from typing import Any

_path = Path(__file__).parent.parent / "install" / "live_browser.py"
_spec = importlib.util.spec_from_file_location("live_browser", _path)
assert _spec is not None and _spec.loader is not None
browser: Any = importlib.util.module_from_spec(_spec)
sys.modules["live_browser"] = browser  # a dataclass looks its module up while it is defined
_spec.loader.exec_module(browser)

BASE = "https://stg.example.com"


class Element:
    def __init__(self, page: Page, words: str) -> None:
        self.page, self.words = page, words
        self.first = self

    def wait_for(self, **_: object) -> None:
        if self.words not in self.page.shown:
            raise RuntimeError("Timeout 8000ms exceeded.\nCall log: ...")

    def evaluate(self, script: str) -> str:
        return self.page.inside.get(self.words, self.words)  # its own words and those of what it sits in

    def click(self, **_: object) -> None:
        self.page.did.append(f"click {self.words}")
        self.page.url = self.page.leaves or self.page.url

    def fill(self, text: str, **_: object) -> None:
        self.page.did.append(f"fill {self.words} {text}")

    def is_visible(self) -> bool:
        return self.words in self.page.shown

    def all(self) -> list[Element]:
        return [Element(self.page, "a hidden copy of " + self.words), self]

    def inner_text(self, **_: object) -> str:
        return " ".join(self.page.shown)


class Page:
    """As much of a browser page as the steps use: what is shown, and what was done to it."""

    def __init__(self, *shown: str) -> None:
        self.shown, self.url, self.leaves = list(shown), "about:blank", ""
        self.did: list[str] = []
        self.inside: dict[str, str] = {}  # an element's selector -> the words of the button it sits in
        self.focus = ""  # the words of the element that has the focus
        self.keyboard = self

    def goto(self, url: str, **_: object) -> None:
        self.url = url
        self.did.append(f"goto {url}")

    def press(self, key: str) -> None:
        self.did.append(f"press {key}")

    def wait_for_timeout(self, ms: int) -> None:
        self.did.append(f"wait {ms}")

    def get_by_text(self, text: str) -> Element:
        return Element(self, text)

    get_by_label = get_by_placeholder = get_by_test_id = locator = get_by_text

    def get_by_role(self, role: str, name: str = "") -> Element:
        return Element(self, name)

    def title(self) -> str:
        return "Site"

    def evaluate(self, script: str, limit: int = 0) -> object:
        return [f'button "{word}"' for word in self.shown] if limit else self.focus


class StepsTest(unittest.TestCase):
    def test_every_kind_of_step_is_read(self) -> None:
        steps = browser.parse_steps(
            "goto /settings?tab=look\n\nclick role:switch:Dark mode\nfill label:Name = Ada = Lovelace\n"
            "press Enter\nwait 1500\nexpect Saved\nabsent Error\nlook\nclick css:.card > button"
        )
        self.assertEqual([s.verb for s in steps],
                         ["goto", "click", "fill", "press", "wait", "expect", "absent", "look", "click"])  # fmt: skip
        self.assertEqual(steps[1].target, ("role", "switch", "Dark mode"))
        self.assertEqual((steps[2].target, steps[2].text), (("label", "Name"), "Ada = Lovelace"))
        self.assertEqual(steps[8].target, ("css", ".card > button"))

    def test_what_is_not_a_step_is_refused_with_its_reason(self) -> None:
        for bad in ("goto https://evil.example/", "goto //evil.example", "goto settings", "open /x", "click Save",
                    "click role::Save", "fill label:Name", "wait 60000", "wait soon", "expect", "",
                    "\n".join(["look"] * (browser.MAX_STEPS + 1))):  # fmt: skip
            with self.subTest(bad=bad[:30]), self.assertRaises(ValueError):
                browser.parse_steps(bad)

    def test_requests_come_from_the_numbered_variables(self) -> None:
        good = base64.urlsafe_b64encode(json.dumps({"tool": "browser", "steps": "look"}).encode()).decode()
        found = browser.requests_from_env({"AP_Q1": good, "AP_Q2": "not base64 json", "AP_Q9": good, "HOME": "/x"})
        self.assertEqual(found, [{"tool": "browser", "steps": "look"}, {"unreadable": 2}])

    def test_steps_run_in_order_and_stop_at_the_first_that_fails(self) -> None:
        page = Page("Dark mode", "Saved")
        ok, lines = browser.run_steps(page, browser.parse_steps("goto /settings\nclick text:Dark mode\nexpect Saved"),
                                      BASE)  # fmt: skip
        self.assertTrue(ok)
        self.assertEqual(page.did, [f"goto {BASE}/settings", "click Dark mode"])
        self.assertEqual(lines[-1], "3 ok expect Saved")
        ok, lines = browser.run_steps(page, browser.parse_steps("goto /a\nclick text:Missing\nclick text:Saved"), BASE)
        self.assertFalse(ok)
        self.assertEqual(lines[-1], "2 FAILED click text:Missing -- Timeout 8000ms exceeded.")
        ok, lines = browser.run_steps(page, browser.parse_steps("goto /a\nexpect Missing"), BASE)
        self.assertIn("did not appear", lines[-1])
        self.assertNotIn("click Saved", page.did)
        ok, lines = browser.run_steps(page, browser.parse_steps("goto /a\nabsent Saved"), BASE)
        self.assertFalse(ok)

    def test_a_look_describes_the_page(self) -> None:
        page = Page("Dark mode")
        ok, lines = browser.run_steps(page, browser.parse_steps("goto /settings\nlook"), BASE)
        self.assertTrue(ok)
        self.assertIn("at /settings (title: Site)", lines[-1])
        self.assertIn('button "Dark mode"', lines[-1])

    def test_a_forbidden_element_is_never_touched(self) -> None:
        page = Page("Delete account", "Dark mode")
        forbid = re.compile("delete|sign out", re.IGNORECASE)
        ok, lines = browser.run_steps(page, browser.parse_steps("goto /me\nclick text:Delete account"), BASE, forbid)
        self.assertFalse(ok)
        self.assertIn("must not be touched", lines[-1])
        self.assertEqual(page.did, [f"goto {BASE}/me"])
        ok, _ = browser.run_steps(page, browser.parse_steps("goto /me\nclick text:Dark mode"), BASE, forbid)
        self.assertTrue(ok)
        page.shown.append("svg.bin")
        page.inside["svg.bin"] = "Delete account"  # an icon with no words of its own, inside the button
        ok, lines = browser.run_steps(page, browser.parse_steps("click css:svg.bin"), BASE, forbid)
        self.assertIn("must not be touched", lines[-1])
        page.focus = "Sign out"  # a key acts on what has the focus
        ok, lines = browser.run_steps(page, browser.parse_steps("press Enter"), BASE, forbid)
        self.assertIn("must not be touched", lines[-1])
        self.assertNotIn("press Enter", page.did)
        page.focus = "Dark mode"
        self.assertTrue(browser.run_steps(page, browser.parse_steps("press Enter"), BASE, forbid)[0])

    def test_a_page_that_leaves_the_site_ends_the_session(self) -> None:
        page = Page("Pay")
        page.leaves = "https://pay.example.net/checkout"
        ok, lines = browser.run_steps(page, browser.parse_steps("goto /cart\nclick text:Pay\nlook"), BASE)
        self.assertFalse(ok)
        self.assertIn("left the site", lines[-1])
        ok, lines = browser.run_steps(page, browser.parse_steps("click text:Pay"), BASE)  # already elsewhere
        self.assertEqual(lines, ["1 FAILED click text:Pay -- the page left the site; the session ends here"])
        self.assertTrue(browser.same_site(f"{BASE}/x?y=1", BASE))
        self.assertFalse(browser.same_site("https://stg.example.com.evil.net/", BASE))


if __name__ == "__main__":
    unittest.main()
