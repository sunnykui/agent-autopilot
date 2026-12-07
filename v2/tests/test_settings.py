from __future__ import annotations

import contextlib
import io
import tempfile
import tomllib
import unittest
from pathlib import Path

from autopilot.__main__ import main
from autopilot.kernel.config import HOST_ONLY, ConfigError
from autopilot.kernel.options import BUILTIN
from autopilot.settings import Selection, effective, validate_host, validate_policy

HOST = """
[options]
slots.max = 2
[overrides.risk.high]
review.timeout_seconds = 2400
[repos."o/a".options]
paths.protected_extra = ["deploy/**"]
[repos."o/b".options]
repo.max_published_open = 5
"""
POLICY = """
[options]
review.max_rounds = 4
[overrides.risk.high]
review.families_high_risk = 3
"""


def lines_of(host: str, **kw: object) -> dict[str, str]:
    lines, _ = effective(BUILTIN, tomllib.loads(host), **kw)  # type: ignore[arg-type]
    return dict(line.split(" = ", 1) for line in lines)


class RegistryTest(unittest.TestCase):
    def test_every_option_is_documented_and_bounded(self) -> None:
        for opt in BUILTIN.options:
            self.assertGreater(len(opt.doc), 20, opt.key)
            if opt.kind.value in ("int", "float"):
                self.assertIsNotNone(opt.minimum, opt.key)
                self.assertIsNotNone(opt.maximum, opt.key)

    def test_tunable_options_have_a_range_and_host_resources_stay_host_only(self) -> None:
        for key in BUILTIN.tunable_keys():
            opt = BUILTIN.option(key)
            self.assertIsNotNone(opt.minimum, key)
        for key in ("slots.max", "snapshot.max_bytes", "reconcile.max_tries"):
            self.assertEqual(BUILTIN.option(key).settable_in, HOST_ONLY, key)


class LayersTest(unittest.TestCase):
    def test_each_value_names_its_layer(self) -> None:
        got = lines_of(HOST, repo="o/a", selection=Selection(risk="high"))
        self.assertIn("2  [host: host config]", got["slots.max"])
        self.assertIn('[host: host config [repos."o/a"]]', got["paths.protected_extra"])
        self.assertIn("2400  [host: host config risk=high]", got["review.timeout_seconds"])
        self.assertIn("built-in default", got["repo.max_published_open"])  # o/b's block does not apply to o/a

    def test_unselected_class_does_not_apply_but_is_still_validated(self) -> None:
        self.assertIn("1200", lines_of(HOST, repo="o/a")["review.timeout_seconds"])
        with self.assertRaises(ConfigError):
            validate_host(BUILTIN, tomllib.loads("[overrides.risk.high]\nslots.max = 99"), "h")
        with self.assertRaises(ConfigError):
            validate_host(BUILTIN, tomllib.loads('[repos."o/z".options]\nno.such = 1'), "h")

    def test_unknown_tables_and_keys_are_errors(self) -> None:
        for text in ("[option]\nslots.max = 1", "[options]\nslots.maxx = 1", "[overrides.mood.good]\nslots.max = 1"):
            with self.assertRaises(ConfigError, msg=text):
                validate_host(BUILTIN, tomllib.loads(text), "h")

    def test_policy_cannot_set_host_only_options_even_in_an_override(self) -> None:
        for text in ("[options]\nslots.max = 4", "[overrides.risk.high]\nsnapshot.max_bytes = 1000000"):
            with self.assertRaises(ConfigError, msg=text):
                validate_policy(BUILTIN, tomllib.loads(text), "p")

    def test_unconfirmed_policy_pauses_and_changes_nothing(self) -> None:
        lines, decision = effective(BUILTIN, tomllib.loads(HOST), repo="o/a", proposed=tomllib.loads(POLICY))
        assert decision is not None
        self.assertTrue(decision.paused)
        self.assertIn("review.max_rounds = 6", "\n".join(lines))

    def test_confirmed_policy_applies_per_class_and_loosening_waits(self) -> None:
        confirmed = tomllib.loads(POLICY)
        looser = tomllib.loads(POLICY.replace("max_rounds = 4", "max_rounds = 8"))
        lines, decision = effective(
            BUILTIN, tomllib.loads(HOST), repo="o/a", proposed=looser, confirmed=confirmed,
            selection=Selection(risk="high"),
        )  # fmt: skip
        assert decision is not None
        text = "\n".join(lines)
        self.assertIn("review.max_rounds = 4  [repo: policy]  (a looser value waits for the owner)", text)
        self.assertIn("review.families_high_risk = 3  [repo: policy]", text)
        self.assertFalse(decision.paused)
        normal, _ = effective(BUILTIN, tomllib.loads(HOST), repo="o/a", proposed=confirmed, confirmed=confirmed)
        self.assertIn("review.families_high_risk = 2", "\n".join(normal))


class CommandTest(unittest.TestCase):
    def run_cli(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = main(list(argv))
        return code, out.getvalue()

    def test_show_check_describe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            host, policy, bad = Path(tmp, "host.toml"), Path(tmp, "policy.toml"), Path(tmp, "bad.toml")
            host.write_text(HOST)
            policy.write_text(POLICY)
            bad.write_text("[options]\nslots.max = 0\n")
            code, text = self.run_cli("config", "show", "--host", str(host), "--repo", "o/b")
            self.assertEqual(code, 0)
            self.assertIn("repo.max_published_open = 5", text)
            code, text = self.run_cli("config", "show", "--host", str(host), "--policy", str(policy))
            self.assertIn("this repository is paused", text)
            self.assertEqual(self.run_cli("config", "check", "--host", str(host), "--policy", str(policy))[0], 0)
            code, text = self.run_cli("config", "check", "--host", str(bad))
            self.assertEqual(code, 1)
            self.assertIn("slots.max", text)
            # The tests tables too: a bad one is found by the check, not by the gate failing to start.
            bad.write_text('[repos."o/r".tests]\npython = false\n[[repos."o/r".tests.projects]]\ndir = "web"\n'
                           'tool = "jest"\ncommand = "jest"\ncache_inputs = ["../x"]\n')
            code, text = self.run_cli("config", "check", "--host", str(bad))
            self.assertEqual(code, 1)
            self.assertIn("cache_inputs", text)
            # The acceptance table (end-to-end specs, fix-forward bound, fixture patterns) is checked the same way.
            bad.write_text('[repos."o/r".acceptance]\ncommand = "accept"\ne2e_specs = ["e2e/**/*.spec.ts"]\n'
                           'max_fix_forwards = 1\nfixture_patterns = ["credits exhausted"]\n')
            self.assertEqual(self.run_cli("config", "check", "--host", str(bad))[0], 0)
            bad.write_text('[repos."o/r".acceptance]\ncommand = "accept"\nfixture_patterns = ["("]\n')
            code, text = self.run_cli("config", "check", "--host", str(bad))
            self.assertEqual(code, 1)
            self.assertIn("fixture_patterns", text)
        code, text = self.run_cli("config", "describe")
        self.assertEqual(code, 0)
        self.assertIn("slots.max (int) default=1", text)


if __name__ == "__main__":
    unittest.main()
