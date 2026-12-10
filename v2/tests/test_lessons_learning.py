"""What v1 learned about learning (SPEC §7): lessons age out and stay in their repository, a tool fault is no
lesson, v1's checklist rules start as report-only seeds, and a tuning change that did not help is taken back."""

from __future__ import annotations

import json
import tempfile
import textwrap
import unittest
from dataclasses import asdict
from pathlib import Path

from autopilot.gate import checklist, seeds, tuning
from autopilot.gate.flow import is_high_risk
from autopilot.gate.retro import LESSON, LESSON_DAYS, Numbers, learn, lessons_for, lessons_in, parse_lessons
from autopilot.kernel.config import ConfigError
from autopilot.kernel.interfaces import EndReason
from autopilot.kernel.ledger import EventKind, Ledger, Verdict
from autopilot.kernel.options import BUILTIN
from autopilot.plugins.fakes import FakeAgent
from autopilot.plugins.isolation_local import LocalIsolation

DAY = 86400.0
REPO = "o/r"


class LedgerCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = [1_000_000.0]
        self.ledger = Ledger(self.root / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)

    def lesson(self, repo: str, text: str, *, category: str = "tests", scope: str = "app") -> None:
        body = {"category": category, "scope": scope, "text": text, "source": f"{repo}#1", "repo": repo}
        self.ledger.record(EventKind.FACT, None, {LESSON: body})


class LessonLifeTest(LedgerCase):
    def test_a_lesson_nobody_met_again_for_30_days_is_not_shown(self) -> None:
        self.lesson(REPO, "Assert the value, not only the call.")
        self.now[0] += (LESSON_DAYS - 1) * DAY
        self.assertEqual([x.text for x in lessons_for(self.ledger, REPO, now=self.now[0])],
                         ["Assert the value, not only the call."])  # fmt: skip
        self.now[0] += 2 * DAY
        self.assertEqual(lessons_for(self.ledger, REPO, now=self.now[0]), [])
        self.assertEqual(len(lessons_for(self.ledger, REPO)), 1)  # nothing is deleted: the record stays

    def test_meeting_the_same_kind_again_keeps_the_older_lesson_alive(self) -> None:
        self.lesson(REPO, "Assert the value, not only the call.")
        self.now[0] += 25 * DAY
        self.lesson(REPO, "Name the failing input in the test.")  # same category and scope: it came up again
        self.now[0] += 25 * DAY
        shown = [x.text for x in lessons_for(self.ledger, REPO, now=self.now[0])]
        self.assertEqual(sorted(shown), ["Assert the value, not only the call.", "Name the failing input in the test."])
        self.lesson(REPO, "Keep fixtures small.", category="scope", scope="lib")
        self.now[0] += 40 * DAY
        self.assertEqual(lessons_for(self.ledger, REPO, now=self.now[0]), [])

    def test_a_lesson_of_one_repository_is_never_handed_to_another(self) -> None:
        self.lesson("o/one", "Assert the value, not only the call.")
        self.lesson("o/two", "Cover the empty list.", category="edge_cases", scope="")
        self.assertEqual([x.text for x in lessons_for(self.ledger, "o/one", now=self.now[0])],
                         ["Assert the value, not only the call."])  # fmt: skip
        self.assertEqual([x.text for x in lessons_for(self.ledger, "o/two", now=self.now[0])],
                         ["Cover the empty list."])  # fmt: skip
        self.assertEqual(lessons_for(self.ledger, "o/three", now=self.now[0]), [])
        # What the checklist is made from is per repository too: o/one's lesson counts nowhere else.
        self.assertEqual(len(checklist.propose(self.ledger, "o/two", [])), 0)

    def test_generic_advice_stored_before_the_filter_is_never_read_back(self) -> None:
        self.lesson(REPO, "Assert the 422 body of POST /orders, not only the status.")
        self.lesson(REPO, "Walk through the changed behavior against the ticket requirements before handing in.")
        self.lesson(REPO, "Run the tests and review your changes.", scope="")
        concrete = ["Assert the 422 body of POST /orders, not only the status."]
        self.assertEqual([x.text for x in lessons_for(self.ledger, REPO, now=self.now[0])], concrete)
        self.assertEqual([x["text"] for x in lessons_in(self.ledger, REPO)], concrete)

    def test_generic_advice_does_not_keep_an_older_lesson_of_its_kind_alive(self) -> None:
        self.lesson(REPO, "Assert the 422 body of POST /orders.")
        self.now[0] += 25 * DAY
        self.lesson(REPO, "Double-check the requirements before you push.")  # same kind, but says nothing
        self.now[0] += 25 * DAY
        self.assertEqual(lessons_for(self.ledger, REPO, now=self.now[0]), [])

    def test_every_lesson_keeps_the_folder_its_change_was_in(self) -> None:
        text = json.dumps({"lessons": [{"category": "tests", "text": "Cover the empty list."}]})
        for scope in ("app/billing", "lib"):
            (got,) = parse_lessons(text, scope, "o/r#1")
            self.assertEqual(got.scope, scope)  # the gate's value, never the model's

    def test_the_text_of_a_tool_fault_is_never_kept_as_a_lesson(self) -> None:
        faults = [
            "The reviewer hit a rate limit on the second round.",
            "Traceback from the nightly script shows a missing module.",
            "The reviewer was not logged in again.",
            "Sandbox ran out of memory while running the tests.",
        ]
        for fault in faults:
            with self.subTest(fault=fault):
                text = json.dumps({"lessons": [{"category": "other", "text": fault}]})
                self.assertEqual(parse_lessons(text, "", "t"), [])
        ok = json.dumps({"lessons": [{"category": "tests", "text": "Handle a 500 from the payment provider."}]})
        self.assertEqual(len(parse_lessons(ok, "", "t")), 1)  # a project topic is not a tool fault

    def numbers(self, ticket: str, *, rework: dict[str, int]) -> Numbers:
        return Numbers(ticket, REPO, "closed", 100.0, {}, 1, 1, rework, {}, 0, 0.0, 0)

    def test_a_run_that_did_not_complete_writes_no_lesson(self) -> None:
        rooms = LocalIsolation()
        said = json.dumps({"lessons": [{"category": "tests", "text": "Assert the value."}]})
        for reason in (EndReason.QUOTA, EndReason.TIMEOUT, EndReason.CRASHED):
            with self.subTest(reason=reason):
                agent = FakeAgent(final_text=said, end_reason=reason)
                self.assertEqual(learn(self.numbers("o/r#1", rework={"review": 1}), agent, rooms, self.ledger,
                                       seconds=20), [])  # fmt: skip
        self.assertEqual(lessons_for(self.ledger, REPO), [])

    def test_the_lessons_and_the_done_mark_are_written_together(self) -> None:
        said = json.dumps({"lessons": [{"category": "tests", "text": "Assert the value."}]})
        agent = FakeAgent(final_text=said)

        def crash(events: object) -> None:
            raise RuntimeError("process died")

        self.ledger.record_all = crash  # type: ignore[method-assign]
        with self.assertRaises(RuntimeError):
            learn(self.numbers("o/r#1", rework={"review": 1}), agent, LocalIsolation(), self.ledger, seconds=20)
        # Had the lessons been written before the mark, a restart would ask again and keep each lesson twice.
        self.assertEqual(lessons_for(self.ledger, REPO), [])

    def test_a_ticket_whose_only_trouble_was_the_tools_calls_no_model_at_all(self) -> None:
        # Reviewer faults and waits for a resource are not rework: nothing was sent back for its content.
        agent = FakeAgent(final_text='{"lessons": [{"category": "tests", "text": "Assert."}]}')
        self.assertFalse(self.numbers("o/r#2", rework={}).needed_rework)
        self.assertEqual(learn(self.numbers("o/r#2", rework={}), agent, LocalIsolation(), self.ledger, seconds=20), [])
        self.assertEqual(agent.started, [])


class SeedTest(LedgerCase):
    def changes(self, path: str, added: list[str], removed: list[str] | None = None) -> checklist.Features:
        return {path: checklist.Lines(tuple(added), tuple(removed or ()))}

    def installed(self, dirs: tuple[str, ...] = ("billing",)) -> dict[str, checklist.Entry]:
        seeds.install(self.ledger, REPO, high_risk_dirs=dirs)
        return {e.id: e for e in checklist.entries(self.ledger, REPO)}

    def seed(self, slug: str) -> checklist.Entry:
        return self.installed()[checklist.entry_id(REPO, f"seed:{slug}")]

    def test_the_seven_rules_and_five_candidates_start_as_report_only_entries(self) -> None:
        entries = self.installed()
        self.assertEqual(len(entries), 7 + 4)  # the fifth candidate group is repository specific: a seed file
        self.assertEqual({e.status for e in entries.values()}, {checklist.REPORT})
        self.assertEqual(checklist.required(self.ledger, REPO, ["billing/x.py", "a.py"]), [])  # none blocks
        for entry in entries.values():
            self.assertTrue(entry.check.endswith(("?", ".")) and entry.sources and entry.id)
        self.assertEqual(sum(1 for s in seeds.GENERIC if s.source.endswith(":candidate")), 4)
        again = seeds.install(self.ledger, REPO, high_risk_dirs=("billing",))
        self.assertEqual(again, [])  # written once

    def test_rule_three_follows_the_repositorys_declared_high_risk_folders(self) -> None:
        rule = self.seed("billing-idempotent-generation")
        self.assertEqual(rule.dir_names, ("billing",))
        self.assertTrue(rule.triggered_by(["services/billing/charge.py"]))
        self.assertTrue(rule.triggered_by(["Billing/x.py"]))  # a folder name, any depth, any case
        self.assertFalse(rule.triggered_by(["services/credits_helper.py", "docs/billing.md"]))  # no keywords
        # A repository that declares none has no rule 3 at all, and one that changes its list follows it.
        other = Ledger(self.root / "other.db")
        self.addCleanup(other.close)
        seeds.install(other, REPO, high_risk_dirs=())
        self.assertEqual(len(checklist.entries(other, REPO)), 10)  # all but rule 3
        seeds.install(self.ledger, REPO, high_risk_dirs=("billing", "wallet"))
        (followed,) = [e for e in checklist.entries(self.ledger, REPO) if e.id == rule.id]
        self.assertEqual(followed.dir_names, ("billing", "wallet"))
        self.assertTrue(is_high_risk(["wallet/a.py"], ("billing", "wallet")))  # the same list the gate uses

    def test_rule_seven_fires_only_when_an_existing_pattern_line_is_changed(self) -> None:
        rule = self.seed("regex-or-prefix-narrowing")
        old = 'ok = re.match(r"^v[0-9]+", name)'
        new = 'ok = re.match(r"^v[0-9]+$", name)'
        self.assertTrue(rule.triggered_by(["a.py"], self.changes("a.py", [new], [old])))
        self.assertFalse(rule.triggered_by(["a.py"], self.changes("a.py", [new])))  # a new regex: the old rule's 37%
        self.assertFalse(rule.triggered_by(["a.py"], self.changes("a.py", ["x = 1"], [old])))
        self.assertFalse(rule.triggered_by(["a.py"], self.changes("a.py", ["x = 2"], ["x = 1"])))

    def test_rules_are_read_from_the_lines_of_the_diff(self) -> None:
        cases = {
            "auth-write-uses-read-permission": ("api/x.py", "if user.permissions.can_read(doc): doc.delete()"),
            "status-from-message-text": ("a.ts", 'if (message === "success") { done() }'),
            "token-in-url-or-path-prefix": ("a.py", 'url = f"{base}/export?token={token}"'),
            "migration-state-at-run-time": ("db/migrations/0042_fix.sql", "UPDATE users SET plan = 'pro' WHERE x"),
        }
        for slug, (path, line) in cases.items():
            with self.subTest(slug=slug):
                rule = self.seed(slug)
                self.assertTrue(rule.triggered_by([path], self.changes(path, [line])))
                self.assertFalse(rule.triggered_by([path], self.changes(path, ["x = 1"])))
        migration = self.seed("migration-state-at-run-time")
        self.assertFalse(migration.triggered_by(["src/a.py"], self.changes("src/a.py", ["UPDATE t SET a = 1"])))
        always = self.seed("every-issue-item-present")
        self.assertTrue(always.triggered_by(["anything.py"], self.changes("anything.py", ["x = 1"])))

    def test_candidates_watch_their_own_places(self) -> None:
        self.assertTrue(self.seed("locale-keys-in-step").triggered_by(["web/locales/en.json"]))
        self.assertFalse(self.seed("locale-keys-in-step").triggered_by(["web/app.py"]))
        env = self.seed("new-environment-variable-default")
        self.assertTrue(env.triggered_by(["a.py"], self.changes("a.py", ['key = os.environ["SERVICE_KEY"]'])))
        self.assertFalse(env.triggered_by(["a.py"], self.changes("a.py", ['key = os.environ.get("SERVICE_KEY")'])))

    def test_a_seed_records_hits_like_any_entry_and_never_holds_a_change(self) -> None:
        rule = self.seed("status-from-message-text")
        self.ledger.create_ticket("o/r#9", REPO)
        self.ledger.record_evidence("o/r#9", "review", "h", Verdict.PASS, family="f", detail={"findings": []})
        path = "a.ts"
        features = self.changes(path, ['if (message === "success") { done() }'])
        checklist.observe(self.ledger, "o/r#9", REPO, [path], "h", features)
        self.assertEqual(checklist.stats(self.ledger, rule).hits, 1)
        # Without the lines a pattern entry cannot be judged, so it records nothing rather than a guess.
        self.ledger.create_ticket("o/r#10", REPO)
        self.ledger.record_evidence("o/r#10", "review", "h", Verdict.PASS, family="f", detail={"findings": []})
        checklist.observe(self.ledger, "o/r#10", REPO, [path], "h", None)
        self.assertEqual(checklist.stats(self.ledger, rule).hits, 1)
        self.assertEqual(checklist.required(self.ledger, REPO, [path]), [])

    def test_a_signed_seed_blocks_with_its_own_question_and_is_left_alone_by_later_installs(self) -> None:
        rule = self.seed("status-from-message-text")
        for n in range(3):
            ticket = f"o/r#2{n}"
            self.ledger.create_ticket(ticket, REPO)
            found = [{"severity": "high", "path": "a.ts", "message": "x", "category": "correctness"}] if n == 0 else []
            self.ledger.record_evidence(ticket, "review", "h", Verdict.PASS, family="f",
                                        detail={"findings": found})  # fmt: skip
            checklist.observe(self.ledger, ticket, REPO, ["a.ts"], "h",
                              self.changes("a.ts", ['if (message === "success") { done() }']))  # fmt: skip
        changes = checklist.batch(self.ledger, REPO)
        self.assertEqual([(c["id"], c["to"], c["question"]) for c in changes], [(rule.id, "block", rule.check)])
        checklist.apply_batch(self.ledger, REPO, checklist.subject(changes), "req1")
        seeds.install(self.ledger, REPO, high_risk_dirs=("billing", "wallet"))
        signed = {e.id: e for e in checklist.entries(self.ledger, REPO)}[rule.id]
        self.assertEqual((signed.status, signed.question), (checklist.BLOCK, rule.check))
        self.assertIn(rule.id, [e.id for e in checklist.required(self.ledger, REPO, ["a.ts"])])

    def test_repository_specific_seeds_come_from_a_file_the_owner_installs(self) -> None:
        path = self.root / "seeds.toml"
        path.write_text(textwrap.dedent('''
            [[seed]]
            slug = "migrations-by-tool"
            category = "correctness"
            check = "Is every migration generated by the project's migration tool, not written by hand?"
            path_pattern = "(^|/)migrations/"

            [[seed]]
            slug = "no-binary-media"
            category = "scope"
            check = "Is a binary media file added to the repository instead of the object store?"
            path_pattern = "\\\\.(png|jpg|mp4|mov)$"
        '''))
        extra = seeds.load_file(path)
        self.assertEqual([s.slug for s in extra], ["migrations-by-tool", "no-binary-media"])
        new = seeds.install(self.ledger, REPO, high_risk_dirs=("billing",), extra=extra)
        self.assertEqual(len(new), 7 + 4 + 2)
        mine = {e.check: e for e in checklist.entries(self.ledger, REPO)}
        media = mine["Is a binary media file added to the repository instead of the object store?"]
        self.assertTrue(media.triggered_by(["web/logo.png"]))
        self.assertFalse(media.triggered_by(["web/logo.svg"]))
        self.assertEqual(media.sources, ("owner-seed-file",))
        for bad in (
            '[[seed]]\nslug = "x"\ncategory = "moods"\ncheck = "q?"\n',
            '[[seed]]\nslug = "x"\ncategory = "scope"\ncheck = "q?"\npattern = "("\n',
            '[[seed]]\nslug = "Bad Slug"\ncategory = "scope"\ncheck = "q?"\n',
            '[[seed]]\nslug = "x"\ncategory = "scope"\ncheck = "q?"\nshell = "rm"\n',
        ):
            with self.subTest(bad=bad[:40]):
                path.write_text(bad)
                with self.assertRaises(ValueError):
                    seeds.load_file(path)

    def test_the_shipped_example_seed_file_loads(self) -> None:
        shipped = Path(__file__).resolve().parent.parent / "install" / "checklist.seeds.example.toml"
        loaded = seeds.load_file(shipped)
        self.assertGreaterEqual(len(loaded), 2)
        self.assertEqual({s.category in checklist.QUESTIONS for s in loaded}, {True})


class TuningTest(LedgerCase):
    KEY = "work.timeout_seconds"

    def apply(self, new: int = 1800) -> tuning.Tuning:
        return tuning.apply(self.ledger, BUILTIN, self.KEY, new, old=3600, segment="write", baseline=1000.0,
                            now=self.now[0])  # fmt: skip

    def review(self, *, live: int, after: list[float], restore: list[tuple[str, object]] | None = None,
               fail: bool = False) -> list[str]:  # fmt: skip
        done = [] if restore is None else restore

        def put_back(key: str, value: object) -> None:
            if fail:
                raise OSError("config file is locked")
            done.append((key, value))

        return tuning.review(self.ledger, now=self.now[0], live=lambda key: live, measure=lambda change: after,
                             restore=put_back)  # fmt: skip

    def test_only_tunable_options_inside_their_range_can_be_changed(self) -> None:
        with self.assertRaises(ConfigError):
            tuning.apply(self.ledger, BUILTIN, "review.families_high_risk", 1, old=2, segment="review", baseline=1,
                         now=0.0)  # fmt: skip
        with self.assertRaises(ConfigError):
            self.apply(5)  # below the option's minimum of 60
        self.apply(1800)
        with self.assertRaises(ConfigError):
            self.apply(900)  # the first change is still being judged
        self.assertEqual(tuning.effective(self.ledger), {self.KEY: 1800})

    def test_a_change_that_did_not_help_is_taken_back_automatically(self) -> None:
        self.apply()
        self.now[0] += 8 * DAY
        restored: list[tuple[str, object]] = []
        lines = self.review(live=1800, after=[950.0, 900.0, 1000.0], restore=restored)
        self.assertEqual(restored, [(self.KEY, 3600)])
        self.assertIn("did not help", lines[0])
        self.assertEqual(tuning.effective(self.ledger), {})
        self.assertEqual(self.review(live=3600, after=[1.0, 1.0, 1.0], restore=restored), [])  # judged once
        self.assertEqual(len(restored), 1)

    def test_a_change_that_helped_is_kept(self) -> None:
        self.apply()
        self.now[0] += 8 * DAY
        restored: list[tuple[str, object]] = []
        self.assertIn("kept", self.review(live=1800, after=[600.0, 700.0, 650.0], restore=restored)[0])
        self.assertEqual((restored, tuning.effective(self.ledger)), ([], {self.KEY: 1800}))

    def test_a_kept_change_does_not_block_the_next_step(self) -> None:
        self.apply()
        self.now[0] += 8 * DAY
        self.review(live=1800, after=[600.0, 700.0, 650.0])
        self.assertEqual(tuning.history(self.ledger, self.KEY)[-1].status, tuning.KEPT)
        self.apply(900)
        self.assertEqual(tuning.effective(self.ledger), {self.KEY: 900})
        with self.assertRaises(ConfigError):  # the new step is itself still being judged
            self.apply(600)

    def test_too_early_or_too_few_tickets_is_no_conclusion(self) -> None:
        self.apply()
        restored: list[tuple[str, object]] = []
        self.now[0] += 3 * DAY
        self.assertEqual(self.review(live=1800, after=[2000.0] * 5, restore=restored), [])
        self.now[0] += 5 * DAY
        self.assertEqual(self.review(live=1800, after=[2000.0, 2000.0], restore=restored), [])
        self.assertEqual(restored, [])
        self.assertEqual(tuning.effective(self.ledger), {self.KEY: 1800})

    def test_a_value_the_owner_set_by_hand_is_never_overwritten(self) -> None:
        self.apply()
        self.now[0] += 8 * DAY
        restored: list[tuple[str, object]] = []
        lines = self.review(live=2400, after=[2000.0] * 4, restore=restored)  # the owner chose 2400 meanwhile
        self.assertEqual(restored, [])
        self.assertIn("changed by hand", lines[0])
        self.assertEqual(tuning.effective(self.ledger), {})  # no longer ours: not offered as a layer either
        self.assertEqual(tuning.history(self.ledger, self.KEY)[-1].status, tuning.SUPERSEDED)

    def test_a_failed_rollback_stays_applied_and_is_tried_again(self) -> None:
        self.apply()
        self.now[0] += 8 * DAY
        lines = self.review(live=1800, after=[2000.0] * 4, fail=True)
        self.assertIn("could not be taken back", lines[0])
        self.assertEqual(tuning.history(self.ledger, self.KEY)[-1].status, tuning.APPLIED)
        self.assertEqual(tuning.effective(self.ledger), {self.KEY: 1800})
        restored: list[tuple[str, object]] = []
        self.review(live=1800, after=[2000.0] * 4, restore=restored)  # the file is writable again
        self.assertEqual(restored, [(self.KEY, 3600)])
        self.assertEqual(asdict(tuning.history(self.ledger, self.KEY)[-1])["status"], tuning.ROLLED_BACK)


if __name__ == "__main__":
    unittest.main()
