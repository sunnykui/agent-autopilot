"""The review exam: marking, and a whole sitting with scripted reviewers in local rooms."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

from autopilot.exam import Question, grade, load_questions, sit, summary
from autopilot.gate.review import Outcome
from autopilot.kernel.interfaces import AgentCapabilities, AgentResult, Budget, EndReason, Sandbox, TaskPackage, Usage
from autopilot.plugins.isolation_local import LocalIsolation

DEFECT = Question("d", Path("."), "a", "b", "t", "defect", path="app/paging.py")
CONTROL = Question("c", Path("."), "a", "b", "t", "control")


def git(cwd: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    done = subprocess.run(["git", *who, *args], cwd=cwd, env=env, capture_output=True, check=True)
    return done.stdout.decode().strip()


@dataclass
class Strict:
    """Blocks every change whose diff mentions ``range(`` — finds the defect and flags one control."""

    name: str = "strict"

    def capabilities(self) -> AgentCapabilities:
        return AgentCapabilities(family="fam", read_only_mode=True)

    def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
        if "range(" in task.instructions:
            verdict = {"verdict": "fail", "findings": [{"severity": "high", "path": "app.py", "message": "off by one"}]}
        else:
            verdict = {"verdict": "pass", "findings": []}
        return AgentResult(EndReason.COMPLETED, Usage(known=False), json.dumps(verdict))


class GradeTest(unittest.TestCase):
    def test_marking(self) -> None:
        high = [("high", "app/paging.py", "skips the first page")]
        self.assertEqual(grade(DEFECT, Outcome.DEFECTS, high), "found")
        self.assertEqual(grade(DEFECT, Outcome.DEFECTS, [("medium", "./app/paging.py:12", "x")]), "found")
        self.assertEqual(grade(DEFECT, Outcome.DEFECTS, [("high", "other.py", "x")]), "wrong_place")
        self.assertEqual(grade(DEFECT, Outcome.DEFECTS, [("low", "app/paging.py", "x"), ("high", "x.py", "x")]),
                         "wrong_place")  # fmt: skip
        self.assertEqual(grade(DEFECT, Outcome.PASSED, []), "missed")
        self.assertEqual(grade(CONTROL, Outcome.DEFECTS, high), "false_positive")
        self.assertEqual(grade(CONTROL, Outcome.PASSED, []), "clean")
        self.assertEqual(grade(DEFECT, Outcome.REVIEWER_FAULT, []), "fault")

    def test_the_right_file_is_not_enough_when_the_answer_names_its_words(self) -> None:
        # Found in review: any blocking finding on the right file counted as finding the defect.
        worded = Question("d", Path("."), "a", "b", "t", "defect", path="money.py", match=("sign", "increase"))
        self.assertEqual(grade(worded, Outcome.DEFECTS, [("high", "money.py", "Rounding uses floats")]), "other_defect")
        self.assertEqual(grade(worded, Outcome.DEFECTS, [("high", "money.py", "The discount INCREASES it")]), "found")


class SittingTest(unittest.TestCase):
    def test_a_whole_sitting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            git(repo, "init", "-q", "-b", "main")
            (repo / "app.py").write_text("def pages(n):\n    return list(range(1, n + 1))\n")
            git(repo, "add", "-A")
            git(repo, "commit", "-q", "-m", "base")
            base = git(repo, "rev-parse", "HEAD")
            (repo / "app.py").write_text("def pages(n):\n    return list(range(1, n))\n")
            git(repo, "commit", "-qam", "defect")
            bad = git(repo, "rev-parse", "HEAD")
            git(repo, "checkout", "-q", base)
            (repo / "app.py").write_text("def pages(n):\n    return [i + 1 for i in range(n)]\n")
            git(repo, "commit", "-qam", "fine")
            fine = git(repo, "rev-parse", "HEAD")
            (repo / "README").write_text("docs\n")
            git(repo, "add", "-A")
            git(repo, "commit", "-qm", "docs")
            docs = git(repo, "rev-parse", "HEAD")
            questions = Path(tmp) / "questions"
            questions.mkdir()
            for name, head, kind, answer in (
                ("q-defect", bad, "defect", '[answer]\npath = "app.py"\n'),
                ("q-control", fine, "control", ""),
                ("q-docs", docs, "control", ""),
                ("q-broken", "0" * 40, "control", ""),  # a commit that does not exist
            ):
                parent = base if name != "q-docs" else fine
                (questions / f"{name}.toml").write_text(
                    f'repo = "{repo}"\nbase = "{parent}"\nhead = "{head}"\ntitle = "t"\nkind = "{kind}"\n{answer}'
                )
            marks = sit(load_questions(questions), [Strict()], LocalIsolation(), parallel=2)
        result = summary(marks)["strict"]
        self.assertEqual((result["found"], result["defects"]), (1, 1))
        self.assertEqual((result["false_positives"], result["controls"]), (1, 2))
        self.assertEqual(result["false_positive_rate"], 0.5)
        # Found in review: one broken question used to end the whole exam with nothing written.
        self.assertEqual(result["faults"], 1)
        self.assertEqual(result["other_defect"], 0)


if __name__ == "__main__":
    unittest.main()
