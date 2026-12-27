"""The agy wrapper: the answer agy left in its plan file reaches the caller."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

_path = Path(__file__).parent.parent / "install" / "agy_room.py"
_spec = importlib.util.spec_from_file_location("agy_room", _path)
assert _spec is not None and _spec.loader is not None
agy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agy)

CID = "3957bfc5-d120-4af9-88ee-a4ecbd5c606a"


class WithPlanTest(unittest.TestCase):
    def setUp(self) -> None:
        self.home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.home)
        brain = os.path.join(self.home, ".gemini", "antigravity-cli", "brain", CID)
        os.makedirs(brain)
        Path(brain, "implementation_plan.md").write_text('The plan.\n{"verdict": "ready"}\n')

    def run_with(self, response: object, cid: str = CID) -> str:
        raw = json.dumps({"conversation_id": cid, "status": "SUCCESS", "response": response}).encode()
        return str(json.loads(agy.with_plan(raw, self.home))["response"])

    def test_an_empty_response_or_a_pointer_to_the_plan_gets_the_plan(self) -> None:
        self.assertEqual(self.run_with(""), 'The plan.\n{"verdict": "ready"}')
        pointer = self.run_with("See implementation_plan.md for the analysis.")
        self.assertTrue(pointer.startswith("See implementation_plan.md"))
        self.assertTrue(pointer.endswith('{"verdict": "ready"}'))

    def test_a_real_answer_or_an_odd_conversation_id_is_left_as_it_is(self) -> None:
        self.assertEqual(self.run_with("The answer itself."), "The answer itself.")
        self.assertEqual(self.run_with("", cid="../../etc"), "")
        self.assertEqual(agy.with_plan(b"not json", self.home), b"not json")
