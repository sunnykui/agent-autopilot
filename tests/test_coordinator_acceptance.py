"""Keep the release replay itself covered in the standard gate."""

import unittest

from tests.coordinator_replay import CASES, run


class Replay(unittest.TestCase):
    def test_each_case_has_a_clean_fixture_and_record(self) -> None:
        evidence = run(1)
        self.assertEqual([row["id"] for row in evidence], CASES)
        self.assertTrue(all("events" in row and "operations" in row for row in evidence))
