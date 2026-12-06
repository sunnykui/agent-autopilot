"""The root-side login sync: what it refuses to hand out (the script itself is run by a timer)."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

_path = Path(__file__).parent.parent / "install" / "sync_logins.py"
_spec = importlib.util.spec_from_file_location("sync_logins", _path)
assert _spec is not None and _spec.loader is not None
sync = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sync)


class SyncTest(unittest.TestCase):
    def test_refresh_tokens_left_in_place_are_detected_wherever_they_are(self) -> None:
        self.assertTrue(sync.long_lived({"tokens": {"access_token": "a", "refresh_token": "r"}}))
        self.assertTrue(sync.long_lived({"oauth": {"refreshToken": "r"}}))
        self.assertTrue(sync.long_lived({"accounts": [{"RefreshToken": "r"}]}))
        # Blanked, removed, or a number that only says when it expires: nothing to renew with.
        self.assertFalse(sync.long_lived({"tokens": {"access_token": "a", "refresh_token": ""}}))
        self.assertFalse(sync.long_lived({"oauth": {"accessToken": "a", "refreshTokenExpiresAt": 123}}))
        # Same value as the access token: the holder can renew. Refused unless the spec accepts it explicitly.
        self.assertTrue(sync.long_lived({"accessToken": "same", "refreshToken": "same"}))
        self.assertFalse(sync.long_lived({"accessToken": "same", "refreshToken": "same"}, renewing_access_ok=True))
        self.assertTrue(sync.long_lived({"accessToken": "a", "refreshToken": "other"}, renewing_access_ok=True))

    def test_expiry_must_be_a_finite_number(self) -> None:
        self.assertEqual(sync.expiry_of({"a": {"b": 5000}}, {"path": ["a", "b"], "unit": "ms"}), 5.0)
        for bad in (float("nan"), float("inf"), True, "soon"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sync.expiry_of({"a": bad}, {"path": ["a"], "unit": "s"})


if __name__ == "__main__":
    unittest.main()
