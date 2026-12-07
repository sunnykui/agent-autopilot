"""The root-side login sync: what it refuses to hand out (the script itself is run by a timer)."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path
from typing import Any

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

    def test_a_self_renewing_token_is_caught_even_when_its_refresh_field_is_dropped(self) -> None:
        # Found in review: dropping the refresh field hid that the access token is the same value.
        data = {"accessToken": "same", "refreshToken": "same", "other": {"x": 1}}
        for spec in ({"keep": ["accessToken"]}, {"keep": ["accessToken", "refreshToken"], "drop": [["refreshToken"]]}):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                sync.prepare(data, spec)
        allowed = sync.prepare(data, {"keep": ["accessToken"], "allow_renewing_access_token": True})
        self.assertEqual(allowed, {"accessToken": "same"})
        # The original login is never changed by drop or blank.
        nested = {"tokens": {"access_token": "a", "refresh_token": "r"}}
        self.assertEqual(sync.prepare(nested, {"keep": ["tokens"], "blank": [["tokens", "refresh_token"]]}),
                         {"tokens": {"access_token": "a", "refresh_token": ""}})
        self.assertEqual(nested["tokens"]["refresh_token"], "r")

    def test_expiry_must_be_a_finite_number(self) -> None:
        self.assertEqual(sync.expiry_of({"a": {"b": 5000}}, {"path": ["a", "b"], "unit": "ms"}), 5.0)
        for bad in (float("nan"), float("inf"), True, "soon"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sync.expiry_of({"a": bad}, {"path": ["a"], "unit": "s"})


if __name__ == "__main__":
    unittest.main()


class KeyringLoginTest(unittest.TestCase):
    def test_a_keyring_login_hands_out_its_access_token_only(self) -> None:
        entry: dict[str, Any] = {"token": {"access_token": "a", "token_type": "Bearer", "refresh_token": "r",
                           "expiry": "2026-12-07T01:44:55.139548589-08:00", "expires_in": 3599},
                 "auth_method": "oauth", "id_token_email": "e", "writer_id": "w"}  # fmt: skip
        spec: dict[str, Any] = {"keep": ["token", "auth_method", "id_token_email", "writer_id"],
                                "blank": [["token", "refresh_token"]],
                                "expiry": {"path": ["token", "expiry"], "unit": "iso"}}  # fmt: skip
        handed = sync.prepare(entry, spec)
        self.assertEqual(handed["token"]["refresh_token"], "")
        self.assertEqual(entry["token"]["refresh_token"], "r")  # the owner's login is never changed
        self.assertAlmostEqual(sync.expiry_of(entry, spec["expiry"]), 1796636695.1395, places=3)
        with self.assertRaises(ValueError):
            sync.prepare(entry, {**spec, "blank": []})  # the refresh token would go out

    def test_no_renewal_while_the_login_has_time_left(self) -> None:
        spec = {"expiry": {"path": ["t"], "unit": "s"}, "renew": {"argv": ["/bin/false"], "below_seconds": 60},
                "keyring": {"user": "nobody-such-user", "attributes": {"a": "b"}}}  # fmt: skip
        data = {"t": 4102444800}
        self.assertIs(sync.renew(spec, data), data)

