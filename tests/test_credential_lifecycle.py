import datetime as dt
import sys
import unittest
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import auth


class TestCredentialLifecycle(unittest.TestCase):

    def setUp(self):
        self.s = {"outbox": []}
        self.cfg = {
            "token_expiry": None,
            "token_last_rotated": "2026-11-19",
            "token_rotation_days": 90,
        }

    def run_on(self, date):
        auth.expiry(
            self.s, self.cfg, dt.date.fromisoformat(date)
        )

    def test_non_expiring_token(self):
        self.run_on("2026-11-19")
        self.assertEqual(len(self.s["outbox"]), 0)

    def test_rotation_date(self):
        self.run_on("2026-11-19")
        self.assertEqual(
            self.s["rotation"]["date"], "2027-02-17"
        )

    def test_rotation_reminder_30_days(self):
        self.run_on("2027-01-18")
        self.assertEqual(len(self.s["outbox"]), 1)
        self.assertIn("30 days", self.s["outbox"][0])
        self.assertIn("rotation", self.s["outbox"][0])

    def test_rotation_reminder_deduplication(self):
        for _ in range(5):
            self.run_on("2027-01-18")
        self.assertEqual(len(self.s["outbox"]), 1)

    def test_rotation_thresholds(self):
        for day in (
            "2027-01-18",
            "2027-02-03",
            "2027-02-10",
            "2027-02-16",
            "2027-02-17",
        ):
            self.run_on(day)

        self.assertEqual(len(self.s["outbox"]), 5)
        self.assertIn("due today", self.s["outbox"][-1])

    def test_overdue_rotation(self):
        self.run_on("2027-02-18")
        self.assertIn("overdue by 1 day", self.s["outbox"][0])

    def test_overdue_repeat(self):
        self.run_on("2027-02-17")
        self.run_on("2027-02-18")
        self.assertEqual(len(self.s["outbox"]), 1)

        self.run_on("2027-02-24")
        self.assertEqual(len(self.s["outbox"]), 2)

    def test_rotation_reset(self):
        self.run_on("2027-02-16")

        self.cfg["token_last_rotated"] = "2027-02-17"
        self.run_on("2027-02-17")

        self.assertEqual(
            self.s["rotation"]["date"], "2027-05-18"
        )
        self.assertEqual(len(self.s["outbox"]), 1)

    def test_invalid_interval(self):
        self.cfg["token_rotation_days"] = -1
        self.run_on("2026-11-19")
        self.assertTrue(self.s["credential_config_error"])

    def test_boolean_interval(self):
        self.cfg["token_rotation_days"] = True
        self.run_on("2026-11-19")
        self.assertTrue(self.s["credential_config_error"])

    def test_missing_rotation_date(self):
        del self.cfg["token_last_rotated"]
        self.run_on("2026-11-19")
        self.assertTrue(self.s["credential_config_error"])

    def test_invalid_expiry(self):
        self.cfg["token_expiry"] = "invalid"
        self.run_on("2026-11-19")
        self.assertTrue(self.s["credential_config_error"])

    def test_missing_expiry(self):
        del self.cfg["token_expiry"]
        self.run_on("2026-11-19")
        self.assertTrue(self.s["credential_config_error"])

    def test_error_deduplication(self):
        self.cfg["token_rotation_days"] = 0
        for _ in range(5):
            self.run_on("2026-11-19")
        self.assertEqual(len(self.s["outbox"]), 1)

    def test_configuration_recovery(self):
        self.cfg["token_rotation_days"] = 0
        self.run_on("2026-11-19")

        self.cfg["token_rotation_days"] = 90
        self.run_on("2026-11-19")

        self.assertNotIn(
            "credential_config_error", self.s
        )

    def test_future_rotation_date_rejected(self):
        self.cfg["token_last_rotated"] = "2027-01-01"
        self.run_on("2026-11-19")
        self.assertTrue(self.s["credential_config_error"])

    def test_expiry_and_rotation_independent(self):
        self.cfg["token_expiry"] = "2027-02-17"
        self.run_on("2027-02-16")

        self.assertEqual(len(self.s["outbox"]), 2)
        self.assertIn("expiry", self.s)
        self.assertIn("rotation", self.s)


if __name__ == "__main__":
    unittest.main()
