import copy
import json
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import report_corrections as c
import report_delivery as delivery

END = 864000
NOW = END + 120


def history():
    return {
        section: {
            "samples": 100,
            "gaps": 0,
            "coverage": "observed",
            "counts": {},
            "peaks": {},
        }
        for section in c.LABELS
    }


class TestCorrections(unittest.TestCase):

    def setUp(self):
        self.original = history()
        self.original["ssh"]["counts"] = {
            "preauth": 202,
            "failure": 95,
        }

        self.original["audit"]["counts"] = {
            "login": 1,
            "sensitive": 5,
        }

        self.original["host"]["peaks"] = {
            "cpu": 23.5
        }

        self.state = {"outbox": []}

        c.remember(
            self.state, END, self.original, NOW
        )

    def window(self):
        return self.state[
            "correction_windows"
        ][str(END)]

    def assess(self, current, offset=3600):
        with patch.object(
            c.daily_report,
            "historical_snapshot",
            return_value=current,
        ):
            return c.assess(
                self.state,
                Path("/synthetic"),
                NOW + offset,
                delivery.fit_message,
            )

    def test_no_change(self):
        self.assess(self.original)
        self.assertEqual(self.state["outbox"], [])

    def test_ssh_reclassification(self):
        current = copy.deepcopy(self.original)

        current["ssh"]["counts"] = {
            "preauth": 200,
            "failure": 97,
        }

        self.assess(current)
        message = self.state["outbox"][0]

        self.assertIn("202 → 200", message)
        self.assertIn("95 → 97", message)

    def test_late_audit(self):
        current = copy.deepcopy(self.original)
        current["audit"]["counts"]["login"] = 4
        self.assess(current)

        self.assertIn(
            "Successful logins: 1 → 4",
            self.state["outbox"][0],
        )

    def test_original_immutable(self):
        current = copy.deepcopy(self.original)
        current["audit"]["counts"]["login"] = 4

        self.assess(current)

        self.assertEqual(
            self.window()["original"], self.original
        )

    def test_duplicate_prevention(self):
        current = copy.deepcopy(self.original)
        current["audit"]["counts"]["login"] = 4

        self.assess(current)
        self.assess(current, 7200)

        self.assertEqual(len(self.state["outbox"]), 1)

    def test_sequential_revision(self):
        current = copy.deepcopy(self.original)
        current["audit"]["counts"]["login"] = 4
        self.assess(current)

        current["audit"]["counts"]["login"] = 5
        self.assess(current, 7200)

        self.assertEqual(self.window()["revision"], 2)
        self.assertIn(
            "4 → 5", self.state["outbox"][1]
        )

    def test_revision_interval(self):
        current = copy.deepcopy(self.original)
        current["audit"]["counts"]["login"] = 4

        self.assess(current, 1800)

        self.assertEqual(self.state["outbox"], [])

    def test_assessment_interval(self):
        self.assess(self.original)

        current = copy.deepcopy(self.original)
        current["audit"]["counts"]["login"] = 4

        self.assess(current, 3650)
        self.assertEqual(self.state["outbox"], [])

        self.assess(current, 5400)
        self.assertEqual(len(self.state["outbox"]), 1)

    def test_expired_window(self):
        self.assess(self.original, c.HORIZON + 1)

        self.assertEqual(
            self.state["correction_windows"], {}
        )

    def test_full_outbox(self):
        self.state["outbox"] = ["queued"] * 7

        current = copy.deepcopy(self.original)
        current["audit"]["counts"]["login"] = 4

        self.assess(current)

        self.assertEqual(self.window()["revision"], 0)
        self.assertEqual(len(self.state["outbox"]), 7)

    def test_missing_bucket_not_zero(self):
        current = copy.deepcopy(self.original)
        current["audit"] = {
            "samples": 0,
            "counts": {},
            "coverage": "partial",
            "gaps": 0,
        }

        self.assess(current)
        self.assertEqual(self.state["outbox"], [])

    def test_negative_count_rejected(self):
        current = copy.deepcopy(self.original)
        current["audit"]["counts"]["login"] = -1

        self.assess(current)
        self.assertEqual(self.state["outbox"], [])

    def test_reset_bucket_rejected(self):
        current = copy.deepcopy(self.original)
        current["audit"]["samples"] = 1
        current["audit"]["counts"]["login"] = 0

        self.assess(current)
        self.assertEqual(self.state["outbox"], [])

    def test_coverage_downgrade(self):
        current = copy.deepcopy(self.original)
        current["audit"]["gaps"] = 2
        current["audit"]["coverage"] = "partial"

        self.assess(current)

        self.assertIn(
            "Recorded gaps: 0 → 2",
            self.state["outbox"][0],
        )

        self.assertEqual(
            self.window()["reported"]["audit"]["coverage"],
            "partial",
        )

    def test_live_staleness_not_historical_change(self):
        current = copy.deepcopy(self.original)
        current["audit"]["coverage"] = "partial"

        self.assess(current)
        self.assertEqual(self.state["outbox"], [])

    def test_partial_never_upgraded(self):
        self.window()["reported"]["audit"]["coverage"] = (
            "partial"
        )

        current = copy.deepcopy(self.original)
        current["audit"]["counts"]["login"] = 2
        self.assess(current)

        self.assertIn(
            "Coverage: PARTIAL", self.state["outbox"][0]
        )

    def test_peak_increase(self):
        current = copy.deepcopy(self.original)
        current["host"]["peaks"]["cpu"] = 45

        self.assess(current)

        self.assertIn(
            "23.50% → 45.00%",
            self.state["outbox"][0],
        )

    def test_peak_decrease_ignored(self):
        current = copy.deepcopy(self.original)
        current["host"]["peaks"]["cpu"] = 10

        self.assess(current)
        self.assertEqual(self.state["outbox"], [])

    def test_snapshot_json_serialisable(self):
        self.assertEqual(
            json.loads(json.dumps(self.state)),
            self.state,
        )

    def test_snapshot_persisted_before_delivery(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)

            def inspect(state, path):
                saved = json.loads(path.read_text())

                self.assertIn(
                    str(END), saved["correction_windows"]
                )

                self.assertEqual(len(saved["outbox"]), 1)

            with patch.object(
                delivery.security,
                "deliver",
                side_effect=inspect,
            ):
                delivery.run(NOW, root, root)

    def test_test_report_has_no_correction_state(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)

            with patch.object(delivery.security, "deliver"):
                delivery.run(NOW, root, root, test=True)

            saved = json.loads(
                (root / "test.json").read_text()
            )

            self.assertNotIn("correction_windows", saved)
            self.assertFalse((root / "state.json").exists())



    def test_http_counter_decrease_rejected(self):
        self.window()["reported"]["traffic"]["counts"] = {
            "requests": 100
        }

        current = copy.deepcopy(self.original)
        current["traffic"]["counts"]["requests"] = 90

        self.assess(current)
        self.assertEqual(self.state["outbox"], [])

    def test_audit_counter_decrease_rejected(self):
        current = copy.deepcopy(self.original)
        current["audit"]["counts"]["login"] = 0

        self.assess(current)
        self.assertEqual(self.state["outbox"], [])

    def test_unbalanced_ssh_reclassification_rejected(self):
        current = copy.deepcopy(self.original)
        current["ssh"]["counts"]["preauth"] = 200
        current["ssh"]["counts"]["failure"] = 96

        self.assess(current)
        self.assertEqual(self.state["outbox"], [])

    def test_ssh_success_decrease_rejected(self):
        self.window()["reported"]["ssh"]["counts"]["known"] = 2

        current = copy.deepcopy(self.original)
        current["ssh"]["counts"]["known"] = 1

        self.assess(current)
        self.assertEqual(self.state["outbox"], [])

    def test_restart_preserves_revision(self):
        current = copy.deepcopy(self.original)
        current["audit"]["counts"]["login"] = 4

        self.assess(current)

        self.state = json.loads(json.dumps(self.state))
        self.state["outbox"].clear()

        self.assess(current, 7200)

        self.assertEqual(self.state["outbox"], [])
        self.assertEqual(self.window()["revision"], 1)

    def test_pruning_marks_state_changed(self):
        result = self.assess(
            self.original, c.HORIZON + 1
        )

        self.assertTrue(result)
        self.assertEqual(
            self.state["correction_windows"], {}
        )

    def test_idle_assessment_not_dirty(self):
        result = self.assess(self.original, 60)
        self.assertFalse(result)

    def test_full_outbox_retries_after_capacity_returns(self):
        current = copy.deepcopy(self.original)
        current["audit"]["counts"]["login"] = 4

        self.state["outbox"] = ["pending"] * 7
        self.assess(current)

        self.state["outbox"].pop(0)
        self.assess(current, 3720)

        self.assertEqual(self.window()["revision"], 1)
        self.assertEqual(len(self.state["outbox"]), 7)

    def test_legacy_state_no_retroactive_correction(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)

            old_state = {
                "outbox": [],
                "queued_end": END,
            }

            path = root / "state.json"
            path.write_text(json.dumps(old_state))

            with patch.object(delivery.security, "deliver"):
                delivery.run(NOW, root, root)

            self.assertEqual(
                json.loads(path.read_text()), old_state
            )

    def test_correction_checkpoint_before_delivery(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            path = root / "state.json"

            self.state["queued_end"] = END
            path.write_text(json.dumps(self.state))

            current = copy.deepcopy(self.original)
            current["audit"]["counts"]["login"] = 4

            def inspect(state, path):
                saved = json.loads(path.read_text())

                window = saved["correction_windows"][str(END)]

                self.assertEqual(window["revision"], 1)
                self.assertEqual(len(saved["outbox"]), 1)
                self.assertIn(
                    "Successful logins: 1",
                    saved["outbox"][0],
                )

            with patch.object(
                c.daily_report,
                "historical_snapshot",
                return_value=current,
            ), patch.object(
                delivery.security,
                "deliver",
                side_effect=inspect,
            ):
                delivery.run(NOW + 3600, root, root)


if __name__ == "__main__":
    unittest.main()
