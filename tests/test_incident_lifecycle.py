import json
import sys
import unittest
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import incident_lifecycle as lifecycle


RULE = {
    "warning": 100,
    "critical": 300,
    "recovery": 50,
    "seconds": 60,
}

NOW = 1795075200


class TestIncidentLifecycle(unittest.TestCase):

    def setUp(self):
        self.state = {}

    def observe(self, value, offset=0,
                previous="normal", level=None,
                gap=False):

        return lifecycle.observe(
            self.state, "4xx", value, RULE,
            NOW + offset, previous, level, gap,
        )

    def test_normal_metric_creates_no_incident(self):
        self.assertIsNone(self.observe(20))
        self.assertEqual(self.state["incidents"], {})

    def test_first_threshold_breach(self):
        incident = self.observe(150)

        self.assertEqual(
            incident["first_observed"], NOW
        )

        self.assertIsNone(incident["confirmed_at"])

    def test_transient_incident_discarded(self):
        self.observe(150)

        self.assertIsNone(self.observe(20, 30))

        self.assertEqual(self.state["incidents"], {})

    def test_warning_confirmation(self):
        self.observe(150)

        incident = self.observe(
            180, 60, level="warning"
        )

        self.assertEqual(
            incident["confirmed_at"], NOW + 60
        )

        self.assertEqual(
            incident["first_observed"], NOW
        )

    def test_peak_tracking(self):
        self.observe(150, level="warning")
        self.observe(420, 30, "warning")

        incident = self.observe(
            350, 60, "warning"
        )

        self.assertEqual(incident["peak"], 420)
        self.assertEqual(
            incident["peak_at"], NOW + 30
        )

    def test_critical_escalation(self):
        self.observe(150, level="warning")

        incident = self.observe(
            420, 60, "warning", "critical"
        )

        self.assertEqual(
            incident["highest_level"], "critical"
        )

    def test_downgrade_retains_highest_level(self):
        self.observe(420, level="critical")

        incident = self.observe(
            180, 60, "critical", "warning"
        )

        self.assertEqual(
            incident["highest_level"], "critical"
        )

    def test_recovery_removes_incident(self):
        self.observe(420, level="critical")

        incident = self.observe(
            20, 60, "critical", "normal"
        )

        self.assertEqual(incident["peak"], 420)

        self.assertEqual(self.state["incidents"], {})

    def test_restart_preserves_incident(self):
        self.observe(180, level="warning")

        self.state = json.loads(
            json.dumps(self.state)
        )

        incident = self.observe(
            220, 30, "warning"
        )

        self.assertEqual(
            incident["first_observed"], NOW
        )

        self.assertEqual(incident["peak"], 220)

    def test_legacy_active_incident_is_partial(self):
        incident = self.observe(
            180, previous="warning"
        )

        self.assertTrue(incident["partial"])

    def test_sampling_gap(self):
        self.observe(180, level="warning")

        incident = self.observe(
            200, 180, "warning"
        )

        self.assertTrue(incident["partial"])
        self.assertEqual(incident["gaps"], 1)

    def test_degraded_log_coverage(self):
        self.observe(180, level="warning")

        incident = self.observe(
            200, 30, "warning", gap=True
        )

        self.assertTrue(incident["partial"])

    def test_gap_discards_unconfirmed_incident(self):
        self.observe(180)
        lifecycle.mark_gap(self.state)

        self.assertEqual(self.state["incidents"], {})

    def test_gap_preserves_confirmed_incident(self):
        self.observe(180, level="warning")
        lifecycle.mark_gap(self.state)

        incident = self.state["incidents"]["4xx"]

        self.assertTrue(incident["partial"])
        self.assertEqual(incident["gaps"], 1)

    def test_clock_regression(self):
        self.observe(180, level="warning")

        incident = self.observe(
            200, -30, "warning"
        )

        self.assertTrue(incident["partial"])

    def test_nonfinite_metric(self):
        self.assertIsNone(
            self.observe(float("nan"))
        )

    def test_independent_metrics(self):
        self.observe(180, level="warning")

        lifecycle.observe(
            self.state, "5xx", 400, RULE,
            NOW, "normal", "critical",
        )

        self.assertEqual(
            len(self.state["incidents"]), 2
        )

    def test_duration_format(self):
        self.assertEqual(
            lifecycle.duration(90), "01m 30s"
        )

        self.assertEqual(
            lifecycle.duration(3661),
            "01h 01m 01s",
        )

        self.assertEqual(
            lifecycle.duration(90061),
            "1d 01h 01m 01s",
        )

    def test_notification_details(self):
        incident = self.observe(
            180, level="warning"
        )

        message = "\n".join(
            lifecycle.describe(
                "4xx", incident, NOW + 90
            )
        )

        self.assertIn("01m 30s", message)

        self.assertIn(
            "180.00 errors/min", message
        )

        self.assertIn("WARNING", message)

    def test_partial_notification_details(self):
        incident = self.observe(
            180, previous="warning"
        )

        message = "\n".join(
            lifecycle.describe(
                "4xx", incident, NOW + 90
            )
        )

        self.assertIn(
            "Incident history incomplete", message
        )


if __name__ == "__main__":
    unittest.main()
