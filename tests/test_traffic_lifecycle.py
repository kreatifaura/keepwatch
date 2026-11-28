"""Integration tests for persistent traffic incidents."""

import collections
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import traffic
import incident_lifecycle


NOW = 1795075200

RULE = {
    "warning": 100,
    "critical": 300,
    "recovery": 50,
    "seconds": 60,
}


class TestTrafficLifecycle(unittest.TestCase):

    def setUp(self):
        self.state = {
            "alerts": {},
            "outbox": [],
        }

        self.config = {
            "thresholds": {"4xx": RULE}
        }

    def sample(self, offset, rate, issues=None):
        errors = rate // 2

        counts = collections.Counter({
            "requests": errors + 50,
            "4xx": errors,
        })

        clients = collections.Counter({
            "192.0.2.10": errors,
            "192.0.2.20": 50,
        })

        return traffic.evaluate(
            self.state, counts, clients,
            issues or [], 30, 1024,
            self.config, NOW + offset,
        )

    def confirm_warning(self):
        for offset in (0, 30, 60):
            self.sample(offset, 180)

    def test_complete_incident(self):
        samples = [
            (0, 20),
            (30, 180),
            (60, 180),
            (90, 180),
            (120, 360),
            (150, 420),
            (180, 384),
            (210, 380),
            (240, 20),
            (270, 20),
            (300, 20),
        ]

        for offset, rate in samples:
            self.sample(offset, rate)

        messages = self.state["outbox"]

        self.assertEqual(len(messages), 3)
        self.assertIn("WARNING", messages[0])
        self.assertIn("CRITICAL", messages[1])
        self.assertIn("RECOVERED", messages[2])
        self.assertIn("04m 30s", messages[2])
        self.assertIn("420.00 errors/min", messages[2])
        self.assertEqual(self.state["incidents"], {})

    def test_restart_persistence(self):
        self.confirm_warning()

        self.state = json.loads(
            json.dumps(self.state)
        )

        self.sample(90, 220)

        incident = self.state["incidents"]["4xx"]

        self.assertEqual(
            incident["first_observed"], NOW
        )

        self.assertEqual(incident["peak"], 220)

        self.assertEqual(
            len(self.state["outbox"]), 1
        )

    def test_transient_activity(self):
        self.sample(0, 180)
        self.sample(30, 20)

        self.assertEqual(self.state["outbox"], [])
        self.assertEqual(self.state["incidents"], {})

    def test_confirmed_gap(self):
        self.confirm_warning()

        incident_lifecycle.mark_gap(self.state)

        self.sample(300, 180)

        incident = self.state["incidents"]["4xx"]

        self.assertTrue(incident["partial"])
        self.assertEqual(incident["gaps"], 1)

    def test_repeated_gap_not_double_counted(self):
        self.confirm_warning()

        for _ in range(5):
            incident_lifecycle.mark_gap(self.state)

        self.assertEqual(
            self.state["incidents"]["4xx"]["gaps"],
            1,
        )

    def test_degraded_coverage(self):
        self.confirm_warning()

        self.sample(
            90, 200,
            issues=["rotation gap"],
        )

        self.assertTrue(
            self.state["incidents"]["4xx"]["partial"]
        )

    def test_legacy_alert_adoption(self):
        self.state["alerts"]["4xx"] = {
            "level": "warning"
        }

        self.sample(0, 180)

        self.assertTrue(
            self.state["incidents"]["4xx"]["partial"]
        )

        self.assertEqual(self.state["outbox"], [])

    def test_stale_incident_reconciliation(self):
        self.confirm_warning()

        self.state["alerts"]["4xx"]["level"] = "normal"

        self.sample(90, 20)

        self.assertEqual(self.state["incidents"], {})

    def test_clock_regression(self):
        self.confirm_warning()
        self.sample(30, 200)

        self.assertTrue(
            self.state["incidents"]["4xx"]["partial"]
        )

    def test_recovery_peak_retention(self):
        self.confirm_warning()

        self.sample(90, 500)
        self.sample(120, 20)
        self.sample(150, 20)
        self.sample(180, 20)

        message = self.state["outbox"][-1]

        self.assertIn("RECOVERED", message)
        self.assertIn("500.00 errors/min", message)
        self.assertEqual(self.state["incidents"], {})


if __name__ == "__main__":
    unittest.main()
