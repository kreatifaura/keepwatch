"""Regression tests for infrastructure metric units."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import notifications
import security
import daily_report


NOW = 1795075200

RULE = {
    "warning": 80,
    "critical": 90,
    "recovery": 70,
    "seconds": 0,
}


class TestMetricUnits(unittest.TestCase):

    def test_percentage_metrics(self):
        for key in ("cpu", "memory", "disk", "swap"):
            with self.subTest(metric=key):
                message = notifications.metric_alert(
                    "Security", key, "warning",
                    82.5, RULE, NOW,
                )

                self.assertIn("Observed: 82.50%", message)
                self.assertIn("80.00%", message)
                self.assertIn("90.00%", message)
                self.assertIn("70.00%", message)

    def test_network_metrics(self):
        for key in ("rx", "tx"):
            with self.subTest(metric=key):
                message = notifications.metric_alert(
                    "Security", key, "warning",
                    1048576, RULE, NOW,
                )

                self.assertIn(
                    "1,048,576.00 B/s", message
                )

    def test_network_baseline_ratio(self):
        for key in ("rx_ratio", "tx_ratio"):
            with self.subTest(metric=key):
                message = notifications.metric_alert(
                    "Security", key, "warning",
                    4.25, RULE, NOW,
                )

                self.assertIn("4.25x", message)

    def test_network_error_rate(self):
        message = notifications.metric_alert(
            "Security", "errors", "warning",
            12.5, RULE, NOW,
        )

        self.assertIn("12.50/s", message)

    def test_unknown_metric_value(self):
        self.assertEqual(
            notifications.format_value(None, "%"),
            "UNKNOWN",
        )

    def test_zero_percentage(self):
        self.assertEqual(
            notifications.format_value(0, "%"),
            "0.00%",
        )

    def test_infrastructure_alert_integration(self):
        state = {
            "alerts": {},
            "outbox": [],
        }

        current = {
            "time": 10,
            "boot": "synthetic-boot",
            "memory": 82.5,
            "disk": 91.25,
            "swap": 0,
        }

        config = {
            "thresholds": {
                "memory": RULE,
                "disk": RULE,
            }
        }

        security.run(
            config, state, current, NOW
        )

        self.assertEqual(len(state["outbox"]), 2)

        self.assertIn(
            "82.50%", state["outbox"][0]
        )

        self.assertIn(
            "91.25%", state["outbox"][1]
        )

    def test_daily_report_integration(self):
        summary = {
            "coverage": "observed",
            "samples": 100,
            "gaps": 0,
            "counts": {},
            "peaks": {
                "cpu": 23.5,
                "memory": 49.1,
                "disk": 73.8,
            },
        }

        with patch.object(
            daily_report.aggregates,
            "summary",
            return_value=summary,
        ), patch.object(
            daily_report,
            "load",
            return_value={},
        ), patch.object(
            daily_report,
            "snapshot",
            return_value={"age_hours": 6.488},
        ):
            report = daily_report.render(
                Path("/unused"), NOW
            )

        self.assertIn("cpu peak: 23.50%", report)
        self.assertIn("memory peak: 49.10%", report)
        self.assertIn("disk peak: 73.80%", report)
        self.assertIn("6.49 hours", report)

    def test_daily_report_unknown_values(self):
        summary = {
            "coverage": "partial",
            "samples": 0,
            "gaps": 1,
            "counts": {},
            "peaks": {},
        }

        with patch.object(
            daily_report.aggregates,
            "summary",
            return_value=summary,
        ), patch.object(
            daily_report,
            "load",
            return_value={},
        ), patch.object(
            daily_report,
            "snapshot",
            return_value={},
        ):
            report = daily_report.render(
                Path("/unused"), NOW
            )

        self.assertIn("memory peak: UNKNOWN", report)
        self.assertNotIn("UNKNOWN%", report)


if __name__ == "__main__":
    unittest.main()
