import collections
import sys
import unittest
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import traffic
import traffic_alerts
import traffic_diagnostics


NOW = 1795075200

RULE = {
    "warning": 100,
    "critical": 300,
    "recovery": 50,
    "seconds": 60,
}


class TestTrafficAlerts(unittest.TestCase):

    def setUp(self):
        self.counts = collections.Counter({
            "requests": 100,
            "4xx": 80,
            "5xx": 5,
            "429": 2,
        })

        self.clients = collections.Counter({
            "192.0.2.10": 80,
            "192.0.2.20": 20,
        })

        self.diagnostics = traffic_diagnostics.new()

        for _ in range(80):
            traffic_diagnostics.record(
                self.diagnostics,
                {
                    "ClientHost": "192.0.2.10",
                    "RouterName": "test-router",
                },
                404,
            )

        for _ in range(5):
            traffic_diagnostics.record(
                self.diagnostics,
                {
                    "ClientHost": "192.0.2.20",
                    "RouterName": "app-router",
                },
                502,
            )

    def render(self, key="4xx", level="warning",
               issues=None, diagnostics=True):

        return traffic_alerts.alert(
            key, level, 160, RULE, NOW,
            self.counts,
            self.clients,
            issues or [],
            30,
            self.diagnostics if diagnostics else None,
        )

    def test_warning_header(self):
        self.assertIn(
            "Keepwatch Traffic — WARNING", self.render()
        )

    def test_critical_header(self):
        self.assertIn(
            "Keepwatch Traffic — CRITICAL",
            self.render(level="critical"),
        )

    def test_recovery_header(self):
        self.assertIn(
            "Keepwatch Traffic — RECOVERED",
            self.render(level="normal"),
        )

    def test_timestamp(self):
        self.assertIn("SGT", self.render())

    def test_error_percentage(self):
        self.assertIn(
            "HTTP 4xx share: 80.00%", self.render()
        )

    def test_top_error_source(self):
        self.assertIn(
            "192.0.2.10 (80)", self.render()
        )

    def test_affected_router(self):
        self.assertIn(
            "test-router (80)", self.render()
        )

    def test_server_error_router(self):
        self.assertIn(
            "app-router (5)",
            self.render(key="5xx"),
        )

    def test_server_error_action(self):
        self.assertIn(
            "upstream health",
            self.render(key="5xx"),
        )

    def test_request_concentration(self):
        self.assertIn(
            "Top request sources",
            self.render(key="rps"),
        )

    def test_coverage_warning(self):
        self.assertIn(
            "Log coverage degraded",
            self.render(issues=["rotation gap"]),
        )

    def test_counter_capacity_warning(self):
        self.diagnostics["omitted"]["routers"] = 1

        self.assertIn(
            "rankings may be incomplete",
            self.render(),
        )

    def test_missing_diagnostics(self):
        message = self.render(diagnostics=False)

        self.assertIn("Observed requests: 100", message)
        self.assertNotIn("Top error sources", message)

    def test_zero_requests(self):
        self.counts.clear()

        self.assertNotIn(
            "HTTP 4xx share", self.render()
        )

    def test_read_only_disclaimer(self):
        self.assertIn(
            "no automated remediation", self.render()
        )

    def test_message_length(self):
        self.assertLessEqual(len(self.render()), 3800)

    def test_sustained_threshold_and_deduplication(self):
        state = {"alerts": {}, "outbox": []}
        config = {"thresholds": {"4xx": RULE}}

        for offset in (0, 30, 60, 90):
            traffic.evaluate(
                state,
                self.counts,
                self.clients,
                [],
                30,
                1024,
                config,
                NOW + offset,
                diagnostics=self.diagnostics,
            )

        self.assertEqual(len(state["outbox"]), 1)
        self.assertIn(
            "Keepwatch Traffic — WARNING",
            state["outbox"][0],
        )

    def test_recovery_deduplication(self):
        state = {
            "alerts": {
                "4xx": {"level": "warning"}
            },
            "outbox": [],
        }

        config = {"thresholds": {"4xx": RULE}}
        counts = collections.Counter()

        for offset in (0, 30, 60, 90):
            traffic.evaluate(
                state, counts,
                collections.Counter(),
                [], 30, 1024,
                config, NOW + offset,
            )

        self.assertEqual(len(state["outbox"]), 1)

        self.assertIn(
            "RECOVERED", state["outbox"][0]
        )


if __name__ == "__main__":
    unittest.main()
