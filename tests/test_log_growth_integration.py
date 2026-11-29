import collections
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import log_growth
import publish_health
import traffic_alerts
import traffic


NOW = 1795075200

RULE = {
    "warning": 25,
    "critical": 100,
    "recovery": 20,
    "seconds": 0,
}


class TestLogGrowthIntegration(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)
        self.feed = self.root / "keepwatch-report-feed"
        self.feed.mkdir()

        self.path = self.feed / "logrotate.json"

        self.data = {
            "updated": NOW - 60,
            "check_success": True,
            "rotation_host_time":
                "2026-11-19-7:30:0",
        }

    def test_rotation_publisher_uses_only_the_configured_log(self):
        config = self.root / "traffic.json"
        state = self.root / "status"
        config.write_text(json.dumps({"log": "/var/log/edge/access.v2.json"}))
        state.write_text(
            '"/var/log/edge/accessXv2.json" 2026-11-28-1:2:3\n'
            '"/var/log/edge/access.v2.json" 2026-11-29-2:3:4\n'
        )
        info = config.stat()
        with patch.object(publish_health.os, "fstat", return_value=SimpleNamespace(
            st_uid=0, st_mode=info.st_mode, st_nlink=1, st_size=info.st_size,
        )):
            self.assertEqual(
                publish_health.rotation_time(config, state), "2026-11-29-2:3:4"
            )

    def health(self):
        self.path.write_text(
            json.dumps(self.data)
        )

        return log_growth.rotation_health(
            self.root, NOW
        )

    def test_fresh_feed(self):
        result = self.health()

        self.assertTrue(result["check_success"])
        self.assertEqual(result["age_seconds"], 60)

    def test_failed_check(self):
        self.data["check_success"] = False

        self.assertFalse(
            self.health()["check_success"]
        )

    def test_stale_feed(self):
        self.data["updated"] = NOW - 421

        self.assertEqual(self.health(), {})

    def test_future_timestamp(self):
        self.data["updated"] = NOW + 10

        self.assertEqual(self.health(), {})

    def test_missing_feed(self):
        self.assertEqual(
            log_growth.rotation_health(
                self.root, NOW
            ),
            {},
        )

    def test_invalid_json(self):
        self.path.write_text("{")

        self.assertEqual(
            log_growth.rotation_health(
                self.root, NOW
            ),
            {},
        )

    def test_invalid_boolean(self):
        self.data["check_success"] = "true"

        self.assertEqual(self.health(), {})

    def test_rotation_timestamp(self):
        result = self.health()

        self.assertEqual(
            result["rotation_host_time"],
            "2026-11-19 07:30:00",
        )

    def test_invalid_rotation_timestamp(self):
        self.data["rotation_host_time"] = "invalid"

        self.assertIsNone(
            self.health()["rotation_host_time"]
        )

    def test_oversized_feed(self):
        self.path.write_text(" " * 16385)

        self.assertEqual(
            log_growth.rotation_health(
                self.root, NOW
            ),
            {},
        )

    def test_unknown_health_description(self):
        message = "\n".join(
            log_growth.describe_rotation({})
        )

        self.assertIn("UNKNOWN / STALE", message)

    def test_enriched_log_size_alert(self):
        message = traffic_alerts.alert(
            "log_mb", "warning", 32.5,
            RULE, NOW,
            collections.Counter(),
            collections.Counter(),
            [], 30,
            growth={
                "size_mb": 32.5,
                "growth_mb_min": 8.5,
                "status": "Measured",
            },
            rotation=self.health(),
        )

        self.assertIn("8.50 MiB/min", message)
        self.assertIn("Logrotate check: SUCCESS", message)
        self.assertIn("7m 56s", message)
        self.assertIn("no intervening rotation", message)

    def test_unrelated_alert_excludes_growth(self):
        message = traffic_alerts.alert(
            "4xx", "warning", 180,
            RULE, NOW,
            collections.Counter(),
            collections.Counter(),
            [], 30,
            growth={
                "size_mb": 32.5,
                "growth_mb_min": 8.5,
                "status": "Measured",
            },
            rotation=self.health(),
        )

        self.assertNotIn("Observed growth", message)
        self.assertNotIn("Logrotate check", message)

    def test_evaluate_passes_log_diagnostics(self):
        state = {
            "alerts": {},
            "outbox": [],
        }

        for offset in (0, 30):
            traffic.evaluate(
                state,
                collections.Counter(),
                collections.Counter(),
                [], 30,
                int(32.5 * 1048576),
                {"thresholds": {"log_mb": RULE}},
                NOW + offset,
                growth={
                    "size_mb": 32.5,
                    "growth_mb_min": 8.5,
                    "status": "Measured",
                },
                rotation=self.health(),
            )

        self.assertEqual(len(state["outbox"]), 1)

        self.assertIn(
            "8.50 MiB/min",
            state["outbox"][0],
        )


if __name__ == "__main__":
    unittest.main()
