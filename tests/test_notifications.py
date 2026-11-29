import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import notifications as n


class TestNotifications(unittest.TestCase):

    def setUp(self):
        self.rule = {
            "warning": 100,
            "critical": 300,
            "recovery": 60,
            "seconds": 60,
        }

    def test_timestamp(self):
        self.assertEqual(
            n.timestamp(0),
            "1970-01-01 08:00:00 SGT"
        )

    def test_standalone_timestamp_uses_configured_zone_and_daylight_saving(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / "standalone.json"
            profile.write_text(
                '{"schema":1,"profile":"host-monitoring","timezone":"America/New_York"}'
            )
            info = profile.stat()
            with patch.object(n, "STANDALONE_CONFIG", profile), patch.object(
                n.os, "fstat", return_value=SimpleNamespace(
                    st_uid=0, st_mode=info.st_mode, st_nlink=1, st_size=info.st_size,
                ),
            ):
                n.display_timezone.cache_clear()
                try:
                    self.assertEqual(n.timestamp(0), "1969-12-31 19:00:00 EST")
                    self.assertEqual(n.timestamp(1593561600), "2020-06-30 20:00:00 EDT")
                finally:
                    n.display_timezone.cache_clear()

    def test_percentage(self):
        self.assertEqual(n.format_value(82.5, "%"), "82.50%")

    def test_request_rate(self):
        self.assertEqual(
            n.format_value(3.9, "req/s"), "3.90 req/s"
        )

    def test_unknown_value(self):
        self.assertEqual(n.format_value(None), "UNKNOWN")

    def test_nan_value(self):
        self.assertEqual(
            n.format_value(float("nan")), "UNKNOWN"
        )

    def test_warning(self):
        msg = n.metric_alert(
            "Traffic", "4xx", "warning",
            228.3656, self.rule, 0
        )
        self.assertIn("Keepwatch Traffic — WARNING", msg)
        self.assertIn("228.37 errors/min", msg)
        self.assertIn("100.00 errors/min", msg)
        self.assertIn("300.00 errors/min", msg)

    def test_critical(self):
        msg = n.metric_alert(
            "Traffic", "4xx", "critical",
            320, self.rule, 0
        )
        self.assertIn("CRITICAL", msg)

    def test_recovery(self):
        msg = n.metric_alert(
            "Traffic", "4xx", "normal",
            30, self.rule, 0
        )
        self.assertIn("RECOVERED", msg)

    def test_test_notification(self):
        msg = n.notification(
            "Security", "test", "Delivery test", 0
        )
        self.assertIn("TEST ONLY", msg)

    def test_extra_details(self):
        msg = n.metric_alert(
            "Traffic", "4xx", "warning",
            228, self.rule, 0,
            extra=["Additional diagnostic information"]
        )
        self.assertIn(
            "Additional diagnostic information", msg
        )

    def test_monitoring_only(self):
        msg = n.metric_alert(
            "Traffic", "4xx", "warning",
            228, self.rule, 0
        )
        self.assertIn("no automated remediation", msg)


if __name__ == "__main__":
    unittest.main()
