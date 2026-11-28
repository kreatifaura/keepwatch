import sys
import json
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import log_growth as growth


class TestLogGrowth(unittest.TestCase):

    def setUp(self):
        self.state = {}

    def sample(self, size, now, inode=100, dev=1):
        stat = SimpleNamespace(
            st_dev=dev,
            st_ino=inode,
            st_size=int(size * 1048576),
        )

        return growth.observe(
            self.state, stat, now
        )

    def test_initial_sample(self):
        result = self.sample(10, 0)

        self.assertIsNone(
            result["growth_mb_min"]
        )

    def test_normal_growth(self):
        self.sample(10, 0)
        result = self.sample(12, 30)

        self.assertEqual(
            result["growth_mb_min"], 4
        )

    def test_no_growth(self):
        self.sample(10, 0)
        result = self.sample(10, 30)

        self.assertEqual(
            result["growth_mb_min"], 0
        )

    def test_rotation(self):
        self.sample(30, 0)
        result = self.sample(1, 30, inode=101)

        self.assertIsNone(
            result["growth_mb_min"]
        )

        self.assertEqual(
            result["status"], "File identity changed"
        )

    def test_device_change(self):
        self.sample(30, 0)
        result = self.sample(1, 30, dev=2)

        self.assertIsNone(
            result["growth_mb_min"]
        )

    def test_truncation(self):
        self.sample(30, 0)
        result = self.sample(1, 30)

        self.assertEqual(
            result["status"], "File size reduced"
        )

    def test_sampling_gap(self):
        self.sample(10, 0)
        result = self.sample(20, 300)

        self.assertIsNone(
            result["growth_mb_min"]
        )

    def test_clock_regression(self):
        self.sample(10, 100)
        result = self.sample(20, 90)

        self.assertIsNone(
            result["growth_mb_min"]
        )

    def test_projection(self):
        self.sample(20, 0)
        result = self.sample(30, 60)

        self.assertEqual(
            growth.estimate_seconds(result, 100),
            420,
        )

    def test_projection_no_growth(self):
        self.sample(20, 0)
        result = self.sample(20, 30)

        self.assertIsNone(
            growth.estimate_seconds(result, 100)
        )

    def test_projection_threshold_exceeded(self):
        result = self.sample(110, 0)

        self.assertEqual(
            growth.estimate_seconds(result, 100),
            0,
        )

    def test_restart_persistence(self):
        self.sample(20, 0)

        self.state = json.loads(
            json.dumps(self.state)
        )

        result = self.sample(25, 30)

        self.assertEqual(
            result["growth_mb_min"], 10
        )

    def test_mark_gap(self):
        self.sample(20, 0)
        growth.mark_gap(self.state)

        result = self.sample(25, 30)

        self.assertIsNone(
            result["growth_mb_min"]
        )

    def test_notification_details(self):
        self.sample(20, 0)
        result = self.sample(30, 60)

        message = "\n".join(
            growth.describe(result, 100)
        )

        self.assertIn("10.00 MiB/min", message)
        self.assertIn("7m 00s", message)


if __name__ == "__main__":
    unittest.main()
