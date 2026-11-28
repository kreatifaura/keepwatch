import sys
import unittest
from collections import namedtuple
from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import incident_lifecycle
import security


class TestDeploymentHardening(unittest.TestCase):

    def test_actual_sample_diagnostic_contract(self):
        readings = {
            "/proc/stat":
                "cpu 100 10 20 500 10 0 0 0\n",
            "/proc/meminfo":
                "MemTotal: 8388608 kB\n"
                "MemAvailable: 4194304 kB\n"
                "SwapTotal: 1048576 kB\n"
                "SwapFree: 524288 kB\n",
            "/proc/sys/kernel/random/boot_id":
                "synthetic-boot",
        }

        base = "/sys/class/net/enp0s6/statistics/"

        for key, value in {
            "rx_bytes": 100000,
            "tx_bytes": 200000,
            "rx_errors": 1,
            "tx_errors": 2,
            "rx_dropped": 3,
            "tx_dropped": 4,
        }.items():
            readings[base + key] = str(value)

        def read(path, *args, **kwargs):
            return readings[str(path)]

        Usage = namedtuple("Usage", "total used free")
        gib = 1024 ** 3

        with patch.object(
            Path, "read_text", read
        ), patch.object(
            security.shutil, "disk_usage",
            return_value=Usage(30*gib, 24*gib, 6*gib),
        ), patch.object(
            security.os, "cpu_count", return_value=2
        ), patch.object(
            security.os, "getloadavg",
            return_value=(0.5, 0.4, 0.3),
        ):
            result = security.sample("enp0s6")

        diagnostic = result["diagnostic"]

        self.assertEqual(
            diagnostic["memory_total_bytes"], 8*gib
        )
        self.assertEqual(
            diagnostic["memory_available_bytes"], 4*gib
        )
        self.assertEqual(
            diagnostic["disk_used_bytes"], 24*gib
        )
        self.assertEqual(
            diagnostic["disk_free_bytes"], 6*gib
        )
        self.assertEqual(
            diagnostic["disk_usable_bytes"], 30*gib
        )
        self.assertEqual(diagnostic["cpu_count"], 2)
        self.assertEqual(
            diagnostic["load_average"], [0.5, 0.4, 0.3]
        )
        self.assertEqual(result["errors"], 10)
        self.assertEqual(result["disk"], 80)
        self.assertEqual(result["memory"], 50)
        self.assertEqual(result["swap"], 50)

    def test_gap_not_counted_twice(self):
        rule = {
            "warning": 80,
            "critical": 90,
            "recovery": 70,
            "seconds": 0,
        }

        for elapsed in (30, 300, -30):
            with self.subTest(elapsed=elapsed):
                state = {}

                incident_lifecycle.observe(
                    state, "disk", 85, rule, 1000,
                    "normal", "warning",
                )

                incident_lifecycle.mark_gap(state)
                incident_lifecycle.mark_gap(state)

                observed = incident_lifecycle.observe(
                    state, "disk", 86, rule,
                    1000 + elapsed,
                    "warning", None, gap=True,
                )

                self.assertEqual(observed["gaps"], 1)
                self.assertTrue(observed["partial"])

    def test_separate_interruptions_counted(self):
        rule = {
            "warning": 80,
            "critical": 90,
            "recovery": 70,
            "seconds": 0,
        }

        state = {}

        incident_lifecycle.observe(
            state, "disk", 85, rule, 1000,
            "normal", "warning",
        )

        for now in (1030, 1060):
            incident_lifecycle.mark_gap(state)

            result = incident_lifecycle.observe(
                state, "disk", 86, rule, now,
                "warning", None, gap=True,
            )

        self.assertEqual(result["gaps"], 2)


if __name__ == "__main__":
    unittest.main()
