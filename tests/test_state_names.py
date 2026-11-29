"""The CLI and the daily report must find each daemon where its unit puts it.

These names are built from a prefix in some places and written out in
others. Checking them against the unit files catches a rename that changes
one form and not the other.
"""

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import daily_report
import keepwatch


def unit_state_directory(unit):
    text = (ROOT / "systemd" / unit).read_text()
    match = re.search(r"^StateDirectory=(\S+)$", text, re.M)
    return match.group(1) if match else None


class StateNames(unittest.TestCase):
    def test_daemon_units_exist_and_match_their_state_directories(self):
        for name in keepwatch.DAEMONS:
            unit = keepwatch.state_dir(name) + ".service"
            self.assertTrue((ROOT / "systemd" / unit).is_file(), unit)
            self.assertEqual(unit_state_directory(unit), keepwatch.state_dir(name), unit)

    def test_watchdog_state_directory_matches_the_watchdog(self):
        source = (ROOT / "src" / "guardian.py").read_text()
        match = re.search(r'^ROOT = Path\("/var/lib/([^"]+)"\)$', source, re.M)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), keepwatch.state_dir("guardian"))

    def test_cli_and_report_read_the_watchdog_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / unit_state_directory("keepwatch.service")
            directory.mkdir()
            (directory / "state.json").write_text(json.dumps({"targets": {"x": {}}}))
            status, data = keepwatch.state(root, "guardian")
            self.assertEqual(status, "AVAILABLE")
            self.assertEqual(daily_report.load(root, "guardian"), {"targets": {"x": {}}})


if __name__ == "__main__":
    unittest.main()
