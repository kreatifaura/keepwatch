import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

spec = importlib.util.spec_from_file_location(
    "validator",
    ROOT / "scripts/validate-unifi-env.py",
)
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)

VALID = (
    "UNIFI_API_KEY=dummy-key\n"
    "UNIFI_CONSOLE_ID=console:12345\n"
    "UNIFI_SITE_ID=dummy-site\n"
)


class TestPreflight(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "unifi.env"
        self.path.write_text(VALID)
        self.path.chmod(0o600)

    def tearDown(self):
        self.tmp.cleanup()

    def check(self):
        return validator.validate(
            self.path, expected_uid=os.getuid()
        )[0]

    def test_valid(self):
        self.assertTrue(self.check())

    def test_missing_file(self):
        self.path.unlink()
        self.assertFalse(self.check())

    def test_wrong_permission(self):
        self.path.chmod(0o644)
        self.assertFalse(self.check())

    def test_wrong_owner(self):
        ok, _ = validator.validate(
            self.path,
            expected_uid=os.getuid() + 1,
        )
        self.assertFalse(ok)

    def test_missing_variable(self):
        self.path.write_text(
            "UNIFI_API_KEY=dummy-key\n"
        )
        self.assertFalse(self.check())

    def test_placeholder(self):
        self.path.write_text(
            VALID.replace(
                "dummy-key",
                "REPLACE_WITH_API_KEY",
            )
        )
        self.assertFalse(self.check())

    def test_duplicate_variable(self):
        self.path.write_text(
            VALID + "UNIFI_API_KEY=duplicate\n"
        )
        self.assertFalse(self.check())

    def test_symlink_rejected(self):
        target = self.path.with_name("target")
        self.path.rename(target)
        self.path.symlink_to(target)
        self.assertFalse(self.check())

    def test_no_secret_in_error(self):
        self.path.write_text(
            VALID.replace(
                "dummy-key", "$(secret)"
            )
        )
        ok, message = validator.validate(
            self.path,
            expected_uid=os.getuid(),
        )
        self.assertFalse(ok)
        self.assertNotIn("$(secret)", message)

    def test_installer_preflight_order(self):
        text = (
            ROOT / "scripts/install-report.sh"
        ).read_text()
        self.assertLess(
            text.index("validate-unifi-env.py"),
            text.index("systemctl stop"),
        )

    def test_rollback_preserves_unifi(self):
        text = (
            ROOT / "scripts/rollback-report.sh"
        ).read_text()
        self.assertIn(
            '== unifi.py ]] && continue', text
        )
        self.assertNotIn(
            'cp -a "$B"/*.py "$D/"', text
        )


if __name__ == "__main__":
    unittest.main()
