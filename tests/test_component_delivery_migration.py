import hashlib
import sys
import unittest

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


class TestComponentDeliveryMigration(unittest.TestCase):

    def test_components_use_durable_delivery(self):
        for name in ("guardian.py", "backup.py"):
            with self.subTest(name=name):
                text = (ROOT / "src" / name).read_text()
                self.assertIn("security.deliver(", text)
                self.assertNotIn("outbox\"].pop(0)", text)

    def test_component_timeouts_and_save_adapters(self):
        for name in ("guardian.py", "backup.py"):
            with self.subTest(name=name):
                text = (ROOT / "src" / name).read_text()
                self.assertIn("timeout=15", text)
                self.assertIn("save=lambda _path,value: save(value)", text)

    def test_backup_keeps_environment_file_source(self):
        text = (ROOT / "src" / "backup.py").read_text()
        self.assertIn('/etc/keepwatch/telegram.env', text)
        self.assertIn('env.get("TELEGRAM_BOT_TOKEN")', text)
        self.assertIn('env.get("TELEGRAM_CHAT_ID")', text)

    def test_unifi_source_matches_exact_config_migration_target(self):
        raw = (ROOT / "src" / "unifi.py").read_bytes()
        self.assertEqual(
            hashlib.sha256(raw).hexdigest(),
            "6050f3867adfd42954f71fdde594dbe224b3c79aa67d9dfe396a571414eeebb3",
        )


if __name__ == "__main__":
    unittest.main()
