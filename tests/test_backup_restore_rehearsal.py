import re
import subprocess
import unittest

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/rehearse-backup-restore.sh"


class TestBackupRestoreRehearsal(unittest.TestCase):

    def test_shell_syntax(self):
        subprocess.run(["sh", "-n", str(SCRIPT)], check=True)

    def test_explicit_opt_in(self):
        text = SCRIPT.read_text()
        self.assertIn("KEEPWATCH_BACKUP_REHEARSAL", text)
        self.assertIn('!= "1"', text)

    def test_disposable_network_isolation(self):
        text = SCRIPT.read_text()
        self.assertIn("--network none", text)
        self.assertNotIn("--publish", text)
        self.assertNotIn("-p ", text)

    def test_no_production_paths_or_remote_access(self):
        text = SCRIPT.read_text()
        for forbidden in (
            "/mnt/roms", "/opt/authentik", "/opt/pangolin",
            "ssh ", "scp ",
        ):
            self.assertNotIn(forbidden, text)
        # No host addresses at all, rather than one deployment's prefix.
        self.assertIsNone(re.search(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", text))

    def test_cleanup_and_consistency_checks(self):
        text = SCRIPT.read_text()
        self.assertIn("trap cleanup", text)
        self.assertIn('test "$rows" = 3', text)
        self.assertIn('test "$total" = 60', text)
        self.assertIn('test "$owner" = guardian_restore_test', text)
        self.assertIn("cmp ", text)


if __name__ == "__main__":
    unittest.main()
