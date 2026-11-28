import datetime as dt
import hashlib
import json
import os
import sys
import tempfile
import unittest

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import backup


class TestBackupIntegrity(unittest.TestCase):

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.original_root = backup.ROOT
        backup.ROOT = self.root

    def tearDown(self):
        backup.ROOT = self.original_root
        self.temporary.cleanup()

    def create(self, name="20261120T010203.000000Z", payload=b"payload"):
        directory = self.root / name
        directory.mkdir()
        filename = "authentik-database-1.dump"
        (directory / filename).write_bytes(payload)
        manifest = {
            "completed_utc": "2026-11-20T01:02:04+00:00",
            "databases": [{
                "application": "authentik",
                "database": "authentik",
                "file": filename,
            }],
            "files": {
                filename: {
                    "bytes": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                },
            },
        }
        (directory / "manifest.json").write_text(json.dumps(manifest))
        return directory, manifest

    def test_valid_backup(self):
        directory, _ = self.create()
        completed, selected = backup.latest_backup()
        self.assertEqual(selected, directory)
        self.assertEqual(completed.tzinfo, dt.timezone.utc)

    def test_same_size_corruption_rejected(self):
        directory, _ = self.create(payload=b"original")
        (directory / "authentik-database-1.dump").write_bytes(b"tampered")
        self.assertIsNone(backup.latest_backup())

    def test_symlink_payload_rejected(self):
        directory, _ = self.create()
        payload = directory / "authentik-database-1.dump"
        target = directory / "target"
        payload.rename(target)
        payload.symlink_to(target.name)
        self.assertIsNone(backup.latest_backup())

    def test_hardlink_payload_rejected(self):
        directory, _ = self.create()
        os.link(
            directory / "authentik-database-1.dump",
            directory / "second-link",
        )
        self.assertIsNone(backup.latest_backup())

    def test_unsafe_filename_rejected(self):
        _, manifest = self.create()
        directory = self.root / "20261120T010203.000000Z"
        details = manifest["files"].pop("authentik-database-1.dump")
        manifest["files"]["../authentik-database-1.dump"] = details
        manifest["databases"][0]["file"] = "../authentik-database-1.dump"
        (directory / "manifest.json").write_text(json.dumps(manifest))
        self.assertIsNone(backup.latest_backup())

    def test_duplicate_manifest_key_rejected(self):
        directory, manifest = self.create()
        raw = json.dumps(manifest)
        raw = raw[:-1] + ',"files":{}}'
        (directory / "manifest.json").write_text(raw)
        self.assertIsNone(backup.latest_backup())

    def test_invalid_newest_falls_back(self):
        older, _ = self.create()
        newer, _ = self.create(
            "20261121T010203.000000Z", b"newer"
        )
        (newer / "authentik-database-1.dump").write_bytes(b"broken")
        self.assertEqual(backup.latest_backup()[1], older)

    def test_future_completion_rejected(self):
        directory, manifest = self.create()
        manifest["completed_utc"] = "2999-01-01T00:00:00+00:00"
        (directory / "manifest.json").write_text(json.dumps(manifest))
        self.assertIsNone(backup.latest_backup())


if __name__ == "__main__":
    unittest.main()
