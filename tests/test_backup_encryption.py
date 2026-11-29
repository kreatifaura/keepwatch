import datetime as dt
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import backup

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "copied_restore", ROOT / "scripts/rehearse-copied-backup.py"
)
restore = importlib.util.module_from_spec(spec)
spec.loader.exec_module(restore)

AGE = shutil.which("age")
KEYGEN = shutil.which("age-keygen")


class TestBackupSettings(unittest.TestCase):
    def test_uses_configured_mount_destination_and_targets(self):
        data = {
            "mount": "/srv/archive",
            "destination": "/srv/archive/guardian",
            "targets": {"app": {
                "container": "test-postgres", "path": "/srv/app", "layout": "tree",
            }},
        }
        with patch.object(backup, "read_regular", return_value=json.dumps(data).encode()) as read:
            self.assertEqual(backup.load_settings(Path("/etc/backup.json")), (
                Path("/srv/archive"), Path("/srv/archive/guardian"),
                {"app": "test-postgres"}, {"app": (Path("/srv/app"), "tree")},
            ))
            read.assert_called_once_with(Path("/etc/backup.json"), 16384, root_owned=True)
        for destination in ("/srv/elsewhere", "/srv/archive/../escape", "/srv/archive"):
            with self.subTest(destination=destination), patch.object(
                backup, "read_regular",
                return_value=json.dumps({**data, "destination": destination}).encode(),
            ):
                with self.assertRaises(ValueError):
                    backup.load_settings(Path("/etc/backup.json"))

    def test_pangolin_archive_layout_keeps_configs_and_excludes_access_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "custom"
            logs = source / "config/traefik/logs"
            logs.mkdir(parents=True)
            (logs / "access.json").write_text("log data")
            (source / "config/settings.yml").write_text("settings")
            (source / ".env").write_text("EXAMPLE=value")
            (source / "unrelated.txt").write_text("ignored")
            output = Path(directory) / "config.tar"
            with tarfile.open(output, "w") as archive:
                backup.add_config_tree(archive, "edge", source, "pangolin")
            with tarfile.open(output) as archive:
                members = set(archive.getnames())
            self.assertIn("edge/config/settings.yml", members)
            self.assertIn("edge/.env", members)
            self.assertNotIn("edge/config/traefik/logs/access.json", members)
            self.assertNotIn("edge/unrelated.txt", members)


@unittest.skipUnless(AGE and KEYGEN, "needs age and age-keygen")
class TestBackupEncryption(unittest.TestCase):

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.identity = self.root / "identity.txt"
        subprocess.run([KEYGEN, "-o", str(self.identity)], check=True,
                       capture_output=True)
        public = subprocess.run([KEYGEN, "-y", str(self.identity)], check=True,
                                capture_output=True, text=True).stdout.strip()
        self.recipients_file = self.root / "recipients.txt"
        self.recipients_file.write_text("# backup key\n" + public + "\n")

    def tearDown(self):
        self.temporary.cleanup()

    def test_stream_round_trip_and_plaintext_identity(self):
        recipients = backup.load_recipients(self.recipients_file, root_owned=False)
        payload = b"secret dump " * 50000
        target = self.root / "db.dump.age"
        output = backup.AgeOutput(target, recipients, age=AGE)
        output.write(payload)
        info = output.close()
        raw = target.read_bytes()
        self.assertTrue(raw.startswith(backup.AGE_HEADER))
        self.assertNotIn(b"secret dump", raw)
        plain = subprocess.run([AGE, "-d", "-i", str(self.identity), str(target)],
                               check=True, capture_output=True).stdout
        self.assertEqual(plain, payload)
        self.assertEqual(info["plaintext_sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def encrypted_backup(self):
        """A format-2 backup directory built with the real backup code."""
        recipients = backup.load_recipients(self.recipients_file, root_owned=False)
        directory = self.root / "backups" / "20261120T013000.000000Z"
        directory.mkdir(parents=True)
        contents = {
            "authentik-roles.sql.age": b"CREATE ROLE authentik;\n",
            "authentik-database-1.dump.age": b"PGDMP custom dump bytes" * 100,
            "application-config.tar.gz.age": b"config archive bytes",
        }
        files = {}
        for name, payload in contents.items():
            output = backup.AgeOutput(directory / name, recipients, age=AGE)
            output.write(payload)
            plain = output.close()
            raw = (directory / name).read_bytes()
            files[name] = dict(bytes=len(raw),
                               sha256=hashlib.sha256(raw).hexdigest(), **plain)
        manifest = {
            "format": backup.FORMAT_ENCRYPTED,
            "encryption": {"tool": "age", "recipients": recipients},
            "completed_utc": "2026-11-20T01:31:00+00:00",
            "databases": [{"application": "authentik", "database": "authentik",
                           "file": "authentik-database-1.dump.age"}],
            "files": files,
        }
        (directory / "manifest.json").write_text(json.dumps(manifest))
        return directory, manifest, contents

    def test_encrypted_backup_validates_and_decrypts_exactly(self):
        directory, manifest, contents = self.encrypted_backup()
        backup.validate_backup(directory)
        os.chmod(self.identity, 0o600)
        work = self.root / "work"
        work.mkdir()
        decrypted, view = restore.decrypt_copy(
            directory, manifest, restore.private_identity(self.identity), work, AGE
        )
        for name, payload in contents.items():
            self.assertEqual((decrypted / name[:-4]).read_bytes(), payload)
        self.assertEqual(view["databases"][0]["file"], "authentik-database-1.dump")

    def test_plain_file_in_encrypted_backup_rejected(self):
        directory, manifest, _ = self.encrypted_backup()
        name = "authentik-roles.sql.age"
        (directory / name).write_bytes(b"CREATE ROLE authentik;\n")
        raw = (directory / name).read_bytes()
        manifest["files"][name].update(bytes=len(raw),
                                       sha256=hashlib.sha256(raw).hexdigest())
        (directory / "manifest.json").write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "not age-encrypted"):
            backup.validate_backup(directory)

    def test_decryption_must_match_recorded_plaintext(self):
        directory, manifest, _ = self.encrypted_backup()
        manifest["files"]["authentik-roles.sql.age"]["plaintext_sha256"] = "0" * 64
        os.chmod(self.identity, 0o600)
        work = self.root / "work"
        work.mkdir()
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            restore.decrypt_copy(directory, manifest, self.identity, work, AGE)

    def test_identity_readable_by_others_refused(self):
        os.chmod(self.identity, 0o644)
        with self.assertRaisesRegex(RuntimeError, "chmod 600"):
            restore.private_identity(self.identity)

    def stream(self, name, producer_code, validator_code=None):
        recipients = backup.load_recipients(self.recipients_file, root_owned=False)
        original = backup.AGE
        backup.AGE = Path(AGE)
        try:
            return backup.stream_encrypted(
                [sys.executable, "-c", producer_code], self.root / name, recipients,
                validator=None if validator_code is None
                else [sys.executable, "-c", validator_code],
            )
        finally:
            backup.AGE = original

    def test_stream_with_validator_that_stops_reading_early(self):
        big = "import sys; [sys.stdout.buffer.write(b'x' * 65536) for _ in range(64)]"
        info = self.stream("a.age", big,
                           "import sys; sys.stdin.buffer.read(16); sys.exit(0)")
        self.assertEqual(info["plaintext_bytes"], 65536 * 64)
        plain = subprocess.run([AGE, "-d", "-i", str(self.identity),
                                str(self.root / "a.age")],
                               check=True, capture_output=True).stdout
        self.assertEqual(len(plain), 65536 * 64)

    def test_stream_fails_when_validator_rejects(self):
        with self.assertRaisesRegex(RuntimeError, "validation failed"):
            self.stream("b.age", "print('dump')",
                        "import sys; sys.stdin.buffer.read(); sys.exit(1)")

    def test_stream_fails_when_producer_fails(self):
        with self.assertRaisesRegex(RuntimeError, "Command failed"):
            self.stream("c.age", "import sys; print('partial'); sys.exit(3)")

    def test_stream_refuses_empty_output(self):
        with self.assertRaisesRegex(RuntimeError, "Empty backup stream"):
            self.stream("d.age", "pass")

    def test_invalid_recipient_file_rejected(self):
        bad = self.root / "bad.txt"
        bad.write_text("age1notavalidkey\n")
        with self.assertRaisesRegex(RuntimeError, "invalid"):
            backup.load_recipients(bad, root_owned=False)


class TestBackupRetention(unittest.TestCase):

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.original = backup.ROOT
        backup.ROOT = Path(self.temporary.name)

    def tearDown(self):
        backup.ROOT = self.original
        self.temporary.cleanup()

    def test_prunes_old_keeps_recent_newest_and_foreign(self):
        now = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
        names = ["20261101T013000.000000Z", "20261125T013000.000000Z",
                 "20261120T013000.000000Z.partial", "20261130T013000.000000Z.partial",
                 "not-a-backup"]
        for name in names:
            (backup.ROOT / name).mkdir()
        removed = backup.prune(now=now)
        self.assertEqual(sorted(removed), ["20261101T013000.000000Z",
                                           "20261120T013000.000000Z.partial"])
        self.assertTrue((backup.ROOT / "not-a-backup").exists())
        self.assertTrue((backup.ROOT / "20261130T013000.000000Z.partial").exists())


if __name__ == "__main__":
    unittest.main()
