import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/rehearse-copied-backup.py"
spec = importlib.util.spec_from_file_location("copied_restore", SCRIPT)
restore = importlib.util.module_from_spec(spec)
spec.loader.exec_module(restore)


class TestCopiedBackupRehearsal(unittest.TestCase):

    def test_refuses_production_paths(self):
        for path in ("/mnt", "/opt", "/etc", "/var/lib", "/run"):
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                restore.copied_path(path)

    def test_accepts_independent_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            self.assertEqual(
                restore.copied_path(temporary), Path(temporary).resolve()
            )

    def test_recorded_image_identity(self):
        data = {"containers": [{
            "name": "authentik-postgresql-1",
            "image": "postgres:16",
            "image_id": "sha256:" + "a" * 64,
        }]}
        self.assertEqual(
            restore.image_for(data, "authentik"),
            ("postgres:16", "sha256:" + "a" * 64),
        )

    def test_rejects_ambiguous_image_identity(self):
        item = {
            "name": "postgres", "image": "postgres:16",
            "image_id": "sha256:" + "a" * 64,
        }
        with self.assertRaises(RuntimeError):
            restore.image_for({"containers": [item, item]}, "pangolin")

    def test_postgres_data_path_follows_image_major(self):
        self.assertEqual(
            restore.postgres_data_path(["PG_MAJOR=16", "LANG=C"]),
            "/var/lib/postgresql/data",
        )
        self.assertEqual(
            restore.postgres_data_path(["PG_MAJOR=18", "LANG=C"]),
            "/var/lib/postgresql",
        )

    def test_postgres_data_path_requires_exact_major(self):
        for environment in ([], ["PG_MAJOR=x"], ["PG_MAJOR=16", "PG_MAJOR=18"]):
            with self.subTest(environment=environment), self.assertRaises(RuntimeError):
                restore.postgres_data_path(environment)

    def test_source_contains_isolation_controls(self):
        text = SCRIPT.read_text()
        self.assertIn('"--network", "none"', text)
        self.assertIn('str(self.path) + ":/backup:ro"', text)
        self.assertNotIn('"--publish"', text)
        self.assertNotIn('"pull"', text)
        self.assertIn("KEEPWATCH_REAL_BACKUP_REHEARSAL", text)

    def test_standalone_entrypoint_imports_application_modules(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_builtin_postgres_database_is_not_created(self):
        rehearsal = restore.Rehearsal("docker", Path("/copy"))
        rehearsal.start = Mock(return_value="target")
        rehearsal.command = Mock()
        rehearsal.command.return_value.stdout = "0\n"
        data = {
            "containers": [{
                "name": "authentik-postgresql-1",
                "image": "postgres:16",
                "image_id": "sha256:" + "a" * 64,
            }],
            "files": {"authentik-roles.sql": {}, "database.dump": {}},
        }
        with patch.object(Path, "open", unittest.mock.mock_open(read_data=b"dump")):
            rehearsal.restore_application(data, "authentik", [{
                "database": "postgres", "file": "database.dump",
            }])
        commands = [call.args for call in rehearsal.command.call_args_list]
        self.assertFalse(any("createdb" in command for command in commands))

    def test_application_database_is_created(self):
        rehearsal = restore.Rehearsal("docker", Path("/copy"))
        rehearsal.start = Mock(return_value="target")
        rehearsal.command = Mock()
        rehearsal.command.return_value.stdout = "0\n"
        data = {
            "containers": [{
                "name": "postgres",
                "image": "postgres:18",
                "image_id": "sha256:" + "b" * 64,
            }],
            "files": {"pangolin-roles.sql": {}, "database.dump": {}},
        }
        with patch.object(Path, "open", unittest.mock.mock_open(read_data=b"dump")):
            rehearsal.restore_application(data, "pangolin", [{
                "database": "pangolin", "file": "database.dump",
            }])
        commands = [call.args for call in rehearsal.command.call_args_list]
        self.assertTrue(any("createdb" in command for command in commands))


if __name__ == "__main__":
    unittest.main()
