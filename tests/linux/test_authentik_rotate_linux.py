"""Genuine Linux/root checks for the operator-run Authentik token rotation.

Real root ownership (ROOT_UID/ROOT_GID left at 0), a real non-root group on
auth.json, a lock held by a separate process, and refusal for non-root
callers. The Authentik side is a fake; no network is used.
"""

import fcntl
import importlib.util
import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "authentik_rotate_linux", ROOT / "scripts" / "authentik-rotate.py")
rot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rot)

DISPOSABLE = Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()
ENABLED = (
    os.environ.get("KEEPWATCH_LINUX_INTEGRATION") == "1"
    and sys.platform.startswith("linux")
    and os.geteuid() == 0
    and DISPOSABLE
)
EVENTS = "https://check.example.test/api/v3/events/events/"
OLD = "old-key-" + "a" * 40
SERVICE_GID = 64124


class Fake:
    def __init__(self):
        self.key = OLD

    def factory(self, events):
        return self

    def probe(self, key):
        return key == self.key

    def set_key(self, key, identifier, new_key):
        if key != self.key:
            return 403
        self.key = new_key
        return 204

    def own_tokens(self, key):
        return [rot.IDENTIFIER]


@unittest.skipUnless(
    ENABLED, "requires explicit disposable root Linux integration environment"
)
class TestAuthentikRotateLinux(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/root")
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        etc, auth = base / "etc", base / "auth"
        etc.mkdir(mode=0o755)
        auth.mkdir(mode=0o700)
        self.env, self.config = etc / "authentik.env", etc / "auth.json"
        self.lock, self.state = auth / "auth.lock", base / "state"
        self.put(self.env, "AUTHENTIK_TOKEN=%s\n" % OLD, 0, 0, 0o600)
        self.put(self.config, json.dumps({
            "api_url": EVENTS, "token_expiry": None,
            "token_last_rotated": "2026-09-01", "token_rotation_days": 90}),
            0, SERVICE_GID, 0o640)
        self.put(self.lock, "", 0, 0, 0o600)
        for name, value in {"ENV": str(self.env), "CONFIG": str(self.config),
                            "AUTH_LOCK": str(self.lock), "STATE": str(self.state),
                            "VERIFY_DELAY": 0, "LOCK_WAIT": 0.5}.items():
            original = getattr(rot, name)
            setattr(rot, name, value)
            self.addCleanup(setattr, rot, name, original)
        self.assertEqual((rot.ROOT_UID, rot.ROOT_GID), (0, 0))
        self.fake = Fake()

    def put(self, path, text, uid, gid, mode):
        path.write_text(text)
        os.chown(path, uid, gid)
        os.chmod(path, mode)

    def rotate(self):
        out = io.StringIO()
        with redirect_stdout(out):
            try:
                return rot.rotate(api_factory=self.fake.factory,
                                  confirmer=lambda *a: None), None
            except rot.Stop as stop:
                return None, str(stop)

    def test_rotation_keeps_exact_ownership_and_modes(self):
        code, error = self.rotate()
        self.assertEqual((code, error), (0, None))
        env, config = os.stat(self.env), os.stat(self.config)
        self.assertEqual((env.st_uid, env.st_gid, env.st_mode & 0o777, env.st_nlink),
                         (0, 0, 0o600, 1))
        self.assertEqual((config.st_uid, config.st_gid, config.st_mode & 0o777),
                         (0, SERVICE_GID, 0o640))
        self.assertIn(self.fake.key, self.env.read_text())
        state = os.stat(self.state)
        self.assertEqual((state.st_uid, state.st_mode & 0o777), (0, 0o700))
        record, = list((self.state / "history").iterdir())
        info = os.stat(record)
        self.assertEqual((info.st_uid, info.st_mode & 0o777), (0, 0o600))
        self.assertNotIn(self.fake.key, record.read_text())

    def test_env_not_owned_by_root_is_refused(self):
        os.chown(self.env, 1000, 0)
        code, error = self.rotate()
        self.assertIn("unsafe ownership or mode", error)
        self.assertEqual(self.fake.key, OLD)

    def test_env_group_must_be_root(self):
        os.chown(self.env, 0, SERVICE_GID)
        code, error = self.rotate()
        self.assertIn("unsafe ownership or mode", error)

    def test_lock_held_by_another_process_blocks_rotation(self):
        read, write = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(read)
            fd = os.open(self.lock, os.O_RDWR)
            fcntl.flock(fd, fcntl.LOCK_EX)
            os.write(write, b"x")
            time.sleep(3)
            os._exit(0)
        os.close(write)
        os.read(read, 1)
        try:
            code, error = self.rotate()
        finally:
            os.waitpid(child, 0)
        self.assertIn("stayed busy", error)
        self.assertEqual(self.fake.key, OLD)
        self.assertIn(OLD, self.env.read_text())

    def test_non_root_caller_is_refused(self):
        child = os.fork()
        if child == 0:
            try:
                os.setgid(65534)
                os.setuid(65534)
                out = io.StringIO()
                with redirect_stdout(out):
                    code = rot.main(["plan"])
                os._exit(0 if code == 2 and "run as root" in out.getvalue() else 3)
            except BaseException:
                os._exit(4)
        _, status = os.waitpid(child, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)


if __name__ == "__main__":
    unittest.main()
