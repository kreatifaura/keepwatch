"""Genuine Linux checks for observe-only threat proposals.

Synthetic evidence only. Proves the root-owned policy file controls, that a
non-root service identity in the policy group can read it, and that proposing
executes no command (so it cannot touch nftables, Fail2Ban or firewalld).
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

import auth  # noqa: E402

DISPOSABLE = Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()
ENABLED = (
    os.environ.get("KEEPWATCH_LINUX_INTEGRATION") == "1"
    and sys.platform.startswith("linux")
    and os.geteuid() == 0
    and DISPOSABLE
)
NOW = 1_795_460_800.0
SERVICE_UID = 64123
SERVICE_GID = 64123


@unittest.skipUnless(
    ENABLED, "requires explicit disposable root Linux integration environment"
)
class TestThreatProposalsLinux(unittest.TestCase):

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir="/root")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        os.chown(self.root, 0, SERVICE_GID)
        self.root.chmod(0o750)
        os.chmod("/root", 0o711)

    def policy(self, name="policy.json", mode=0o640, uid=0, gid=SERVICE_GID,
               exceptions=()):
        path = self.root / name
        path.write_text(json.dumps(
            {"schema": 1, "trusted_exceptions": list(exceptions)}))
        os.chown(path, uid, gid)
        os.chmod(path, mode)
        return path

    def test_policy_file_controls(self):
        good = self.policy()
        self.assertEqual(auth.threat_policy(good)["networks"], ())
        for name, kwargs in (("wide.json", {"mode": 0o644}),
                             ("owned.json", {"uid": SERVICE_UID}),
                             ("writable.json", {"mode": 0o660})):
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    auth.threat_policy(self.policy(name, **kwargs))
        link = self.root / "hard.json"
        os.link(good, link)
        with self.assertRaises(ValueError):
            auth.threat_policy(good)
        link.unlink()
        symlink = self.root / "symlink.json"
        symlink.symlink_to(good)
        with self.assertRaises(OSError):
            auth.threat_policy(symlink)

    def test_service_group_can_read_policy(self):
        path = self.policy(exceptions=["8.8.8.0/24"])
        child = os.fork()
        if child == 0:
            try:
                os.setgroups([])
                os.setgid(SERVICE_GID)
                os.setuid(SERVICE_UID)
                policy = auth.threat_policy(path)
                os._exit(0 if len(policy["networks"]) == 1 else 3)
            except BaseException:
                os._exit(4)
        _, status = os.waitpid(child, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)

    def test_proposing_runs_no_command(self):
        path = self.policy()
        events = [
            {"kind": "failure", "ip": "8.8.8.8", "connection": "c1",
             "time": NOW - 300},
            {"kind": "preauth", "ip": "8.8.8.8", "connection": "c2",
             "time": NOW - 200},
        ]
        s = {"last_poll": NOW, "threat": {}}
        auth.remember_authentik(s["threat"], [
            {"id": "a1", "time": NOW - 100, "ip": "8.8.8.8",
             "action": "login_failed"}], NOW)
        forbidden = AssertionError("a command was executed")
        with patch.object(subprocess, "Popen", side_effect=forbidden), \
                patch.object(os, "system", side_effect=forbidden), \
                patch.object(os, "execv", side_effect=forbidden), \
                patch.object(os, "execve", side_effect=forbidden):
            created = auth.propose(
                s, events, NOW, policy_reader=lambda: auth.threat_policy(path),
                identity=lambda: "c" * 40)
        self.assertEqual([r["target"] for r in created], ["8.8.8.8"])
        self.assertEqual(s["threat"]["policy"], "ACTIVE")


if __name__ == "__main__":
    unittest.main()
