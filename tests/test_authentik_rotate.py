"""Portable tests for the operator-run Authentik token rotation.

Uses temporary files owned by the current user (ROOT_UID/ROOT_GID patched)
and a fake Authentik that models the rehearsed 2026.8.6 behaviour: one key
per token, the old key dies at once, set_key needs the permission.
Genuine root/ownership behaviour is in tests/linux/.
"""

import datetime as dt
import fcntl
import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "authentik_rotate", ROOT / "scripts" / "authentik-rotate.py")
rot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rot)

NOW = 1_795_560_000.0  # 2026-11-25 SGT
TODAY = dt.datetime.fromtimestamp(NOW, rot.SGT).date().isoformat()
OLD = "old-key-" + "a" * 40
EVENTS = "https://check.example.test/api/v3/events/events/"


class FakeAuthentik:
    def __init__(self, key=OLD, can_set=True, tokens=None):
        self.key = key
        self.can_set = can_set
        self.tokens = tokens or [rot.IDENTIFIER]
        self.set_mode = "ok"          # ok | lost-reply | lost-request
        self.unknown_probe = set()     # keys whose probe returns None
        self.calls = []

    def factory(self, events):
        assert events == EVENTS
        return self

    def probe(self, key):
        self.calls.append("probe")
        if key in self.unknown_probe:
            return None
        return key == self.key

    def set_key(self, key, identifier, new_key):
        self.calls.append("set_key")
        if key != self.key:
            return 403
        if not self.can_set or identifier != rot.IDENTIFIER:
            return 403
        if self.set_mode == "lost-request":
            return None
        self.key = new_key
        return None if self.set_mode == "lost-reply" else 204

    def own_tokens(self, key):
        return list(self.tokens) if key == self.key else None


class RotationCase(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.etc = base / "etc"
        self.etc.mkdir()
        (base / "auth").mkdir()
        self.env = self.etc / "authentik.env"
        self.config = self.etc / "auth.json"
        self.lock = base / "auth" / "auth.lock"
        self.state = base / "state"
        self.env_text = "# Keepwatch Authentik\nAUTHENTIK_TOKEN=%s\nOTHER=keep\n" % OLD
        self.write(self.env, self.env_text, 0o600)
        self.config_text = json.dumps({
            "api_url": EVENTS, "known_ssh_ips": ["198.51.100.1"],
            "token_expiry": None, "token_last_rotated": "2026-09-01",
            "token_rotation_days": 90})
        self.write(self.config, self.config_text, 0o640)
        self.write(self.lock, "", 0o600)
        patches = {"ENV": str(self.env), "CONFIG": str(self.config),
                   "AUTH_LOCK": str(self.lock), "STATE": str(self.state),
                   "ROOT_UID": os.getuid(), "ROOT_GID": os.getgid(),
                   "VERIFY_DELAY": 0, "LOCK_WAIT": 0.3, "now": lambda: NOW}
        for name, value in patches.items():
            original = getattr(rot, name)
            setattr(rot, name, value)
            self.addCleanup(setattr, rot, name, original)
        self.ak = FakeAuthentik()

    def write(self, path, text, mode):
        path.write_text(text)
        os.chmod(path, mode)

    def run_op(self, op, **kwargs):
        out = io.StringIO()
        with redirect_stdout(out):
            try:
                code = op(api_factory=self.ak.factory, **kwargs)
                error = None
            except rot.Stop as stop:
                code, error = None, str(stop)
        text = out.getvalue()
        for secret in (OLD, self.ak.key):
            self.assertNotIn(secret, text + (error or ""))
        return code, error, text

    def rotate(self, **kwargs):
        return self.run_op(rot.rotate, confirmer=lambda *a: None, **kwargs)

    def env_key(self):
        return rot.read_env()[1]

    def history(self):
        folder = self.state / "history"
        return [json.loads(p.read_text()) for p in sorted(folder.iterdir())] \
            if folder.exists() else []

    def journal(self):
        path = self.state / "journal.json"
        return json.loads(path.read_text()) if path.exists() else None


class TestPlanAndStatus(RotationCase):

    def test_plan_is_ready_and_read_only(self):
        before = (self.env.read_bytes(), self.config.read_bytes())
        code, error, text = self.run_op(rot.plan)
        self.assertEqual((code, error), (0, None))
        self.assertIn("current key reads events: YES", text)
        self.assertIn("only " + rot.IDENTIFIER, text)
        self.assertIn("NEXT: rotate is ready", text)
        self.assertEqual(before, (self.env.read_bytes(), self.config.read_bytes()))
        self.assertFalse(self.state.exists())
        self.assertNotIn("set_key", self.ak.calls)

    def test_plan_reports_rejected_key_and_extra_tokens(self):
        self.ak.tokens = [rot.IDENTIFIER, "minted-by-someone"]
        code, _, text = self.run_op(rot.plan)
        self.assertEqual(code, 0)
        self.assertIn("EXTRA TOKENS: minted-by-someone", text)
        self.ak.key = "something-else"
        code, _, text = self.run_op(rot.plan)
        self.assertEqual(code, 1)
        self.assertIn("REJECTED", text)


class TestRotate(RotationCase):

    def test_happy_path_switches_key_preserves_everything_else(self):
        code, error, text = self.rotate()
        self.assertEqual((code, error), (0, None))
        new = self.ak.key
        self.assertNotEqual(new, OLD)
        self.assertEqual(self.env_key(), new)
        self.assertEqual(self.env.read_text(),
                         self.env_text.replace(OLD, new))
        self.assertEqual(os.stat(self.env).st_mode & 0o777, 0o600)
        self.assertIsNone(self.journal())
        record, = self.history()
        self.assertEqual(record["outcome"], "COMPLETED")
        self.assertNotIn("new_key", record)
        self.assertNotIn(new, json.dumps(record))
        self.assertEqual(self.config.read_text(),
                         self.config_text.replace("2026-09-01", TODAY))
        self.assertEqual(os.stat(self.config).st_mode & 0o777, 0o640)
        self.assertIn("COMPLETED transaction", text)
        self.assertFalse(list(self.etc.glob("*.tmp")))

    def test_without_rotation_date_config_is_untouched(self):
        self.config_text = json.dumps({"api_url": EVENTS, "token_expiry": "2027-11-18"})
        self.write(self.config, self.config_text, 0o640)
        code, _, text = self.rotate()
        self.assertEqual(code, 0)
        self.assertEqual(self.config.read_text(), self.config_text)
        self.assertIn("token_last_rotated: not configured", text)

    def test_quoted_key_keeps_its_quotes(self):
        self.env_text = 'AUTHENTIK_TOKEN="%s"\n' % OLD
        self.write(self.env, self.env_text, 0o600)
        self.assertEqual(self.rotate()[0], 0)
        self.assertEqual(self.env.read_text(), 'AUTHENTIK_TOKEN="%s"\n' % self.ak.key)

    def test_missing_permission_aborts_with_key_unchanged(self):
        self.ak.can_set = False
        code, error, _ = self.rotate()
        self.assertIsNone(code)
        self.assertIn("refused set_key (403)", error)
        self.assertEqual((self.ak.key, self.env_key()), (OLD, OLD))
        self.assertIsNone(self.journal())
        self.assertTrue(self.history()[0]["outcome"].startswith("ABORTED"))
        self.assertEqual(self.config.read_text(), self.config_text)

    def test_rejected_current_key_changes_nothing(self):
        self.ak.key = "other"
        code, error, _ = self.rotate()
        self.assertIn("does not read events", error)
        self.assertNotIn("set_key", self.ak.calls)
        self.assertIsNone(self.journal())
        self.assertEqual(self.history(), [])

    def test_declined_confirmation_changes_nothing(self):
        def decline(*args):
            raise rot.Stop("not confirmed; nothing changed")
        code, error, _ = self.run_op(rot.rotate, confirmer=decline)
        self.assertIn("not confirmed", error)
        self.assertEqual(self.env.read_text(), self.env_text)
        self.assertNotIn("set_key", self.ak.calls)
        self.assertIsNone(self.journal())

    def test_lost_reply_after_the_change_still_completes(self):
        self.ak.set_mode = "lost-reply"
        code, _, _ = self.rotate()
        self.assertEqual(code, 0)
        self.assertEqual(self.env_key(), self.ak.key)
        self.assertEqual(self.history()[0]["outcome"], "COMPLETED")

    def test_lost_request_aborts_without_change(self):
        self.ak.set_mode = "lost-request"
        code, _, text = self.rotate()
        self.assertEqual(code, 0)
        self.assertIn("ABORTED", text)
        self.assertEqual((self.ak.key, self.env_key()), (OLD, OLD))
        self.assertIsNone(self.journal())

    def test_new_key_that_never_verifies_keeps_journal_and_env(self):
        original = FakeAuthentik.set_key

        def set_then_hide(fake, key, identifier, new_key):
            status = original(fake, key, identifier, new_key)
            fake.unknown_probe.add(new_key)
            return status
        self.ak.set_key = set_then_hide.__get__(self.ak)
        code, error, _ = self.rotate()
        self.assertIn("does not read events", error)
        self.assertEqual(self.journal()["phase"], "KEY_SET")
        self.assertEqual(self.env_key(), OLD)
        self.assertEqual(self.journal()["new_key"], self.ak.key)

    def test_open_journal_blocks_a_new_rotation(self):
        rot.ensure_state()
        rot.write_journal({"schema": 1, "transaction_id": "a" * 32, "phase": "INTENT",
                           "identifier": rot.IDENTIFIER, "old_key_sha256": rot.sha256(OLD),
                           "new_key": "n", "new_key_sha256": rot.sha256("n")})
        code, error, _ = self.rotate()
        self.assertIn("run recover", error)
        self.assertNotIn("set_key", self.ak.calls)

    def test_busy_auth_monitor_lock_changes_nothing(self):
        holder = os.open(self.lock, os.O_RDWR)
        self.addCleanup(os.close, holder)
        fcntl.flock(holder, fcntl.LOCK_EX)
        code, error, _ = self.rotate()
        self.assertIn("stayed busy", error)
        self.assertEqual((self.ak.key, self.env_key()), (OLD, OLD))
        self.assertIsNone(self.journal())


class TestScheduledRotation(RotationCase):

    def set_rotation_date(self, days_ago):
        data = json.loads(self.config_text)
        today = dt.date.fromisoformat(TODAY)
        data["token_last_rotated"] = (today - dt.timedelta(days=days_ago)).isoformat()
        self.write(self.config, json.dumps(data), 0o640)

    def test_not_due_does_not_call_authentik(self):
        self.set_rotation_date(89)
        code, error, output = self.run_op(rot.rotate_if_due)
        self.assertEqual((code, error, self.ak.calls), (0, None, []))
        self.assertIn("NOT DUE:", output)
        self.assertIsNone(self.journal())

    def test_due_rotation_runs_once_and_records_date(self):
        self.set_rotation_date(90)
        code, error, _ = self.run_op(rot.rotate_if_due)
        self.assertEqual((code, error), (0, None))
        self.assertEqual(self.ak.key, self.env_key())
        self.assertNotEqual(self.env_key(), OLD)
        self.assertEqual(json.loads(self.config.read_text())["token_last_rotated"], TODAY)
        self.ak.calls.clear()
        self.assertEqual(self.run_op(rot.rotate_if_due)[:2], (0, None))
        self.assertEqual(self.ak.calls, [])

    def test_invalid_schedule_refuses_without_network(self):
        for interval in (False, 0, 366):
            with self.subTest(interval=interval):
                data = dict(json.loads(self.config_text), token_rotation_days=interval)
                self.write(self.config, json.dumps(data), 0o640)
                _, error, _ = self.run_op(rot.rotate_if_due)
                self.assertIn("valid scheduled rotation", error)
                self.assertEqual(self.ak.calls, [])
                self.assertIsNone(self.journal())

    def test_open_journal_needs_operator_recovery(self):
        self.set_rotation_date(90)
        self.ak.set_mode = "lost-reply"
        probe = self.ak.probe

        def uncertain_after_set(key):
            return probe(key) if self.ak.key == OLD else None

        self.ak.probe = uncertain_after_set
        _, error, _ = self.run_op(rot.rotate_if_due)
        self.assertIn("cannot tell which key is live", error)
        journal = self.journal()
        self.assertEqual(journal["phase"], "INTENT")
        self.ak.calls.clear()
        _, error, _ = self.run_op(rot.rotate_if_due)
        self.assertIn("run recover", error)
        self.assertEqual((self.ak.calls, self.journal()), ([], journal))


class TestRecover(RotationCase):

    def open_journal(self, phase, apply_on_server=True, publish=False):
        rot.ensure_state()
        new = "new-key-" + "b" * 40
        if apply_on_server:
            self.ak.key = new
        if publish:
            rot.publish_env(new)
        rot.write_journal({"schema": 1, "transaction_id": "c" * 32, "phase": phase,
                           "identifier": rot.IDENTIFIER, "old_key_sha256": rot.sha256(OLD),
                           "new_key": new, "new_key_sha256": rot.sha256(new),
                           "started_at": NOW})
        return new

    def recover(self):
        return self.run_op(rot.recover)

    def test_nothing_to_recover(self):
        code, _, text = self.recover()
        self.assertEqual(code, 0)
        self.assertIn("nothing to recover", text)

    def test_intent_with_change_applied_completes(self):
        new = self.open_journal("INTENT")
        self.assertEqual(self.recover()[0], 0)
        self.assertEqual(self.env_key(), new)
        self.assertEqual(self.history()[0]["outcome"], "COMPLETED")

    def test_intent_without_change_aborts(self):
        self.open_journal("INTENT", apply_on_server=False)
        code, _, text = self.recover()
        self.assertEqual(code, 0)
        self.assertIn("ABORTED", text)
        self.assertEqual(self.env_key(), OLD)

    def test_intent_with_both_keys_dead_stops_and_keeps_journal(self):
        self.open_journal("INTENT", apply_on_server=False)
        self.ak.key = "nobody-knows"
        code, error, _ = self.recover()
        self.assertIn("cannot tell which key is live", error)
        self.assertEqual(self.journal()["phase"], "INTENT")

    def test_key_set_publishes_and_completes(self):
        new = self.open_journal("KEY_SET")
        self.assertEqual(self.recover()[0], 0)
        self.assertEqual(self.env_key(), new)
        self.assertIsNone(self.journal())

    def test_published_finishes_the_date(self):
        self.open_journal("PUBLISHED", publish=True)
        self.assertEqual(self.recover()[0], 0)
        self.assertIn('"token_last_rotated": "%s"' % TODAY, self.config.read_text())

    def test_published_without_env_change_stops(self):
        self.open_journal("PUBLISHED", publish=False)
        code, error, _ = self.recover()
        self.assertIn("does not hold the published key", error)

    def test_tampered_journal_is_refused(self):
        self.open_journal("KEY_SET")
        data = self.journal()
        data["new_key"] = "tampered"
        (self.state / "journal.json").write_text(json.dumps(data))
        code, error, _ = self.recover()
        self.assertIn("journal is invalid", error)


class TestFileSafety(RotationCase):

    def assert_stop(self, fragment):
        code, error, _ = self.run_op(rot.plan)
        self.assertIsNotNone(error)
        self.assertIn(fragment, error)

    def test_env_mode_must_be_0600(self):
        os.chmod(self.env, 0o644)
        self.assert_stop("unsafe ownership or mode")

    def test_env_symlink_is_refused(self):
        real = self.etc / "real.env"
        os.rename(self.env, real)
        os.symlink(real, self.env)
        self.assert_stop("cannot open")

    def test_env_hard_link_is_refused(self):
        os.link(self.env, self.etc / "second-link")
        self.assert_stop("unsafe ownership or mode")

    def test_env_needs_exactly_one_key_line(self):
        self.write(self.env, self.env_text + "AUTHENTIK_TOKEN=two\n", 0o600)
        self.assert_stop("exactly one")
        self.write(self.env, "OTHER=1\n", 0o600)
        self.assert_stop("exactly one")

    def test_config_must_be_0640_and_https(self):
        os.chmod(self.config, 0o644)
        self.assert_stop("unsafe ownership or mode")
        self.write(self.config, json.dumps({"api_url": "http://x/api/v3/events/events/"}), 0o640)
        self.assert_stop("https Authentik events URL")

    def test_date_update_refuses_ambiguous_config(self):
        self.write(self.config, self.config_text[:-1] + ', "x": {"token_last_rotated": "2026-01-01"}}', 0o640)
        with self.assertRaises(rot.Stop):
            rot.record_rotation_date(TODAY)


class TestApiShape(unittest.TestCase):

    def test_base_url_and_no_redirect_or_proxy(self):
        saved = os.environ.get("HTTPS_PROXY")
        os.environ["HTTPS_PROXY"] = "http://proxy.invalid:3128"
        try:
            api = rot.Api(EVENTS)
        finally:
            if saved is None:
                del os.environ["HTTPS_PROXY"]
            else:
                os.environ["HTTPS_PROXY"] = saved
        self.assertEqual(api.base, "https://check.example.test/api/v3/")
        handlers = [type(h).__name__ for h in api.opener.handlers]
        self.assertIn("NoRedirect", handlers)
        # An empty ProxyHandler suppresses the environment default and is
        # itself dropped, so no proxy handler may remain.
        self.assertNotIn("ProxyHandler", handlers)


if __name__ == "__main__":
    unittest.main()
