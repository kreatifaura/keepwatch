import json
import os
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import security


class Response:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return b'{"ok": true}'


class Opener:
    def open(self, *args, **kwargs):
        return Response()


class TestDeliverySemantics(unittest.TestCase):

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "state.json"
        self.environment = patch.dict(os.environ, {
            "TELEGRAM_BOT_TOKEN": "test-token",
            "TELEGRAM_CHAT_ID": "test-chat",
        })
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def deliver(self, state):
        with patch.object(
            security.urllib.request, "build_opener", return_value=Opener()
        ):
            security.deliver(state, self.path)

    def test_success_clears_intent_and_outbox(self):
        state = {"outbox": ["message"]}
        self.deliver(state)
        self.assertEqual(state["outbox"], [])
        self.assertNotIn("delivery", state)
        self.assertEqual(json.loads(self.path.read_text())["outbox"], [])

    def test_custom_credentials_timeout_and_save(self):
        state = {"outbox": ["message"]}
        saved = []

        def save(_path, value):
            saved.append(json.loads(json.dumps(value)))

        with patch.dict(os.environ, {}, clear=True), patch.object(
            security.urllib.request, "build_opener", return_value=Opener()
        ):
            result = security.deliver(
                state, self.path,
                token="explicit-token", chat="explicit-chat",
                timeout=15, save=save,
            )
        self.assertTrue(result)
        self.assertEqual(state["outbox"], [])
        self.assertEqual(len(saved), 3)

    def test_delivery_failure_returns_false_with_intent(self):
        state = {"outbox": ["message"]}
        broken = Opener()
        broken.open = Mock(side_effect=OSError)
        with patch.object(
            security.urllib.request, "build_opener", return_value=broken
        ):
            self.assertFalse(security.deliver(state, self.path))
        self.assertEqual(state["delivery"]["status"], "sending")

    def test_accepted_intent_is_not_resent(self):
        import hashlib
        state = {
            "outbox": ["message"],
            "delivery": {
                "fingerprint": hashlib.sha256(b"message").hexdigest(),
                "status": "accepted",
                "attempts": 1,
                "ambiguous_retries": 0,
            },
        }
        with patch.object(
            security.urllib.request, "build_opener"
        ) as opener:
            security.deliver(state, self.path)
        opener.assert_not_called()
        self.assertEqual(state["outbox"], [])

    def test_interrupted_send_is_marked_ambiguous_on_retry(self):
        import hashlib
        state = {
            "outbox": ["message"],
            "delivery": {
                "fingerprint": hashlib.sha256(b"message").hexdigest(),
                "status": "sending",
                "attempts": 1,
                "ambiguous_retries": 0,
            },
        }
        snapshots = []
        original = security.atomic_save

        def capture(path, value):
            snapshots.append(json.loads(json.dumps(value)))
            original(path, value)

        with patch.object(security, "atomic_save", side_effect=capture):
            self.deliver(state)
        self.assertEqual(snapshots[0]["delivery"]["ambiguous_retries"], 1)
        self.assertEqual(snapshots[0]["delivery"]["attempts"], 2)

    def test_post_acceptance_cleanup_failure_does_not_resend(self):
        state = {"outbox": ["message"]}
        original = security.atomic_save
        calls = 0

        def fail_cleanup(path, value):
            nonlocal calls
            calls += 1
            if calls == 3:
                raise OSError("injected cleanup failure")
            original(path, value)

        with patch.object(security, "atomic_save", side_effect=fail_cleanup):
            with self.assertRaises(OSError):
                self.deliver(state)

        recovered = json.loads(self.path.read_text())
        self.assertEqual(recovered["delivery"]["status"], "accepted")
        with patch.object(
            security.urllib.request, "build_opener"
        ) as opener:
            security.deliver(recovered, self.path)
        opener.assert_not_called()
        self.assertEqual(recovered["outbox"], [])


if __name__ == "__main__":
    unittest.main()
