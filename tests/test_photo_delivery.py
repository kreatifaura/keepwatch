import hashlib
import json
import os
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import security


class Response:
    def __init__(self, ok=True): self.ok = ok
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def read(self): return json.dumps({"ok": self.ok}).encode()


class Opener:
    def __init__(self, ok=True): self.ok, self.requests = ok, []
    def open(self, request, **kwargs):
        self.requests.append((request, kwargs))
        return Response(self.ok)


class TestPhotoDelivery(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "state.json"
        environment = patch.dict(os.environ, {
            "TELEGRAM_BOT_TOKEN": "test-token",
            "TELEGRAM_CHAT_ID": "test-chat",
        })
        environment.start(); self.addCleanup(environment.stop)
        self.samples = [
            {"time": 100, "values": {"cpu": 10.0}, "gap": False},
            {"time": 200, "values": {"cpu": 20.0}, "gap": False},
        ]

    def intent(self):
        return {"component": "Security", "metric": "cpu",
                "level": "warning", "samples": self.samples,
                "start": 0, "end": 200, "threshold": 80,
                "caption": "CPU utilisation (%) — WARNING — 60-minute window"}

    def deliver(self, state, opener):
        with patch.object(security.urllib.request, "build_opener",
                          return_value=opener):
            return security.deliver(state, self.path)

    def test_photo_is_supplemental_and_multipart(self):
        state = {"outbox": ["accessible text"],
                 "photo_outbox": [self.intent()]}
        opener = Opener()
        self.assertTrue(self.deliver(state, opener))
        self.assertEqual(state["outbox"], [])
        self.assertEqual(state["photo_outbox"], [])
        self.assertEqual(len(opener.requests), 2)
        self.assertTrue(opener.requests[0][0].full_url.endswith("/sendMessage"))
        photo = opener.requests[1][0]
        self.assertTrue(photo.full_url.endswith("/sendPhoto"))
        self.assertIn(b"image/png", photo.data)
        self.assertIn(b"CPU utilisation", photo.data)
        self.assertNotIn(b"test-token", photo.data)

    def test_interrupted_send_is_ambiguous_on_retry(self):
        intent = self.intent()
        fingerprint = hashlib.sha256(json.dumps(
            intent, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        state = {"outbox": [], "photo_outbox": [intent],
                 "photo_delivery": {"fingerprint": fingerprint,
                     "status": "sending", "attempts": 1,
                     "ambiguous_retries": 0}}
        snapshots = []
        with patch.object(security.urllib.request, "build_opener",
                          return_value=Opener()):
            security.deliver(state, self.path,
                             save=lambda _p, v: snapshots.append(
                                 json.loads(json.dumps(v))))
        self.assertEqual(snapshots[0]["photo_delivery"]["attempts"], 2)
        self.assertEqual(
            snapshots[0]["photo_delivery"]["ambiguous_retries"], 1)

    def test_transport_failure_keeps_photo_but_not_text(self):
        state = {"outbox": ["accessible text"],
                 "photo_outbox": [self.intent()]}
        opener, original, calls = Opener(), None, [0]
        original = opener.open
        def fail_photo(request, **kwargs):
            calls[0] += 1
            if calls[0] == 2: raise OSError("secret transport detail")
            return original(request, **kwargs)
        opener.open = fail_photo
        self.assertFalse(self.deliver(state, opener))
        self.assertEqual(state["outbox"], [])
        self.assertEqual(len(state["photo_outbox"]), 1)
        self.assertEqual(state["photo_delivery"]["status"], "sending")
        self.assertEqual(state["photo_status"]["last_failure"], "transport")
        self.assertNotIn("secret", json.dumps(state))

    def test_rejection_and_sparse_data_do_not_block(self):
        rejected = {"outbox": [], "photo_outbox": [self.intent()]}
        self.assertTrue(self.deliver(rejected, Opener(ok=False)))
        self.assertEqual(rejected["photo_outbox"], [])
        self.assertEqual(rejected["photo_status"]["last_failure"],
                         "telegram_rejected")
        intent = self.intent(); intent["samples"] = intent["samples"][:1]
        sparse = {"outbox": [], "photo_outbox": [intent]}
        self.assertTrue(self.deliver(sparse, Opener()))
        self.assertEqual(sparse["photo_status"]["last_failure"],
                         "insufficient_samples")

    def test_enqueue_is_bounded_and_allowlisted(self):
        state = {"outbox": [], "recent_samples": self.samples}
        for index in range(security.MAX_PHOTO_OUTBOX + 1):
            self.assertTrue(security.enqueue_graph(
                state, "Security", "cpu", "warning", 30,
                {"critical": 80}, 300 + index))
        self.assertEqual(len(state["photo_outbox"]), security.MAX_PHOTO_OUTBOX)
        self.assertEqual(state["photo_dropped"], 1)
        self.assertFalse(security.enqueue_graph(
            state, "Security", "private_metric", "warning", 1,
            {"critical": 2}, 400))


if __name__ == "__main__": unittest.main()
