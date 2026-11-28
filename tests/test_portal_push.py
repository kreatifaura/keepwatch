"""Portal push tests (portable; no network, fake HTTPS connection)."""

import base64
import json
import ssl
import sys
import tempfile
import unittest

from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import portal_push

NOW = 1795075200.0


class FakeResponse:

    def __init__(self, status, body):
        self.status = status
        self.body = body

    def read(self, limit):
        return self.body[:limit]


def fake_connection(status=200, body=b'{"accepted":true,"seq":5,'
                                      b'"proposals":[]}', error=None):
    calls = []

    class Connection:

        def __init__(self, host, port, timeout, context):
            calls.append({"host": host, "port": port,
                          "timeout": timeout, "context": context})

        def request(self, method, path, body, headers):
            calls[-1].update(method=method, path=path,
                             body=body, headers=headers)
            if error:
                raise error

        def getresponse(self):
            return FakeResponse(status, body)

        def close(self):
            calls[-1]["closed"] = True

    return Connection, calls


class PushFixture(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.config = self.base / "portal-push.json"
        self.envelope = self.base / "envelope.json"
        self.set_url("https://ingest.example.test:8443/ingest")
        self.set_envelope(NOW - 5)

    def set_url(self, url):
        self.config.write_text(json.dumps({"url": url}))

    def set_envelope(self, generated_at):
        payload = json.dumps({"generated_at": generated_at}).encode()
        self.envelope.write_text(json.dumps({
            "schema": "keepwatch-portal-snapshot/1",
            "key_id": "0" * 16,
            "payload": base64.b64encode(payload).decode(),
            "signature": base64.b64encode(b"s" * 64).decode(),
        }))

    def run_push(self, connection):
        return portal_push.run(
            NOW, self.config, self.envelope,
            context=ssl.create_default_context(),
            connection_class=connection,
        )


class TestPush(PushFixture):

    def test_accepted(self):
        connection, calls = fake_connection()
        message = self.run_push(connection)
        self.assertIn("accepted seq 5", message)
        call = calls[0]
        self.assertEqual(
            (call["host"], call["port"], call["path"], call["method"]),
            ("ingest.example.test", 8443, "/ingest", "POST"),
        )
        self.assertEqual(call["body"], self.envelope.read_bytes())
        self.assertEqual(call["timeout"], portal_push.TIMEOUT)
        self.assertTrue(call["closed"])

    def test_duplicate_is_success(self):
        connection, _ = fake_connection(
            body=b'{"accepted":false,"reason":"duplicate"}'
        )
        self.assertIn("duplicate", self.run_push(connection))

    def test_rejection_raises_without_echoing_body(self):
        connection, _ = fake_connection(
            status=401, body=b'{"accepted":false,"reason":"signature"}'
        )
        with self.assertRaises(portal_push.PushError) as caught:
            self.run_push(connection)
        self.assertIn("401 signature", str(caught.exception))

    def test_network_error(self):
        connection, _ = fake_connection(error=OSError("refused"))
        with self.assertRaises(portal_push.PushError):
            self.run_push(connection)

    def test_oversized_response(self):
        connection, _ = fake_connection(
            body=b"x" * (portal_push.MAX_RESPONSE + 10)
        )
        with self.assertRaises(portal_push.PushError):
            self.run_push(connection)

    def test_stale_snapshot_not_sent(self):
        self.set_envelope(NOW - portal_push.MAX_AGE - 1)
        connection, calls = fake_connection()
        with self.assertRaises(portal_push.PushError):
            self.run_push(connection)
        self.assertEqual(calls, [])

    def test_malformed_envelope_not_sent(self):
        self.envelope.write_text("{}")
        connection, calls = fake_connection()
        with self.assertRaises(portal_push.PushError):
            self.run_push(connection)
        self.assertEqual(calls, [])

    def test_proposals_are_never_acted_on(self):
        connection, _ = fake_connection(
            body=b'{"accepted":true,"seq":9,"proposals":[{"id":1}]}'
        )
        self.assertIn("1 proposals ignored", self.run_push(connection))


class TestConfig(PushFixture):

    def test_rejects_non_https_and_credentials(self):
        for url in ("http://ingest.example.test/ingest",
                    "https://user:pw@ingest.example.test/ingest",
                    "https://ingest.example.test/ingest?x=1",
                    "https:///ingest", 42):
            self.config.write_text(json.dumps({"url": url}))
            with self.assertRaises(portal_push.PushError):
                portal_push.load_config(self.config)

    def test_missing_config(self):
        self.config.unlink()
        with self.assertRaises(portal_push.PushError):
            portal_push.load_config(self.config)


class TestTls(unittest.TestCase):

    def test_context_is_strict(self):
        context = portal_push.tls_context()
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

    def test_connection_uses_ipv4_only(self):
        seen = {}

        def getaddrinfo(host, port, family, kind):
            seen["family"] = family
            return []

        original = portal_push.socket.getaddrinfo
        portal_push.socket.getaddrinfo = getaddrinfo
        try:
            connection = portal_push.IPv4HTTPSConnection(
                "ingest.example.test", 8443,
                context=portal_push.tls_context(),
            )
            with self.assertRaises(OSError):
                connection.connect()
        finally:
            portal_push.socket.getaddrinfo = original
        self.assertEqual(seen["family"], portal_push.socket.AF_INET)


if __name__ == "__main__":
    unittest.main()
