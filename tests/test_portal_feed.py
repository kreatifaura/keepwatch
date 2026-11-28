"""Portal feed tests (portable; temporary directories and mocks only).

The signing tests run a real OpenSSL binary when one with Ed25519 support is
available and are skipped otherwise. They are not Linux integration tests.
"""

import base64
import json
import shutil
import subprocess
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import portal_feed

NOW = 1795075200.0


def find_openssl():
    for candidate in ("/usr/bin/openssl", "/opt/homebrew/bin/openssl",
                      "/usr/local/bin/openssl", shutil.which("openssl")):
        if not candidate or not Path(candidate).exists():
            continue
        try:
            out = subprocess.run(
                [candidate, "genpkey", "-algorithm", "ed25519"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if out.returncode == 0 and b"PRIVATE KEY" in out.stdout:
            return candidate
    return None


OPENSSL = find_openssl()


class FeedFixture(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.state = base / "state"
        self.config = base / "config"
        self.feed = base / "feed"
        for path in (self.state, self.config, self.feed):
            path.mkdir()

        self.write_config("security.json", {
            "interface": "enp0s6",
            "network_floor_bytes_per_second": 262144,
            "thresholds": {
                "cpu": {"warning": 70, "critical": 90,
                        "recovery": 60, "seconds": 180,
                        "note": "dropped"},
                "bad": "not a rule",
            },
        })
        self.write_config("traffic.json", {
            "log": "/opt/pangolin/config/traefik/logs/access.json",
            "max_read_bytes": 8388608,
            "client_attribution": {"trusted_proxies": ["10.0.0.0/8"]},
            "thresholds": {"rps": {"warning": 50, "critical": 100,
                                   "recovery": 30, "seconds": 60}},
        })
        self.write_config("auth.json", {
            "api_url": "https://check.example/api/v3/events/events/",
            "known_ssh_ips": ["192.0.2.10"],
            "token_expiry": "2027-11-18",
            "token": "SECRET-TOKEN-VALUE",
        })
        self.write_config("portal-feed.json", {"host_id": "example-host"})
        (self.config / "telegram.env").write_text(
            "TELEGRAM_TOKEN=SECRET-TELEGRAM\n"
        )

    def write_config(self, name, data):
        (self.config / name).write_text(json.dumps(data))

    def payload(self, sampler=None):
        raw = portal_feed.build_payload(
            "example-host", 7, NOW, self.state, self.config, sampler
        )
        return raw, json.loads(raw)


class TestPayload(FeedFixture):

    def test_schema_and_identity(self):
        _, data = self.payload()
        self.assertEqual(data["schema"], "keepwatch-portal-snapshot/1")
        self.assertEqual(data["host_id"], "example-host")
        self.assertEqual(data["seq"], 7)
        self.assertEqual(data["generated_at"], NOW)
        self.assertEqual(set(data["views"]), set(portal_feed.VIEWS))

    def test_no_secrets_or_unlisted_fields(self):
        raw, data = self.payload()
        text = raw.decode("ascii")
        for secret in ("SECRET-TOKEN-VALUE", "SECRET-TELEGRAM",
                       "check.example", "trusted_proxies",
                       "/opt/pangolin"):
            self.assertNotIn(secret, text)
        self.assertEqual(
            set(data["config"]["auth"]),
            {"known_ssh_ips", "token_expiry"},
        )

    def test_thresholds_are_sanitised(self):
        _, data = self.payload()
        security = data["config"]["security"]
        self.assertEqual(security["thresholds"], {
            "cpu": {"warning": 70, "critical": 90,
                    "recovery": 60, "seconds": 180},
        })
        self.assertEqual(security["interface"], "enp0s6")

    def test_attribution_exported_only_as_boolean(self):
        _, data = self.payload()
        self.assertIs(
            data["config"]["traffic"]["client_attribution_enabled"], True
        )
        self.write_config("traffic.json", {"client_attribution": None})
        _, data = self.payload()
        self.assertIs(
            data["config"]["traffic"]["client_attribution_enabled"], False
        )

    def test_missing_config_is_null_not_empty(self):
        (self.config / "auth.json").unlink()
        _, data = self.payload()
        self.assertIsNone(data["config"]["auth"])

    def test_oversized_config_is_rejected(self):
        (self.config / "auth.json").write_text(
            " " * (portal_feed.MAX_CONFIG + 1)
        )
        _, data = self.payload()
        self.assertIsNone(data["config"]["auth"])

    def test_failing_view_is_marked_unavailable_without_text(self):
        original = portal_feed.keepwatch.collect

        def collect(name, *args):
            if name == "unifi":
                raise RuntimeError("secret detail")
            return original(name, *args)

        with patch.object(portal_feed.keepwatch, "collect", collect):
            raw, data = self.payload()
        self.assertEqual(data["views"]["unifi"], {"error": "UNAVAILABLE"})
        self.assertNotIn(b"secret detail", raw)

    def test_report_preview_is_truncated(self):
        with patch.object(portal_feed.keepwatch, "collect",
                          side_effect=lambda name, *a: (
                              {"preview": "x" * 50000}
                              if name == "report" else {})):
            _, data = self.payload()
        self.assertEqual(
            len(data["views"]["report"]["preview"]),
            portal_feed.MAX_REPORT,
        )

    def test_payload_over_limit_drops_report_then_fails(self):
        with patch.object(portal_feed, "MAX_PAYLOAD", 3000), \
                patch.object(portal_feed.keepwatch, "collect",
                             side_effect=lambda name, *a: (
                                 {"preview": "x" * 5000}
                                 if name == "report" else {})):
            _, data = self.payload()
        self.assertTrue(data["views"]["report"]["truncated"])

        with patch.object(portal_feed, "MAX_PAYLOAD", 10):
            with self.assertRaises(portal_feed.FeedError):
                self.payload()

    def test_payload_is_deterministic_ascii(self):
        first, _ = self.payload()
        second, _ = self.payload()
        self.assertEqual(first, second)
        first.decode("ascii")


class TestLiveValues(FeedFixture):

    def sample(self, cpu_total, cpu_idle, time_value):
        return {
            "time": time_value, "boot": "boot-1",
            "cpu_total": cpu_total, "cpu_idle": cpu_idle,
            "memory": 61.234, "disk": 54.0, "swap": 0,
            "rx": 1000, "tx": 2000, "errors": 0,
        }

    def test_uses_monitor_previous_sample(self):
        (self.state / "keepwatch-security").mkdir()
        (self.state / "keepwatch-security" / "state.json").write_text(
            json.dumps({"previous": self.sample(1000, 800, 100.0)})
        )
        live = portal_feed.live_values(
            self.state, self.config,
            sampler=lambda iface: self.sample(2000, 1570, 110.0),
        )
        self.assertEqual(live["cpu"], 23.0)
        self.assertEqual(live["memory"], 61.23)
        self.assertEqual(live["rx"], 0.0)

    def test_without_previous_sample_omits_rates(self):
        live = portal_feed.live_values(
            self.state, self.config,
            sampler=lambda iface: self.sample(2000, 1570, 110.0),
        )
        self.assertNotIn("cpu", live)
        self.assertIn("memory", live)

    def test_sampler_failure_yields_empty(self):
        def broken(iface):
            raise OSError("no /proc")
        self.assertEqual(
            portal_feed.live_values(self.state, self.config, broken), {}
        )


class TestSequence(FeedFixture):

    def test_strictly_increasing(self):
        first = portal_feed.next_seq(self.feed, NOW)
        second = portal_feed.next_seq(self.feed, NOW)
        self.assertEqual(second, first + 1)

    def test_survives_lost_state(self):
        first = portal_feed.next_seq(self.feed, NOW)
        (self.feed / "seq").unlink()
        self.assertGreater(portal_feed.next_seq(self.feed, NOW + 1), first)

    def test_corrupt_state_still_increases_with_time(self):
        (self.feed / "seq").write_text("garbage")
        self.assertEqual(
            portal_feed.next_seq(self.feed, NOW), int(NOW * 1000)
        )

    def test_seq_file_is_private(self):
        portal_feed.next_seq(self.feed, NOW)
        self.assertEqual((self.feed / "seq").stat().st_mode & 0o777, 0o600)


class TestRun(FeedFixture):

    def test_invalid_host_id_refused(self):
        self.write_config("portal-feed.json", {"host_id": "Bad Host!"})
        with self.assertRaises(portal_feed.FeedError):
            portal_feed.run(NOW, self.state, self.config, self.feed,
                            self.config / "missing.key", OPENSSL or "x")
        self.assertFalse((self.feed / "envelope.json").exists())

    def test_openssl_failure_publishes_nothing(self):
        with self.assertRaises(portal_feed.FeedError):
            portal_feed.run(NOW, self.state, self.config, self.feed,
                            self.config / "missing.key",
                            "/nonexistent/openssl")
        self.assertFalse((self.feed / "envelope.json").exists())

    @unittest.skipUnless(OPENSSL, "OpenSSL with Ed25519 not available")
    def test_signed_envelope_verifies(self):
        key = self.config / "portal-feed.key"
        subprocess.run(
            [OPENSSL, "genpkey", "-algorithm", "ed25519",
             "-out", str(key)], check=True,
        )
        pub = self.config / "portal-feed.pub"
        subprocess.run(
            [OPENSSL, "pkey", "-in", str(key), "-pubout",
             "-out", str(pub)], check=True,
        )

        seq = portal_feed.run(NOW, self.state, self.config, self.feed,
                              key, OPENSSL)

        path = self.feed / "envelope.json"
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        envelope = json.loads(path.read_text())
        self.assertEqual(envelope["schema"], "keepwatch-portal-snapshot/1")
        self.assertEqual(len(envelope["key_id"]), 16)

        payload = base64.b64decode(envelope["payload"])
        self.assertEqual(json.loads(payload)["seq"], seq)

        data_file = self.feed / "check.bin"
        sig_file = self.feed / "check.sig"
        data_file.write_bytes(payload)
        sig_file.write_bytes(base64.b64decode(envelope["signature"]))
        ok = subprocess.run(
            [OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub),
             "-rawin", "-in", str(data_file), "-sigfile", str(sig_file)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.assertEqual(ok.returncode, 0)

        data_file.write_bytes(payload.replace(b'"seq"', b'"seQ"'))
        tampered = subprocess.run(
            [OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub),
             "-rawin", "-in", str(data_file), "-sigfile", str(sig_file)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.assertNotEqual(tampered.returncode, 0)

    @unittest.skipUnless(OPENSSL, "OpenSSL with Ed25519 not available")
    def test_no_payload_residue_after_signing(self):
        key = self.config / "portal-feed.key"
        subprocess.run([OPENSSL, "genpkey", "-algorithm", "ed25519",
                        "-out", str(key)], check=True)
        portal_feed.run(NOW, self.state, self.config, self.feed,
                        key, OPENSSL)
        self.assertEqual(
            sorted(p.name for p in self.feed.iterdir()),
            ["envelope.json", "seq"],
        )


if __name__ == "__main__":
    unittest.main()
