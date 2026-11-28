import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import auth


NOW = 1795075200


class TestThreatIntelligence(unittest.TestCase):
    def payload(self):
        return {
            "version": 1,
            "generated_at": NOW - 30,
            "sources": {
                "8.8.8.8": {
                    "country_code": "US",
                    "country_name": "United States",
                    "asn": 15169,
                    "network_owner": "Google LLC",
                    "fail2ban": {
                        "jail": "sshd",
                        "banned": True,
                        "ban_count": 2,
                    },
                }
            },
        }

    def test_parses_bounded_public_source(self):
        result = auth.parse_intelligence(self.payload(), NOW)
        self.assertEqual(result["8.8.8.8"]["country_flag"], "🇺🇸")
        self.assertEqual(result["8.8.8.8"]["asn"], 15169)
        self.assertTrue(result["8.8.8.8"]["fail2ban"]["banned"])

    def test_rejects_stale_source(self):
        payload = self.payload()
        payload["generated_at"] = NOW - 901
        with self.assertRaisesRegex(ValueError, "Stale"):
            auth.parse_intelligence(payload, NOW)

    def test_rejects_private_and_noncanonical_addresses(self):
        for address in ("192.168.1.1", "2001:0db8::1"):
            payload = self.payload()
            payload["sources"] = {address: payload["sources"]["8.8.8.8"]}
            with self.subTest(address=address):
                with self.assertRaises(ValueError):
                    auth.parse_intelligence(payload, NOW)

    def test_rejects_injected_owner_and_invalid_fail2ban(self):
        payload = self.payload()
        payload["sources"]["8.8.8.8"]["network_owner"] = "owner\nsecret"
        payload["sources"]["8.8.8.8"]["fail2ban"]["banned"] = "yes"
        with self.assertRaises(ValueError):
            auth.parse_intelligence(payload, NOW)

    def test_load_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target.json"
            target.write_text(json.dumps(self.payload()))
            link = root / "state.json"
            os.symlink(target, link)
            with self.assertRaises(OSError):
                auth.load_intelligence(link, NOW)

    def test_load_rejects_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.json"
            path.write_text('{"version":1,"version":1}')
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                auth.load_intelligence(path, NOW)


if __name__ == "__main__":
    unittest.main()
