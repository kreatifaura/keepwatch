import json
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import threat_intelligence_collector as collector


NOW = 1795075200


class TestThreatIntelligenceCollector(unittest.TestCase):
    def feed(self):
        return {
            "updated": NOW,
            "events": [
                {"kind": "failure", "ip": "8.8.8.8", "time": NOW},
                {"kind": "preauth", "ip": "1.1.1.1", "time": NOW - 1},
                {"kind": "success", "ip": "9.9.9.9", "time": NOW},
                {"kind": "failure", "ip": "192.168.1.1", "time": NOW},
            ],
        }

    def geo(self, address):
        return {
            "country_code": "US", "country_name": "United States",
            "asn": 15169, "network_owner": "Example Network",
        }

    def test_builds_observed_sources_and_ban_transitions(self):
        prior = {"8.8.8.8": {"fail2ban": {"banned": False, "ban_count": 2}}}
        data = collector.build(
            self.feed(), prior, NOW, self.geo, lambda: {"8.8.8.8"}
        )
        self.assertEqual(set(data["sources"]), {"8.8.8.8", "1.1.1.1"})
        self.assertEqual(data["sources"]["8.8.8.8"]["fail2ban"]["ban_count"], 3)
        self.assertFalse(data["sources"]["1.1.1.1"]["fail2ban"]["banned"])

    def test_existing_ban_is_not_counted_again(self):
        prior = {"8.8.8.8": {"fail2ban": {"banned": True, "ban_count": 4}}}
        data = collector.build(self.feed(), prior, NOW, self.geo, lambda: {"8.8.8.8"})
        self.assertEqual(data["sources"]["8.8.8.8"]["fail2ban"]["ban_count"], 4)

    def test_rejects_stale_feed_before_commands(self):
        feed = self.feed()
        feed["updated"] = NOW - 121
        lookup = unittest.mock.Mock()
        with self.assertRaisesRegex(ValueError, "Stale"):
            collector.build(feed, {}, NOW, self.geo, lookup)
        lookup.assert_not_called()

    def test_command_uses_closed_environment_and_timeout(self):
        completed = type("Completed", (), {"returncode": 0, "stdout": "ok"})()
        with patch.object(collector.subprocess, "run", return_value=completed) as run:
            self.assertEqual(collector.command(["/usr/bin/example"]), "ok")
        keywords = run.call_args.kwargs
        self.assertEqual(keywords["env"], {"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        self.assertEqual(keywords["timeout"], 5)

    def test_mmdb_parser_rejects_extra_output(self):
        with patch.object(collector, "command", return_value='"SG" <utf8_string>\nextra'):
            self.assertIsNone(collector.mmdb(Path("db"), "8.8.8.8", "country"))

    def test_trusted_file_rejects_symlink_and_writable_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "database"
            target.write_text("data")
            target.chmod(0o666)
            link = root / "link"
            os.symlink(target, link)
            with self.assertRaises(ValueError):
                collector.trusted_file(link)
            with patch.object(collector.os, "geteuid", return_value=0):
                with self.assertRaises(ValueError):
                    collector.trusted_file(target)

    def test_activation_marker_is_closed_by_default(self):
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "enabled"
            self.assertFalse(collector.enabled(marker))
            marker.write_text("")
            marker.chmod(0o640)
            if marker.stat().st_uid == 0:
                self.assertTrue(collector.enabled(marker))
            else:
                with self.assertRaises(ValueError):
                    collector.enabled(marker)

    def test_atomic_save_and_no_replace_residue(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.json"
            collector.save(path, {"version": 1})
            self.assertEqual(json.loads(path.read_text()), {"version": 1})
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            (Path(temporary) / "state.json.tmp").write_text("residue")
            with self.assertRaises(FileExistsError):
                collector.save(path, {"version": 2})
            self.assertEqual(json.loads(path.read_text()), {"version": 1})

    def test_provenance_binds_exact_database_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            country = root / "country.mmdb"
            asn = root / "asn.mmdb"
            country.write_bytes(b"country database")
            asn.write_bytes(b"asn database")
            expected = {
                "country": (country, "GeoLite2-Country"),
                "asn": (asn, "GeoLite2-ASN"),
            }
            data = {
                "schema": 1, "provider": "MaxMind",
                "license": "GeoLite2-EULA", "databases": {},
            }
            for name, (path, edition) in expected.items():
                raw = path.read_bytes()
                data["databases"][name] = {
                    "path": str(path), "edition": edition,
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "size": len(raw), "build_epoch": NOW - 86400,
                }
            with patch.object(collector, "COUNTRY_DB", country), patch.object(
                collector, "ASN_DB", asn
            ):
                self.assertTrue(collector.validate_provenance(
                    data, NOW, trust=lambda path: path
                ))
                country.write_bytes(b"changed database")
                with self.assertRaisesRegex(ValueError, "mismatch"):
                    collector.validate_provenance(
                        data, NOW, trust=lambda path: path
                    )

    def test_provenance_rejects_stale_database(self):
        data = {
            "schema": 1, "provider": "MaxMind", "license": "GeoLite2-EULA",
            "databases": {
                "country": {
                    "path": str(collector.COUNTRY_DB),
                    "edition": "GeoLite2-Country", "sha256": "a" * 64,
                    "size": 1,
                    "build_epoch": NOW - collector.MAX_DATABASE_AGE - 1,
                },
                "asn": {
                    "path": str(collector.ASN_DB), "edition": "GeoLite2-ASN",
                    "sha256": "b" * 64, "size": 1, "build_epoch": NOW,
                },
            },
        }
        with self.assertRaisesRegex(ValueError, "identity"):
            collector.validate_provenance(data, NOW, trust=lambda path: path)

    def test_duplicate_json_keys_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "input.json"
            path.write_text('{"version":1,"version":2}')
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                collector.read_json(path, 1024)


if __name__ == "__main__":
    unittest.main()
