"""The daily report's read-only BLOCKING section from the ban collector."""

import json
import os
import sys
import tempfile
import unittest

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import daily_report  # noqa: E402

NOW = 1_795_460_800.0


def entry(address, code, persisted=True):
    return {"address": address, "country_code": code,
            "country_name": "x", "country_state": "RESOLVED",
            "first_seen": NOW, "persisted": persisted,
            "set": "guardian-manual-block"}


def ban_list(permanent=None, temporary=None, jails=None, generated=NOW):
    return {
        "schema": 1, "generated_at": generated,
        "geoip": {"state": "AVAILABLE", "database": "GeoLite2-Country",
                  "built_at": NOW - 86400},
        "permanent": {"state": "AVAILABLE", "sets": [],
                      "entries": permanent or []},
        "temporary": {"state": "AVAILABLE",
                      "jails": jails if jails is not None
                      else [{"name": "sshd", "count": len(temporary or []),
                             "bantime": 3600}],
                      "entries": temporary or []},
    }


class TestBlockingSection(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, data):
        directory = self.root / "keepwatch-ban-collector"
        directory.mkdir(exist_ok=True)
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        (directory / "bans.json").write_bytes(raw)

    def test_absent_collector_is_reported_without_attention(self):
        self.assertEqual(daily_report.blocking(self.root, NOW),
                         (["Ban list: NOT COLLECTED"], []))

    def test_counts_countries_and_jails_without_addresses(self):
        permanent = ([entry("9.9.9.%d" % i, "RO") for i in range(10)]
                     + [entry("8.8.8.%d" % i, "US") for i in range(7)]
                     + [entry("8.8.4.%d" % i, "DE") for i in range(5)]
                     + [entry("1.1.1.%d" % i, "NL") for i in range(3)]
                     + [entry("1.0.0.%d" % i, "BG") for i in range(2)]
                     + [entry("9.9.9.200", "MW"), entry("9.9.9.201", "HK"),
                        entry("198.51.100.9", None)])
        temporary = [entry("203.0.113.5", "CN")]
        self.write(ban_list(permanent, temporary))
        lines, attention = daily_report.blocking(self.root, NOW)
        self.assertEqual(attention, [])
        self.assertEqual(lines[0], "Permanent blocks: 30 (RO 10, US 7, DE 5, "
                                   "NL 3, BG 2, +3 more)")
        self.assertEqual(lines[1], "Fail2Ban active bans: 1 (CN 1)")
        self.assertEqual(lines[2], "  sshd: 1")
        self.assertIn("never changes bans", lines[-1])
        text = "\n".join(lines)
        for item in permanent + temporary:
            self.assertNotIn(item["address"], text)

    def test_empty_lists_are_plain_counts(self):
        self.write(ban_list())
        lines, attention = daily_report.blocking(self.root, NOW)
        self.assertEqual(lines[:3], ["Permanent blocks: 0",
                                     "Fail2Ban active bans: 0", "  sshd: 0"])
        self.assertEqual(attention, [])

    def test_unpersisted_blocks_need_attention(self):
        self.write(ban_list([entry("192.0.2.1", "US", persisted=False),
                             entry("192.0.2.2", "US")]))
        lines, attention = daily_report.blocking(self.root, NOW)
        self.assertIn("Not persisted across reload: 1", lines)
        self.assertEqual(attention, ["1 permanent blocks are not persisted."])

    def test_stale_invalid_or_oversized_lists_are_never_no_bans(self):
        cases = (
            (ban_list(generated=NOW - 601), "Ban list: STALE"),
            (ban_list(generated=NOW + 5), "Ban list: STALE"),
            (b"{", "Ban list: INVALID"),
            (b"\xff", "Ban list: INVALID"),
            (dict(ban_list(), schema=2), "Ban list: INVALID"),
            (dict(ban_list(), generated_at="soon"), "Ban list: INVALID"),
            (b" " * (daily_report.BANS_MAX_BYTES + 1), "Ban list: INVALID"),
        )
        for data, expected in cases:
            with self.subTest(expected=expected):
                self.write(data)
                lines, attention = daily_report.blocking(self.root, NOW)
                self.assertEqual(lines, [expected])
                self.assertEqual(len(attention), 1)

    def test_unavailable_section_is_explicit(self):
        data = ban_list([entry("192.0.2.1", "US")])
        data["temporary"]["state"] = "UNAVAILABLE"
        self.write(data)
        lines, attention = daily_report.blocking(self.root, NOW)
        self.assertIn("Fail2Ban active bans: UNAVAILABLE", lines)
        self.assertEqual(attention, ["Fail2Ban ban state unavailable."])

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0,
                     "root can read any file")
    def test_unreadable_list_is_unavailable(self):
        self.write(ban_list())
        os.chmod(self.root / "keepwatch-ban-collector" / "bans.json", 0)
        self.assertEqual(daily_report.blocking(self.root, NOW),
                         (["Ban list: UNAVAILABLE"], ["Ban list unavailable."]))

    def test_report_renders_the_section_and_attention(self):
        self.write(ban_list(generated=NOW - 601))
        report = daily_report.render(self.root, NOW)
        self.assertIn("BLOCKING — Latest observation\nBan list: STALE", report)
        self.assertIn("- Ban list stale; collector may be stopped.", report)
        self.assertLess(report.index("AUTHENTICATION —"),
                        report.index("BLOCKING —"))
        self.assertLess(report.index("BLOCKING —"),
                        report.index("MAINTENANCE —"))


if __name__ == "__main__":
    unittest.main()
