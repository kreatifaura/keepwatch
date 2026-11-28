"""Ban collector and ``keepwatch bans`` tests (portable; fakes only).

No Fail2Ban, nftables, firewalld or GeoIP database is touched. Output formats
are modelled on Fail2Ban 1.1, nftables JSON and firewalld ipset XML; genuine
host compatibility still needs a check on the monitored host.
"""

import json
import os
import sys
import tempfile
import time
import unittest

from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import ban_collector as bc
import keepwatch

NOW = 1795075200.0
STAMP = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(NOW - 600))
STAMP_END = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(NOW + 3000))


class Fail2BanParsing(unittest.TestCase):
    def test_jail_list(self):
        text = "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, recidive\n"
        self.assertEqual(bc.jail_names(text), ["sshd", "recidive"])

    def test_rejects_odd_jail_names(self):
        with self.assertRaises(bc.CollectorError):
            bc.jail_names("`- Jail list:\tsshd, $(rm)\n")

    def test_ban_with_time(self):
        text = "203.0.113.9 \t%s + 3600 = %s\n" % (STAMP, STAMP_END)
        [entry] = bc.parse_banip(text, "sshd")
        self.assertEqual(entry["address"], "203.0.113.9")
        self.assertEqual(entry["duration"], 3600)
        self.assertAlmostEqual(entry["banned_at"], NOW - 600)
        self.assertAlmostEqual(entry["expires_at"], NOW + 3000)

    def test_permanent_fail2ban_ban_has_no_expiry(self):
        [entry] = bc.parse_banip("203.0.113.9 \t%s + -1 = 9999-12-31 23:59:59\n" % STAMP, "recidive")
        self.assertEqual(entry["duration"], -1)
        self.assertIsNone(entry["expires_at"])

    def test_plain_address_lines(self):
        [entry] = bc.parse_banip("2001:db8::1\n", "sshd")
        self.assertEqual(entry["address"], "2001:db8::1")
        self.assertIsNone(entry["banned_at"])

    def test_rejects_garbage(self):
        with self.assertRaises(bc.CollectorError):
            bc.parse_banip("not-an-ip 2026\n", "sshd")

    def test_reads_every_jail(self):
        replies = {
            "status": "`- Jail list:\tsshd\n",
            "bantime": "3600\n",
            "banip": "198.51.100.7 \t%s + 3600 = %s\n" % (STAMP, STAMP_END),
        }

        def runner(args):
            return replies["status" if args[1] == "status" else args[3]]

        jails, entries = bc.read_fail2ban(runner)
        self.assertEqual(jails, [{"name": "sshd", "bantime": 3600, "count": 1}])
        self.assertEqual(entries[0]["jail"], "sshd")


SETS = {"nftables": [
    {"metainfo": {"version": "1.0.9"}},
    {"set": {"family": "inet", "name": "guardian-manual-block", "table": "firewalld", "type": "ipv4_addr"}},
    {"set": {"family": "inet", "name": "other", "table": "firewalld", "type": "ipv4_addr"}},
]}
DETAIL = {"nftables": [{"set": {
    "family": "inet", "name": "guardian-manual-block", "table": "firewalld",
    "elem": [
        "192.0.2.25",
        {"prefix": {"addr": "192.0.2.0", "len": 24}},
        {"elem": {"val": "192.0.2.112", "timeout": 0}},
        {"range": ["198.51.100.1", "198.51.100.9"]},
        "192.0.2.25",
        {"weird": True},
    ],
}}]}


class SetParsing(unittest.TestCase):
    def runner(self, args):
        return json.dumps(SETS if args[3] == "sets" else DETAIL)

    def test_reads_named_set_with_every_element_form(self):
        sets, entries = bc.read_sets(["guardian-manual-block"], self.runner, persisted=lambda n: {"192.0.2.25"})
        self.assertEqual([e["address"] for e in entries], [
            "192.0.2.25", "192.0.2.0/24", "192.0.2.112", "198.51.100.1-198.51.100.9",
        ])
        self.assertEqual(sets, [{"name": "guardian-manual-block", "state": "AVAILABLE", "count": 4, "persisted": 1}])
        self.assertTrue(entries[0]["persisted"])
        self.assertFalse(entries[1]["persisted"])

    def test_missing_set_is_reported_not_fatal(self):
        sets, entries = bc.read_sets(["absent"], self.runner, persisted=lambda n: None)
        self.assertEqual(sets[0]["state"], "MISSING")
        self.assertEqual(entries, [])

    def test_no_firewalld_file_means_unknown_persistence(self):
        _, entries = bc.read_sets(["guardian-manual-block"], self.runner, persisted=lambda n: None)
        self.assertIsNone(entries[0]["persisted"])

    def test_firewalld_xml(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "guardian-manual-block.xml"
            path.write_text('<?xml version="1.0"?><ipset type="hash:ip"><entry>192.0.2.25</entry><entry>junk</entry></ipset>')
            with patch.object(bc, "trusted"):
                self.assertEqual(bc.persisted_entries("guardian-manual-block", root), {"192.0.2.25"})
            self.assertIsNone(bc.persisted_entries("absent", root))


class Country(unittest.TestCase):
    def test_prefers_country_then_registered_country(self):
        def runner(args):
            field = args[5]
            if field == "country":
                raise bc.CollectorError("no data")
            return '  "DE" <utf8_string>\n' if args[6] == "iso_code" else '  "Germany" <utf8_string>\n'

        self.assertEqual(bc.lookup_country("192.0.2.0/24", runner, Path("/db")), ("DE", "Germany"))

    def test_build_epoch(self):
        with patch.object(bc, "trusted"):
            epoch = bc.database_build(lambda a: "  Build epoch:   1576555209 (2019-12-17)\n", Path("/db"))
        self.assertEqual(epoch, 1576555209)


def entries(n, prefix="203.0.113."):
    return [{"address": prefix + str(i), "set": "guardian-manual-block", "persisted": True} for i in range(n)]


class Build(unittest.TestCase):
    def build(self, prior=None, sets=None, built=100, **kw):
        calls = []

        def country(address):
            calls.append(address)
            return "NL", "Netherlands"

        data = bc.build(
            NOW,
            sets_reader=kw.get("sets_reader", lambda: ([{"name": "guardian-manual-block"}], sets or entries(3))),
            fail2ban_reader=kw.get("fail2ban_reader", lambda: ([{"name": "sshd", "bantime": 3600, "count": 0}], [])),
            build_reader=kw.get("build_reader", lambda: built),
            country_reader=country,
            prior=prior or {},
        )
        return data, calls

    def test_resolves_countries_and_first_seen(self):
        data, calls = self.build()
        self.assertEqual(len(calls), 3)
        entry = data["permanent"]["entries"][0]
        self.assertEqual((entry["country_code"], entry["first_seen"], entry["country_state"]), ("NL", NOW, "RESOLVED"))

    def test_reuses_cache_and_first_seen_for_same_database(self):
        first, _ = self.build()
        for e in first["permanent"]["entries"]:
            e["first_seen"] = NOW - 86400
        second, calls = self.build(prior=first)
        self.assertEqual(calls, [])
        self.assertEqual(second["permanent"]["entries"][0]["first_seen"], NOW - 86400)

    def test_new_database_build_resolves_again(self):
        first, _ = self.build()
        _, calls = self.build(prior=first, built=200)
        self.assertEqual(len(calls), 3)

    def test_lookup_budget_leaves_rest_pending(self):
        data, calls = self.build(sets=entries(bc.MAX_LOOKUPS + 5))
        self.assertEqual(len(calls), bc.MAX_LOOKUPS)
        self.assertEqual(data["permanent"]["entries"][-1]["country_state"], "PENDING")

    def test_missing_database_marks_unavailable(self):
        def missing():
            raise FileNotFoundError

        data, calls = self.build(build_reader=missing)
        self.assertEqual(data["geoip"]["state"], "MISSING")
        self.assertEqual(calls, [])
        self.assertEqual(data["permanent"]["entries"][0]["country_state"], "UNAVAILABLE")

    def test_a_failing_source_does_not_hide_the_other(self):
        def broken():
            raise bc.CollectorError("x")

        data, _ = self.build(fail2ban_reader=broken)
        self.assertEqual(data["temporary"]["state"], "UNAVAILABLE")
        self.assertEqual(data["permanent"]["state"], "AVAILABLE")

    def test_save_round_trip(self):
        data, _ = self.build()
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "bans.json"
            bc.save(path, data)
            self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o640")
            self.assertEqual(bc.load_prior(path)["schema"], 1)


class KeepwatchView(unittest.TestCase):
    def view(self, data, now=NOW):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "bans.json"
            path.write_text(json.dumps(data))
            return keepwatch.bans_view(now, path)

    def state(self, permanent=None, temporary=None, generated=NOW - 30):
        return {
            "schema": 1, "generated_at": generated,
            "geoip": {"state": "AVAILABLE", "built_at": 1576555209},
            "permanent": {"state": "AVAILABLE", "sets": [{"name": "guardian-manual-block", "state": "AVAILABLE", "count": 2, "persisted": 2}],
                          "entries": permanent if permanent is not None else [
                              {"address": "192.0.2.25", "set": "guardian-manual-block", "persisted": True, "first_seen": NOW - 100,
                               "country_code": "NL", "country_name": "Netherlands", "country_state": "RESOLVED"},
                              {"address": "192.0.2.0/24", "set": "guardian-manual-block", "persisted": False, "first_seen": NOW - 50,
                               "country_code": None, "country_name": None, "country_state": "PENDING"},
                          ]},
            "temporary": {"state": "AVAILABLE", "jails": [{"name": "sshd", "bantime": 3600, "count": 1}],
                          "entries": temporary if temporary is not None else [
                              {"address": "198.51.100.7", "jail": "sshd", "banned_at": NOW - 600, "duration": 3600,
                               "expires_at": NOW + 3000, "first_seen": NOW - 600, "country_code": "CN",
                               "country_name": "China", "country_state": "RESOLVED"},
                          ]},
        }

    def test_current_view(self):
        view = self.view(self.state())
        self.assertEqual(view["state"], "CURRENT")
        self.assertEqual(view["geoip"]["built_at"], 1576555209)
        self.assertEqual([e["address"] for e in view["permanent"]["entries"]], ["192.0.2.0/24", "192.0.2.25"])
        self.assertEqual(view["permanent"]["countries"], {"NL": 1, "??": 1})
        self.assertEqual(view["temporary"]["entries"][0]["expires_at"], NOW + 3000)
        self.assertEqual(view["temporary"]["jails"], [{"name": "sshd", "count": 1, "bantime": 3600}])

    def test_stale_and_missing(self):
        self.assertEqual(self.view(self.state(generated=NOW - 900))["state"], "STALE")
        self.assertEqual(keepwatch.bans_view(NOW, Path("/nonexistent/bans.json"))["state"], "UNKNOWN")

    def test_drops_invalid_entries(self):
        bad = [
            {"address": "not-ip", "set": "x", "first_seen": NOW},
            {"address": "1.2.3.4", "set": "$(x)", "first_seen": NOW},
            {"address": "1.2.3.4", "set": "x", "first_seen": NOW, "country_code": "<b>", "country_name": "x"},
        ]
        view = self.view(self.state(permanent=bad))
        self.assertEqual(view["permanent"]["invalid"], 2)
        self.assertIsNone(view["permanent"]["entries"][0]["country_code"])
        self.assertIsNone(view["permanent"]["entries"][0]["country_name"])

    def test_truncates_long_lists_but_counts_all(self):
        many = [{"address": "10.0.%d.%d" % (i // 250, i % 250), "set": "s", "first_seen": NOW - i,
                 "country_code": "US", "country_name": "United States", "country_state": "RESOLVED"}
                for i in range(keepwatch.BANS_LIMIT + 10)]
        view = self.view(self.state(permanent=many))
        self.assertTrue(view["permanent"]["truncated"])
        self.assertEqual(view["permanent"]["total"], keepwatch.BANS_LIMIT + 10)
        self.assertEqual(len(view["permanent"]["entries"]), keepwatch.BANS_LIMIT)
        self.assertEqual(view["permanent"]["countries"], {"US": keepwatch.BANS_LIMIT + 10})

    def test_collect_reads_under_the_state_root(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "keepwatch-ban-collector").mkdir()
            (Path(root) / "keepwatch-ban-collector" / "bans.json").write_text(json.dumps(self.state()))
            view = keepwatch.collect("bans", Path(root), Path(root), NOW)
        self.assertEqual(view["state"], "CURRENT")

    def test_command_is_listed(self):
        self.assertIn("bans", keepwatch.COMMANDS)


if __name__ == "__main__":
    unittest.main()
