"""Read-only location context for HTTP traffic alert sources."""

import collections
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import threat_intelligence_collector as collector  # noqa: E402
import traffic  # noqa: E402
import traffic_alerts  # noqa: E402
import traffic_diagnostics  # noqa: E402

NOW = 1795075200
RULE = {"warning": 100, "critical": 300, "recovery": 50, "seconds": 60}


def brief(address):
    return {"203.0.113.7": {"country_code": "RO", "asn": 9009},
            "198.51.100.4": {"country_code": "US", "asn": None}}.get(
                address, {"country_code": None, "asn": None})


class TestLocate(unittest.TestCase):

    def test_locates_public_sources_with_flag_and_asn(self):
        # Documentation ranges are not global; patch the check per address.
        with patch.object(collector.ipaddress, "ip_address",
                          side_effect=lambda v: _Global(v)):
            found = collector.locate(["203.0.113.7", "198.51.100.4"], NOW,
                                     lookup=brief, validate=lambda now: None)
        self.assertEqual(found["203.0.113.7"],
                         {"country_code": "RO", "country_flag": "🇷🇴",
                          "asn": 9009})
        self.assertIsNone(found["198.51.100.4"]["asn"])

    def test_non_global_and_malformed_sources_are_never_looked_up(self):
        lookup = Mock(side_effect=brief)
        found = collector.locate(["10.0.0.1", "127.0.0.1", "nope",
                                  "::ffff:10.0.0.1", "8.8.8.8"], NOW,
                                 lookup=lookup, validate=lambda now: None)
        lookup.assert_called_once_with("8.8.8.8")
        self.assertEqual(found, {})

    def test_ipv4_mapped_sources_are_normalised_before_lookup(self):
        lookup = Mock(return_value={"country_code": "US", "asn": 15169})
        found = collector.locate(["::ffff:8.8.8.8"], NOW, lookup=lookup,
                                 validate=lambda now: None)
        lookup.assert_called_once_with("8.8.8.8")
        self.assertEqual(set(found), {"::ffff:8.8.8.8"})

    def test_unvalidated_databases_return_none_without_lookup(self):
        lookup = Mock()
        for error in (OSError("x"), ValueError("x"), RuntimeError("x")):
            def validate(now, error=error):
                raise error
            self.assertIsNone(collector.locate(["8.8.8.8"], NOW,
                                               lookup=lookup,
                                               validate=validate))
        lookup.assert_not_called()

    def test_failed_lookup_skips_only_that_source(self):
        def lookup(address):
            if address == "8.8.8.8":
                raise subprocess.TimeoutExpired("mmdblookup", 1)
            return {"country_code": "AU", "asn": 13335}
        found = collector.locate(["8.8.8.8", "1.1.1.1"], NOW,
                                 lookup=lookup, validate=lambda now: None)
        self.assertEqual(set(found), {"1.1.1.1"})

    def test_invalid_results_are_dropped(self):
        for item in ({"country_code": "ro", "asn": 1},
                     {"country_code": None, "asn": 1}, None, "RO"):
            found = collector.locate(["8.8.8.8"], NOW,
                                     lookup=lambda a, item=item: item,
                                     validate=lambda now: None)
            self.assertEqual(found, {})
        found = collector.locate(["8.8.8.8"], NOW,
                                 lookup=lambda a: {"country_code": "US",
                                                   "asn": True},
                                 validate=lambda now: None)
        self.assertIsNone(found["8.8.8.8"]["asn"])

    def test_bounded_by_count_and_time_budget(self):
        lookup = Mock(return_value={"country_code": "US", "asn": 1})
        many = ["8.8.8.%d" % i for i in range(1, 30)]
        collector.locate(many, NOW, lookup=lookup, validate=lambda now: None)
        self.assertEqual(lookup.call_count, collector.LOCATE_MAX_SOURCES)

        ticks = iter([0.0, 0.0, 7.0, 7.0, 7.0])
        lookup.reset_mock()
        collector.locate(many, NOW, lookup=lookup, validate=lambda now: None,
                         clock=lambda: next(ticks), budget=6.0)
        self.assertEqual(lookup.call_count, 1)

    def test_brief_lookup_uses_short_timeout(self):
        with patch.object(collector, "command",
                          side_effect=['"SG" <utf8_string>\n',
                                       '4773 <uint32>\n']) as command:
            self.assertEqual(collector.geoip_brief("8.8.8.8"),
                             {"country_code": "SG", "asn": 4773})
        for call in command.call_args_list:
            self.assertEqual(call.kwargs["timeout"], collector.LOCATE_TIMEOUT)


class _Global(str):
    """A stand-in address that is global and canonical."""
    is_global = True


class TestResolver(unittest.TestCase):

    def test_caches_and_disables_after_unavailable(self):
        locate = Mock(return_value={"8.8.8.8": {"country_code": "US",
                                                "country_flag": "🇺🇸",
                                                "asn": 15169}})
        resolve = traffic.source_resolver(NOW, locate=locate)
        self.assertEqual(set(resolve(["8.8.8.8", "1.1.1.1"])), {"8.8.8.8"})
        resolve(["8.8.8.8", "1.1.1.1"])
        self.assertEqual(locate.call_count, 1)

        locate = Mock(return_value=None)
        resolve = traffic.source_resolver(NOW, locate=locate)
        self.assertIsNone(resolve(["8.8.8.8"]))
        self.assertIsNone(resolve(["1.1.1.1"]))
        self.assertEqual(locate.call_count, 1)


class TestTrafficAlertContext(unittest.TestCase):

    def setUp(self):
        self.counts = collections.Counter({"requests": 100, "4xx": 80,
                                           "5xx": 5, "429": 2})
        self.clients = collections.Counter({"8.8.8.8": 80, "1.1.1.1": 20})
        self.diagnostics = traffic_diagnostics.new()
        for _ in range(80):
            traffic_diagnostics.record(
                self.diagnostics,
                {"ClientHost": "8.8.8.8", "RouterName": "app"}, 404,
                address="8.8.8.8")

    def render(self, key="4xx", resolve=None):
        return traffic_alerts.alert(
            key, "warning", 160, RULE, NOW, self.counts, self.clients, [],
            30, self.diagnostics, resolve=resolve)

    def located(self, addresses):
        return {"8.8.8.8": {"country_code": "US", "country_flag": "🇺🇸",
                            "asn": 15169}}

    def test_error_sources_carry_location_and_keep_the_address(self):
        text = self.render(resolve=self.located)
        self.assertIn("Top error sources: 8.8.8.8 🇺🇸 US AS15169 (80)", text)
        self.assertIn("app (80)", text)
        self.assertNotIn("app 🇺🇸", text)

    def test_request_sources_mark_unknown_locations(self):
        text = self.render(key="rps", resolve=self.located)
        self.assertIn("8.8.8.8 🇺🇸 US AS15169 (80), "
                      "1.1.1.1 location unavailable (20)", text)

    def test_unavailable_or_failing_resolver_marks_every_source(self):
        def broken(addresses):
            raise RuntimeError("boom")
        for resolve in (lambda a: None, broken):
            text = self.render(resolve=resolve)
            self.assertIn("8.8.8.8 location unavailable (80)", text)

    def test_without_resolver_sources_stay_bare(self):
        self.assertIn("Top error sources: 8.8.8.8 (80)", self.render())

    def test_metrics_without_sources_never_resolve(self):
        resolve = Mock()
        traffic_alerts.alert("log_mb", "warning", 160, RULE, NOW,
                             self.counts, self.clients, [], 30,
                             self.diagnostics, resolve=resolve)
        resolve.assert_not_called()


if __name__ == "__main__":
    unittest.main()
