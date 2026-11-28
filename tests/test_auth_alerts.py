import sys
import unittest
from pathlib import Path
from urllib.error import HTTPError

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import auth_alerts as alerts


NOW = 1795075200


class TestAuthAlerts(unittest.TestCase):

    def event(self, connection="a", kind="failure", ip="192.0.2.10"):
        return {
            "ip": ip,
            "connection": connection,
            "kind": kind,
            "time": NOW,
        }

    def test_suspicious_connections(self):
        events = [
            self.event("a", "preauth"),
            self.event("a", "failure"),
            self.event("b", "preauth"),
        ]

        message = alerts.suspicious(
            "192.0.2.10", 2, 300,
            "WARNING", NOW, 5, 15, events,
        )

        self.assertIn("Unique connections: 2", message)
        self.assertIn(
            "Failed authentication connections: 1", message
        )
        self.assertIn(
            "Pre-authentication only: 1", message
        )
        self.assertIn(
            "Observation window: 5 min", message
        )
        self.assertIn("Country: UNAVAILABLE", message)
        self.assertIn("Fail2Ban observation: UNAVAILABLE", message)

    def test_suspicious_connections_with_intelligence(self):
        message = alerts.suspicious(
            "8.8.8.8", 15, 300, "CRITICAL", NOW, 5, 15,
            [dict(self.event(str(index)), ip="8.8.8.8") for index in range(15)],
            {
                "country_code": "US",
                "country_name": "United States",
                "country_flag": "🇺🇸",
                "asn": 15169,
                "network_owner": "Google LLC",
                "fail2ban": {"jail": "sshd", "banned": True, "ban_count": 2},
            },
        )
        self.assertIn("🇺🇸 US — Suspicious SSH connections", message)
        self.assertIn("Country: 🇺🇸 US United States", message)
        self.assertIn("Network: AS15169 Google LLC", message)
        self.assertIn("Fail2Ban currently banned: YES", message)
        self.assertIn("Fail2Ban recorded bans: 2", message)

    def test_distributed_deduplication(self):
        message = alerts.distributed(
            [self.event(), self.event()],
            "WARNING", NOW,
        )

        self.assertIn("Unique connections: 1", message)
        self.assertIn("192.0.2.10 (1)", message)

    def test_distributed_excludes_success(self):
        message = alerts.distributed(
            [self.event("a", "success")],
            "WARNING", NOW,
        )

        self.assertIn(
            "Observed unique sources: 0", message
        )

    def test_failed_logins(self):
        message = alerts.failed_logins(
            [{"ip": "192.0.2.10"}] * 12,
            "CRITICAL", NOW,
        )

        self.assertIn("Failed login events: 12", message)
        self.assertIn("192.0.2.10 (12)", message)

    INTEL = {
        "192.0.2.10": {"country_flag": "🇺🇸", "country_code": "US",
                       "country_name": "United States", "asn": 15169,
                       "network_owner": "Google LLC", "fail2ban": None},
        "192.0.2.11": {"country_flag": None, "country_code": None,
                       "country_name": None, "asn": 64500,
                       "network_owner": "Example", "fail2ban": None},
    }

    def test_distributed_sources_carry_location_context(self):
        events = [self.event(c, ip=ip) for c, ip in (
            ("a", "192.0.2.10"), ("b", "192.0.2.10"), ("c", "192.0.2.11"),
            ("d", "192.0.2.12"))]
        message = alerts.distributed(events, "WARNING", NOW, self.INTEL)
        self.assertIn("192.0.2.10 🇺🇸 US AS15169 (2)", message)
        self.assertIn("192.0.2.11 AS64500 (1)", message)
        self.assertIn("192.0.2.12 location unavailable (1)", message)

    def test_failed_login_sources_carry_location_context(self):
        message = alerts.failed_logins(
            [{"ip": "192.0.2.10"}] * 6 + [{"ip": "bad"}], "WARNING", NOW,
            self.INTEL)
        self.assertIn("192.0.2.10 🇺🇸 US AS15169 (6)", message)
        self.assertIn("UNKNOWN (1)", message)
        self.assertNotIn("UNKNOWN location unavailable", message)

    def test_unavailable_snapshot_is_explicit(self):
        message = alerts.failed_logins([{"ip": "192.0.2.10"}] * 6,
                                       "WARNING", NOW, {})
        self.assertIn("192.0.2.10 location unavailable (6)", message)

    def test_unknown_ip(self):
        self.assertEqual(
            alerts.source("not-an-ip"), "UNKNOWN"
        )

    def test_ipv6(self):
        self.assertEqual(
            alerts.source("2001:db8::1"), "2001:db8::1"
        )

    def test_sensitive_event(self):
        message = alerts.sensitive_event(
            {
                "action": "model_updated",
                "model": "guardian.rolemodelpermission",
                "ip": "192.0.2.10",
                "time": NOW,
                "context": "SECRET_CONTEXT",
            },
            "CRITICAL", NOW,
        )

        self.assertIn("model_updated", message)
        self.assertIn("guardian.rolemodelpermission", message)
        self.assertNotIn("SECRET_CONTEXT", message)

    def test_identifier_sanitisation(self):
        self.assertEqual(
            alerts.identifier("invalid\ninjection"),
            "UNKNOWN",
        )

    def test_api_http_failure(self):
        error = HTTPError(
            "https://example.invalid",
            403, "SECRET_ERROR_BODY", None, None,
        )

        message = alerts.api_failure(
            error, 4, 480,
            NOW - 900, NOW,
        )

        self.assertIn("HTTP status: 403", message)
        self.assertIn("Consecutive failures: 4", message)
        self.assertIn("Next retry: 480 seconds", message)
        self.assertNotIn("SECRET_ERROR_BODY", message)
        self.assertNotIn("example.invalid", message)

    def test_api_coverage_gap(self):
        message = alerts.api_failure(
            RuntimeError("secret"),
            1, 60, None, NOW,
            coverage_gap=True,
        )

        self.assertIn("coverage incomplete", message)
        self.assertIn("PARTIAL", message)
        self.assertNotIn("secret", message)

    def test_api_recovery(self):
        message = alerts.api_recovered(
            4, NOW - 900, NOW
        )

        self.assertIn("RECOVERED", message)
        self.assertIn("API recovered", message)
        self.assertIn("4", message)
        self.assertIn("incomplete", message)

    def test_monitoring_only(self):
        message = alerts.failed_logins(
            [], "WARNING", NOW
        )

        self.assertIn(
            "no automated remediation", message
        )


if __name__ == "__main__":
    unittest.main()
