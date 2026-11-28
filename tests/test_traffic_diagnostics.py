import sys
import unittest
import tempfile
import datetime
import json
import time

from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import traffic
import traffic_diagnostics as td


class TestTrafficDiagnostics(unittest.TestCase):

    def setUp(self):
        self.d = td.new()
        self.entry = {
            "ClientHost": "192.0.2.1",
            "RouterName": "next-router@file",
        }

    def test_status_counter(self):
        td.record(self.d, self.entry, 404)
        self.assertEqual(self.d["statuses"][404], 1)

    def test_router_counter(self):
        td.record(self.d, self.entry, 200)
        self.assertEqual(
            self.d["routers"]["next-router@file"], 1
        )

    def test_client_errors(self):
        td.record(self.d, self.entry, 404)
        td.record(self.d, self.entry, 200)

        self.assertEqual(
            self.d["client_4xx"]["192.0.2.1"], 1
        )
        self.assertEqual(
            self.d["router_4xx"]["next-router@file"], 1
        )

    def test_server_errors(self):
        td.record(self.d, self.entry, 503)
        self.assertEqual(
            self.d["client_5xx"]["192.0.2.1"], 1
        )
        self.assertEqual(
            self.d["router_5xx"]["next-router@file"], 1
        )

    def test_rate_limit_overlap(self):
        td.record(self.d, self.entry, 429)
        self.assertEqual(
            self.d["client_429"]["192.0.2.1"], 1
        )
        self.assertEqual(
            self.d["client_4xx"]["192.0.2.1"], 1
        )

    def test_unknown_router(self):
        td.record(self.d, {"ClientHost": "192.0.2.1"}, 404)
        self.assertEqual(self.d["routers"]["UNKNOWN"], 1)

    def test_invalid_address(self):
        td.record(self.d, {"ClientHost": "invalid"}, 404)
        self.assertEqual(self.d["unattributed"], 1)
        self.assertFalse(self.d["client_4xx"])

    def test_ipv6(self):
        td.record(
            self.d, {"ClientHost": "2001:db8::1"}, 404
        )
        self.assertEqual(
            self.d["client_4xx"]["2001:db8::1"], 1
        )

    def test_ip_cap(self):
        with patch.object(td, "MAX_IPS", 1):
            td.record(self.d, self.entry, 404)
            td.record(
                self.d, {"ClientHost": "192.0.2.2"}, 404
            )
            td.record(self.d, self.entry, 404)

        self.assertEqual(
            len(self.d["client_4xx"]), 1
        )
        self.assertEqual(
            self.d["client_4xx"]["192.0.2.1"], 2
        )
        self.assertEqual(
            self.d["omitted"]["client_4xx"], 1
        )

    def test_router_cap(self):
        with patch.object(td, "MAX_ROUTERS", 1):
            td.record(self.d, self.entry, 404)
            td.record(
                self.d, dict(self.entry, RouterName="other"), 404
            )

        self.assertEqual(len(self.d["routers"]), 1)
        self.assertEqual(self.d["omitted"]["routers"], 1)

    def test_router_sanitisation(self):
        td.record(
            self.d,
            dict(self.entry, RouterName="bad\nrouter"),
            404
        )
        self.assertEqual(self.d["routers"]["UNKNOWN"], 1)

    def test_percentage(self):
        self.assertEqual(td.percentage(75, 100), 75)
        self.assertIsNone(td.percentage(0, 0))

    def test_top_five(self):
        for i in range(1, 8):
            self.d["client_4xx"][str(i)] = i

        result = td.summary(self.d)

        self.assertEqual(len(result["client_4xx"]), 5)
        self.assertEqual(result["client_4xx"][0], ("7", 7))

    def test_integrated_collection(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "access.json"
            p.touch()
            now = time.time()

            cursor, *_ = traffic.collect(
                p, None, 100000, now
            )

            entry = dict(
                self.entry,
                StartUTC=datetime.datetime.fromtimestamp(
                    now, datetime.timezone.utc
                ).isoformat(),
                DownstreamStatus=404,
                Duration=1000000,
            )

            p.write_text(json.dumps(entry) + "\n")

            cursor, counts, clients, issues = traffic.collect(
                p, cursor, 100000, now,
                diagnostics=self.d
            )

            self.assertEqual(counts["requests"], 1)
            self.assertEqual(counts["4xx"], 1)
            self.assertEqual(
                self.d["client_4xx"]["192.0.2.1"], 1
            )
            self.assertFalse(issues)

            traffic.collect(
                p, cursor, 100000, now,
                diagnostics=self.d
            )

            self.assertEqual(
                self.d["client_4xx"]["192.0.2.1"], 1
            )


if __name__ == "__main__":
    unittest.main()
