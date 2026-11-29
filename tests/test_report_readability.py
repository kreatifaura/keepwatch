import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(
    0,str(Path(__file__).resolve().parents[1]/"src")
)

import aggregates
import daily_report
import notifications
import report_delivery

START=86400
NOW=172920


class TestReportReadability(unittest.TestCase):

    def write_state(self,root,name,state):
        p=root/("keepwatch" if name=="guardian" else "keepwatch-"+name)
        p.mkdir(exist_ok=True)
        (p/"state.json").write_text(json.dumps(state))

    def bucket(self,counts=None,peaks=None):
        return {
            "coverage":"partial",
            "counts":counts or {},
            "peaks":peaks or {},
            "samples":10,
            "gaps":1,
        }

    def test_count_format(self):
        self.assertEqual(
            daily_report.count_value(
                self.bucket({"requests":1836}),
                "requests"
            ),
            "1,836",
        )

    def test_unknown_count(self):
        self.assertEqual(
            daily_report.count_value(
                {"samples":0},"requests"
            ),
            "UNKNOWN",
        )

    def test_percentage(self):
        self.assertEqual(
            daily_report.percentage(
                self.bucket({
                    "requests":968,"4xx":769
                }),
                "4xx"
            ),
            "79.44%",
        )

    def test_zero_requests(self):
        self.assertEqual(
            daily_report.percentage(
                self.bucket({"requests":0}),"4xx"
            ),
            "N/A",
        )

    def test_invalid_percentage(self):
        self.assertEqual(
            daily_report.percentage(
                self.bucket({
                    "requests":10,"4xx":11
                }),
                "4xx"
            ),
            "N/A",
        )

    def test_attention_first(self):
        with tempfile.TemporaryDirectory() as d:
            message=daily_report.render(Path(d),NOW)

        self.assertLess(
            message.index("ATTENTION SUMMARY"),
            message.index("INFRASTRUCTURE"),
        )

    def test_partial_coverage(self):
        with tempfile.TemporaryDirectory() as d:
            message=daily_report.render(Path(d),NOW)

        self.assertIn(
            "Partial monitoring coverage",message
        )
        self.assertIn(
            "Partial coverage may undercount events.",
            message
        )

    def test_service_failure(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)

            self.write_state(root,"guardian",{
                "targets":{
                    "synthetic":{
                        "checked":notifications.timestamp(NOW),
                        "ok":False,
                    },
                },
            })

            message=daily_report.render(root,NOW)

        self.assertIn(
            "1 monitored service(s) unreachable.",
            message,
        )
        self.assertIn(
            "synthetic: NOT REACHABLE",message
        )

    def test_stale_service(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)

            self.write_state(root,"guardian",{
                "targets":{
                    "synthetic":{
                        "checked":notifications.timestamp(
                            NOW-1000
                        ),
                        "ok":True,
                    },
                },
            })

            message=daily_report.render(root,NOW)

        self.assertIn(
            "synthetic: UNKNOWN / STALE",message
        )
        self.assertNotIn(
            "synthetic: REACHABLE",message
        )

    def test_unifi_device_summary(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)

            stamp=notifications.timestamp(NOW)

            self.write_state(root,"unifi",{
                "latest_poll":"SUCCESS",
                "devices_checked":stamp,
                "network_checked":stamp,
                "devices":{
                    "gateway":"ONLINE",
                    "switch":"ONLINE",
                },
                "network":{"subnet":"test"},
                "baseline":{"subnet":"test"},
            })

            message=daily_report.render(root,NOW)

        self.assertIn("2/2 devices ONLINE",message)
        self.assertIn(
            "LAN configuration: MATCH",message
        )

    def test_large_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)

            self.write_state(root,"guardian",{
                "targets":{
                    "synthetic-"+str(i):{
                        "checked":notifications.timestamp(NOW),
                        "ok":True,
                    } for i in range(100)
                },
            })

            message=daily_report.render(root,NOW)

        self.assertIn("100/100 reachable",message)
        self.assertIn(
            "92 additional targets omitted",message
        )

    def test_safe_text(self):
        self.assertEqual(
            daily_report.safe_text(
                "one" + chr(10) + "two", 80
            ),
            "one two",
        )

    def test_message_budget(self):
        nl = chr(10)
        message = "Heading" + nl + (
            "Detail line" + nl
        ) * 1000

        result = report_delivery.fit_message(message)

        self.assertLessEqual(
            len(result.encode("utf-16-le")) // 2, 3900
        )
        self.assertTrue(result.startswith("Heading"))
        self.assertIn("details omitted", result)

    def test_unicode_message_budget(self):
        message = (
            "🔴 Synthetic detail" + chr(10)
        ) * 1000

        result = report_delivery.fit_message(message)

        self.assertLessEqual(
            len(result.encode("utf-16-le")) // 2, 3900
        )

    def test_short_message_unchanged(self):
        message="Keepwatch test report"

        self.assertEqual(
            report_delivery.fit_message(message),
            message,
        )

    def test_report_has_no_overall_verdict(self):
        with tempfile.TemporaryDirectory() as d:
            message=daily_report.render(Path(d),NOW)

        self.assertIn(
            "No overall health verdict.",message
        )



    def test_actual_report_line_breaks(self):
        with tempfile.TemporaryDirectory() as d:
            message = daily_report.render(Path(d), NOW)

        lines = message.splitlines()

        self.assertGreater(len(lines), 20)
        self.assertIn("ATTENTION SUMMARY", lines)
        self.assertIn("MONITORING COVERAGE", lines)

    def test_oversized_report_retains_coverage(self):
        nl = chr(10)

        message = nl.join([
            "Keepwatch",
            "ATTENTION SUMMARY",
            "- Service unavailable.",
            *["Synthetic detail " * 10] * 100,
            "MONITORING COVERAGE",
            "Authentik audit: PARTIAL",
            "Partial coverage may undercount events.",
        ])

        result = report_delivery.fit_message(message)

        self.assertIn("Service unavailable.", result)
        self.assertIn("MONITORING COVERAGE", result)
        self.assertIn("Authentik audit: PARTIAL", result)
        self.assertIn("details omitted", result)
        self.assertLessEqual(
            len(result.encode("utf-16-le")) // 2, 3900
        )

    def test_compact_inventory_retains_summary(self):
        message = chr(10).join([
            "Keepwatch",
            "ATTENTION SUMMARY",
            "- One device offline.",
            "  99/100 devices ONLINE",
            *["  Device-" + str(i) + ": ONLINE"
              for i in range(500)],
            "  LAN configuration: MATCH",
            "MONITORING COVERAGE",
            "SSH: OBSERVED",
        ])

        result = report_delivery.fit_message(message)

        self.assertIn("99/100 devices ONLINE", result)
        self.assertIn("One device offline.", result)
        self.assertIn("LAN configuration: MATCH", result)
        self.assertIn("SSH: OBSERVED", result)
        self.assertIn("details omitted", result)

    def test_report_preserves_short_unicode_message(self):
        message = "🛡️ Keepwatch" + chr(10) + "Healthy"
        self.assertEqual(
            report_delivery.fit_message(message),
            message,
        )

if __name__=="__main__":
    unittest.main()
