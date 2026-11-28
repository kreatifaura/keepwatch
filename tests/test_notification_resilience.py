import collections
import datetime as dt
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(
    0,str(Path(__file__).resolve().parents[1]/"src")
)

import notifications
import security
import traffic
import auth
import auth_alerts

import test_security_incidents as security_fixture
import test_traffic_lifecycle as traffic_fixture

NOW=1795075200


class TestNotificationResilience(unittest.TestCase):

    def test_successful_render_unchanged(self):
        self.assertEqual(
            notifications.safe_render(
                lambda:"Original message","Fallback"
            ),
            "Original message",
        )

    def test_formatter_exception(self):
        def broken():
            raise RuntimeError("SECRET")

        result=notifications.safe_render(
            broken,"Fallback alert"
        )

        self.assertIn("Fallback alert",result)
        self.assertNotIn("SECRET",result)

    def test_invalid_formatter_output(self):
        for invalid in (None,42,""," "):
            with self.subTest(invalid=invalid):
                self.assertIn(
                    "Fallback",
                    notifications.safe_render(
                        lambda:invalid,"Fallback"
                    ),
                )

    def test_oversized_unicode_message(self):
        self.assertIn(
            "Fallback",
            notifications.safe_render(
                lambda:"🔴"*3000,"Fallback"
            ),
        )

    def test_security_formatter_failure(self):
        fixture=security_fixture.TestSecurityIncidents()
        fixture.setUp()

        with patch.object(
            security.security_alerts,"alert",
            side_effect=ValueError("SECRET"),
        ):
            for offset in (0,30,60):
                fixture.run_sample(offset,85)

        state=fixture.state

        self.assertEqual(
            state["alerts"]["memory"]["level"],"warning"
        )
        self.assertEqual(len(state["outbox"]),1)
        self.assertIn("85.00%",state["outbox"][0])
        self.assertIn("WARNING",state["outbox"][0])
        self.assertNotIn("SECRET",state["outbox"][0])
        self.assertIn("daily",state)

    def test_traffic_formatter_failure(self):
        fixture=traffic_fixture.TestTrafficLifecycle()
        fixture.setUp()

        with patch.object(
            traffic.traffic_alerts,"alert",
            side_effect=RuntimeError,
        ):
            fixture.confirm_warning()

        self.assertEqual(
            fixture.state["alerts"]["4xx"]["level"],
            "warning",
        )
        self.assertIn(
            "180.00 errors/min",
            fixture.state["outbox"][0],
        )

    def test_audit_formatter_failure_preserves_checkpoint(self):
        s={
            "outbox":[],
            "audit_seen":[],
            "last_poll":NOW-60,
        }

        event={
            "id":"test",
            "action":"secret_view",
            "model":"",
            "ip":"192.0.2.10",
            "time":NOW,
        }

        with patch.object(
            auth,"fetch",return_value=[event]
        ), patch.object(
            auth_alerts,"sensitive_event",
            side_effect=RuntimeError,
        ):
            auth.poll(s,{},NOW)

        self.assertIn("test",s["audit_seen"])
        self.assertEqual(s["last_poll"],NOW)
        self.assertNotIn("api_fail",s)
        self.assertIn("HIGH",s["outbox"][0])

    def test_api_failure_formatter_failure(self):
        s={"outbox":[],"last_poll":NOW-60}

        error=HTTPError(
            "https://example.invalid",403,
            "SECRET",None,None,
        )

        with patch.object(
            auth,"fetch",side_effect=error
        ), patch.object(
            auth_alerts,"api_failure",
            side_effect=RuntimeError,
        ):
            auth.poll(s,{},NOW)

        self.assertEqual(s["api_fail"],1)
        self.assertEqual(s["next_poll"],NOW+60)
        self.assertEqual(s["last_poll"],NOW-60)
        self.assertIn("PARTIAL",s["outbox"][0])

    def test_api_recovery_formatter_failure(self):
        s={
            "outbox":[],
            "last_poll":NOW-60,
            "api_fail":2,
        }

        with patch.object(
            auth,"fetch",return_value=[]
        ), patch.object(
            auth_alerts,"api_recovered",
            side_effect=RuntimeError,
        ):
            auth.poll(s,{},NOW)

        self.assertNotIn("api_fail",s)
        self.assertEqual(s["last_poll"],NOW)
        self.assertIn("RECOVERED",s["outbox"][0])

    def test_credential_formatter_failure(self):
        s={"outbox":[]}

        cfg={
            "token_expiry":None,
            "token_last_rotated":"2026-11-19",
            "token_rotation_days":90,
        }

        with patch.object(
            auth_alerts,"credential",
            side_effect=ValueError,
        ):
            for _ in range(2):
                auth.expiry(
                    s,cfg,dt.date(2027,1,18),now=NOW
                )

        self.assertEqual(len(s["outbox"]),1)
        self.assertIn("2027-02-17",s["outbox"][0])
        self.assertNotIn("credential_config_error",s)

    def test_invalid_credentials_formatter_failure(self):
        s={"outbox":[]}

        with patch.object(
            auth_alerts,"invalid_credentials",
            side_effect=RuntimeError,
        ):
            auth.expiry(
                s,{},dt.date(2026,11,19),now=NOW
            )

        self.assertTrue(s["credential_config_error"])
        self.assertEqual(len(s["outbox"]),1)

    def test_incomplete_samples_cannot_recover(self):
        fixture=traffic_fixture.TestTrafficLifecycle()
        fixture.setUp()
        fixture.confirm_warning()

        for offset in (90,120,150,180):
            fixture.sample(
                offset,0,issues=["rotation gap"]
            )

        self.assertEqual(
            fixture.state["alerts"]["4xx"]["level"],
            "warning",
        )
        self.assertEqual(len(fixture.state["outbox"]),1)
        self.assertTrue(
            fixture.state["incidents"]["4xx"]["partial"]
        )

    def test_complete_samples_restore_recovery(self):
        fixture=traffic_fixture.TestTrafficLifecycle()
        fixture.setUp()
        fixture.confirm_warning()

        fixture.sample(90,0,issues=["read budget"])

        for offset in (120,150,180):
            fixture.sample(offset,0)

        self.assertEqual(
            fixture.state["alerts"]["4xx"]["level"],
            "normal",
        )
        self.assertIn(
            "RECOVERED",fixture.state["outbox"][-1]
        )

    def test_incomplete_sample_preserves_peak(self):
        fixture=traffic_fixture.TestTrafficLifecycle()
        fixture.setUp()
        fixture.confirm_warning()

        fixture.sample(90,500,issues=["read budget"])

        incident=fixture.state["incidents"]["4xx"]

        self.assertEqual(incident["peak"],500)
        self.assertTrue(incident["partial"])

    def test_incomplete_samples_cannot_confirm_new_alert(self):
        fixture=traffic_fixture.TestTrafficLifecycle()
        fixture.setUp()

        for offset in (0,30,60,90):
            fixture.sample(
                offset,500,issues=["read budget"]
            )

        self.assertEqual(fixture.state["outbox"],[])

    def test_incomplete_sample_interrupts_pending_recovery(self):
        fixture=traffic_fixture.TestTrafficLifecycle()
        fixture.setUp()
        fixture.confirm_warning()

        fixture.sample(90,0)
        fixture.sample(120,0,issues=["rotation gap"])
        fixture.sample(150,0)
        fixture.sample(180,0)

        self.assertEqual(
            fixture.state["alerts"]["4xx"]["level"],
            "warning",
        )

        fixture.sample(210,0)

        self.assertEqual(
            fixture.state["alerts"]["4xx"]["level"],
            "normal",
        )

    def test_coverage_alert_remains_operational(self):
        s={"alerts":{},"outbox":[]}

        cfg={"thresholds":{
            "coverage":{
                "warning":1,
                "critical":1,
                "recovery":1,
                "seconds":0,
            },
        }}

        traffic.evaluate(
            s,collections.Counter(),{},
            ["rotation gap"],30,1024,cfg,NOW,
        )

        self.assertEqual(
            s["alerts"]["coverage"]["level"],
            "critical",
        )
        self.assertEqual(len(s["outbox"]),1)



    def test_fallback_not_called_on_success(self):
        from unittest.mock import Mock

        fallback = Mock(side_effect=RuntimeError)

        result = notifications.safe_render(
            lambda: "Primary alert", fallback
        )

        self.assertEqual(result, "Primary alert")
        fallback.assert_not_called()

    def test_lazy_fallback_called_on_failure(self):
        from unittest.mock import Mock

        primary = Mock(side_effect=RuntimeError)
        fallback = Mock(return_value="Essential alert")

        result = notifications.safe_render(
            primary, fallback
        )

        fallback.assert_called_once_with()
        self.assertIn("Essential alert", result)

    def test_both_formatters_fail(self):
        from unittest.mock import Mock

        broken = Mock(
            side_effect=RuntimeError("SECRET")
        )

        result = notifications.safe_render(
            broken, broken
        )

        self.assertIn("Keepwatch", result)
        self.assertIn("WARNING", result)
        self.assertNotIn("SECRET", result)

    def test_oversized_fallback(self):
        result = notifications.safe_render(
            lambda: None,
            lambda: "X" * 5000,
        )

        self.assertIn("Keepwatch", result)
        self.assertLessEqual(
            len(result.encode("utf-16-le")) // 2,
            4096,
        )

    def test_invalid_fallback(self):
        result = notifications.safe_render(
            lambda: None,
            lambda: None,
        )

        self.assertIn("Keepwatch", result)
        self.assertIn("could not be formatted", result)


if __name__=="__main__":
    unittest.main()
