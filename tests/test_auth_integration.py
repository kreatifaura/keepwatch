import datetime as dt
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(
    0,str(Path(__file__).resolve().parents[1]/"src")
)

import auth
import auth_alerts

NOW = 1795075200
IP = "192.0.2.10"


class TestAuthIntegration(unittest.TestCase):

    def ssh_event(self,i,kind="failure",root=False):
        return {
            "id":str(i),
            "connection":str(i),
            "ip":IP,
            "time":NOW,
            "kind":kind,
            "root":root,
        }

    def test_ssh_enrichment_and_cooldown(self):
        s={"outbox":[]}
        feed={
            "updated":NOW,
            "gap":0,
            "events":[
                self.ssh_event(i)
                for i in range(15)
            ],
        }

        for _ in range(2):
            auth.ssh(s,feed,{"known_ssh_ips":[]},NOW)

        self.assertEqual(len(s["outbox"]),1)
        message=s["outbox"][0]

        self.assertIn("Unique connections: 15",message)
        self.assertIn("Observation window: 5 min",message)
        self.assertIn("Critical threshold: 15",message)

    def test_known_ssh_login(self):
        s={"outbox":[],"ssh_seen":[]}

        auth.ssh(s,{
            "updated":NOW,
            "gap":0,
            "events":[self.ssh_event(1,"success")],
        },{"known_ssh_ips":[IP]},NOW)

        self.assertEqual(len(s["outbox"]),1)
        self.assertIn("Classification: KNOWN",s["outbox"][0])
        self.assertIn("INFO",s["outbox"][0])

    def test_unknown_ssh_login(self):
        message=auth_alerts.ssh_login(
            self.ssh_event(1,"success"),[],NOW
        )

        self.assertIn("WARNING",message)
        self.assertIn("Classification: UNKNOWN",message)

    def test_ssh_only_main_skips_authentik_and_processes_login(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            feed = root / "feed.json"
            feed.write_text(json.dumps({"updated": NOW, "gap": 0, "events": [self.ssh_event(1,"success")]}))
            (root / "state.json").write_text(json.dumps({"outbox": [], "ssh_seen": []}))
            original_read = Path.read_text

            def read(path, *args, **kwargs):
                if path == Path("/etc/keepwatch/auth.json"):
                    return json.dumps({"known_ssh_ips": [], "authentik_enabled": False})
                return original_read(path, *args, **kwargs)

            with patch.object(auth, "ROOT", root), patch.object(auth, "FEED", feed), \
                    patch.object(Path, "read_text", read), patch.object(sys, "argv", ["auth"]), \
                    patch.object(auth.time, "time", return_value=NOW), \
                    patch.object(auth, "poll") as poll, patch.object(auth.security, "deliver") as deliver:
                auth.main()
            poll.assert_not_called()
            self.assertIn("Successful SSH login", deliver.call_args.args[0]["outbox"][0])

    def test_root_ssh_login(self):
        message=auth_alerts.ssh_login(
            self.ssh_event(1,"success",True),[IP],NOW
        )

        self.assertIn("CRITICAL",message)
        self.assertIn("Classification: ROOT",message)

    def test_sensitive_high_classification(self):
        s={"outbox":[],"audit_seen":[]}

        event={
            "id":"a",
            "action":"secret_view",
            "model":"",
            "ip":IP,
            "time":NOW,
        }

        auth.audit(s,[event],NOW)
        auth.audit(s,[event],NOW+60)

        self.assertEqual(len(s["outbox"]),1)
        self.assertIn("Event severity: HIGH",s["outbox"][0])

    def test_failed_login_integration(self):
        s={"outbox":[],"audit_seen":[]}

        events=[
            {
                "id":str(i),
                "action":"login_failed",
                "model":"",
                "ip":IP,
                "time":NOW,
            }
            for i in range(10)
        ]

        auth.audit(s,events,NOW)

        self.assertEqual(len(s["outbox"]),1)
        self.assertIn("Failed login events: 10",s["outbox"][0])
        self.assertIn("CRITICAL",s["outbox"][0])

    def test_api_failure_and_recovery(self):
        s={"outbox":[],"last_poll":NOW-60}

        error=HTTPError(
            "https://example.invalid",403,
            "SECRET",None,None,
        )

        with patch.object(auth,"fetch",side_effect=error):
            auth.poll(s,{},NOW)
            auth.poll(s,{},NOW+60)

        self.assertEqual(s["api_fail"],2)
        self.assertEqual(s["next_poll"],NOW+180)
        self.assertEqual(len(s["outbox"]),1)
        self.assertEqual(s["last_poll"],NOW-60)
        self.assertIn("HTTP status: 403",s["outbox"][0])
        self.assertNotIn("SECRET",s["outbox"][0])

        with patch.object(auth,"fetch",return_value=[]):
            auth.poll(s,{},NOW+180)

        self.assertNotIn("api_fail",s)
        self.assertEqual(s["last_poll"],NOW+180)
        self.assertEqual(len(s["outbox"]),2)
        self.assertIn(
            "Consecutive failures before recovery: 2",
            s["outbox"][1]
        )

    def test_rotation_reminder_integration(self):
        s={"outbox":[]}

        cfg={
            "token_expiry":None,
            "token_last_rotated":"2026-11-19",
            "token_rotation_days":90,
        }

        today=dt.date(2027,1,18)

        for _ in range(2):
            auth.expiry(s,cfg,today,now=NOW)

        self.assertEqual(len(s["outbox"]),1)
        message=s["outbox"][0]

        self.assertIn("30 days remaining",message)
        self.assertIn("Due date: 2027-02-17",message)
        self.assertIn("Last rotated: 2026-11-19",message)
        self.assertIn("Rotation interval: 90 days",message)

    def test_coverage_gap_format(self):
        s={"outbox":[],"last_poll":NOW-60}

        with patch.object(
            auth,"fetch",side_effect=auth.CoverageGap
        ):
            auth.poll(s,{},NOW)

        self.assertEqual(s["last_poll"],NOW-60)
        self.assertIn("coverage incomplete",s["outbox"][0])
        self.assertIn("PARTIAL",s["outbox"][0])

    def test_invalid_credentials_dedup(self):
        s={"outbox":[]}
        for _ in range(2):
            auth.expiry(s,{},dt.date(2026,11,19),now=NOW)

        self.assertEqual(len(s["outbox"]),1)
        self.assertTrue(s["credential_config_error"])
        self.assertIn(
            "Invalid credential lifecycle configuration",
            s["outbox"][0]
        )


if __name__=="__main__":
    unittest.main()
