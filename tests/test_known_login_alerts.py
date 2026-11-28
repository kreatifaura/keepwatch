"""Opt-in muting of Telegram alerts for known-IP SSH logins."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import auth  # noqa: E402
import keepwatch  # noqa: E402

NOW = 1_795_560_000.0
HOME = "203.0.113.10"


def login(event_id, ip, root=False):
    return {"id": event_id, "kind": "success", "ip": ip, "root": root,
            "connection": event_id, "time": NOW}


class TestKnownLoginAlerts(unittest.TestCase):

    def run_ssh(self, cfg, events):
        s = {"outbox": [], "ssh_seen": []}  # not the first run
        auth.ssh(s, {"updated": NOW, "gap": 0, "events": events}, cfg, NOW)
        return s

    def alerts(self, s):
        return [item if isinstance(item, str) else json.dumps(item) for item in s["outbox"]]

    def test_default_still_alerts_for_known_ip(self):
        s = self.run_ssh({"known_ssh_ips": [HOME]}, [login("a", HOME)])
        text = self.alerts(s)
        self.assertEqual(len(text), 1)
        self.assertIn("Successful SSH login", text[0])
        self.assertIn("KNOWN", text[0])

    def test_false_mutes_known_ip_but_still_counts(self):
        cfg = {"known_ssh_ips": [HOME], "notify_known_ssh_logins": False}
        s = self.run_ssh(cfg, [login("a", HOME)])
        self.assertEqual(s["outbox"], [])
        self.assertIn("a", s["ssh_seen"])
        connections = s["ssh_daily"]["connections"]
        self.assertEqual([c[1] for c in connections.values()], ["known"])
        alerted = self.run_ssh({"known_ssh_ips": [HOME]}, [login("a", HOME)])
        self.assertEqual(alerted["ssh_daily"]["connections"], connections)

    def test_muted_login_is_not_alerted_later_either(self):
        cfg = {"known_ssh_ips": [HOME], "notify_known_ssh_logins": False}
        s = self.run_ssh(cfg, [login("a", HOME)])
        auth.ssh(s, {"updated": NOW, "gap": 0, "events": [login("a", HOME)]}, cfg, NOW)
        self.assertEqual(s["outbox"], [])

    def test_unknown_source_still_alerts_when_muted(self):
        cfg = {"known_ssh_ips": [HOME], "notify_known_ssh_logins": False}
        s = self.run_ssh(cfg, [login("b", "198.51.100.7")])
        text = self.alerts(s)
        self.assertEqual(len(text), 1)
        self.assertIn("UNKNOWN", text[0])
        self.assertIn("WARNING", text[0])

    def test_root_login_from_known_ip_always_alerts(self):
        cfg = {"known_ssh_ips": [HOME], "notify_known_ssh_logins": False}
        s = self.run_ssh(cfg, [login("c", HOME, root=True)])
        text = self.alerts(s)
        self.assertEqual(len(text), 1)
        self.assertIn("CRITICAL", text[0])
        self.assertIn("ROOT", text[0])

    def test_only_literal_false_mutes(self):
        for value in ("false", 0, None, "no", [], {}, True):
            with self.subTest(value=value):
                cfg = {"known_ssh_ips": [HOME], "notify_known_ssh_logins": value}
                self.assertEqual(len(self.run_ssh(cfg, [login("d", HOME)])["outbox"]), 1)

    def test_failures_from_known_ip_are_unaffected(self):
        cfg = {"known_ssh_ips": [HOME], "notify_known_ssh_logins": False}
        events = [{"id": str(i), "kind": "failure", "ip": HOME, "root": False,
                   "connection": str(i), "time": NOW - 10} for i in range(15)]
        s = self.run_ssh(cfg, events)
        self.assertTrue(any("Suspicious SSH" in t for t in self.alerts(s)))


class TestKeepwatchView(unittest.TestCase):

    def view(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp)
            if data is not None:
                (config / "auth.json").write_text(json.dumps(data))
            return keepwatch.known_login_alerts_view(config)

    def test_states(self):
        self.assertEqual(self.view({"known_ssh_ips": []}), "ON")
        self.assertEqual(self.view({"notify_known_ssh_logins": True}), "ON")
        self.assertEqual(self.view({"notify_known_ssh_logins": "false"}), "ON")
        self.assertTrue(self.view({"notify_known_ssh_logins": False}).startswith("OFF"))
        self.assertEqual(self.view(None), "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
