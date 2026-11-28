"""Observe-and-propose active threat response (no enforcement)."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import auth  # noqa: E402
import auth_alerts  # noqa: E402
import keepwatch  # noqa: E402

NOW = 1_795_460_800.0
POLICY = {"networks": (), "sha256": "a" * 64}


def ssh(ip, connection, when, kind="failure"):
    return {"kind": kind, "ip": ip, "connection": connection, "time": when,
            "id": connection + kind, "root": False}


class Ids:
    def __init__(self):
        self.n = 0

    def __call__(self):
        self.n += 1
        return "%032x" % self.n


class TestThreatProposals(unittest.TestCase):

    def setUp(self):
        self.ids = Ids()

    def state(self, authentik=(), polled=NOW):
        s = {"last_poll": polled, "threat": {}}
        auth.remember_authentik(
            s["threat"],
            [{"id": i, "time": t, "ip": ip, "action": "login_failed"}
             for i, t, ip in authentik], NOW)
        return s

    def run_propose(self, s, events, now=NOW, policy=POLICY, **kw):
        return auth.propose(s, events, now, policy_reader=lambda: policy,
                            identity=lambda: "c" * 40, token=self.ids, **kw)

    def qualifying(self, ip="8.8.8.8"):
        return ([ssh(ip, "c1", NOW - 300), ssh(ip, "c2", NOW - 200)],
                [("a1", NOW - 100, ip)])

    def test_closed_default_without_policy(self):
        events, authentik = self.qualifying()
        s = self.state(authentik)
        self.assertEqual(self.run_propose(s, events, policy=None), [])
        self.assertEqual(s["threat"]["policy"], "DISABLED")
        self.assertNotIn("recent_authentik", s["threat"])
        self.assertNotIn("proposals", s["threat"])

    def test_corroborated_source_produces_one_bounded_proposal(self):
        events, authentik = self.qualifying()
        s = self.state(authentik)
        created = self.run_propose(s, events)
        self.assertEqual(len(created), 1)
        record = created[0]
        self.assertEqual(record["target"], "8.8.8.8")
        self.assertEqual(record["state"], "PROPOSED")
        self.assertEqual(record["families"],
                         {"authentik_login": 1, "ssh_auth": 2})
        self.assertEqual(record["expires"], NOW + 3600)
        self.assertEqual(record["release"], "c" * 40)
        self.assertEqual(record["policy_version"], 1)
        text = json.dumps(record)
        for raw in ("c1", "c2", "a1"):
            self.assertNotIn('"' + raw + '"', text)

    def test_thresholds(self):
        cases = {
            "two observations": ([ssh("8.8.8.8", "c1", NOW - 300)],
                                 [("a1", NOW - 100, "8.8.8.8")]),
            "one family": ([ssh("8.8.8.8", "c%d" % i, NOW - 100 * i)
                            for i in range(1, 6)], []),
            "span under 60 s": ([ssh("8.8.8.8", "c1", NOW - 50),
                                 ssh("8.8.8.8", "c2", NOW - 30)],
                                [("a1", NOW - 10, "8.8.8.8")]),
            "outside 15 min": ([ssh("8.8.8.8", "c1", NOW - 1000),
                                ssh("8.8.8.8", "c2", NOW - 950)],
                               [("a1", NOW - 100, "8.8.8.8")]),
            "future": ([ssh("8.8.8.8", "c1", NOW - 300),
                        ssh("8.8.8.8", "c2", NOW + 30)],
                       [("a1", NOW - 100, "8.8.8.8")]),
            "different sources": ([ssh("8.8.8.8", "c1", NOW - 300),
                                   ssh("8.8.4.4", "c2", NOW - 200)],
                                  [("a1", NOW - 100, "1.1.1.1")]),
        }
        for name, (events, authentik) in cases.items():
            with self.subTest(name):
                self.assertEqual(
                    self.run_propose(self.state(authentik), events), [])

    def test_one_upstream_event_counts_once(self):
        events = [ssh("8.8.8.8", "c1", NOW - 300, "preauth"),
                  ssh("8.8.8.8", "c1", NOW - 290, "failure"),
                  ssh("8.8.8.8", "c1", NOW - 280, "failure")]
        authentik = [("a1", NOW - 100, "8.8.8.8"),
                     ("a1", NOW - 100, "8.8.8.8")]
        self.assertEqual(self.run_propose(self.state(authentik), events), [])

    def test_successful_logins_are_not_evidence(self):
        events = [ssh("8.8.8.8", "c1", NOW - 300),
                  ssh("8.8.8.8", "c2", NOW - 200, "success")]
        authentik = [("a1", NOW - 100, "8.8.8.8")]
        self.assertEqual(self.run_propose(self.state(authentik), events), [])

    def test_mandatory_exclusions(self):
        for ip in ("10.0.0.5", "127.0.0.1", "100.64.0.1", "192.0.2.9",
                   "169.254.1.1", "::1", "fe80::1", "unknown"):
            with self.subTest(ip):
                events, authentik = self.qualifying(ip)
                self.assertEqual(
                    self.run_propose(self.state(authentik), events), [])
        events, authentik = self.qualifying("8.8.8.8")
        self.assertEqual(self.run_propose(self.state(authentik), events,
                                          known_ips=["8.8.8.8"]), [])
        policy = {"networks": (auth.ipaddress.ip_network("8.8.8.0/24"),),
                  "sha256": "b" * 64}
        self.assertEqual(self.run_propose(self.state(authentik), events,
                                          policy=policy), [])

    def test_ipv4_mapped_addresses_are_normalised(self):
        events = [ssh("::ffff:8.8.8.8", "c1", NOW - 300),
                  ssh("8.8.8.8", "c2", NOW - 200)]
        authentik = [("a1", NOW - 100, "::ffff:8.8.8.8")]
        created = self.run_propose(self.state(authentik), events)
        self.assertEqual([r["target"] for r in created], ["8.8.8.8"])
        events, authentik = self.qualifying("::ffff:8.8.8.8")
        self.assertEqual(self.run_propose(self.state(authentik), events,
                                          known_ips=["8.8.8.8"]), [])

    def test_no_renewal_from_the_same_evidence(self):
        events, authentik = self.qualifying()
        s = self.state(authentik)
        self.assertEqual(len(self.run_propose(s, events)), 1)
        self.assertEqual(self.run_propose(s, events, now=NOW + 30), [])
        later = NOW + 3600
        s["last_poll"] = later
        self.assertEqual(self.run_propose(s, events, now=later), [])
        record = next(iter(s["threat"]["proposals"].values()))
        self.assertEqual(record["state"], "EXPIRED")
        fresh = [ssh("8.8.8.8", "n1", later - 300),
                 ssh("8.8.8.8", "n2", later - 200)]
        auth.remember_authentik(s["threat"], [
            {"id": "n3", "time": later - 100, "ip": "8.8.8.8",
             "action": "login_failed"}], later)
        self.assertEqual(len(self.run_propose(s, fresh, now=later)), 1)

    def test_capacity_never_evicts(self):
        events, authentik = [], []
        for i in range(40):
            ip = "8.8.%d.%d" % (i // 200, i % 200 + 1)
            e, a = self.qualifying(ip)
            events += [dict(x, connection=x["connection"] + ip) for x in e]
            authentik += [(x[0] + ip, x[1], x[2]) for x in a]
        s = self.state(authentik)
        created = self.run_propose(s, events)
        self.assertEqual(len(created), 32)
        self.assertEqual(s["threat"]["last_reason"], "capacity")
        self.assertTrue(all(r["state"] == "PROPOSED"
                            for r in s["threat"]["proposals"].values()))

    def test_partial_coverage_fails_closed(self):
        events, authentik = self.qualifying()
        for name, change, kw in (
                ("ssh unavailable", {}, {"ssh_ok": False}),
                ("api failing", {"api_fail": 1}, {}),
                ("stale poll", {"last_poll": NOW - 181}, {}),
                ("never polled", {"last_poll": None}, {})):
            with self.subTest(name):
                s = self.state(authentik)
                s.update(change)
                if s.get("last_poll") is None:
                    s.pop("last_poll")
                self.assertEqual(self.run_propose(s, events, **kw), [])
                self.assertEqual(s["threat"]["last_reason"],
                                 "coverage_partial")

    def test_clock_regression_stops_new_proposals(self):
        events, authentik = self.qualifying()
        s = self.state(authentik)
        s["threat"]["last_run"] = NOW + 60
        self.assertEqual(self.run_propose(s, events), [])
        self.assertEqual(s["threat"]["last_reason"], "clock_regression")
        self.assertEqual(s["threat"]["last_run"], NOW + 60)

    def test_invalid_policy_fails_closed(self):
        events, authentik = self.qualifying()
        s = self.state(authentik)

        def broken():
            raise ValueError("bad")
        self.assertEqual(auth.propose(s, events, NOW, policy_reader=broken),
                         [])
        self.assertEqual(s["threat"]["policy"], "INVALID")

    def test_terminal_records_are_pruned_after_a_day(self):
        events, authentik = self.qualifying()
        s = self.state(authentik)
        self.run_propose(s, events)
        auth.expire_proposals(s["threat"], NOW + 3600)
        auth.expire_proposals(s["threat"], NOW + 3600 + 86401)
        self.assertEqual(s["threat"]["proposals"], {})

    def test_authentik_window_is_bounded_and_deduplicated(self):
        t = {}
        auth.remember_authentik(t, [
            {"id": "x", "time": NOW - 10, "ip": "8.8.8.8",
             "action": "login_failed"},
            {"id": "x", "time": NOW - 10, "ip": "8.8.8.8",
             "action": "login_failed"},
            {"id": "y", "time": NOW - 10, "ip": "8.8.8.8", "action": "login"},
            {"id": "z", "time": NOW - 901, "ip": "8.8.8.8",
             "action": "login_failed"},
        ], NOW)
        self.assertEqual(t["recent_authentik"], [["x", NOW - 10, "8.8.8.8"]])
        auth.remember_authentik(t, [], NOW + 900)
        self.assertEqual(t["recent_authentik"], [])


class TestThreatPolicy(unittest.TestCase):

    def test_parses_closed_schema(self):
        policy = auth.parse_threat_policy(json.dumps(
            {"schema": 1, "trusted_exceptions": ["8.8.8.0/24", "1.1.1.1/32"]}
        ).encode())
        self.assertEqual(len(policy["networks"]), 2)
        self.assertEqual(len(policy["sha256"]), 64)

    def test_rejects_invalid_policies(self):
        for raw in (b"{", b'{"schema":1}',
                    b'{"schema":2,"trusted_exceptions":[]}',
                    b'{"schema":1,"trusted_exceptions":[],"extra":1}',
                    b'{"schema":1,"trusted_exceptions":["8.8.8.1/24"]}',
                    b'{"schema":1,"trusted_exceptions":[5]}',
                    b'{"schema":1,"schema":1,"trusted_exceptions":[]}',
                    json.dumps({"schema": 1, "trusted_exceptions":
                                ["8.8.8.8/32"] * 257}).encode()):
            with self.subTest(raw=raw[:40]):
                with self.assertRaises(ValueError):
                    auth.parse_threat_policy(raw)

    def test_absent_policy_is_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(auth.threat_policy(Path(tmp) / "missing.json"))

    @unittest.skipIf(os.geteuid() == 0, "root owns every created file")
    def test_non_root_policy_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text('{"schema":1,"trusted_exceptions":[]}')
            path.chmod(0o640)
            with self.assertRaises(ValueError):
                auth.threat_policy(path)
            link = Path(tmp) / "link.json"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                auth.threat_policy(link)


class TestThreatPresentation(unittest.TestCase):

    def record(self):
        return {"id": "f" * 32, "target": "8.8.8.8", "state": "PROPOSED",
                "families": {"ssh_auth": 2, "authentik_login": 1},
                "first": NOW - 300, "last": NOW - 100, "expires": NOW + 3600,
                "fingerprints": ["ssh_auth:" + "0" * 32]}

    def test_alert_is_explicitly_observe_only(self):
        text = auth_alerts.threat_proposal(
            self.record(), NOW,
            {"8.8.8.8": {"country_code": "US", "country_flag": "🇺🇸",
                         "asn": 15169}})
        self.assertIn("Threat response proposal", text)
        self.assertIn("8.8.8.8 🇺🇸 US AS15169", text)
        self.assertIn("3 across 2 independent event families in 3 min 20 s",
                      text)
        self.assertIn("SSH authentication failures: 2", text)
        self.assertIn("OBSERVE ONLY", text)
        self.assertIn("ffffffffffff", text)
        self.assertNotIn("f" * 13, text)
        self.assertNotIn("ssh_auth:", text)

    def test_alert_without_context_marks_location_unavailable(self):
        text = auth_alerts.threat_proposal(self.record(), NOW, None)
        self.assertIn("8.8.8.8 location unavailable", text)

    def test_status_view_is_bounded(self):
        good = self.record()
        state = {"threat": {
            "policy": "ACTIVE",
            "reasons": {"capacity": {"count": 2, "last": NOW},
                        "secret": {"count": 1, "last": NOW}},
            "proposals": {
                "a": good,
                "b": dict(good, id="not-hex"),
                "c": dict(good, id="e" * 32, target="evil"),
                "d": dict(good, id="d" * 32, state="ACTIVE"),
                "e": dict(good, id="0" * 32, state="EXPIRED",
                          families={"ssh_auth": 3, "raw": 9}),
            }}}
        view = keepwatch.threat_view(state, NOW)
        self.assertEqual(view["mode"], "OBSERVE ONLY")
        self.assertEqual(view["active_proposals"], 1)
        self.assertEqual(sorted(p["id"] for p in view["proposals"]),
                         ["000000000000", "ffffffffffff"])
        self.assertEqual(set(view["reasons"]), {"capacity"})
        for item in view["proposals"]:
            self.assertNotIn("fingerprints", item)
            self.assertLessEqual(set(item["families"]),
                                 {"ssh_auth", "authentik_login"})
        self.assertEqual(keepwatch.threat_view({}, NOW)["policy"], "DISABLED")


if __name__ == "__main__":
    unittest.main()
