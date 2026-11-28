import sys
import unittest
from pathlib import Path

sys.path.insert(
    0,str(Path(__file__).resolve().parents[1]/"src")
)

import security
import incident_lifecycle

NOW=1795075200

CONFIG={
    "thresholds":{
        "memory":{
            "warning":80,
            "critical":90,
            "recovery":70,
            "seconds":60,
        },
    },
    "network_floor_bytes_per_second":262144,
}


class TestSecurityIncidents(unittest.TestCase):

    def setUp(self):
        self.state={"alerts":{},"outbox":[]}

    def sample(self,offset,value,boot="a"):
        return {
            "time":100+offset,
            "boot":boot,
            "memory":value,
            "disk":50,
            "swap":0,
            "cpu_total":10000+offset*100,
            "cpu_idle":5000+offset*50,
            "rx":1000,
            "tx":1000,
            "errors":0,
            "diagnostic":{
                "memory_total_bytes":10*1024**3,
                "memory_available_bytes":
                    (1-value/100)*10*1024**3,
            },
        }

    def run_sample(self,offset,value,boot="a"):
        return security.run(
            CONFIG,self.state,
            self.sample(offset,value,boot),
            NOW+offset,
        )

    def test_warning_incident(self):
        for offset,value in [(0,85),(30,87),(60,86)]:
            self.run_sample(offset,value)

        self.assertEqual(len(self.state["outbox"]),1)

        message=self.state["outbox"][0]

        self.assertIn("WARNING",message)
        self.assertIn("Peak observed: 87.00%",message)
        self.assertIn("01m 00s",message)

    def test_critical_escalation(self):
        for offset,value in [
            (0,85),(30,86),(60,85),
            (90,91),(120,95),(150,92),
        ]:
            self.run_sample(offset,value)

        self.assertEqual(len(self.state["outbox"]),2)
        message=self.state["outbox"][-1]

        self.assertIn("CRITICAL",message)
        self.assertIn("Peak observed: 95.00%",message)
        self.assertIn("Previous severity: WARNING",message)

    def test_recovery(self):
        for offset,value in [
            (0,85),(30,86),(60,85),
            (90,91),(120,95),(150,92),
            (180,60),(210,62),(240,60),
        ]:
            self.run_sample(offset,value)

        self.assertEqual(len(self.state["outbox"]),3)
        message=self.state["outbox"][-1]

        self.assertIn("RECOVERED",message)
        self.assertIn("Peak observed: 95.00%",message)
        self.assertIn("04m 00s",message)
        self.assertIn(
            "Highest confirmed severity: CRITICAL",
            message,
        )
        self.assertNotIn(
            "memory",self.state["incidents"]
        )

    def test_transient_breach(self):
        self.run_sample(0,85)
        self.run_sample(30,60)

        self.assertEqual(self.state["outbox"],[])
        self.assertNotIn(
            "memory",self.state["incidents"]
        )

    def test_sampling_gap(self):
        for offset in (0,30,60):
            self.run_sample(offset,85)

        self.run_sample(300,86)

        incident=self.state["incidents"]["memory"]

        self.assertTrue(incident["partial"])
        self.assertGreaterEqual(incident["gaps"],1)

    def test_reboot(self):
        for offset in (0,30,60):
            self.run_sample(offset,85)

        self.run_sample(90,85,boot="b")

        self.assertTrue(
            self.state["incidents"]["memory"]["partial"]
        )

    def test_legacy_active_alert(self):
        self.state["alerts"]["memory"]={
            "level":"warning"
        }

        self.run_sample(0,85)

        self.assertTrue(
            self.state["incidents"]["memory"]["partial"]
        )

    def test_security_network_units(self):
        state={}

        incident=incident_lifecycle.observe(
            state,"rx_ratio",5.5,
            {"warning":3,"critical":5},
            NOW,"normal","critical",
        )

        lines=incident_lifecycle.describe(
            "rx_ratio",incident,NOW,
            component="Security",
        )

        self.assertIn("Peak observed: 5.50x",lines)


if __name__=="__main__":
    unittest.main()
