import sys
import unittest
from pathlib import Path

sys.path.insert(
    0,str(Path(__file__).resolve().parents[1]/"src")
)

import security
import security_alerts as alerts

GIB=1024**3
NOW=1795075200

RULE={
    "warning":80,
    "critical":90,
    "recovery":70,
    "seconds":0,
}


class TestSecurityAlerts(unittest.TestCase):

    def setUp(self):
        self.current={
            "time":40,
            "boot":"synthetic",
            "memory":85,
            "disk":91,
            "swap":0,
            "diagnostic":{
                "memory_total_bytes":10*GIB,
                "memory_available_bytes":1.5*GIB,
                "disk_used_bytes":27*GIB,
                "disk_free_bytes":3*GIB,
                "disk_usable_bytes":30*GIB,
                "swap_total_bytes":2*GIB,
                "swap_free_bytes":2*GIB,
                "cpu_count":2,
                "load_average":[1.2,0.8,0.4],
                "interface":"enp0s6",
                "network_counters":{
                    "rx_errors":40,
                    "tx_errors":0,
                    "rx_dropped":20,
                    "tx_dropped":0,
                },
            },
        }

    def test_memory_capacity(self):
        message=alerts.alert(
            "memory","warning",85,RULE,NOW,
            self.current,None,{"swap":0},
        )

        self.assertIn("Observed: 85.00%",message)
        self.assertIn("Total RAM: 10.00 GiB",message)
        self.assertIn("Available RAM: 1.50 GiB",message)
        self.assertIn("Estimated used RAM: 8.50 GiB",message)

    def test_disk_capacity(self):
        lines=alerts.details(
            "disk",self.current,None,{}
        )

        self.assertIn("Used disk space: 27.00 GiB",lines)
        self.assertIn("Free disk space: 3.00 GiB",lines)

    def test_swap_capacity(self):
        lines=alerts.details(
            "swap",self.current,None,{"memory":85}
        )

        self.assertIn("Total swap: 2.00 GiB",lines)
        self.assertIn("RAM utilisation: 85.00%",lines)

    def test_cpu_load(self):
        lines=alerts.details(
            "cpu",self.current,None,{}
        )

        self.assertIn("Logical CPU count: 2",lines)
        self.assertIn(
            "Load average (1/5/15 min): 1.20 / 0.80 / 0.40",
            lines,
        )

    def test_network_baseline(self):
        lines=alerts.details(
            "rx_ratio",self.current,None,
            {"rx":5*1024**2},
            {"rx":1024**2},
        )

        self.assertIn(
            "Current throughput: 5.00 MiB/s",lines
        )
        self.assertIn(
            "Effective historical baseline: 1.00 MiB/s",
            lines,
        )

    def test_missing_baseline(self):
        lines=alerts.details(
            "rx_ratio",self.current,None,{"rx":0}
        )

        self.assertIn(
            "Effective historical baseline: UNKNOWN",
            lines,
        )

    def test_network_counter_rates(self):
        previous={
            "time":20,
            "boot":"synthetic",
            "diagnostic":{
                "interface":"enp0s6",
                "network_counters":{
                    "rx_errors":20,
                    "rx_dropped":0,
                },
            },
        }

        lines=alerts.details(
            "errors",self.current,previous,{}
        )

        self.assertIn("Receive errors: 1.00/s",lines)
        self.assertIn("Receive drops: 1.00/s",lines)

    def test_reboot_counter_rates(self):
        previous=dict(self.current,boot="old",time=20)

        lines=alerts.details(
            "errors",self.current,previous,{}
        )

        self.assertIn("Receive errors: UNKNOWN",lines)

    def test_legacy_sample_compatibility(self):
        lines=alerts.details(
            "memory",{"memory":80},None,{}
        )

        self.assertIn("Total RAM: UNKNOWN",lines)
        self.assertIn("Available RAM: UNKNOWN",lines)

    def test_recovery_action(self):
        message=alerts.alert(
            "memory","normal",60,RULE,NOW,
            self.current,None,{"swap":0},
        )

        self.assertIn("RECOVERED",message)
        self.assertIn(
            "Continue monitoring after recovery.",message
        )

    def test_security_engine_integration(self):
        state={"alerts":{},"outbox":[]}

        security.run(
            {"thresholds":{"memory":RULE}},
            state,self.current,NOW,
        )

        self.assertEqual(len(state["outbox"]),1)
        self.assertIn(
            "Available RAM: 1.50 GiB",
            state["outbox"][0],
        )

    def test_invalid_capacity(self):
        for value in (
            None,-1,float("nan"),float("inf"),True
        ):
            self.assertEqual(
                alerts.capacity(value),"UNKNOWN"
            )


if __name__=="__main__":
    unittest.main()
