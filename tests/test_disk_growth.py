import sys
import unittest
from pathlib import Path

sys.path.insert(
    0,str(Path(__file__).resolve().parents[1]/"src")
)

import disk_growth as growth
import security_alerts

MIB=1024**2
GIB=1024**3


class TestDiskGrowth(unittest.TestCase):

    def sample(self,time,used,
               capacity=30*GIB,boot="a"):

        return {
            "time":time,
            "boot":boot,
            "diagnostic":{
                "disk_used_bytes":used,
                "disk_free_bytes":capacity-used,
                "disk_usable_bytes":capacity,
            },
        }

    def setUp(self):
        self.previous=self.sample(100,25*GIB)
        self.current=self.sample(
            130,25*GIB+60*MIB
        )

    def test_positive_growth(self):
        result=growth.observe(
            self.current,self.previous
        )
        self.assertEqual(result["rate"],2*MIB)

    def test_critical_projection(self):
        result=growth.observe(
            self.current,self.previous
        )

        expected=(27*GIB-result["used"])/(2*MIB)

        self.assertEqual(
            growth.estimate(result,90),expected
        )

    def test_exhaustion_projection(self):
        result=growth.observe(
            self.current,self.previous
        )

        self.assertEqual(
            growth.estimate(result,100),
            result["free"]/(2*MIB),
        )

    def test_already_critical(self):
        result=growth.observe(
            self.sample(130,28*GIB),
            self.previous,
        )

        self.assertEqual(
            growth.estimate(result,90),0
        )

    def test_reclamation(self):
        result=growth.observe(
            self.sample(130,24*GIB),
            self.previous,
        )

        self.assertLess(result["rate"],0)
        self.assertIsNone(
            growth.estimate(result,100)
        )

        self.assertIn(
            "reclamation rate",
            "\n".join(growth.describe(result,90)),
        )

    def test_no_growth(self):
        result=growth.observe(
            self.sample(130,25*GIB),
            self.previous,
        )

        self.assertEqual(result["rate"],0)
        self.assertIsNone(
            growth.estimate(result,100)
        )

    def test_initial_sample(self):
        result=growth.observe(self.current,None)
        self.assertIsNone(result["rate"])

    def test_reboot(self):
        result=growth.observe(
            self.sample(130,26*GIB,boot="b"),
            self.previous,
        )

        self.assertIsNone(result["rate"])
        self.assertIn("reboot",result["status"])

    def test_sampling_gap(self):
        result=growth.observe(
            self.sample(300,26*GIB),
            self.previous,
        )

        self.assertIsNone(result["rate"])

    def test_capacity_change(self):
        result=growth.observe(
            self.sample(
                130,26*GIB,capacity=40*GIB
            ),
            self.previous,
        )

        self.assertIsNone(result["rate"])

    def test_legacy_sample(self):
        result=growth.observe(
            self.current,
            {"time":100,"boot":"a"},
        )

        self.assertIsNone(result["rate"])

    def test_eta_format(self):
        self.assertEqual(
            growth.format_eta(None),"UNKNOWN"
        )
        self.assertEqual(
            growth.format_eta(0),"Already reached"
        )
        self.assertEqual(
            growth.format_eta(7200),"2h 0m"
        )
        self.assertEqual(
            growth.format_eta(31*86400),
            "More than 30 days",
        )

    def test_notification_integration(self):
        message=security_alerts.alert(
            "disk","warning",85,
            {
                "warning":80,
                "critical":90,
                "recovery":75,
                "seconds":60,
            },
            1795075200,
            self.current,self.previous,{},
        )

        self.assertIn(
            "Net disk growth rate: 120.00 MiB/min",
            message,
        )

        self.assertIn(
            "Estimated time to critical utilisation",
            message,
        )

        self.assertIn(
            "Estimated time to usable capacity exhaustion",
            message,
        )

        self.assertIn(
            "not a long-term forecast",message
        )


if __name__=="__main__":
    unittest.main()
