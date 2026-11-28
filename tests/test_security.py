import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from security import transition, metrics, enqueue
class TestSecurity(unittest.TestCase):
    def test_alert_recovery(self):
        item={}; rule=dict(warning=70,critical=90,recovery=60,seconds=60)
        self.assertIsNone(transition(item,75,rule,0))
        self.assertEqual(transition(item,75,rule,60),'warning')
        self.assertIsNone(transition(item,65,rule,90))
        self.assertIsNone(transition(item,50,rule,120))
        self.assertEqual(transition(item,50,rule,180),'normal')
    def test_transient(self):
        item={}; rule=dict(warning=70,critical=90,recovery=60,seconds=60)
        transition(item,95,rule,0); transition(item,20,rule,30)
        self.assertIsNone(transition(item,95,rule,60))
    def test_metrics(self):
        a=dict(time=1,boot='a',cpu_total=100,cpu_idle=80,memory=10,disk=20,swap=0,rx=100,tx=100,errors=0)
        b=dict(a,time=31,cpu_total=200,cpu_idle=130,rx=400)
        self.assertEqual(metrics(b,a)['cpu'],50)
        self.assertEqual(metrics(b,a)['rx'],10)
        self.assertNotIn('cpu',metrics(dict(b,boot='b'),a))
    def test_queue_bound(self):
        state={'outbox':[]}
        for i in range(101): enqueue(state,str(i))
        self.assertEqual(len(state['outbox']),100)
        self.assertEqual(state['dropped'],1)
if __name__=='__main__': unittest.main()
