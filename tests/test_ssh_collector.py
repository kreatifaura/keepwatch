import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import ssh_collector as c
class Tests(unittest.TestCase):
    def test_parse(self):
        e=c.parse({'MESSAGE':'Invalid user admin from 1.2.3.4 port 42','__CURSOR':'x','__REALTIME_TIMESTAMP':'1000000','_PID':'2'}); self.assertEqual(e['kind'],'failure'); self.assertNotIn('admin',str(e))
    def test_root(self):
        e=c.parse({'MESSAGE':'Accepted publickey for root from 1.2.3.4 port 42 ssh2','__CURSOR':'x','__REALTIME_TIMESTAMP':'1000000'}); self.assertTrue(e['root']); self.assertEqual(e['kind'],'success')
    def test_binary_message(self):
        self.assertIsNone(c.parse({'MESSAGE':[1,2]}))
