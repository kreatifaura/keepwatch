import sys, tempfile, unittest, json
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import report_delivery as r
class Tests(unittest.TestCase):
    def test_retry_and_checkpoint(self):
        with tempfile.TemporaryDirectory() as d, patch.object(r.security,'deliver') as send:
            p=Path(d)
            self.assertTrue(r.run(86401,p,p))
            self.assertFalse(r.run(86520,p,p))
            self.assertFalse(r.run(86640,p,p))
            s=json.loads((p/'state.json').read_text()); self.assertEqual(len(s['outbox']),1)
            def deliver(s,path):
                if s['outbox']: s['outbox'].pop(0); r.security.atomic_save(path,s)
            send.side_effect=deliver
            self.assertTrue(r.run(86760,p,p)); self.assertTrue(r.run(86880,p,p))
            self.assertEqual(json.loads((p/'state.json').read_text())['outbox'],[])
    def test_test_isolated(self):
        with tempfile.TemporaryDirectory() as d, patch.object(r.security,'deliver'):
            p=Path(d); r.run(86520,p,p,test=True)
            self.assertFalse((p/'state.json').exists()); self.assertTrue((p/'test.json').exists())
