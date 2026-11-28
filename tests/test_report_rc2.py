import sys, unittest, tempfile, json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import aggregates, daily_report, traffic
class Tests(unittest.TestCase):
    def test_cross_boundary_gap(self):
        s={}; aggregates.observe(s,86400); aggregates.observe(s,172801)
        self.assertEqual(s['daily']['days']['86400']['gaps'],1)
    def test_snapshot_stale(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); p=root/'keepwatch-report-feed'; p.mkdir(); (p/'backup.json').write_text(json.dumps({'updated':100,'job_status':'SUCCESS'}))
            self.assertEqual(daily_report.snapshot(root,'backup',101,10)['job_status'],'SUCCESS')
            self.assertEqual(daily_report.snapshot(root,'backup',111,10),{})
    def test_completion_boundary(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'access.json'; p.touch(); state={}; aggregates.observe(state,86300)
            c,*_=traffic.collect(p,None,99999,86300)
            p.write_text(json.dumps({'StartUTC':'1970-01-01T23:59:50Z','Duration':20000000000,'DownstreamStatus':200,'ClientHost':'127.0.0.1'})+'\n')
            traffic.collect(p,c,99999,86420,state)
            self.assertEqual(state['daily']['days']['86400']['counts']['requests'],1)
    def test_stale_unifi(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'keepwatch-unifi'; p.mkdir(); (p/'state.json').write_text(json.dumps({'latest_poll':'FAIL','devices':{'switch':'ONLINE'}}))
            self.assertIn('Device health: UNKNOWN',daily_report.render(Path(d),172801))
