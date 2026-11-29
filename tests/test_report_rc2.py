import sys, unittest, tempfile, json
import datetime as dt
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import aggregates, daily_report, notifications, report_corrections, traffic
class Tests(unittest.TestCase):
    def test_local_report_windows_follow_daylight_saving_transitions(self):
        zone = ZoneInfo("America/New_York")
        with patch.object(notifications, "display_timezone", return_value=zone):
            for month, day, hours in ((3, 7, 23), (10, 31, 25)):
                with self.subTest(month=month):
                    start = int(dt.datetime(2026, month, day, 8, tzinfo=zone).timestamp())
                    end = aggregates.shift_boundary(start, 1)
                    self.assertEqual(end - start, hours * 3600)
                    self.assertEqual(aggregates.boundary(end - 1), start)
                    self.assertEqual(aggregates.boundary(end), end)
                    state = {}
                    aggregates.observe(state, start)
                    state["daily"]["last"] = end
                    self.assertEqual(aggregates.summary(state, start, end)["coverage"], "observed")
                    report_corrections.remember(state, end, {}, end + 90)
                    self.assertIn(str(end), state["correction_windows"])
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
