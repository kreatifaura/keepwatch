import sys, unittest, tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import aggregates, daily_report
class Tests(unittest.TestCase):
    def test_boundary(self): self.assertEqual(aggregates.boundary(86401),86400)
    def test_partial(self):
        s={}; aggregates.observe(s,86401); aggregates.count(s,86402,'requests',3)
        self.assertEqual(aggregates.summary(s,86400,172801)['coverage'],'partial')
        self.assertEqual(aggregates.summary(s,86400,172801)['counts']['requests'],3)
    def test_retention(self):
        s={}; aggregates.observe(s,0); aggregates.observe(s,9*86400)
        self.assertNotIn('0',s['daily']['days'])
    def test_missing(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIn('UNKNOWN',daily_report.render(Path(d),172801))
    def test_recent_samples_are_bounded_and_mark_gaps(self):
        s={}
        for t in range(140):
            aggregates.recent_sample(s,t,{'cpu':float(t),'secret':99})
        self.assertEqual(len(s['recent_samples']),121)
        self.assertEqual(s['recent_samples'][0]['time'],19)
        self.assertEqual(s['recent_samples'][-1]['values'],{'cpu':139.0})
        aggregates.recent_sample(s,140,{'cpu':44},gap=True)
        self.assertEqual(s['recent_samples'][-1]['values'],{})
        self.assertTrue(s['recent_samples'][-1]['gap'])
    def test_recent_sample_expires_and_rejects_invalid_numbers(self):
        s={}
        aggregates.recent_sample(s,1,{'cpu':float('nan')})
        aggregates.recent_sample(s,3602,{'cpu':2,'token':'hidden'})
        self.assertEqual(len(s['recent_samples']),1)
        self.assertEqual(s['recent_samples'][0]['values'],{'cpu':2})
