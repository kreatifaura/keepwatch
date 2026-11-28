import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import alert_graph


class TestAlertGraph(unittest.TestCase):
    def test_png_is_deterministic_and_bounded(self):
        samples = [{'time': t, 'values': {'cpu': t}, 'gap': False}
                   for t in (0, 30, 60)]
        first = alert_graph.render(samples, 'cpu', 0, 60, 40)
        self.assertEqual(first, alert_graph.render(samples, 'cpu', 0, 60, 40))
        self.assertTrue(first.startswith(b'\x89PNG\r\n\x1a\n'))
        self.assertLess(len(first), alert_graph.MAX_PNG)

    def test_missing_samples_and_invalid_input(self):
        self.assertIsNone(alert_graph.render(
            [{'time': 0, 'values': {'cpu': 5}}], 'cpu', 0, 60))
        with self.assertRaises(ValueError):
            alert_graph.render([{'time': 0, 'values': {'cpu': 1}}] * 122,
                               'cpu', 0, 60)
        with self.assertRaises(ValueError):
            alert_graph.render([{'time': 0, 'values': {}},
                                {'time': 0, 'values': {}}], 'cpu', 0, 60)

    def test_gap_changes_pixels(self):
        full = [{'time': t, 'values': {'cpu': value}}
                for t, value in ((0, 10), (30, 20), (60, 30))]
        gap = [dict(row) for row in full]
        gap[1]['gap'] = True
        self.assertNotEqual(alert_graph.render(full, 'cpu', 0, 60),
                            alert_graph.render(gap, 'cpu', 0, 60))
