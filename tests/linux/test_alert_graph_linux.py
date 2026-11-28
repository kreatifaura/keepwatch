"""Real Linux PNG and durable photo handoff; no Telegram network call."""

import struct
import json
import os
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'src'))
import alert_graph
import security


class Response:
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def read(self): return b'{"ok":true}'


class Opener:
    def __init__(self): self.request = None
    def open(self, request, **kwargs):
        self.request = request
        return Response()


@unittest.skipUnless(
    sys.platform.startswith('linux') and os.geteuid() == 0
    and os.environ.get('KEEPWATCH_LINUX_INTEGRATION') == '1'
    and (Path('/.dockerenv').exists() or Path('/run/.containerenv').exists()
         or os.environ.get('KEEPWATCH_DISPOSABLE_HOST') == '1'),
    'requires disposable root Linux',
)
class TestAlertGraphLinux(unittest.TestCase):
    def test_png_round_trip_on_disposable_linux(self):
        points = [{'time': t, 'values': {'cpu': v}, 'gap': False}
                  for t, v in ((0, 10), (30, 20), (60, 40))]
        raw = alert_graph.render(points, 'cpu', 0, 60, 25)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'chart.png'
            path.write_bytes(raw)
            stored = path.read_bytes()
        self.assertEqual(stored, raw)
        self.assertEqual(struct.unpack('>II', stored[16:24]), (640, 320))
        offset = 8
        chunks = []
        while offset < len(stored):
            size = struct.unpack('>I', stored[offset:offset + 4])[0]
            kind = stored[offset + 4:offset + 8]
            data = stored[offset + 8:offset + 8 + size]
            checksum = struct.unpack('>I', stored[offset + 8 + size:offset + 12 + size])[0]
            self.assertEqual(zlib.crc32(kind + data) & 0xffffffff, checksum)
            chunks.append((kind, data))
            offset += 12 + size
        self.assertEqual(chunks[-1][0], b'IEND')
        pixels = zlib.decompress(next(data for kind, data in chunks if kind == b'IDAT'))
        self.assertEqual(len(pixels), 320 * (1 + 640 * 3))

    def test_durable_photo_acceptance_on_disposable_linux(self):
        intent = {
            'component': 'Security', 'metric': 'cpu', 'level': 'warning',
            'samples': [
                {'time': 0, 'values': {'cpu': 10}, 'gap': False},
                {'time': 60, 'values': {'cpu': 40}, 'gap': False},
            ],
            'start': 0, 'end': 60, 'threshold': 25,
            'caption': 'CPU utilisation (%) — WARNING — 60-minute window',
        }
        state = {'outbox': [], 'photo_outbox': [intent]}
        opener = Opener()
        with tempfile.TemporaryDirectory() as directory, patch.object(
            security.urllib.request, 'build_opener', return_value=opener
        ):
            path = Path(directory) / 'state.json'
            self.assertTrue(security.deliver(
                state, path, token='command-double', chat='test-chat'
            ))
            stored = json.loads(path.read_text())
        self.assertEqual(stored['photo_outbox'], [])
        self.assertNotIn('photo_delivery', stored)
        self.assertTrue(opener.request.full_url.endswith('/sendPhoto'))
        self.assertIn(b'Content-Type: image/png', opener.request.data)
