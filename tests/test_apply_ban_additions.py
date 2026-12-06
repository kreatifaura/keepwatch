import ipaddress
from pathlib import Path
import runpy
import unittest


MODULE = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/apply-ban-additions.py'))
REVIEW = MODULE['review_additions']


class BanAdditionsTest(unittest.TestCase):
    def test_destination_and_public_address_validation(self):
        batch = {'schema': 'guardian-ban-additions/1', 'target_site': 'kreatifaura', 'addresses': ['92.118.39.14']}
        self.assertEqual(REVIEW(batch, 'kreatifaura', []), ['92.118.39.14'])
        with self.assertRaises(ValueError):
            REVIEW(batch, 'kingkontol', [])
        with self.assertRaises(ValueError):
            REVIEW(batch, 'kreatifaura', [ipaddress.ip_network('92.118.39.0/24')])
        for address in ('172.20.1.1', '224.0.0.1', '92.118.39.0/24'):
            with self.assertRaises(ValueError):
                REVIEW({**batch, 'addresses': [address]}, 'kreatifaura', [])
        with self.assertRaises(ValueError):
            REVIEW({**batch, 'addresses': ['92.118.39.14'] * 2}, 'kreatifaura', [])
