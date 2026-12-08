import ipaddress
from pathlib import Path
import runpy
import unittest


MODULE = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/apply-ban-additions.py'))
REVIEW = MODULE['review_additions']


class BanAdditionsTest(unittest.TestCase):
    def test_destination_and_public_address_validation(self):
        batch = {'schema': 'guardian-ban-additions/1', 'target_site': 'example-host', 'addresses': ['8.8.8.14']}
        self.assertEqual(REVIEW(batch, 'example-host', []), ['8.8.8.14'])
        with self.assertRaises(ValueError):
            REVIEW(batch, 'other-site', [])
        with self.assertRaises(ValueError):
            REVIEW(batch, 'example-host', [ipaddress.ip_network('8.8.8.0/24')])
        for address in ('172.20.1.1', '224.0.0.1', '8.8.8.0/24'):
            with self.assertRaises(ValueError):
                REVIEW({**batch, 'addresses': [address]}, 'example-host', [])
        with self.assertRaises(ValueError):
            REVIEW({**batch, 'addresses': ['8.8.8.14'] * 2}, 'example-host', [])
