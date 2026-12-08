import base64
import json
from pathlib import Path
import runpy
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/sync-approved-bans.py'
SYNC = runpy.run_path(str(SCRIPT))
OPENSSL = shutil.which('openssl')
SUPPORTS_ED25519 = OPENSSL and subprocess.check_output([OPENSSL, 'version'], text=True).startswith('OpenSSL 3.')


@unittest.skipUnless(SUPPORTS_ED25519, 'requires OpenSSL 3')
class SignedBanDeliveryTest(unittest.TestCase):
    def test_signature_site_nonce_and_expiration_are_required(self):
        with TemporaryDirectory() as directory:
            keys = Path(directory)
            private = keys / 'private.pem'
            public = keys / 'public.pem'
            subprocess.run([OPENSSL, 'genpkey', '-algorithm', 'Ed25519', '-out', str(private)], check=True)
            subprocess.run([OPENSSL, 'pkey', '-in', str(private), '-pubout', '-out', str(public)], check=True)
            SYNC['signature'].__globals__['OPENSSL'] = OPENSSL
            record = {'schema': 'guardian-ban-queue-delivery/1', 'site': 'example-host',
                      'nonce': 'proper-nonce', 'expires_at': 1200, 'batch': None}
            payload = json.dumps(record).encode()
            response = {
                'payload': base64.b64encode(payload).decode(),
                'signature': base64.b64encode(SYNC['signature'](payload, private)).decode(),
            }
            check = SYNC['verify_delivery']
            self.assertIsNone(check(response, public, 'example-host', 'proper-nonce', 1100))
            for site, nonce, now in (
                ('other-site', 'proper-nonce', 1100),
                ('example-host', 'wrong-nonce', 1100),
                ('example-host', 'proper-nonce', 1200),
            ):
                with self.assertRaises(ValueError):
                    check(response, public, site, nonce, now)
            invalid = {**response, 'payload': base64.b64encode(payload + b' ').decode()}
            with self.assertRaises(subprocess.CalledProcessError):
                check(invalid, public, 'example-host', 'proper-nonce', 1100)
