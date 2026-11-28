"""Regression tests for externalised UniFi configuration."""

import json
import os
import sys
import unittest
import importlib
import tempfile
from types import SimpleNamespace

from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / 'src')
)

import unifi


class TestUniFiConfig(unittest.TestCase):

    def tearDown(self):
        importlib.reload(unifi)

    def test_config_requires_canonical_unique_configuration(self):
        original_fstat = os.fstat

        def root_stat(fd):
            info = original_fstat(fd)
            return SimpleNamespace(st_mode=info.st_mode, st_uid=0,
                                   st_nlink=info.st_nlink, st_size=info.st_size)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "unifi.json"
            with patch.object(unifi, "CONFIG", path), patch.object(
                unifi.os, "fstat", side_effect=root_stat
            ):
                config = json.loads((Path(__file__).resolve().parents[1]
                                     / "config/unifi.example.json").read_text())
                path.write_text(json.dumps(config))
                path.chmod(0o640)
                self.assertEqual(unifi.load_config(), (
                    config["expected_subnet"], config["network_id"], config["devices"],
                ))
                for invalid in (
                    json.dumps({**config, "expected_subnet": "192.0.2.1/24"}),
                    json.dumps({**config, "expected_subnet": 24}),
                    json.dumps({**config, "network_id": "../invalid"}),
                    json.dumps({**config, "devices": {}}),
                    json.dumps({**config, "devices": {"invalid": "switch"}}),
                    json.dumps(config)[:-1] + ', "expected_subnet": "192.0.2.0/24"}',
                ):
                    path.write_text(invalid)
                    with self.assertRaisesRegex(SystemExit, "Monitoring did not start"):
                        unifi.load_config()

    def test_console_from_environment(self):
        with patch.dict(os.environ, {
            'UNIFI_CONSOLE_ID': 'test-console:12345',
            'UNIFI_SITE_ID': 'test-site',
        }):
            importlib.reload(unifi)
            self.assertEqual(
                unifi.CONSOLE, 'test-console:12345'
            )

    def test_site_from_environment(self):
        with patch.dict(os.environ, {
            'UNIFI_CONSOLE_ID': 'test-console',
            'UNIFI_SITE_ID': 'test-site',
        }):
            importlib.reload(unifi)
            self.assertEqual(unifi.SITE, 'test-site')

    def test_endpoint_construction(self):
        with patch.dict(os.environ, {
            'UNIFI_CONSOLE_ID': 'test-console:12345',
            'UNIFI_SITE_ID': 'test-site',
        }):
            importlib.reload(unifi)
            self.assertEqual(
                unifi.BASE,
                'https://api.ui.com/v1/connector/consoles/'
                'test-console%3A12345'
                '/proxy/network/integration/v1/sites/'
                'test-site'
            )

    def test_no_hardcoded_fallback(self):
        with patch.dict(os.environ, {}, clear=True):
            importlib.reload(unifi)
            self.assertEqual(unifi.CONSOLE, '')
            self.assertEqual(unifi.SITE, '')

    def test_missing_configuration_rejected(self):
        required = {
            'UNIFI_API_KEY': 'dummy-key',
            'UNIFI_CONSOLE_ID': 'dummy-console',
            'UNIFI_SITE_ID': 'dummy-site',
            'TELEGRAM_BOT_TOKEN': 'dummy-token',
            'TELEGRAM_CHAT_ID': 'dummy-chat',
        }

        for missing in required:
            with self.subTest(missing=missing):
                env = dict(required)
                env.pop(missing)

                with tempfile.TemporaryDirectory() as tmp:
                    with patch.dict(
                        os.environ, env, clear=True
                    ), patch.object(
                        unifi, 'ROOT', Path(tmp)
                    ), patch.object(
                        sys, 'argv', ['unifi.py']
                    ):
                        with self.assertRaises(
                            SystemExit
                        ) as exc:
                            unifi.main()

                        self.assertEqual(
                            str(exc.exception),
                            'Missing variable: ' + missing
                        )


if __name__ == '__main__':
    unittest.main()
