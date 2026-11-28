import importlib.util
import os
import tempfile
import unittest
import fcntl
import contextlib
import io
from pathlib import Path
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "geoip_updater", ROOT / "scripts/geoip-updater.py"
)
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


class TestGeoIPUpdater(unittest.TestCase):
    def identity(self):
        return {
            "transaction_id": "a" * 32,
            "country_sha256": "b" * 64,
            "asn_sha256": "c" * 64,
            "provenance_sha256": "d" * 64,
            "previous_country_sha256": "e" * 64,
            "previous_asn_sha256": "f" * 64,
            "previous_provenance_sha256": "0" * 64,
        }

    def test_identity_requires_complete_previous_pair(self):
        value = self.identity()
        value["previous_asn_sha256"] = None

        with self.assertRaisesRegex(
            ValueError, "previous update identity"
        ):
            updater.identity(value)

        for name in (
            "previous_country_sha256",
            "previous_asn_sha256",
            "previous_provenance_sha256",
        ):
            value[name] = None

        self.assertEqual(updater.identity(value), value)
    def config(self, root, content=None):
        path = root / "GeoIP.conf"
        path.write_text(content or (
            "AccountID 12345\nLicenseKey abcdefghijklmnop\n"
            "EditionIDs GeoLite2-Country GeoLite2-ASN\n"
        ))
        path.chmod(0o600)
        return path

    def test_config_contract_without_returning_secrets(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = self.config(Path(temporary))
            with patch.object(updater, "trusted_file", return_value=path):
                self.assertIs(updater.read_config(path), True)

    def test_config_accepts_current_maxmind_license_key_format(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = self.config(Path(temporary), (
                "AccountID 12345\n"
                "LicenseKey abcdefghijklmnopqrstuvwx1234567890_mmk\n"
                "EditionIDs GeoLite2-Country GeoLite2-ASN\n"
            ))
            with patch.object(updater, "trusted_file", return_value=path):
                self.assertIs(updater.read_config(path), True)

    def test_config_rejects_license_key_metacharacters(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for key in ("abcdefghijkl;id", "abcdefghijkl$(id)", "abcdefghijkl/mmk"):
                path = self.config(root, (
                    "AccountID 12345\n"
                    f"LicenseKey {key}\n"
                    "EditionIDs GeoLite2-Country GeoLite2-ASN\n"
                ))
                with patch.object(updater, "trusted_file", return_value=path):
                    with self.assertRaisesRegex(ValueError, "license credential"):
                        updater.read_config(path)

    def test_activation_marker_is_closed_and_strict(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            marker = root / "geoip-update.enabled"
            self.assertFalse(
                updater.activation_enabled(marker, production=False)
            )
            marker.write_text("")
            marker.chmod(0o640)
            self.assertTrue(
                updater.activation_enabled(marker, production=False)
            )
            marker.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "activation marker"):
                updater.activation_enabled(marker, production=False)

    def test_transaction_paths_are_fixed_and_bounded(self):
        paths = updater.transaction_paths(
            "a" * 32, Path("/stage"), Path("/retained")
        )
        self.assertEqual(
            paths["staging"]["country"],
            Path("/stage") / ("a" * 32) / updater.COUNTRY,
        )
        self.assertEqual(
            paths["retained"]["provenance"],
            Path("/retained") / ("a" * 32) / "provenance",
        )
        with self.assertRaises(ValueError):
            updater.transaction_paths("../unsafe")

    def test_config_rejects_extra_and_reversed_editions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for content in (
                "AccountID 1\nLicenseKey abcdefghijkl\nEditionIDs GeoLite2-ASN GeoLite2-Country\n",
                "AccountID 1\nLicenseKey abcdefghijkl\nEditionIDs GeoLite2-Country GeoLite2-ASN\nHost evil.invalid\n",
            ):
                path = self.config(root, content)
                with patch.object(updater, "trusted_file", return_value=path):
                    with self.assertRaises(ValueError):
                        updater.read_config(path)

    def test_client_uses_fixed_command_closed_environment_and_no_output(self):
        runner = Mock(return_value=type("Result", (), {"returncode": 0})())
        with patch.object(updater, "trusted_file"), patch.object(
            updater, "read_config", return_value=True
        ):
            updater.run_client(Path("/staging"), runner=runner)
        args, keywords = runner.call_args
        self.assertEqual(args[0], ["/usr/bin/geoipupdate", "-f", "/etc/keepwatch/GeoIP.conf", "-d", "/staging"])
        self.assertEqual(keywords["env"], {"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        self.assertEqual(keywords["stdout"], updater.subprocess.DEVNULL)
        self.assertEqual(keywords["stderr"], updater.subprocess.DEVNULL)
        self.assertEqual(keywords["timeout"], 300)

    def test_staging_inventory_rejects_extra_and_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            country = root / updater.COUNTRY
            asn = root / updater.ASN
            country.write_bytes(b"country")
            asn.write_bytes(b"asn")
            if root.stat().st_uid == 0:
                self.assertEqual(set(updater.staged_databases(root)), {updater.COUNTRY, updater.ASN})
            extra = root / "extra"
            extra.write_text("x")
            with self.assertRaises(ValueError):
                updater.staged_databases(root)

    def test_staging_inventory_consumes_exact_official_client_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / updater.COUNTRY).write_bytes(b"country")
            (root / updater.ASN).write_bytes(b"asn")
            lock = root / updater.CLIENT_LOCK
            lock.touch(mode=0o600)
            lock.chmod(0o600)
            self.assertEqual(
                set(updater.staged_databases(root, production=False)),
                {updater.COUNTRY, updater.ASN},
            )
            self.assertFalse(lock.exists())

    def test_staging_inventory_rejects_unsafe_official_client_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / updater.COUNTRY).write_bytes(b"country")
            (root / updater.ASN).write_bytes(b"asn")
            lock = root / updater.CLIENT_LOCK
            lock.write_bytes(b"unexpected")
            lock.chmod(0o600)
            with self.assertRaises(ValueError):
                updater.staged_databases(root, production=False)
            self.assertTrue(lock.exists())

    def test_metadata_is_strict_and_bounded(self):
        output = " Database metadata\n Build epoch: 1795000000 (date)\n Type: GeoLite2-Country\n"
        self.assertEqual(updater.parse_metadata(output), {
            "edition": "GeoLite2-Country", "build_epoch": 1795000000,
        })
        with self.assertRaises(ValueError):
            updater.parse_metadata(output + " Type: duplicate\n")

    def test_provenance_binds_staged_bytes_and_fixed_destinations(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            country = root / updater.COUNTRY
            asn = root / updater.ASN
            country.write_bytes(b"country")
            asn.write_bytes(b"asn")
            country.chmod(0o644)
            asn.chmod(0o644)
            data = updater.provenance_document(
                country, asn,
                {"edition": "GeoLite2-Country", "build_epoch": 10},
                {"edition": "GeoLite2-ASN", "build_epoch": 11},
                production=False,
            )
            self.assertEqual(
                data["databases"]["country"]["path"],
                "/usr/share/GeoIP/GeoLite2-Country.mmdb",
            )
            self.assertEqual(
                data["databases"]["asn"]["sha256"],
                hashlib.sha256(b"asn").hexdigest(),
            )
            self.assertTrue(updater.provenance_bytes(data).endswith(b"\n"))

    def test_provenance_rejects_wrong_database_type(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            country = root / updater.COUNTRY
            asn = root / updater.ASN
            country.write_bytes(b"country")
            asn.write_bytes(b"asn")
            country.chmod(0o644)
            asn.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "metadata"):
                updater.provenance_document(
                    country, asn,
                    {"edition": "GeoLite2-ASN", "build_epoch": 10},
                    {"edition": "GeoLite2-ASN", "build_epoch": 11},
                    production=False,
                )

    def test_staged_provenance_is_exclusive_and_durable(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            root.chmod(0o700)
            path = root / updater.PROVENANCE
            data = {
                "schema": 1,
                "provider": "MaxMind",
                "license": "GeoLite2-EULA",
                "databases": {},
            }
            result = updater.write_staged_provenance(
                path, data, production=False
            )
            self.assertEqual(result["mode"], 0o644)
            with self.assertRaises(FileExistsError):
                updater.write_staged_provenance(
                    path, data, production=False
                )

    def test_filesystem_callbacks_publish_verify_and_restore(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            staging_root = root / "staging"
            retained_root = root / "retained"
            active_root = root / "active"
            for directory in (staging_root, retained_root, active_root):
                directory.mkdir(mode=0o700)
            staging = {}
            retained = {}
            active = {}
            value = {
                "transaction_id": "a" * 32,
            }
            for name in updater.ITEMS:
                old = ("old-" + name).encode()
                new = ("new-" + name).encode()
                staging[name] = staging_root / name
                retained[name] = retained_root / name
                active[name] = active_root / name
                staging[name].write_bytes(new)
                retained[name].write_bytes(old)
                active[name].write_bytes(old)
                staging[name].chmod(0o644)
                retained[name].chmod(0o600)
                active[name].chmod(0o644)
                value[name + "_sha256"] = hashlib.sha256(new).hexdigest()
                value["previous_" + name + "_sha256"] = (
                    hashlib.sha256(old).hexdigest()
                )
            publish, restore, verify_new, verify_previous = (
                updater.filesystem_callbacks(
                    staging, retained, active, production=False
                )
            )
            for name in updater.ITEMS:
                self.assertTrue(publish(name, value))
            self.assertTrue(verify_new(value))
            for name in reversed(updater.ITEMS):
                self.assertTrue(restore(name, value))
            self.assertTrue(verify_previous(value))

    def test_prepares_and_resumes_identity_bound_filesystem(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            staging_root = root / "staging"
            retained_root = root / "retained"
            active_root = root / "active"
            state_root = root / "state"
            for directory in (
                staging_root, retained_root, active_root, state_root
            ):
                directory.mkdir(mode=0o700)
            transaction_id = "a" * 32
            staging = staging_root / transaction_id
            staging.mkdir(mode=0o700)
            for name, raw in (
                (updater.COUNTRY, b"new country"),
                (updater.ASN, b"new asn"),
            ):
                path = staging / name
                path.write_bytes(raw)
                path.chmod(0o644)
            active = {}
            for name in updater.ITEMS:
                path = active_root / name
                path.write_bytes(("old " + name).encode())
                path.chmod(0o644)
                active[name] = path
            journal = state_root / "transaction.json"
            state = updater.prepare_filesystem_transaction(
                staging,
                {"edition": "GeoLite2-Country", "build_epoch": 10},
                {"edition": "GeoLite2-ASN", "build_epoch": 11},
                transaction_id,
                12,
                journal_path=journal,
                active=active,
                retained_root=retained_root,
                production=False,
            )
            self.assertEqual(
                updater.load_journal(journal, production=False), state
            )
            retained = retained_root / transaction_id
            (retained / "asn").unlink()
            paths = updater.ensure_prepared_filesystem(
                state,
                staging_root=staging_root,
                retained_root=retained_root,
                active=active,
                production=False,
            )
            self.assertEqual(
                set(item.name for item in retained.iterdir()),
                set(updater.ITEMS),
            )
            self.assertEqual(
                paths["staging"]["provenance"],
                staging / updater.PROVENANCE,
            )

    def test_preparation_refuses_partial_active_installation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            staging_root = root / "staging"
            retained_root = root / "retained"
            active_root = root / "active"
            state_root = root / "state"
            for directory in (
                staging_root, retained_root, active_root, state_root
            ):
                directory.mkdir(mode=0o700)
            transaction_id = "b" * 32
            staging = staging_root / transaction_id
            staging.mkdir(mode=0o700)
            for name in (updater.COUNTRY, updater.ASN):
                path = staging / name
                path.write_bytes(name.encode())
                path.chmod(0o644)
            country = active_root / "country"
            country.write_bytes(b"old")
            country.chmod(0o644)
            active = {
                "country": country,
                "asn": active_root / "missing-asn",
                "provenance": active_root / "missing-provenance",
            }
            with self.assertRaisesRegex(ValueError, "Incomplete active"):
                updater.prepare_filesystem_transaction(
                    staging,
                    {"edition": "GeoLite2-Country", "build_epoch": 10},
                    {"edition": "GeoLite2-ASN", "build_epoch": 11},
                    transaction_id,
                    12,
                    journal_path=state_root / "transaction.json",
                    active=active,
                    retained_root=retained_root,
                    production=False,
                )
            self.assertFalse(
                (state_root / "transaction.json").exists()
            )

    def terminal_fixture(self, root, transaction_id="c" * 32):
        staging_root = root / "staging"
        history_root = root / "history"
        state_root = root / "state"
        for directory in (staging_root, history_root, state_root):
            directory.mkdir(mode=0o700)
        staging = staging_root / transaction_id
        staging.mkdir(mode=0o700)
        value = {
            "transaction_id": transaction_id,
            "previous_country_sha256": None,
            "previous_asn_sha256": None,
            "previous_provenance_sha256": None,
        }
        for name, filename in (
            ("country", updater.COUNTRY),
            ("asn", updater.ASN),
            ("provenance", updater.PROVENANCE),
        ):
            path = staging / filename
            path.write_bytes(("new " + name).encode())
            path.chmod(0o644)
            value[name + "_sha256"] = __import__("hashlib").sha256(
                path.read_bytes()
            ).hexdigest()
        state = updater.prepare(value, 10)
        state.update(
            phase="COMPLETED",
            updated_at=11,
            next_index=3,
            published=list(updater.ITEMS),
        )
        journal = state_root / "transaction.json"
        updater.save_journal(journal, state, production=False)
        return state, journal, staging_root, history_root

    def test_terminal_reconciliation_cleans_bound_stage_and_archives(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state, journal, staging_root, history_root = (
                self.terminal_fixture(root)
            )
            destination = updater.reconcile_terminal(
                journal,
                state,
                staging_root=staging_root,
                history_root=history_root,
                production=False,
            )
            self.assertFalse(journal.exists())
            self.assertFalse(
                (staging_root / state["identity"]["transaction_id"]).exists()
            )
            self.assertEqual(
                updater.load_journal(destination, production=False), state
            )

    def test_foreign_staging_residue_blocks_terminal_reconciliation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state, journal, staging_root, history_root = (
                self.terminal_fixture(root)
            )
            transaction_id = state["identity"]["transaction_id"]
            (staging_root / transaction_id / "foreign").write_text("block")
            with self.assertRaisesRegex(ValueError, "Foreign staging"):
                updater.reconcile_terminal(
                    journal,
                    state,
                    staging_root=staging_root,
                    history_root=history_root,
                    production=False,
                )
            self.assertTrue(journal.exists())
            self.assertEqual(list(history_root.iterdir()), [])

    def test_existing_matching_history_completes_live_unlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state, journal, staging_root, history_root = (
                self.terminal_fixture(root)
            )
            transaction_id = state["identity"]["transaction_id"]
            destination = history_root / (transaction_id + ".json")
            updater.save_journal(destination, state, production=False)
            result = updater.reconcile_terminal(
                journal,
                state,
                staging_root=staging_root,
                history_root=history_root,
                production=False,
            )
            self.assertEqual(result, destination)
            self.assertFalse(journal.exists())

    def test_conflicting_history_preserves_live_journal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state, journal, staging_root, history_root = (
                self.terminal_fixture(root)
            )
            updater.cleanup_staging(
                state, staging_root=staging_root, production=False
            )
            conflicting = updater.prepare(self.identity(), 20)
            conflicting.update(
                phase="COMPLETED", updated_at=21, next_index=3,
                published=list(updater.ITEMS),
            )
            destination = history_root / (
                state["identity"]["transaction_id"] + ".json"
            )
            updater.save_journal(destination, conflicting, production=False)
            with self.assertRaisesRegex(ValueError, "Conflicting"):
                updater.archive_terminal_journal(
                    journal, state, history_root, production=False
                )
            self.assertTrue(journal.exists())

    def staging_residue(self, root, transaction_id, files=("country",)):
        directory = root / transaction_id
        directory.mkdir(mode=0o700)
        names = {
            "country": updater.COUNTRY,
            "asn": updater.ASN,
            "provenance": updater.PROVENANCE,
        }
        for name in files:
            path = directory / names[name]
            path.write_bytes((transaction_id + name).encode())
            path.chmod(0o644)
        return directory

    def test_prejournal_staging_reconciliation_preserves_live_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            root.chmod(0o700)
            live_id = "d" * 32
            stale_id = "e" * 32
            live = self.staging_residue(root, live_id, ("country", "asn"))
            stale = self.staging_residue(root, stale_id)
            value = self.identity()
            value["transaction_id"] = live_id
            state = updater.prepare(value, 10)
            self.assertEqual(
                updater.reconcile_staging_root(
                    root, state, production=False
                ),
                [stale_id],
            )
            self.assertTrue(live.exists())
            self.assertFalse(stale.exists())

    def test_prejournal_reconciliation_validates_all_before_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            root.chmod(0o700)
            safe_id = "1" * 32
            unsafe_id = "2" * 32
            safe = self.staging_residue(root, safe_id)
            unsafe = self.staging_residue(root, unsafe_id)
            (unsafe / "foreign").write_text("block")
            with self.assertRaisesRegex(ValueError, "Foreign pre-journal"):
                updater.reconcile_staging_root(root, production=False)
            self.assertTrue(safe.exists())
            self.assertTrue(unsafe.exists())

    def test_empty_interrupted_staging_directory_is_reconciled(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            root.chmod(0o700)
            transaction_id = "3" * 32
            (root / transaction_id).mkdir(mode=0o700)
            self.assertEqual(
                updater.reconcile_staging_root(root, production=False),
                [transaction_id],
            )
            self.assertEqual(list(root.iterdir()), [])

    def runtime_layout(self, root):
        state = root / "state"
        geoip = root / "geoip"
        config = root / "GeoIP.conf"
        enabled = root / "geoip-update.enabled"
        state.mkdir(mode=0o700)
        geoip.mkdir(mode=0o755)
        config.write_text("unused")
        enabled.write_text("")
        enabled.chmod(0o640)
        return state, geoip, config, enabled

    def test_run_once_is_closed_without_activation_marker(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state, geoip, config, enabled = self.runtime_layout(root)
            enabled.unlink()
            client = unittest.mock.Mock()
            result = updater.run_once(
                now=10,
                transaction_id="a" * 32,
                production=False,
                state_root=state,
                geoip_root=geoip,
                config=config,
                enabled_path=enabled,
                client=client,
            )
            self.assertEqual(result["state"], "IDLE")
            client.assert_not_called()
            self.assertFalse((geoip / updater.COUNTRY).exists())

    def test_run_once_completes_first_publication(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state, geoip, config, enabled = self.runtime_layout(root)

            def client(staging, unused_config):
                for name in (updater.COUNTRY, updater.ASN):
                    path = staging / name
                    path.write_bytes(("database-" + name).encode())
                    path.chmod(0o644)

            def inspect(path, unused_address):
                return {
                    "edition": (
                        "GeoLite2-Country"
                        if path.name == updater.COUNTRY
                        else "GeoLite2-ASN"
                    ),
                    "build_epoch": 9,
                }

            result = updater.run_once(
                now=10,
                transaction_id="b" * 32,
                production=False,
                state_root=state,
                geoip_root=geoip,
                config=config,
                enabled_path=enabled,
                client=client,
                inspector=inspect,
            )
            self.assertEqual(result["state"], "CURRENT")
            self.assertTrue((geoip / updater.COUNTRY).is_file())
            self.assertTrue((geoip / updater.ASN).is_file())
            self.assertTrue((geoip / updater.PROVENANCE).is_file())
            self.assertFalse((state / updater.JOURNAL.name).exists())
            history = state / "history" / (("b" * 32) + ".json")
            self.assertEqual(
                updater.load_journal(history, production=False)["phase"],
                "COMPLETED",
            )
            self.assertEqual(
                updater.load_status(
                    state / updater.STATUS.name, production=False
                )["state"],
                "CURRENT",
            )

    def test_run_once_redacts_client_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state, geoip, config, enabled = self.runtime_layout(root)
            with self.assertRaisesRegex(OSError, "SECRET"):
                updater.run_once(
                    now=10,
                    transaction_id="c" * 32,
                    production=False,
                    state_root=state,
                    geoip_root=geoip,
                    config=config,
                    enabled_path=enabled,
                    client=lambda staging, unused: (_ for _ in ()).throw(
                        OSError("SECRET provider response")
                    ),
                )
            status = updater.load_status(
                state / updater.STATUS.name, production=False
            )
            self.assertEqual(status["reason"], "client")
            self.assertNotIn("SECRET", str(status))

    def test_cli_failure_is_bounded(self):
        output = io.StringIO()
        with unittest.mock.patch.object(
            updater, "run_once", side_effect=OSError("SECRET")
        ), contextlib.redirect_stderr(output):
            self.assertEqual(updater.main(["run"]), 1)
        self.assertEqual(output.getvalue().strip(), "GeoIP update failed")

    def test_redacted_status_is_bounded_and_atomic(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            path = root / "status.json"
            data = updater.status_document(
                "FAILED", "metadata", 12, "a" * 32
            )
            updater.save_status(path, data, production=False)
            stored = __import__("json").loads(path.read_text())
            self.assertEqual(stored, data)
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            self.assertNotIn("credential", path.read_text())

    def test_status_rejects_inconsistent_reason(self):
        with self.assertRaisesRegex(ValueError, "status reason"):
            updater.status_document("CURRENT", "client", 10)
        with self.assertRaisesRegex(ValueError, "status reason"):
            updater.status_document("FAILED", "none", 10)

    def test_journal_roundtrip_and_duplicate_rejection(self):
        state = updater.prepare(self.identity(), 10)
        self.assertEqual(updater.decode_journal(updater.encode_journal(state)), state)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            updater.decode_journal(b'{"schema":1,"schema":1}')

    def test_publication_order_and_retry_after_interruption(self):
        state = updater.prepare(self.identity(), 10)
        saved = []
        calls = []

        def save(value):
            saved.append(updater.decode_journal(updater.encode_journal(value)))

        def interrupt(item, identity):
            calls.append(item)
            if item == "asn":
                raise OSError("injected interruption")

        with self.assertRaises(OSError):
            updater.publish_transaction(state, interrupt, save, 11)
        interrupted = saved[-1]
        self.assertEqual(interrupted["published"], ["country"])
        self.assertEqual(interrupted["next_index"], 1)
        completed = updater.publish_transaction(
            interrupted, lambda item, identity: calls.append(item), save, 12
        )
        self.assertEqual(calls, ["country", "asn", "asn", "provenance"])
        self.assertEqual(completed["phase"], "COMPLETED")

    def test_verification_precedes_completed_journal(self):
        state = updater.prepare(self.identity(), 10)
        saved = []
        with self.assertRaisesRegex(RuntimeError, "consumer rejected"):
            updater.publish_transaction(
                state,
                lambda item, identity: None,
                lambda value: saved.append(
                    updater.decode_journal(updater.encode_journal(value))
                ),
                11,
                verify=lambda identity: (_ for _ in ()).throw(
                    RuntimeError("consumer rejected")
                ),
            )
        self.assertEqual(saved[-1]["phase"], "PUBLISHING")
        self.assertEqual(saved[-1]["published"], list(updater.ITEMS))

    def test_execute_recovers_failed_verification_in_reverse_order(self):
        state = updater.prepare(self.identity(), 10)
        current = [state]
        published = []
        restored = []
        statuses = []

        def save(value):
            current[0] = updater.decode_journal(
                updater.encode_journal(value)
            )

        with self.assertRaisesRegex(ValueError, "new pair invalid"):
            updater.execute_transaction(
                state,
                lambda item, identity: published.append(item),
                lambda item, identity: restored.append(item),
                save,
                lambda: current[0],
                lambda identity: (_ for _ in ()).throw(
                    ValueError("new pair invalid")
                ),
                lambda identity: True,
                statuses.append,
                11,
            )
        self.assertEqual(published, list(updater.ITEMS))
        self.assertEqual(restored, list(reversed(updater.ITEMS)))
        self.assertEqual(current[0]["phase"], "RESTORED")
        self.assertEqual(statuses[-1]["state"], "RECOVERED")

    def test_execute_reports_recovery_failure_without_exception_text(self):
        state = updater.prepare(self.identity(), 10)
        current = [state]
        statuses = []

        def save(value):
            current[0] = updater.decode_journal(
                updater.encode_journal(value)
            )

        def publish(item, identity):
            if item == "asn":
                raise OSError("SECRET download response")

        with self.assertRaisesRegex(RuntimeError, "recovery failed"):
            updater.execute_transaction(
                state,
                publish,
                lambda item, identity: (_ for _ in ()).throw(
                    OSError("SECRET retained path")
                ),
                save,
                lambda: current[0],
                lambda identity: True,
                lambda identity: True,
                statuses.append,
                11,
            )
        self.assertEqual(statuses[-1]["reason"], "recovery")
        self.assertNotIn("SECRET", str(statuses))

    def test_restart_recovery_verifies_previous_pair(self):
        state = updater.prepare(self.identity(), 10)
        state.update(
            phase="PUBLISHING",
            next_index=2,
            published=["country", "asn"],
            updated_at=11,
        )
        restored = []
        saved = []
        verified = []
        statuses = []
        result = updater.recover_incomplete(
            state,
            lambda item, identity: restored.append(item),
            lambda value: saved.append(value.copy()),
            lambda identity: verified.append(identity),
            statuses.append,
            12,
        )
        self.assertEqual(result["phase"], "RESTORED")
        self.assertEqual(restored, ["asn", "country"])
        self.assertEqual(verified, [self.identity()])
        self.assertEqual(statuses[-1]["state"], "RECOVERED")

    def test_recovery_is_reverse_order_and_retryable(self):
        state = updater.prepare(self.identity(), 10)
        state.update(phase="PUBLISHING", next_index=2,
                     published=["country", "asn"], updated_at=11)
        saved = []
        calls = []
        def save(value):
            saved.append(updater.decode_journal(updater.encode_journal(value)))
        def interrupt(item, identity):
            calls.append(item)
            if item == "country":
                raise OSError("injected recovery interruption")
        with self.assertRaises(OSError):
            updater.recover_transaction(state, interrupt, save, 12)
        interrupted = saved[-1]
        self.assertEqual(interrupted["restored"], ["asn"])
        restored = updater.recover_transaction(
            interrupted, lambda item, identity: calls.append(item), save, 13
        )
        self.assertEqual(calls, ["asn", "country", "country"])
        self.assertEqual(restored["phase"], "RESTORED")

    def test_terminal_and_tampered_journals_rejected(self):
        state = updater.prepare(self.identity(), 10)
        state["next_index"] = 1
        with self.assertRaises(ValueError):
            updater.validate_journal(state)
        completed = updater.prepare(self.identity(), 10)
        completed.update(phase="COMPLETED", next_index=2,
                         published=["country", "asn"])
        with self.assertRaises(ValueError):
            updater.validate_journal(completed)

    def test_durable_journal_roundtrip_and_replacement(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            path = root / "transaction.json"
            first = updater.prepare(self.identity(), 10)
            updater.save_journal(path, first, production=False)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(updater.load_journal(path, production=False), first)
            second = dict(first, phase="PUBLISHING", updated_at=11)
            updater.save_journal(path, second, production=False)
            self.assertEqual(updater.load_journal(path, production=False), second)
            self.assertFalse((root / "transaction.json.tmp").exists())

    def test_journal_rejects_symlink_hardlink_and_residue(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            real = root / "real"
            real.write_bytes(updater.encode_journal(updater.prepare(self.identity(), 10)))
            real.chmod(0o600)
            link = root / "transaction.json"
            link.symlink_to(real)
            with self.assertRaises(ValueError):
                updater.load_journal(link, production=False)
            link.unlink()
            os.link(real, link)
            with self.assertRaises(ValueError):
                updater.load_journal(link, production=False)
            link.unlink()
            residue = root / "transaction.json.tmp"
            residue.write_text("interrupted")
            with self.assertRaises(FileExistsError):
                updater.save_journal(link, updater.prepare(self.identity(), 10),
                                     production=False)

    def test_journal_rejects_unsafe_directory_and_mode(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            root.chmod(0o750)
            with self.assertRaisesRegex(ValueError, "directory mode"):
                updater.save_journal(
                    root / "transaction.json", updater.prepare(self.identity(), 10),
                    production=False,
                )

    def test_identity_bound_publish_retry_and_restore(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "staged"
            destination = root / "active"
            retained = root / "retained"
            source.write_bytes(b"new database")
            destination.write_bytes(b"old database")
            retained.write_bytes(b"old database")
            for path in (source, destination, retained):
                path.chmod(0o644)
            old = hashlib.sha256(b"old database").hexdigest()
            new = hashlib.sha256(b"new database").hexdigest()
            self.assertTrue(updater.publish_bound(
                source.resolve(), destination.resolve(), new, old,
                production=False,
            ))
            self.assertFalse(updater.publish_bound(
                source.resolve(), destination.resolve(), new, old,
                production=False,
            ))
            self.assertTrue(updater.restore_bound(
                retained.resolve(), destination.resolve(), new, old,
                production=False,
            ))
            self.assertEqual(destination.read_bytes(), b"old database")

    def test_publication_rejects_drift_and_residue(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "staged"
            destination = root / "active"
            source.write_bytes(b"new")
            destination.write_bytes(b"foreign")
            source.chmod(0o644)
            destination.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "identity mismatch"):
                updater.publish_bound(
                    source.resolve(), destination.resolve(),
                    hashlib.sha256(b"new").hexdigest(),
                    hashlib.sha256(b"old").hexdigest(), production=False,
                )
            destination.write_bytes(b"old")
            residue = root / ".active.keepwatch-new"
            residue.write_bytes(b"residue")
            with self.assertRaises(FileExistsError):
                updater.publish_bound(
                    source.resolve(), destination.resolve(),
                    hashlib.sha256(b"new").hexdigest(),
                    hashlib.sha256(b"old").hexdigest(), production=False,
                )

    def test_restore_removes_only_bound_new_file(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "active"
            destination.write_bytes(b"new")
            destination.chmod(0o644)
            new = hashlib.sha256(b"new").hexdigest()
            self.assertTrue(updater.restore_bound(
                Path(temporary) / "unused", destination.resolve(), new, None,
                production=False,
            ))
            self.assertFalse(destination.exists())

    def test_retains_complete_previous_publication(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            root.chmod(0o700)
            paths = {}
            for name in updater.ITEMS:
                path = root / (name + ".active")
                path.write_bytes(name.encode())
                path.chmod(0o644)
                paths[name] = path
            retained = root / "retained"
            result = updater.retain_previous(
                paths, retained, production=False
            )
            for name in updater.ITEMS:
                expected = hashlib.sha256(name.encode()).hexdigest()
                self.assertEqual(
                    result["previous_" + name + "_sha256"], expected
                )
                copy = retained / name
                self.assertEqual(copy.read_bytes(), name.encode())
                self.assertEqual(copy.stat().st_mode & 0o777, 0o600)

    def test_retention_rejects_partial_previous_pair(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            root.chmod(0o700)
            country = root / "country"
            country.write_bytes(b"country")
            country.chmod(0o644)
            paths = {
                "country": country,
                "asn": root / "missing-asn",
                "provenance": root / "missing-provenance",
            }
            with self.assertRaisesRegex(
                ValueError, "Incomplete previous"
            ):
                updater.retain_previous(
                    paths, root / "retained", production=False
                )

    def test_first_publication_needs_no_retained_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            root.chmod(0o700)
            retained = root / "retained"
            result = updater.retain_previous(
                {
                    name: root / (name + ".missing")
                    for name in updater.ITEMS
                },
                retained,
                production=False,
            )
            self.assertFalse(retained.exists())
            self.assertEqual(set(result.values()), {None})

    def test_updater_lock_is_exclusive(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            root.chmod(0o700)
            path = root / "update.lock"
            with updater.updater_lock(path, production=False):
                descriptor = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
                self.addCleanup(os.close, descriptor)
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(
                        descriptor,
                        fcntl.LOCK_EX | fcntl.LOCK_NB,
                    )
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_updater_lock_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            root.chmod(0o700)
            target = root / "target"
            target.write_text("")
            (root / "update.lock").symlink_to(target)
            with self.assertRaises(OSError):
                with updater.updater_lock(
                    root / "update.lock", production=False
                ):
                    pass

    def retained(self, root, name, stamp):
        directory = root / name
        directory.mkdir(mode=0o700)
        for item in updater.ITEMS:
            path = directory / item
            path.write_bytes((name + item).encode())
            path.chmod(0o600)
        os.utime(directory, ns=(stamp, stamp))
        return directory

    def test_retention_prunes_only_oldest_verified_transactions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            root.chmod(0o700)
            names = [format(index, "032x") for index in range(6)]
            for index, name in enumerate(names):
                self.retained(root, name, index + 1)
            self.assertEqual(
                updater.prune_retained(root, keep=4, production=False),
                names[:2],
            )
            self.assertEqual(
                {item.name for item in root.iterdir()}, set(names[2:])
            )

    def test_retention_refuses_all_cleanup_on_unknown_residue(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            root.chmod(0o700)
            names = [format(index, "032x") for index in range(5)]
            for index, name in enumerate(names):
                self.retained(root, name, index + 1)
            (root / names[-1] / "foreign").write_text("block")
            with self.assertRaisesRegex(ValueError, "inventory"):
                updater.prune_retained(root, keep=4, production=False)
            self.assertEqual(
                {item.name for item in root.iterdir()}, set(names)
            )


if __name__ == "__main__":
    unittest.main()
