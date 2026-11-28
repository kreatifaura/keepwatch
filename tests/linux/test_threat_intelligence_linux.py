"""Genuine Linux/root checks for threat-intelligence publication controls."""

import json
import hashlib
import importlib.util
import os
import sys
import tempfile
import unittest
import multiprocessing
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

import threat_intelligence_collector as collector

spec = importlib.util.spec_from_file_location(
    "geoip_updater_linux", ROOT / "scripts/geoip-updater.py"
)
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


DISPOSABLE = Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()
ENABLED = (
    os.environ.get("KEEPWATCH_LINUX_INTEGRATION") == "1"
    and sys.platform.startswith("linux")
    and os.geteuid() == 0
    and DISPOSABLE
)


@unittest.skipUnless(
    ENABLED, "requires explicit disposable root Linux integration environment"
)
class TestThreatIntelligenceLinux(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir="/root")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.root.chmod(0o750)

    def test_root_marker_and_durable_publication(self):
        marker = self.root / "threat-intelligence.enabled"
        descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        os.close(descriptor)
        os.chown(marker, 0, 0)
        os.chmod(marker, 0o640)
        self.assertTrue(collector.enabled(marker))

        output = self.root / "intelligence.json"
        collector.save(output, {"version": 1, "sources": {}})
        info = output.lstat()
        self.assertEqual(info.st_uid, 0)
        self.assertEqual(info.st_nlink, 1)
        self.assertEqual(info.st_mode & 0o777, 0o640)
        self.assertEqual(json.loads(output.read_text())["version"], 1)

        marker.unlink()
        marker.symlink_to(output)
        with self.assertRaises(ValueError):
            collector.enabled(marker)

        country = self.root / "country.mmdb"
        asn = self.root / "asn.mmdb"
        country.write_bytes(b"country database")
        asn.write_bytes(b"asn database")
        for path in (country, asn):
            os.chown(path, 0, 0)
            os.chmod(path, 0o644)
        data = {
            "schema": 1, "provider": "MaxMind", "license": "GeoLite2-EULA",
            "databases": {},
        }
        for name, path, edition in (
            ("country", country, "GeoLite2-Country"),
            ("asn", asn, "GeoLite2-ASN"),
        ):
            raw = path.read_bytes()
            data["databases"][name] = {
                "path": str(path), "edition": edition,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "size": len(raw), "build_epoch": 1795075200,
            }
        with patch.object(collector, "COUNTRY_DB", country), patch.object(
            collector, "ASN_DB", asn
        ):
            self.assertTrue(collector.validate_provenance(data, 1795075200))
            country.write_bytes(b"replacement")
            with self.assertRaisesRegex(ValueError, "mismatch"):
                collector.validate_provenance(data, 1795075200)

    def test_root_journal_replacement_and_link_rejection(self):
        journal_root = self.root / "journal"
        journal_root.mkdir(mode=0o700)
        os.chown(journal_root, 0, 0)
        path = journal_root / "transaction.json"
        identity = {
            "transaction_id": "a" * 32,
            "country_sha256": "b" * 64,
            "asn_sha256": "c" * 64,
            "provenance_sha256": "d" * 64,
            "previous_country_sha256": "e" * 64,
            "previous_asn_sha256": "f" * 64,
            "previous_provenance_sha256": "0" * 64,
        }
        first = updater.prepare(identity, 10)
        updater.save_journal(path, first)
        info = path.lstat()
        self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o777),
                         (0, 0, 0o600))
        second = dict(first, phase="PUBLISHING", updated_at=11)
        updater.save_journal(path, second)
        self.assertEqual(updater.load_journal(path), second)
        hardlink = journal_root / "hardlink"
        os.link(path, hardlink)
        with self.assertRaises(ValueError):
            updater.load_journal(path)

    def test_root_retention_binds_complete_previous_pair(self):
        active = self.root / "active"
        active.mkdir(mode=0o700)
        os.chown(active, 0, 0)
        retained_root = self.root / "retained"
        retained_root.mkdir(mode=0o700)
        os.chown(retained_root, 0, 0)
        paths = {}
        for name in updater.ITEMS:
            path = active / name
            path.write_bytes((name + " bytes").encode())
            os.chown(path, 0, 0)
            path.chmod(0o644)
            paths[name] = path
        destination = retained_root / ("a" * 32)
        previous = updater.retain_previous(paths, destination)
        self.assertEqual(set(previous), {
            "previous_country_sha256",
            "previous_asn_sha256",
            "previous_provenance_sha256",
        })
        info = destination.lstat()
        self.assertEqual((info.st_uid, info.st_gid), (0, 0))
        self.assertEqual(info.st_mode & 0o777, 0o700)
        for name in updater.ITEMS:
            copy = destination / name
            info = copy.lstat()
            self.assertEqual((info.st_uid, info.st_gid), (0, 0))
            self.assertEqual(info.st_mode & 0o777, 0o600)
            self.assertEqual(info.st_nlink, 1)

    def test_root_lock_and_bounded_retention_pruning(self):
        lock_root = self.root / "lock"
        lock_root.mkdir(mode=0o700)
        os.chown(lock_root, 0, 0)
        lock = lock_root / "update.lock"
        with updater.updater_lock(lock):
            info = lock.lstat()
            self.assertEqual((info.st_uid, info.st_gid), (0, 0))
            self.assertEqual(info.st_mode & 0o777, 0o600)
        retained = self.root / "retention"
        retained.mkdir(mode=0o700)
        os.chown(retained, 0, 0)
        names = [format(index, "032x") for index in range(5)]
        for index, name in enumerate(names):
            directory = retained / name
            directory.mkdir(mode=0o700)
            os.chown(directory, 0, 0)
            for item in updater.ITEMS:
                path = directory / item
                path.write_bytes((name + item).encode())
                os.chown(path, 0, 0)
                path.chmod(0o600)
            os.utime(directory, ns=(index + 1, index + 1))
        self.assertEqual(updater.prune_retained(retained, keep=4), names[:1])
        self.assertFalse((retained / names[0]).exists())

    def test_process_termination_leaves_recoverable_update_journal(self):
        journal_root = self.root / "crash-journal"
        journal_root.mkdir(mode=0o700)
        os.chown(journal_root, 0, 0)
        journal = journal_root / "transaction.json"
        identity = {
            "transaction_id": "1" * 32,
            "country_sha256": "2" * 64,
            "asn_sha256": "3" * 64,
            "provenance_sha256": "4" * 64,
            "previous_country_sha256": "5" * 64,
            "previous_asn_sha256": "6" * 64,
            "previous_provenance_sha256": "7" * 64,
        }
        state = updater.prepare(identity, 10)

        def crash_publish():
            def publish(item, unused_identity):
                if item == "asn":
                    os._exit(47)
            updater.publish_transaction(
                state,
                publish,
                lambda value: updater.save_journal(journal, value),
                11,
            )

        process = multiprocessing.Process(target=crash_publish)
        process.start()
        process.join(10)
        self.assertEqual(process.exitcode, 47)
        interrupted = updater.load_journal(journal)
        self.assertEqual(interrupted["phase"], "PUBLISHING")
        self.assertEqual(interrupted["published"], ["country"])
        restored = []
        statuses = []
        result = updater.recover_incomplete(
            interrupted,
            lambda item, unused_identity: restored.append(item),
            lambda value: updater.save_journal(journal, value),
            lambda unused_identity: True,
            statuses.append,
            12,
        )
        self.assertEqual(result["phase"], "RESTORED")
        self.assertEqual(restored, ["country"])
        self.assertEqual(
            updater.load_journal(journal)["phase"], "RESTORED"
        )
        self.assertEqual(statuses[-1]["state"], "RECOVERED")

    def test_root_prepares_resumable_filesystem_transaction(self):
        staging_root = self.root / "staging"
        retained_root = self.root / "prepared-retained"
        active_root = self.root / "prepared-active"
        state_root = self.root / "prepared-state"
        for directory in (
            staging_root, retained_root, active_root, state_root
        ):
            directory.mkdir(mode=0o700)
            os.chown(directory, 0, 0)
        transaction_id = "8" * 32
        staging = staging_root / transaction_id
        staging.mkdir(mode=0o700)
        os.chown(staging, 0, 0)
        for name in (updater.COUNTRY, updater.ASN):
            path = staging / name
            path.write_bytes(name.encode())
            os.chown(path, 0, 0)
            path.chmod(0o644)
        active = {}
        for name in updater.ITEMS:
            path = active_root / name
            path.write_bytes(("old-" + name).encode())
            os.chown(path, 0, 0)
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
        )
        paths = updater.ensure_prepared_filesystem(
            state,
            staging_root=staging_root,
            retained_root=retained_root,
            active=active,
        )
        self.assertEqual(
            paths["staging"]["provenance"].stat().st_mode & 0o777,
            0o644,
        )
        self.assertEqual(
            updater.load_journal(journal)["phase"], "PREPARED"
        )

    def test_root_terminal_history_and_staging_reconciliation(self):
        staging_root = self.root / "terminal-staging"
        history_root = self.root / "terminal-history"
        state_root = self.root / "terminal-state"
        for directory in (staging_root, history_root, state_root):
            directory.mkdir(mode=0o700)
            os.chown(directory, 0, 0)
        transaction_id = "9" * 32
        staging = staging_root / transaction_id
        staging.mkdir(mode=0o700)
        os.chown(staging, 0, 0)
        identity = {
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
            path.write_bytes(("new-" + name).encode())
            os.chown(path, 0, 0)
            path.chmod(0o644)
            identity[name + "_sha256"] = hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
        state = updater.prepare(identity, 10)
        state.update(
            phase="COMPLETED", updated_at=11, next_index=3,
            published=list(updater.ITEMS),
        )
        journal = state_root / "transaction.json"
        updater.save_journal(journal, state)
        history = updater.reconcile_terminal(
            journal,
            state,
            staging_root=staging_root,
            history_root=history_root,
        )
        self.assertFalse(journal.exists())
        self.assertFalse(staging.exists())
        self.assertEqual(updater.load_journal(history), state)
        info = history.lstat()
        self.assertEqual((info.st_uid, info.st_gid), (0, 0))
        self.assertEqual(info.st_mode & 0o777, 0o600)

    def test_root_reconciles_only_safe_unbound_staging(self):
        staging_root = self.root / "unbound-staging"
        staging_root.mkdir(mode=0o700)
        os.chown(staging_root, 0, 0)
        live_id = "a" * 32
        stale_id = "b" * 32
        for transaction_id in (live_id, stale_id):
            directory = staging_root / transaction_id
            directory.mkdir(mode=0o700)
            os.chown(directory, 0, 0)
            path = directory / updater.COUNTRY
            path.write_bytes(transaction_id.encode())
            os.chown(path, 0, 0)
            path.chmod(0o644)
        identity = {
            "transaction_id": live_id,
            "country_sha256": "1" * 64,
            "asn_sha256": "2" * 64,
            "provenance_sha256": "3" * 64,
            "previous_country_sha256": None,
            "previous_asn_sha256": None,
            "previous_provenance_sha256": None,
        }
        live = updater.prepare(identity, 10)
        self.assertEqual(
            updater.reconcile_staging_root(staging_root, live),
            [stale_id],
        )
        self.assertTrue((staging_root / live_id).exists())
        self.assertFalse((staging_root / stale_id).exists())

    def test_root_consumes_official_client_lock_durably(self):
        staging = self.root / "official-client-staging"
        staging.mkdir(mode=0o700)
        os.chown(staging, 0, 0)
        for name in (updater.COUNTRY, updater.ASN):
            path = staging / name
            path.write_bytes(name.encode())
            os.chown(path, 0, 0)
            path.chmod(0o644)
        lock = staging / updater.CLIENT_LOCK
        lock.touch(mode=0o600)
        os.chown(lock, 0, 0)
        lock.chmod(0o600)

        self.assertEqual(
            set(updater.staged_databases(staging)),
            {updater.COUNTRY, updater.ASN},
        )
        self.assertFalse(lock.exists())

    def test_root_complete_pair_rollback_rejects_mixed_publication(self):
        staging_root = self.root / "rollback-staging"
        retained_root = self.root / "rollback-retained"
        active_root = self.root / "rollback-active"
        state_root = self.root / "rollback-state"
        for directory in (
            staging_root, retained_root, active_root, state_root
        ):
            directory.mkdir(mode=0o700)
            os.chown(directory, 0, 0)

        active = {
            "country": active_root / updater.COUNTRY,
            "asn": active_root / updater.ASN,
            "provenance": active_root / updater.PROVENANCE,
        }
        active["country"].write_bytes(b"old-country")
        active["asn"].write_bytes(b"old-asn")
        old_document = {
            "schema": 1,
            "provider": "MaxMind",
            "license": "GeoLite2-EULA",
            "databases": {},
        }
        for name, edition in (
            ("country", "GeoLite2-Country"),
            ("asn", "GeoLite2-ASN"),
        ):
            raw = active[name].read_bytes()
            old_document["databases"][name] = {
                "path": str(active[name]),
                "edition": edition,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "size": len(raw),
                "build_epoch": 100,
            }
        active["provenance"].write_text(
            json.dumps(old_document, sort_keys=True, separators=(",", ":"))
            + "\n"
        )
        for path in active.values():
            os.chown(path, 0, 0)
            path.chmod(0o644)

        transaction_id = "d" * 32
        staging = staging_root / transaction_id
        staging.mkdir(mode=0o700)
        os.chown(staging, 0, 0)
        for name, content in (
            (updater.COUNTRY, b"new-country"),
            (updater.ASN, b"new-asn"),
        ):
            path = staging / name
            path.write_bytes(content)
            os.chown(path, 0, 0)
            path.chmod(0o644)

        journal = state_root / "transaction.json"
        state = updater.prepare_filesystem_transaction(
            staging,
            {"edition": "GeoLite2-Country", "build_epoch": 101},
            {"edition": "GeoLite2-ASN", "build_epoch": 101},
            transaction_id,
            102,
            journal_path=journal,
            active=active,
            retained_root=retained_root,
        )
        paths = updater.ensure_prepared_filesystem(
            state,
            staging_root=staging_root,
            retained_root=retained_root,
            active=active,
        )
        publish, restore, unused_verify_new, verify_previous = (
            updater.filesystem_callbacks(
                paths["staging"], paths["retained"], active
            )
        )
        mixed_rejected = []

        def publish_and_check(item, identity):
            publish(item, identity)
            if item == "country":
                with patch.object(
                    collector, "COUNTRY_DB", active["country"]
                ), patch.object(collector, "ASN_DB", active["asn"]):
                    with self.assertRaisesRegex(ValueError, "mismatch"):
                        collector.validate_provenance(old_document, 102)
                mixed_rejected.append(True)

        def reject_new(unused_identity):
            raise ValueError("injected verification failure")

        statuses = []
        with self.assertRaisesRegex(ValueError, "injected verification"):
            updater.execute_transaction(
                state,
                publish_and_check,
                restore,
                lambda value: updater.save_journal(journal, value),
                lambda: updater.load_journal(journal),
                reject_new,
                verify_previous,
                statuses.append,
                103,
            )
        self.assertEqual(mixed_rejected, [True])
        self.assertEqual(updater.load_journal(journal)["phase"], "RESTORED")
        self.assertEqual(active["country"].read_bytes(), b"old-country")
        self.assertEqual(active["asn"].read_bytes(), b"old-asn")
        with patch.object(
            collector, "COUNTRY_DB", active["country"]
        ), patch.object(collector, "ASN_DB", active["asn"]):
            self.assertTrue(collector.validate_provenance(old_document, 103))
        self.assertEqual(statuses[-1]["state"], "RECOVERED")

    def test_root_closed_entrypoint_with_command_double(self):
        state_root = self.root / "entry-state"
        geoip_root = self.root / "entry-geoip"
        state_root.mkdir(mode=0o700)
        geoip_root.mkdir(mode=0o755)
        os.chown(state_root, 0, 0)
        os.chown(geoip_root, 0, 0)
        marker = self.root / "geoip-update.enabled"
        marker.write_text("")
        os.chown(marker, 0, 0)
        marker.chmod(0o640)
        config = self.root / "GeoIP.conf"
        config.write_text("unused command-double config")

        def client(staging, unused_config):
            for name in (updater.COUNTRY, updater.ASN):
                path = staging / name
                path.write_bytes(("test-" + name).encode())
                os.chown(path, 0, 0)
                path.chmod(0o644)

        def inspect(path, unused_address):
            return {
                "edition": (
                    "GeoLite2-Country"
                    if path.name == updater.COUNTRY
                    else "GeoLite2-ASN"
                ),
                "build_epoch": 10,
            }

        result = updater.run_once(
            now=11,
            transaction_id="c" * 32,
            state_root=state_root,
            geoip_root=geoip_root,
            config=config,
            enabled_path=marker,
            client=client,
            inspector=inspect,
        )
        self.assertEqual(result["state"], "CURRENT")
        self.assertEqual(
            updater.load_status(state_root / "status.json")["state"],
            "CURRENT",
        )
        self.assertFalse((state_root / "transaction.json").exists())
        self.assertTrue(
            (state_root / "history" / (("c" * 32) + ".json")).is_file()
        )
        for name in (
            updater.COUNTRY, updater.ASN, updater.PROVENANCE
        ):
            info = (geoip_root / name).lstat()
            self.assertEqual((info.st_uid, info.st_gid), (0, 0))
            self.assertEqual(info.st_mode & 0o777, 0o644)

        stage = self.root / "staged.mmdb"
        active = self.root / "active.mmdb"
        retained = self.root / "retained.mmdb"
        stage.write_bytes(b"new database")
        active.write_bytes(b"old database")
        retained.write_bytes(b"old database")
        for item in (stage, active, retained):
            os.chown(item, 0, 0)
            os.chmod(item, 0o644)
        old = hashlib.sha256(b"old database").hexdigest()
        new = hashlib.sha256(b"new database").hexdigest()
        self.assertTrue(updater.publish_bound(stage, active, new, old))
        self.assertFalse(updater.publish_bound(stage, active, new, old))
        self.assertTrue(updater.restore_bound(retained, active, new, old))
        self.assertEqual(active.read_bytes(), b"old database")


if __name__ == "__main__":
    unittest.main()
