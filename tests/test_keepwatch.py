import contextlib
import copy
import hashlib
import io
import json
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

import keepwatch
import notifications

NOW = 1795075200


class TestKeepwatch(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_standalone_doctor_distinguishes_staged_and_omitted_modules(self):
        (self.root / "standalone.json").write_text(
            '{"schema":1,"profile":"host-monitoring"}'
        )
        with patch.object(keepwatch, "unit_status", return_value={
            "LoadState": "loaded", "ActiveState": "inactive",
        }), patch.object(keepwatch, "host_status", return_value={}):
            result = keepwatch.doctor_view(self.root, self.root, NOW)
        self.assertEqual(result["monitoring"], "STAGED")
        self.assertEqual(result["state_files"]["security"], "MISSING")
        self.assertEqual(result["state_files"]["unifi"], "NOT INSTALLED")

    def test_standalone_doctor_lists_selected_daily_report(self):
        (self.root / "standalone.json").write_text(
            '{"schema":1,"profile":"host-monitoring","daily_report":true}'
        )
        with patch.object(keepwatch, "unit_status", return_value={}), patch.object(
            keepwatch, "host_status", return_value={}
        ):
            result = keepwatch.doctor_view(self.root, self.root, NOW)
        self.assertEqual(result["state_files"]["daily-report"], "MISSING")
        self.assertIn("keepwatch-daily-report.timer", result["units"])
        self.assertEqual(result["state_files"]["traffic"], "NOT INSTALLED")

    def write(self, name, data):
        directory = self.root / keepwatch.state_dir(name)
        directory.mkdir(exist_ok=True)
        path = directory / "state.json"
        path.write_text(json.dumps(data))
        return path

    def test_missing_state(self):
        status, data = keepwatch.state(self.root, "auth")
        self.assertEqual(status, "MISSING")
        self.assertEqual(data, {})

    def test_version_uses_production_metadata_path(self):
        path = self.root / "release.json"
        path.write_text(json.dumps({
            "version": "v1.4.2",
            "commit": "a" * 40,
        }))
        with patch.object(
            keepwatch, "RELEASE_METADATA", path
        ):
            self.assertEqual(keepwatch.version_view(), {
                "metadata": "AVAILABLE",
                "version": "v1.4.2",
                "commit": "a" * 40,
            })

    def test_version_accepts_full_release_manifest(self):
        path = self.root / "release.json"
        path.write_text(json.dumps({
            "version": "v1.4.3",
            "commit": "b" * 40,
            "files": ["x" * 5000],
        }))
        self.assertGreater(path.stat().st_size, 4096)
        with patch.object(keepwatch, "RELEASE_METADATA", path):
            result = keepwatch.version_view()
        self.assertEqual(result["metadata"], "AVAILABLE")
        self.assertEqual(result["version"], "v1.4.3")
        self.assertEqual(result["commit"], "b" * 40)

    def test_production_metadata_location(self):
        self.assertEqual(
            keepwatch.RELEASE_METADATA,
            Path("/etc/keepwatch/release.json"),
        )

    def test_geoip_update_view_is_allowlisted(self):
        path = self.root / "geoip-status.json"
        path.write_text(json.dumps({
            "schema": 1,
            "state": "FAILED",
            "reason": "metadata",
            "updated_at": NOW,
            "transaction_id": "a" * 32,
        }))
        with patch.object(keepwatch, "GEOIP_UPDATE_STATUS", path):
            result = keepwatch.geoip_update_view()
        self.assertEqual(result["state"], "FAILED")
        self.assertEqual(result["reason"], "metadata")
        self.assertNotIn("path", result)

    def test_geoip_update_view_rejects_unknown_fields(self):
        path = self.root / "geoip-status.json"
        path.write_text(json.dumps({
            "schema": 1,
            "state": "CURRENT",
            "reason": "none",
            "updated_at": NOW,
            "transaction_id": None,
            "credential": "secret",
        }))
        with patch.object(keepwatch, "GEOIP_UPDATE_STATUS", path):
            result = keepwatch.geoip_update_view()
        self.assertEqual(result["state"], "UNKNOWN")
        self.assertNotIn("secret", json.dumps(result))

    def test_invalid_json(self):
        path = self.root / "bad.json"
        path.write_text("not json")
        self.assertEqual(
            keepwatch.read_json(path)[0], "INVALID"
        )

    def test_non_dictionary(self):
        path = self.root / "bad.json"
        path.write_text("[]")
        self.assertEqual(
            keepwatch.read_json(path)[0], "INVALID"
        )

    def test_oversized_state(self):
        path = self.root / "large.json"
        path.write_text("x" * 100)

        self.assertEqual(
            keepwatch.read_json(path, 10)[0], "TOO LARGE"
        )

    def test_permission_denied(self):
        with patch.object(
            keepwatch.os, "open", side_effect=PermissionError
        ):
            self.assertEqual(
                keepwatch.read_json(self.root / "x")[0],
                "ACCESS DENIED",
            )

    def test_outbox_payload_not_exposed(self):
        self.write("auth", {
            "outbox": ["SECRET-MESSAGE", "another"],
            "photo_outbox": [{"caption": "SECRET-CAPTION"}],
            "photo_status": {"last_failure": "transport"},
        })

        result = keepwatch.queues(self.root)

        self.assertEqual(result["auth"]["pending"], 2)
        self.assertNotIn(
            "SECRET-MESSAGE", json.dumps(result)
        )
        self.assertEqual(result["auth"]["photos"]["pending"], 1)
        self.assertEqual(
            result["auth"]["photos"]["last_failure"], "transport"
        )
        self.assertNotIn("SECRET-CAPTION", json.dumps(result))

    def test_unknown_queue_not_zero(self):
        result = keepwatch.queues(self.root)
        self.assertIsNone(result["auth"]["pending"])

    def test_fresh_health(self):
        self.write("guardian", {
            "targets": {
                "service": {
                    "ok": True,
                    "checked": notifications.timestamp(NOW),
                }
            }
        })

        result = keepwatch.health_view(self.root, NOW)
        self.assertEqual(result["totals"]["reachable"], 1)

    def test_stale_health(self):
        self.write("guardian", {
            "targets": {
                "service": {
                    "ok": True,
                    "checked": notifications.timestamp(
                        NOW - 1000
                    ),
                }
            }
        })

        result = keepwatch.health_view(self.root, NOW)
        self.assertEqual(result["totals"]["unknown"], 1)
        self.assertEqual(result["totals"]["reachable"], 0)

    def test_failed_health(self):
        self.write("guardian", {
            "targets": {
                "service": {
                    "ok": False,
                    "checked": notifications.timestamp(NOW),
                }
            }
        })

        result = keepwatch.health_view(self.root, NOW)
        self.assertEqual(result["totals"]["failed"], 1)

    def test_unifi_stale(self):
        self.write("unifi", {
            "devices": {"gateway": "ONLINE"},
            "latest_poll": "SUCCESS",
        })

        result = keepwatch.unifi_view(self.root, NOW)
        self.assertIsNone(result["online"])
        self.assertEqual(result["lan"], "UNKNOWN")

    def test_unifi_fresh(self):
        stamp = notifications.timestamp(NOW)

        self.write("unifi", {
            "devices": {"gateway": "ONLINE"},
            "latest_poll": "SUCCESS",
            "devices_checked": stamp,
            "network_checked": stamp,
            "network": {"subnet": "test"},
            "baseline": {"subnet": "test"},
        })

        result = keepwatch.unifi_view(self.root, NOW)
        self.assertEqual(result["online"], 1)
        self.assertEqual(result["lan"], "MATCH")

    def test_incidents(self):
        self.write("security", {
            "alerts": {"disk": {"level": "warning"}},
            "incidents": {"disk": {"peak": 85}},
        })

        result = keepwatch.incidents_view(
            self.root, "security"
        )

        self.assertEqual(result["active"]["disk"]["peak"], 85)

    def test_historical_missing_counts(self):
        result = keepwatch.historical_view({}, "traffic")

        self.assertIsNone(result["counts"]["requests"])
        self.assertEqual(result["coverage"], "PARTIAL")

    def test_historical_observed_zero(self):
        result = keepwatch.historical_view({
            "traffic": {
                "samples": 10,
                "counts": {},
                "coverage": "observed",
            }
        }, "traffic")

        self.assertEqual(result["counts"]["5xx"], 0)

    def test_auth_coverage_reasons_are_bounded_and_redacted(self):
        self.write("auth", {
            "coverage_reasons": {
                "audit": {
                    "pagination_limit": {"count": 3, "last": NOW},
                    "SECRET": {"count": 99, "last": NOW},
                },
                "ssh": {
                    "journal_gap": {"count": 2, "last": NOW},
                },
            },
        })
        result = keepwatch.collect("auth", self.root, self.root, NOW)
        self.assertEqual(
            result["coverage_reasons"]["audit"]["pagination_limit"]["count"],
            3,
        )
        self.assertNotIn("SECRET", json.dumps(result))

    def test_credentials_redaction(self):
        (self.root / "auth.json").write_text(json.dumps({
            "token_expiry": None,
            "token_last_rotated": "2026-11-19",
            "token_rotation_days": 90,
            "token": "DO-NOT-EXPOSE",
        }))

        result = keepwatch.credentials_view(self.root, NOW)

        self.assertEqual(
            result["rotation_due"], "2027-02-17"
        )

        self.assertNotIn(
            "DO-NOT-EXPOSE", json.dumps(result)
        )

    def test_invalid_rotation(self):
        (self.root / "auth.json").write_text(json.dumps({
            "token_expiry": None,
            "token_last_rotated": "2026-11-19",
            "token_rotation_days": 0,
        }))

        result = keepwatch.credentials_view(self.root, NOW)

        self.assertEqual(
            result["state"], "INVALID CONFIGURATION"
        )

    def test_correction_payload_redaction(self):
        self.write("daily-report", {
            "correction_windows": {
                "864000": {
                    "revision": 2,
                    "original": {"secret": "SECRET"},
                }
            }
        })

        result = keepwatch.corrections_view(self.root)

        self.assertEqual(result["windows"][0]["revision"], 2)
        self.assertNotIn("SECRET", json.dumps(result))

    def test_systemd_unavailable(self):
        with patch.object(keepwatch, "command", return_value=None):
            self.assertEqual(
                keepwatch.unit_status("keepwatch-auth.timer"),
                {"status": "UNKNOWN"},
            )

    def test_subprocess_timeout(self):
        import subprocess

        with patch.object(
            keepwatch.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired("test", 5),
        ):
            self.assertIsNone(keepwatch.command(["test"]))

    def test_terminal_control_sanitisation(self):
        value = keepwatch.safe("hello" + chr(27) + "[31m")
        self.assertNotIn(chr(27), value)

    def test_json_output(self):
        out = io.StringIO()

        with contextlib.redirect_stdout(out):
            code = keepwatch.main([
                "outbox", "--json",
                "--root", str(self.root),
            ])

        data = json.loads(out.getvalue())

        self.assertEqual(code, 0)
        self.assertEqual(data["command"], "outbox")

    def test_read_only_state(self):
        path = self.write("auth", {"outbox": ["pending"]})
        before = hashlib.sha256(path.read_bytes()).hexdigest()

        keepwatch.queues(self.root)
        keepwatch.history_view(self.root, NOW)

        after = hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(before, after)

    def test_all_commands_safe_on_empty_inventory(self):
        with patch.object(keepwatch, "command", return_value=None):
            for name in keepwatch.COMMANDS:
                with self.subTest(command=name):
                    result = keepwatch.collect(
                        name, self.root, self.root, NOW
                    )
                    self.assertIsInstance(result, dict)



    def test_symlink_rejected(self):
        target = self.root / "target.json"
        target.write_text('{"value": 1}')

        link = self.root / "link.json"
        link.symlink_to(target)

        self.assertNotEqual(
            keepwatch.read_json(link)[0], "AVAILABLE"
        )

    def test_directory_rejected(self):
        self.assertEqual(
            keepwatch.read_json(self.root)[0],
            "INVALID FILE TYPE",
        )

    def test_fifo_rejected(self):
        import os
        path = self.root / "fifo"
        os.mkfifo(path)

        self.assertEqual(
            keepwatch.read_json(path)[0],
            "INVALID FILE TYPE",
        )

    def test_nonfinite_json_rejected(self):
        path = self.root / "invalid.json"
        path.write_text('{"value": NaN}')

        self.assertEqual(
            keepwatch.read_json(path)[0], "INVALID"
        )

    def test_human_timestamp(self):
        self.assertEqual(
            keepwatch.format_timestamp(NOW),
            notifications.timestamp(NOW),
        )

    def test_invalid_timestamp(self):
        self.assertEqual(
            keepwatch.format_timestamp(1e100), "UNKNOWN"
        )

    def test_disk_units(self):
        self.assertEqual(
            keepwatch.display_value(
                "disk_used_pct", 75
            ),
            "75.00%",
        )

    def test_disk_incident_units(self):
        self.assertEqual(
            keepwatch.display_value(
                "peak", 85, "disk", "security"
            ),
            "85.00%",
        )

    def test_boolean_format(self):
        self.assertEqual(
            keepwatch.display_value("fresh", True), "YES"
        )

    def test_all_twenty_units_assessed(self):
        with patch.object(
            keepwatch, "unit_status",
            return_value={
                "LoadState": "loaded",
                "ActiveState": "active",
            },
        ), patch.object(
            keepwatch, "host_status", return_value={}
        ):
            result = keepwatch.status_view(self.root)

        self.assertEqual(len(result["units"]), 20)

    def test_failed_oneshot_reported(self):
        def observe(unit):
            return {
                "LoadState": "loaded",
                "ActiveState": (
                    "failed"
                    if unit == "keepwatch-auth.service"
                    else "active"
                ),
            }

        with patch.object(
            keepwatch, "unit_status", side_effect=observe
        ), patch.object(
            keepwatch, "host_status", return_value={}
        ):
            result = keepwatch.status_view(self.root)

        self.assertIn(
            "keepwatch-auth.service",
            result["failed_monitored_units"],
        )

    def test_inactive_oneshot_is_not_failure(self):
        def observe(unit):
            return {
                "LoadState": "loaded",
                "ActiveState": (
                    "inactive"
                    if unit == "keepwatch-auth.service"
                    else "active"
                ),
            }

        with patch.object(
            keepwatch, "unit_status", side_effect=observe
        ), patch.object(
            keepwatch, "host_status", return_value={}
        ):
            result = keepwatch.status_view(self.root)

        self.assertEqual(
            result["failed_monitored_units"], []
        )
        self.assertEqual(
            result["inactive_required_units"], []
        )

    def test_unknown_units_not_healthy(self):
        with patch.object(
            keepwatch, "unit_status",
            return_value={"status": "UNKNOWN"},
        ), patch.object(
            keepwatch, "host_status", return_value={}
        ):
            result = keepwatch.status_view(self.root)

        self.assertEqual(
            len(result["unknown_monitored_units"]), 20
        )

    def test_json_error_response(self):
        output = io.StringIO()

        with patch.object(
            keepwatch, "collect",
            side_effect=ValueError,
        ), contextlib.redirect_stdout(output):
            code = keepwatch.main(["health", "--json"])

        self.assertEqual(code, 2)
        self.assertIn(
            "error", json.loads(output.getvalue())
        )

    def test_empty_dictionary_label(self):
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            keepwatch.main([
                "corrections",
                "--root", str(self.root),
            ])

        self.assertIn("(none)", output.getvalue())


if __name__ == "__main__":
    unittest.main()
