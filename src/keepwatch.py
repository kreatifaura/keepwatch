"""Read-only Keepwatch operational CLI."""

import argparse
import datetime as dt
import ipaddress
import json
import math
import os
import stat
import re
import shutil
import subprocess
import time

from pathlib import Path

import aggregates
import daily_report
import notifications

MAX_STATE = 16 * 1024 * 1024

COMPONENTS = (
    "guardian", "unifi", "security", "traffic",
    "auth", "backup", "daily-report",
)

DAEMONS = ("guardian", "unifi")

TIMERS = (
    "security", "traffic", "auth", "ssh-collector",
    "backup", "backup-check", "backup-report",
    "logrotate", "daily-report",
)


def safe(value, limit=100):
    return "".join(
        c if c.isprintable() else "?"
        for c in str(value)
    )[:limit]


def mapping(value):
    return value if isinstance(value, dict) else {}


def count(value):
    return value if type(value) is int and value >= 0 else None


def number(value):
    if (
        type(value) in (int, float)
        and math.isfinite(value)
    ):
        return value
    return None


def read_json(path, limit=MAX_STATE):
    fd = None

    try:
        fd = os.open(
            str(path),
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
        )

        info = os.fstat(fd)

        if not stat.S_ISREG(info.st_mode):
            return "INVALID FILE TYPE", {}

        if info.st_size > limit:
            return "TOO LARGE", {}

        with os.fdopen(fd, "rb") as f:
            fd = None
            raw = f.read(limit + 1)

        if len(raw) > limit:
            return "TOO LARGE", {}

        def reject_constant(value):
            raise ValueError("Non-finite JSON constant")

        data = json.loads(
            raw, parse_constant=reject_constant
        )

        if not isinstance(data, dict):
            return "INVALID", {}

        return "AVAILABLE", data

    except FileNotFoundError:
        return "MISSING", {}
    except PermissionError:
        return "ACCESS DENIED", {}
    except (ValueError, UnicodeError, RecursionError):
        return "INVALID", {}
    except OSError:
        return "UNREADABLE", {}
    finally:
        if fd is not None:
            os.close(fd)


def state_dir(name):
    """Name of a component's directory under /var/lib, and of its unit."""
    # The HTTPS watchdog is the one component whose directory and unit are
    # not "keepwatch-" plus its component name. Spell it out, so that renaming
    # the prefix renames this name and the installed one the same way.
    return "keepwatch" if name == "guardian" else "keepwatch-" + name


def state(root, name):
    return read_json(
        root / state_dir(name) / "state.json"
    )


def command(args):
    try:
        p = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )

        if p.returncode != 0:
            return None

        return p.stdout.strip()

    except (OSError, subprocess.TimeoutExpired):
        return None


def unit_status(unit):
    output = command([
        "/usr/bin/systemctl", "show", unit,
        "--property=LoadState",
        "--property=ActiveState",
        "--property=SubState",
    ])

    if output is None:
        return {"status": "UNKNOWN"}

    allowed = {
        "LoadState", "ActiveState", "SubState"
    }

    result = {}

    for line in output.splitlines():
        key, sep, value = line.partition("=")

        if sep and key in allowed:
            result[key] = safe(value, 40)

    return result or {"status": "UNKNOWN"}


def queues(root):
    result = {}

    for name in COMPONENTS:
        status, data = state(root, name)
        pending = data.get("outbox")
        photo_pending = data.get("photo_outbox")

        delivery = mapping(data.get("delivery"))
        photo_delivery = mapping(data.get("photo_delivery"))
        photo_status = mapping(data.get("photo_status"))
        delivery_status = delivery.get("status")
        result[name] = {
            "state": status,
            "pending": (
                len(pending)
                if isinstance(pending, list)
                else None
            ),
            "delivery": {
                "status": (
                    delivery_status
                    if delivery_status in ("pending", "sending", "accepted")
                    else "UNKNOWN"
                ),
                "attempts": count(delivery.get("attempts")),
                "ambiguous_retries": count(
                    delivery.get("ambiguous_retries")
                ),
                "may_duplicate": (
                    count(delivery.get("ambiguous_retries")) or 0
                ) > 0,
            },
            "photos": {
                "pending": (
                    len(photo_pending)
                    if isinstance(photo_pending, list)
                    else 0
                ),
                "status": (
                    photo_delivery.get("status")
                    if photo_delivery.get("status") in
                    ("pending", "sending", "accepted")
                    else "UNKNOWN"
                ),
                "attempts": count(photo_delivery.get("attempts")),
                "ambiguous_retries": count(
                    photo_delivery.get("ambiguous_retries")
                ),
                "last_failure": safe(
                    photo_status.get("last_failure"), 32
                ),
                "dropped": count(data.get("photo_dropped")) or 0,
            },
        }

    return result


def host_status():
    used = None

    try:
        disk = shutil.disk_usage("/")
        usable = disk.used + disk.free

        if usable:
            used = round(100 * disk.used / usable, 2)
    except OSError:
        pass

    selinux = command(["/usr/sbin/getenforce"])

    return {
        "disk_used_pct": used,
        "selinux": (
            selinux if selinux in (
                "Enforcing", "Permissive", "Disabled"
            ) else "UNKNOWN"
        ),
    }


def status_view(root):
    units = {}

    for name in DAEMONS:
        unit = state_dir(name) + ".service"
        units[unit] = unit_status(unit)

    for name in TIMERS:
        for suffix in (".timer", ".service"):
            unit = "keepwatch-" + name + suffix
            units[unit] = unit_status(unit)

    failed = [
        name for name, item in units.items()
        if item.get("ActiveState") == "failed"
    ]

    unknown = [
        name for name, item in units.items()
        if item.get("LoadState") != "loaded"
        or not item.get("ActiveState")
    ]

    inactive_required = [
        name for name, item in units.items()
        if (
            name.endswith(".timer")
            or name in (
                "keepwatch.service",
                "keepwatch-unifi.service",
            )
        )
        and item.get("LoadState") == "loaded"
        and item.get("ActiveState") not in (
            None, "active"
        )
    ]

    pending = queues(root)

    return {
        "units": units,
        "failed_monitored_units": failed,
        "unknown_monitored_units": unknown,
        "inactive_required_units": inactive_required,
        "host": host_status(),
        "notification_summary": {
            "known_pending": sum(
                item["pending"]
                for item in pending.values()
                if item["pending"] is not None
            ),
            "unknown_queues": sum(
                item["pending"] is None
                for item in pending.values()
            ),
        },
        "notification_queues": pending,
    }


def health_view(root, now):
    status, data = state(root, "guardian")
    targets = mapping(data.get("targets"))

    totals = {
        "reachable": 0,
        "failed": 0,
        "unknown": 0,
    }

    results = {}

    for index, (name, item) in enumerate(targets.items()):
        item = mapping(item)

        if not daily_report.fresh(
            item.get("checked"), now, 180
        ):
            value = "unknown"
        elif item.get("ok") is True:
            value = "reachable"
        elif item.get("ok") is False:
            value = "failed"
        else:
            value = "unknown"

        totals[value] += 1

        if index < 50:
            results[safe(name)] = value

    return {
        "state": status,
        "observations": (
            "AVAILABLE" if targets else "UNKNOWN"
        ),
        "totals": totals,
        "targets": results,
        "omitted": max(0, len(targets) - 50),
        "scope": "Latest observations, not 24h uptime",
    }


def unifi_view(root, now):
    status, data = state(root, "unifi")
    devices = mapping(data.get("devices"))

    valid = (
        data.get("latest_poll") == "SUCCESS"
        and daily_report.fresh(
            data.get("devices_checked"), now, 420
        )
        and bool(devices)
    )

    network_valid = (
        data.get("latest_poll") == "SUCCESS"
        and bool(data.get("baseline"))
        and daily_report.fresh(
            data.get("network_checked"), now, 720
        )
    )

    lan = "UNKNOWN"

    if network_valid:
        lan = (
            "MATCH"
            if data.get("network") == data.get("baseline")
            else "DRIFT"
        )

    return {
        "state": status,
        "latest_poll": (
            data["latest_poll"]
            if data.get("latest_poll")
                in ("SUCCESS", "FAILED", "ERROR")
            else "UNKNOWN"
        ),
        "inventory_fresh": valid,
        "device_count": len(devices) if valid else None,
        "online": (
            sum(v == "ONLINE" for v in devices.values())
            if valid else None
        ),
        "lan": lan,
        "devices": {
            safe(k): (
                v if v in ("ONLINE", "OFFLINE")
                else "OTHER"
            )
            for k, v in list(devices.items())[:50]
        } if valid else {},
    }


def incidents_view(root, name):
    status, data = state(root, name)

    allowed = (
        ("cpu", "memory", "disk", "swap",
         "rx", "tx", "rx_ratio", "tx_ratio", "errors")
        if name == "security"
        else ("rps", "client_per_min", "4xx", "5xx",
              "429", "log_mb", "coverage", "unavailable")
    )

    alerts = mapping(data.get("alerts"))
    incidents = mapping(data.get("incidents"))
    result = {}

    for key in allowed:
        alert = mapping(alerts.get(key))
        level = alert.get("level")

        if level not in ("warning", "critical"):
            continue

        incident = mapping(incidents.get(key))

        result[key] = {
            "level": level,
            "peak": number(incident.get("peak")),
            "first_observed": number(
                incident.get("first_observed")
            ),
            "partial": incident.get("partial") is True,
        }

    return {
        "state": status,
        "active": result,
        "scope": "Persisted incident state; not a live probe",
    }


def historical_view(history, section):
    data = mapping(history.get(section))

    keys = {
        "traffic": ("requests", "4xx", "5xx", "429"),
        "ssh": ("preauth", "failure", "known",
                "unknown", "root"),
        "audit": ("login", "login_failed", "sensitive"),
        "host": (),
    }[section]

    samples = count(data.get("samples"))
    counts = mapping(data.get("counts"))

    return {
        "coverage": (
            "OBSERVED" if data.get("coverage") == "observed"
            else "PARTIAL"
        ),
        "samples": samples,
        "gaps": count(data.get("gaps")),
        "counts": {
            key: count(counts.get(key, 0)) if samples else None
            for key in keys
        },
        "peaks": {
            key: number(
                mapping(data.get("peaks")).get(key)
            )
            for key in ("cpu", "memory", "disk", "swap")
        } if section == "host" else {},
    }


def coverage_reasons_view(data):
    allowed = {
        "ssh": (
            "collector_unavailable", "journal_gap",
            "connection_capacity",
        ),
        "audit": (
            "api_unavailable", "response_limit", "ordering",
            "moving_snapshot", "pagination_discontinuity",
            "pagination_limit",
        ),
    }
    stored = mapping(data.get("coverage_reasons"))
    result = {}
    for component, reasons in allowed.items():
        group = mapping(stored.get(component))
        result[component] = {}
        for reason in reasons:
            item = mapping(group.get(reason))
            occurrences = count(item.get("count"))
            if occurrences:
                result[component][reason] = {
                    "count": occurrences,
                    "last": number(item.get("last")),
                }
    return result


THREAT_REASONS = (
    "policy_invalid", "coverage_partial", "clock_regression", "capacity",
)
THREAT_FAMILIES = ("ssh_auth", "authentik_login")


def threat_view(data, now):
    """Observe-only proposals: bounded fields, no raw evidence."""
    stored = mapping(data.get("threat"))
    policy = stored.get("policy")
    result = {
        "mode": "OBSERVE ONLY",
        "policy": policy if policy in ("ACTIVE", "DISABLED", "INVALID")
        else "DISABLED",
        "active_proposals": 0,
        "proposals": [],
        "reasons": {},
    }
    reasons = mapping(stored.get("reasons"))
    for reason in THREAT_REASONS:
        item = mapping(reasons.get(reason))
        occurrences = count(item.get("count"))
        if occurrences:
            result["reasons"][reason] = {
                "count": occurrences, "last": number(item.get("last")),
            }
    records = []
    for record in mapping(stored.get("proposals")).values():
        record = mapping(record)
        state_value = record.get("state")
        identifier = record.get("id")
        target = record.get("target")
        if (state_value not in ("PROPOSED", "EXPIRED")
                or not isinstance(identifier, str)
                or re.fullmatch(r"[0-9a-f]{32}", identifier) is None):
            continue
        try:
            target = str(ipaddress.ip_address(target))
        except (TypeError, ValueError):
            continue
        families = mapping(record.get("families"))
        records.append({
            "id": identifier[:12],
            "target": target,
            "state": state_value,
            "families": {
                key: count(families.get(key)) for key in THREAT_FAMILIES
                if count(families.get(key))
            },
            "first_observed": number(record.get("first")),
            "last_observed": number(record.get("last")),
            "expires": number(record.get("expires")),
        })
    records.sort(key=lambda item: -(item["last_observed"] or 0))
    result["active_proposals"] = sum(
        item["state"] == "PROPOSED" for item in records
    )
    result["proposals"] = records[:32]
    return result


def history_view(root, now):
    end = aggregates.boundary(now)

    return daily_report.historical_snapshot(
        root, aggregates.shift_boundary(end, -1), now
    )


def maintenance_view(root, now):
    backup = daily_report.snapshot(
        root, "backup", now, 2400
    )

    rotation = daily_report.snapshot(
        root, "logrotate", now, 420
    )

    incidents = backup.get("active_incidents")

    if isinstance(incidents, (list, dict)):
        incidents = len(incidents)
    else:
        incidents = count(incidents)

    return {
        "backup_status": (
            backup["job_status"]
            if backup.get("job_status") in (
                "SUCCESS", "FAILED", "ERROR"
            ) else "UNKNOWN"
        ),
        "backup_age_hours": number(
            backup.get("age_hours")
        ),
        "backup_active_incidents": incidents,
        "restore_verified": False,
        "logrotate_check": (
            "SUCCESS"
            if rotation.get("check_success") is True
            else "FAILED"
            if rotation.get("check_success") is False
            else "UNKNOWN"
        ),
    }


def corrections_view(root):
    status, data = state(root, "daily-report")
    windows = mapping(data.get("correction_windows"))
    result = []

    for key, value in windows.items():
        if not re.fullmatch(r"[0-9]{1,12}", key):
            continue

        end = int(key)

        if not aggregates.is_boundary(end):
            continue

        item = mapping(value)

        result.append({
            "window_end": end,
            "revision": count(item.get("revision")),
            "last_revision": number(
                item.get("last_revision")
            ),
            "next_check": number(
                item.get("next_check")
            ),
        })

    return {
        "state": status,
        "queued_window_end": number(
            data.get("queued_end")
        ),
        "windows": sorted(
            result,
            key=lambda item: item["window_end"],
        )[-3:],
    }


def known_login_alerts_view(config):
    """Whether known-IP SSH logins still reach Telegram (they are always counted)."""
    status, data = read_json(config / "auth.json", 65536)
    if status != "AVAILABLE":
        return "UNKNOWN"
    if data.get("notify_known_ssh_logins", True) is False:
        return "OFF (Telegram muted; still logged and counted)"
    return "ON"


def credentials_view(config, now):
    status, data = read_json(
        config / "auth.json", 65536
    )

    result = {
        "state": status,
        "expiry": "UNKNOWN",
        "rotation_due": None,
        "days_until_rotation": None,
        "scope": "Configured lifecycle, not token validity",
    }

    if status != "AVAILABLE":
        return result

    today = dt.datetime.fromtimestamp(
        now, notifications.display_timezone()
    ).date()

    try:
        expiry = data["token_expiry"]

        if expiry is None:
            result["expiry"] = "DISABLED"
        else:
            result["expiry"] = (
                dt.date.fromisoformat(expiry).isoformat()
            )

        if (
            expiry is None
            or "token_last_rotated" in data
            or "token_rotation_days" in data
        ):
            last = dt.date.fromisoformat(
                data["token_last_rotated"]
            )

            interval = data["token_rotation_days"]

            if (
                type(interval) is not int
                or not 1 <= interval <= 365
                or last > today
            ):
                raise ValueError("Invalid rotation settings")

            due = last + dt.timedelta(days=interval)

            result["rotation_due"] = due.isoformat()
            result["days_until_rotation"] = (
                due - today
            ).days

    except (KeyError, TypeError, ValueError, OverflowError):
        result["state"] = "INVALID CONFIGURATION"

    return result


RELEASE_METADATA = Path("/etc/keepwatch/release.json")
GEOIP_UPDATE_STATUS = Path("/var/lib/keepwatch-geoip-update/status.json")


def version_view():
    path = RELEASE_METADATA
    status, data = read_json(path, 65536)

    release = data.get("version")
    commit = data.get("commit")

    return {
        "metadata": status,
        "version": (
            release
            if isinstance(release, str)
            and re.fullmatch(
                r"v[0-9.]+(?:-rc[0-9]+)?", release
            )
            else "UNVERIFIED"
        ),
        "commit": (
            commit
            if isinstance(commit, str)
            and re.fullmatch(r"[0-9a-f]{40}", commit)
            else "UNVERIFIED"
        ),
    }


def geoip_update_view():
    status, data = read_json(GEOIP_UPDATE_STATUS, 4096)
    result = {
        "status_file": status,
        "state": "UNKNOWN",
        "reason": "unknown",
        "updated_at": None,
        "transaction_id": None,
        "scope": "Updater status; no credential or database contents",
    }
    if status != "AVAILABLE" or set(data) != {
        "schema", "state", "reason", "updated_at", "transaction_id"
    } or data.get("schema") != 1:
        return result
    state_value = data.get("state")
    reason = data.get("reason")
    updated = number(data.get("updated_at"))
    transaction_id = data.get("transaction_id")
    if state_value not in {"IDLE", "UPDATING", "CURRENT", "FAILED", "RECOVERED"}:
        return result
    if reason not in {
        "none", "client", "inventory", "metadata", "publication",
        "recovery", "unsafe_state", "busy",
    }:
        return result
    if not (
        (state_value in {"IDLE", "UPDATING", "CURRENT"} and reason == "none")
        or (state_value == "FAILED" and reason != "none")
        or (state_value == "RECOVERED" and reason == "recovery")
    ):
        return result
    if updated is None or not (
        transaction_id is None or (
            isinstance(transaction_id, str)
            and re.fullmatch(r"[a-f0-9]{32}", transaction_id)
        )
    ):
        return result
    result.update({
        "state": state_value,
        "reason": reason,
        "updated_at": updated,
        "transaction_id": transaction_id,
    })
    return result


BANS_LIMIT = 1000
BANS_STALE = 300
BAN_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
BAN_COUNTRY_CODE = re.compile(r"[A-Z]{2}")
BAN_COUNTRY_NAME = re.compile(r"[A-Za-z0-9 .,'()&-]{1,80}")


def ban_address(value):
    if not isinstance(value, str) or len(value) > 90:
        return None
    try:
        if "-" in value:
            low, high = value.split("-", 1)
            return str(ipaddress.ip_address(low)) + "-" + str(ipaddress.ip_address(high))
        if "/" in value:
            return str(ipaddress.ip_network(value, strict=True))
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def ban_text(value, pattern):
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def ban_entry(item, kind, now):
    if not isinstance(item, dict):
        return None
    address = ban_address(item.get("address"))
    where = ban_text(item.get("set" if kind == "permanent" else "jail"), BAN_NAME)
    first = number(item.get("first_seen"))
    if address is None or where is None or first is None or first > now + 60:
        return None
    code = ban_text(item.get("country_code"), BAN_COUNTRY_CODE)
    entry = {
        "address": address,
        "first_seen": first,
        "country_code": code,
        "country_name": ban_text(item.get("country_name"), BAN_COUNTRY_NAME) if code else None,
        "country_state": item.get("country_state") if item.get("country_state") in {"RESOLVED", "PENDING", "UNAVAILABLE"} else "UNAVAILABLE",
    }
    if kind == "permanent":
        entry["set"] = where
        entry["persisted"] = item.get("persisted") if type(item.get("persisted")) is bool else None
    else:
        duration = item.get("duration")
        entry["jail"] = where
        entry["banned_at"] = number(item.get("banned_at"))
        entry["duration"] = duration if type(duration) is int and -1 <= duration <= 10 ** 9 else None
        entry["expires_at"] = number(item.get("expires_at"))
    return entry


def ban_section(data, kind, now):
    section = data.get(kind) if isinstance(data.get(kind), dict) else {}
    result = {
        "state": section.get("state") if section.get("state") in {"AVAILABLE", "UNAVAILABLE"} else "UNKNOWN",
        "total": 0,
        "invalid": 0,
        "truncated": False,
        "countries": {},
        "entries": [],
    }
    groups = section.get("sets" if kind == "permanent" else "jails")
    summary = []
    for group in groups if isinstance(groups, list) else []:
        name = ban_text(group.get("name"), BAN_NAME) if isinstance(group, dict) else None
        if name is None:
            continue
        item = {"name": name}
        for key in ("count", "persisted", "bantime"):
            value = group.get(key)
            if key in group:
                item[key] = value if type(value) is int and -1 <= value <= 10 ** 9 else None
        if kind == "permanent":
            item["state"] = group.get("state") if group.get("state") in {"AVAILABLE", "MISSING"} else "UNKNOWN"
        summary.append(item)
    result["sets" if kind == "permanent" else "jails"] = summary[:16]
    entries = []
    raw = section.get("entries")
    for item in raw if isinstance(raw, list) else []:
        entry = ban_entry(item, kind, now)
        if entry is None:
            result["invalid"] += 1
            continue
        entries.append(entry)
        code = entry["country_code"] or "??"
        result["countries"][code] = result["countries"].get(code, 0) + 1
    key = (lambda e: e["first_seen"]) if kind == "permanent" else (lambda e: e["banned_at"] or e["first_seen"])
    entries.sort(key=key, reverse=True)
    result["total"] = len(entries)
    result["truncated"] = len(entries) > BANS_LIMIT
    result["entries"] = entries[:BANS_LIMIT]
    return result


def bans_view(now, path):
    status, data = read_json(path, 16 * 1024 * 1024)
    result = {"state_file": status, "state": "UNKNOWN", "generated_at": None}
    if status != "AVAILABLE" or data.get("schema") != 1:
        return result
    generated = number(data.get("generated_at"))
    if generated is None or generated > now + 60:
        return result
    geoip = data.get("geoip") if isinstance(data.get("geoip"), dict) else {}
    result.update({
        "state": "STALE" if now - generated > BANS_STALE else "CURRENT",
        "generated_at": generated,
        "geoip": {
            "state": geoip.get("state") if geoip.get("state") in {"AVAILABLE", "MISSING", "UNAVAILABLE"} else "UNKNOWN",
            "database": "GeoLite2-Country",
            "built_at": number(geoip.get("built_at")),
        },
        "permanent": ban_section(data, "permanent", now),
        "temporary": ban_section(data, "temporary", now),
    })
    return result


def doctor_view(root, config, now):
    profile_status, profile = read_json(config / "standalone.json", 4096)
    if profile_status != "MISSING":
        if (profile_status != "AVAILABLE" or type(profile.get("schema")) is not int
                or profile["schema"] != 1 or profile.get("profile") != "host-monitoring"
                or set(profile) - {"schema", "profile", "timezone", "daily_report",
                                   "backup", "traffic", "logrotate", "auth", "unifi",
                                   "watchdog", "bans", "geoip", "portal"}
                or any(type(profile.get(name, False)) is not bool
                       for name in ("daily_report", "backup", "traffic", "logrotate",
                                    "auth", "unifi", "watchdog", "bans", "geoip", "portal"))
                or (profile.get("logrotate") and not profile.get("traffic"))
                or not isinstance(profile.get("timezone", "SGT"), str)):
            raise ValueError("Invalid standalone profile")
        service = unit_status("keepwatch-security.service")
        timer = unit_status("keepwatch-security.timer")
        state_status = state(root, "security")[0]
        monitoring = "UNKNOWN"
        if service.get("LoadState") == timer.get("LoadState") == "loaded":
            if timer.get("ActiveState") == "active":
                monitoring = "ACTIVE"
            elif (timer.get("ActiveState") == service.get("ActiveState") == "inactive"
                    and state_status == "MISSING"):
                monitoring = "STAGED"
        state_files = dict.fromkeys(COMPONENTS, "NOT INSTALLED")
        state_files["security"] = state_status
        units = {"keepwatch-security.service": service, "keepwatch-security.timer": timer}
        if profile.get("daily_report"):
            state_files["daily-report"] = state(root, "daily-report")[0]
            for unit in ("keepwatch-daily-report.service", "keepwatch-daily-report.timer"):
                units[unit] = unit_status(unit)
        if profile.get("backup"):
            state_files["backup"] = state(root, "backup")[0]
            for name in ("backup", "backup-check", "backup-report"):
                for suffix in (".service", ".timer"):
                    unit = "keepwatch-" + name + suffix
                    units[unit] = unit_status(unit)
        if profile.get("traffic"):
            state_files["traffic"] = state(root, "traffic")[0]
            for name in ("traffic", "logrotate"):
                if profile.get(name):
                    for suffix in (".service", ".timer"):
                        unit = "keepwatch-" + name + suffix
                        units[unit] = unit_status(unit)
        if profile.get("auth"):
            state_files["auth"] = state(root, "auth")[0]
            for name in ("auth", "ssh-collector"):
                for suffix in (".service", ".timer"):
                    unit = "keepwatch-" + name + suffix
                    units[unit] = unit_status(unit)
        if profile.get("unifi"):
            state_files["unifi"] = state(root, "unifi")[0]
            for unit in ("keepwatch-unifi.service", "keepwatch-unifi-init.service"):
                units[unit] = unit_status(unit)
        if profile.get("watchdog"):
            state_files["guardian"] = state(root, "guardian")[0]
            units["keepwatch.service"] = unit_status("keepwatch.service")
        for selected, name, filename in (
            ("bans", "ban-collector", "bans.json"),
            ("geoip", "geoip-update", "status.json"),
        ):
            state_files[name] = "NOT INSTALLED"
            if profile.get(selected):
                state_files[name] = read_json(root / ("keepwatch-" + name) / filename)[0]
                for suffix in (".service", ".timer"):
                    unit = "keepwatch-" + name + suffix
                    units[unit] = unit_status(unit)
        state_files["portal-feed"] = "NOT INSTALLED"
        if profile.get("portal"):
            state_files["portal-feed"] = read_json(
                root / "keepwatch-portal-feed" / "envelope.json"
            )[0]
            for name in ("portal-feed", "portal-push"):
                for suffix in (".service", ".timer"):
                    unit = "keepwatch-" + name + suffix
                    units[unit] = unit_status(unit)
        return {
            "profile": profile["profile"],
            "display_timezone": profile.get("timezone", "SGT"),
            "monitoring": monitoring,
            "state_files": state_files,
            "units": units,
            "host": host_status(),
        }

    return {
        "state_files": {
            name: state(root, name)[0]
            for name in COMPONENTS
        },
        "credentials": credentials_view(config, now),
        "host": host_status(),
        "maintenance": maintenance_view(root, now),
        "version": version_view(),
        "recovery_guard_present": (
            root / "keepwatch-report-recovery" /
            "maintenance.active"
        ).exists(),
    }


def collect(name, root, config, now):
    if name == "status":
        return status_view(root)

    if name == "health":
        return health_view(root, now)

    if name == "unifi":
        return unifi_view(root, now)

    if name == "backup":
        return maintenance_view(root, now)

    if name == "outbox":
        return queues(root)

    if name == "corrections":
        return corrections_view(root)

    if name == "credentials":
        return credentials_view(config, now)

    if name == "version":
        return version_view()

    if name == "geoip-update":
        return geoip_update_view()

    if name == "doctor":
        return doctor_view(root, config, now)

    if name == "bans":
        return bans_view(now, root / "keepwatch-ban-collector" / "bans.json")

    if name == "report":
        return {
            "preview": daily_report.render(root, now)
        }

    if name in ("security", "traffic"):
        result = incidents_view(root, name)
        history = history_view(root, now)

        result["previous_24h"] = historical_view(
            history,
            "host" if name == "security" else "traffic",
        )

        return result

    if name == "auth":
        history = history_view(root, now)
        _, auth_state = state(root, "auth")

        return {
            "ssh": historical_view(history, "ssh"),
            "authentik": historical_view(history, "audit"),
            "coverage_reasons": coverage_reasons_view(auth_state),
            "threat_proposals": threat_view(auth_state, now),
            "known_login_alerts": known_login_alerts_view(config),
        }

    raise ValueError("Unsupported command")


COMMANDS = (
    "status", "health", "security", "traffic",
    "auth", "unifi", "backup", "report",
    "corrections", "outbox", "credentials",
    "doctor", "version", "geoip-update", "bans",
)


def format_timestamp(value):
    if number(value) is None:
        return "UNKNOWN"

    try:
        return notifications.timestamp(value)
    except (ValueError, OverflowError, OSError):
        return "UNKNOWN"


def display_value(key, value, parent=None, section=None):
    if value is None:
        return "UNKNOWN"

    if type(value) is bool:
        return "YES" if value else "NO"

    if key in (
        "first_observed", "last_observed", "expires",
        "window_end", "last_revision",
        "next_check", "queued_window_end",
    ):
        return format_timestamp(value)

    if key == "disk_used_pct":
        return notifications.format_value(value, "%")

    if key == "backup_age_hours":
        return notifications.format_value(value, "hours")

    if key == "peak":
        catalogue = (
            notifications.SECURITY_METRICS
            if section == "security"
            else notifications.TRAFFIC_METRICS
            if section == "traffic"
            else {}
        )

        metric = catalogue.get(parent)

        if isinstance(metric, (tuple, list)) and len(metric) >= 2:
            return notifications.format_value(value, metric[1])

        # Explicit fallback for known resource metrics.
        if parent in ("cpu", "memory", "disk", "swap"):
            return notifications.format_value(value, "%")

    if parent == "peaks" and key in (
        "cpu", "memory", "disk", "swap"
    ):
        return notifications.format_value(value, "%")

    if type(value) is int:
        return f"{value:,}"

    if type(value) is float:
        return f"{value:,.2f}"

    return safe(value)


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="keepwatch",
        description="Read-only Keepwatch operational CLI",
        allow_abbrev=False,
    )

    p.add_argument("command", choices=COMMANDS)

    p.add_argument(
        "--json", action="store_true",
        help="Machine-readable JSON output",
    )

    p.add_argument(
        "--root", type=Path,
        default=Path("/var/lib"),
    )

    p.add_argument(
        "--config", type=Path,
        default=Path("/etc/keepwatch"),
    )

    args = p.parse_args(argv)
    now = time.time()

    try:
        data = collect(
            args.command, args.root, args.config, now
        )
        if args.json:
            observed_at = notifications.timestamp(now)
    except (ValueError, TypeError, KeyError,
            AttributeError, OSError, OverflowError):
        if args.json:
            print(json.dumps({
                "command": args.command,
                "error": "Unable to assess monitoring data safely",
            }))
        else:
            print("Unable to assess monitoring data safely.")
        return 2

    if args.json:
        print(json.dumps({
            "command": args.command,
            "observed_at": observed_at,
            "data": data,
        }, indent=2, ensure_ascii=True, allow_nan=False))

    elif args.command == "report":
        # Remove terminal control characters.
        print(chr(10).join(
            safe(line, 1000)
            for line in data["preview"].splitlines()
        ))

    else:
        print("KEEPWATCH — " + args.command.upper())
        print(notifications.timestamp(now))
        print()

        def display(value, indent=0, parent=None):
            prefix = " " * indent

            if isinstance(value, dict):
                if not value:
                    print(prefix + "(none)")

                for key, item in value.items():
                    if isinstance(item, (dict, list)):
                        print(prefix + safe(key) + ":")
                        display(item, indent + 2, key)
                    else:
                        text = display_value(
                            key, item, parent, args.command
                        )
                        print(prefix + safe(key) + ": " + text)

            elif isinstance(value, list):
                if not value:
                    print(prefix + "(none)")

                for item in value:
                    if isinstance(item, (dict, list)):
                        display(item, indent, parent)
                    else:
                        print(prefix + "- " + safe(item))

        display(data)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
