"""Bounded historical report reconciliation."""

import copy
import math

import aggregates
import daily_report
import notifications

HORIZON = 48 * 3600
CHECK_INTERVAL = 30 * 60
REVISION_INTERVAL = 60 * 60
MAX_WINDOWS = 3
MAX_OUTBOX = 7

LABELS = {
    "traffic": "HTTP traffic",
    "ssh": "SSH",
    "audit": "Authentik audit",
    "host": "Host metrics",
}

COUNTS = {
    "traffic": {
        "requests": "Total requests",
        "4xx": "HTTP 4xx",
        "5xx": "HTTP 5xx",
        "429": "HTTP 429",
    },
    "ssh": {
        "preauth": "Pre-auth activity",
        "failure": "Failed connections",
        "known": "Known-source logins",
        "unknown": "Unknown-source logins",
        "root": "Root logins",
    },
    "audit": {
        "login": "Successful logins",
        "login_failed": "Failed logins",
        "sensitive": "Sensitive events",
    },
    "host": {},
}

PEAKS = ("cpu", "memory", "disk", "swap")


def valid_count(value):
    return type(value) is int and value >= 0


def valid_peak(value):
    return (
        type(value) in (int, float)
        and math.isfinite(value)
        and 0 <= value <= 100
    )


def remember(state, end, history, now):
    """Retain immutable original and comparison snapshots."""
    windows = state.setdefault("correction_windows", {})
    key = str(end)

    if key not in windows:
        windows[key] = {
            "original": copy.deepcopy(history),
            "reported": copy.deepcopy(history),
            "revision": 0,
            "last_revision": now,
            "next_check": now + CHECK_INTERVAL,
        }

    prune(state, now)


def prune(state, now):
    windows = state.setdefault("correction_windows", {})

    eligible = [
        key for key in windows
        if 0 < len(key) <= 12 and key.isascii() and key.isdigit()
        and 0 <= now - int(key) <= HORIZON
        and aggregates.is_boundary(int(key))
    ]

    keep = set(
        sorted(eligible, key=int)[-MAX_WINDOWS:]
    )

    for key in list(windows):
        if key not in keep:
            del windows[key]


def reconcile(previous, current):
    """Compare valid observed values without inventing missing data."""
    revised = copy.deepcopy(previous)
    findings = []

    for section, label in LABELS.items():
        before = previous.get(section, {})
        after = current.get(section, {})

        # Missing or unreadable historical data is not zero.
        if not valid_count(after.get("samples")):
            continue

        if after["samples"] == 0:
            continue

        old_samples = before.get("samples", 0)

        # Replaced/reset historical buckets need investigation,
        # not an automatic numerical correction.
        if not valid_count(old_samples):
            continue

        if after["samples"] < old_samples:
            continue

        old_gaps = before.get("gaps", 0)
        new_gaps = after.get("gaps")

        if not (
            valid_count(old_gaps)
            and valid_count(new_gaps)
        ):
            continue

        if new_gaps < old_gaps:
            continue

        old_counts = before.get("counts", {})
        new_counts = after.get("counts", {})

        if old_samples:
            decreases = {
                key for key in COUNTS[section]
                if valid_count(old_counts.get(key, 0))
                and valid_count(new_counts.get(key, 0))
                and new_counts.get(key, 0)
                    < old_counts.get(key, 0)
            }

            if decreases:
                if section != "ssh" or decreases != {"preauth"}:
                    continue

                old_pre = old_counts.get("preauth", 0)
                new_pre = new_counts.get("preauth", 0)
                old_fail = old_counts.get("failure", 0)
                new_fail = new_counts.get("failure", 0)

                if not all(
                    valid_count(v) for v in
                    (old_pre, new_pre, old_fail, new_fail)
                ):
                    continue

                if new_fail - old_fail < old_pre - new_pre:
                    continue

        target = revised.setdefault(section, {})
        changes = []

        for key, description in COUNTS[section].items():
            new = after.get("counts", {}).get(key, 0)

            if not valid_count(new):
                continue

            old = (
                before.get("counts", {}).get(key, 0)
                if old_samples else None
            )

            if old is not None and not valid_count(old):
                continue

            if old != new:
                old_text = (
                    f"{old:,}"
                    if old is not None else "UNKNOWN"
                )

                changes.append(
                    f"{description}: {old_text} → {new:,}"
                )

                target.setdefault("counts", {})[key] = new

        if section == "host":
            for key in PEAKS:
                old = before.get("peaks", {}).get(key)
                new = after.get("peaks", {}).get(key)

                if not valid_peak(new):
                    continue

                # Historical peaks cannot legitimately decrease
                # under the current aggregate implementation.
                if valid_peak(old) and new <= old:
                    continue

                old_text = (
                    f"{old:.2f}%"
                    if valid_peak(old) else "UNKNOWN"
                )

                changes.append(
                    f"{key.upper()} peak: "
                    f"{old_text} → {new:.2f}%"
                )

                target.setdefault("peaks", {})[key] = new

        if new_gaps > old_gaps:
            changes.append(
                f"Recorded gaps: {old_gaps} → {new_gaps}"
            )

            target["gaps"] = new_gaps
            target["coverage"] = "partial"

        if changes:
            target["samples"] = after["samples"]

            findings.append(label)
            findings.extend("- " + item for item in changes)

            findings.append(
                "Coverage: "
                + target.get("coverage", "partial").upper()
            )

    return revised, findings


def message(end, revision, findings, now):
    lines = [
        "ℹ️ Keepwatch — Report Correction",
        notifications.timestamp(now),
        "",
        "Reporting window:",
        notifications.timestamp(aggregates.shift_boundary(end, -1)),
        "to " + notifications.timestamp(end),
        "",
        f"Revision {revision}",
        "",
        *findings,
        "",
        "Historical observations revised.",
        "Original report retained.",
        "Additional observations do not establish "
        "complete historical coverage.",
    ]

    return chr(10).join(lines)


def assess(state, root, now, fit):
    """Queue corrections and update checkpoints together."""
    previous_keys = set(
        state.get("correction_windows", {})
    )
    prune(state, now)
    windows = state["correction_windows"]
    changed = previous_keys != set(windows)

    for key in sorted(windows, key=int):
        if len(state["outbox"]) >= MAX_OUTBOX:
            break

        window = windows[key]

        if now < window["next_check"]:
            continue

        if now - window["last_revision"] < REVISION_INTERVAL:
            continue

        end = int(key)

        current = daily_report.historical_snapshot(
            root, aggregates.shift_boundary(end, -1), now
        )

        revised, findings = reconcile(
            window["reported"], current
        )

        window["next_check"] = now + CHECK_INTERVAL
        changed = True

        if not findings:
            continue

        revision = window["revision"] + 1

        text = fit(message(
            end, revision, findings, now
        ))

        state["outbox"].append(text)

        window.update(
            reported=revised,
            revision=revision,
            last_revision=now,
        )

    return changed
