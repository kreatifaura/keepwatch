"""Persistent incident metadata independent of alert transitions."""

import math

import notifications


RANK = {
    "normal": 0,
    "warning": 1,
    "critical": 2,
}


def observe(state, key, value, rule, now,
            previous_level, level, gap=False):

    incidents = state.setdefault("incidents", {})

    incident = incidents.get(key)

    # A legacy monitoring version may have recovered
    # an alert without updating incident metadata.
    if (
        incident is not None
        and previous_level == "normal"
        and incident["confirmed_at"] is not None
    ):
        incidents.pop(key, None)
        incident = None

    if (
        incident is not None
        and incident["confirmed_at"] is None
        and (
            gap
            or now < incident["last_observed"]
            or now - incident["last_observed"] > 120
        )
    ):
        incidents.pop(key, None)
        incident = None

    if not math.isfinite(value):
        if incident:
            incident["partial"] = True
        return None

    if incident is None:
        if previous_level == "normal":
            if value < rule["warning"]:
                return None

        incident = {
            "first_observed": now,
            "confirmed_at": (
                now if previous_level != "normal"
                else None
            ),
            "peak": value,
            "peak_at": now,
            "highest_level": previous_level,
            "last_observed": now,
            "gaps": 0,
            "partial": (
                previous_level != "normal"
            ),
        }

        incidents[key] = incident

    already_marked = incident.pop("gap_marked", False)

    interrupted = (
        gap
        or now < incident["last_observed"]
        or now - incident["last_observed"] > 120
        or already_marked
    )

    if interrupted:
        incident["partial"] = True

        if not already_marked:
            incident["gaps"] += 1

    if now >= incident["last_observed"]:
        incident["last_observed"] = now

    incident.pop("gap_marked", None)

    if value > incident["peak"]:
        incident["peak"] = value
        incident["peak_at"] = now

    # Discard an unconfirmed incident when its
    # initial sustained threshold is interrupted.
    if (
        incident["confirmed_at"] is None
        and previous_level == "normal"
        and level is None
        and value < rule["warning"]
    ):
        incidents.pop(key, None)
        return None

    if level in ("warning", "critical"):
        if incident["confirmed_at"] is None:
            incident["confirmed_at"] = now

        if RANK[level] > RANK[incident["highest_level"]]:
            incident["highest_level"] = level

    if level == "normal":
        result = dict(incident)
        incidents.pop(key, None)
        return result

    return dict(incident)


def mark_gap(state):
    incidents = state.get("incidents", {})

    for key, incident in list(incidents.items()):
        if incident["confirmed_at"] is None:
            incidents.pop(key, None)
        else:
            incident["partial"] = True

            if not incident.get("gap_marked"):
                incident["gaps"] += 1

            incident["gap_marked"] = True


def duration(seconds):
    seconds = max(0, int(seconds))

    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)

    parts = []

    if days:
        parts.append(f"{days}d")

    if days or hours:
        parts.append(f"{hours:02d}h")

    parts.append(f"{minutes:02d}m")
    parts.append(f"{seconds:02d}s")

    return " ".join(parts)


def describe(key, incident, now,
             previous_level=None,
             component="Traffic"):

    if not incident:
        return []

    catalog = (
        notifications.SECURITY_METRICS
        if component == "Security"
        else notifications.TRAFFIC_METRICS
    )

    _, unit = catalog.get(key, (key, ""))

    elapsed = max(
        0, now - incident["first_observed"]
    )

    lines = [
        "Incident first observed: "
        + notifications.timestamp(
            incident["first_observed"]
        ),
        "Observed incident duration: "
        + duration(elapsed),
        "Peak observed: "
        + notifications.format_value(
            incident["peak"], unit
        ),
        "Peak timestamp: "
        + notifications.timestamp(
            incident["peak_at"]
        ),
        "Highest confirmed severity: "
        + incident["highest_level"].upper(),
    ]

    if previous_level in ("warning", "critical"):
        lines.append(
            "Previous severity: "
            + previous_level.upper()
        )

    if incident["partial"]:
        lines.append(
            "Incident history incomplete; duration "
            "represents elapsed observation time and "
            "the peak may be underestimated."
        )

    if incident["gaps"]:
        lines.append(
            "Sampling interruptions: "
            + str(incident["gaps"])
        )

    return lines
