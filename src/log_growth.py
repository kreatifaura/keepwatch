"""Bounded access log growth diagnostics."""

import math

MIB = 1048576
MAX_INTERVAL = 120


def observe(state, stat, now):
    previous = state.get("log_growth")

    current = {
        "identity": [stat.st_dev, stat.st_ino],
        "size": stat.st_size,
        "time": now,
    }

    state["log_growth"] = current

    result = {
        "size_mb": stat.st_size / MIB,
        "growth_mb_min": None,
        "status": "Initial observation",
    }

    if not previous:
        return result

    elapsed = now - previous["time"]

    if current["identity"] != previous["identity"]:
        result["status"] = "File identity changed"
        return result

    if current["size"] < previous["size"]:
        result["status"] = "File size reduced"
        return result

    if not 0 < elapsed <= MAX_INTERVAL:
        result["status"] = "Sampling gap"
        return result

    growth = (
        (current["size"] - previous["size"])
        / MIB * 60 / elapsed
    )

    result.update(
        growth_mb_min=growth,
        status="Measured",
    )

    return result


def estimate_seconds(result, target_mb):
    rate = result.get("growth_mb_min")
    size = result["size_mb"]

    if size >= target_mb:
        return 0

    if rate is None or rate <= 0:
        return None

    return (target_mb - size) / rate * 60


def describe(result, critical_mb):
    if not result:
        return []

    lines = [
        "Log growth measurement: " + result["status"]
    ]

    rate = result.get("growth_mb_min")

    if rate is None:
        lines.append("Growth rate: UNKNOWN")
        return lines

    lines.append(
        f"Observed growth: {rate:,.2f} MiB/min"
    )

    seconds = estimate_seconds(
        result, critical_mb
    )

    if (
        seconds is not None
        and math.isfinite(seconds)
        and seconds <= 86400
    ):
        minutes, remainder = divmod(
            int(seconds), 60
        )

        lines.append(
            f"Time to {critical_mb:g} MiB: "
            f"approximately {minutes}m {remainder:02d}s"
        )

        lines.append(
            "Projection assumes constant growth "
            "and no intervening rotation."
        )

    return lines


def mark_gap(state):
    state.pop("log_growth", None)


def rotation_health(root, now, max_age=420):
    import json
    from pathlib import Path

    path = (
        Path(root)
        / "keepwatch-report-feed"
        / "logrotate.json"
    )

    try:
        with path.open() as f:
            raw = f.read(16385)

        if len(raw) > 16384:
            return {}

        data = json.loads(raw)

        if not isinstance(data, dict):
            return {}

        updated = data.get("updated")

        if type(updated) not in (int, float):
            return {}

        if not 0 <= now - updated <= max_age:
            return {}

        if type(data.get("check_success")) is not bool:
            return {}

        rotation = data.get("rotation_host_time")

        if rotation is not None:
            import datetime

            try:
                rotation = datetime.datetime.strptime(
                    rotation, "%Y-%m-%d-%H:%M:%S"
                ).strftime("%Y-%m-%d %H:%M:%S")

            except (ValueError, TypeError):
                rotation = None

        return {
            "check_success": data["check_success"],
            "rotation_host_time": rotation,
            "age_seconds": now - updated,
        }

    except (OSError, ValueError, TypeError):
        return {}


def describe_rotation(health):
    if not health:
        return [
            "Logrotate health: UNKNOWN / STALE"
        ]

    return [
        "Logrotate check: "
        + (
            "SUCCESS"
            if health["check_success"]
            else "FAILED"
        ),
        "Health feed age: "
        + f"{health['age_seconds']:.0f} seconds",
        "Last recorded rotation (host time): "
        + (
            health["rotation_host_time"]
            or "UNKNOWN"
        ),
    ]
