"""Actionable, read-only traffic alert enrichment."""

import auth_alerts
import notifications
import traffic_diagnostics
import incident_lifecycle
import log_growth


def top_line(label, entries, intelligence=None):
    if not entries:
        return label + ": None observed"

    return label + ": " + ", ".join(
        f"{auth_alerts.located(name, intelligence)} ({count:,})"
        for name, count in entries[:3]
    )


def source_entries(key, clients, summary):
    """The ranked sources a given alert lists, if any."""
    if key in ("4xx", "5xx", "429"):
        return summary["client_" + key]
    if key in ("rps", "client_per_min"):
        return traffic_diagnostics.top(clients)
    return []


def source_context(key, clients, summary, resolve):
    """Read-only location context for the listed sources.

    None leaves sources bare (no resolver). A resolver failure yields an
    empty mapping, so every source is marked ``location unavailable``.
    """
    if resolve is None:
        return None
    addresses = [name for name, _ in source_entries(key, clients, summary)[:3]]
    if not addresses:
        return None
    try:
        located = resolve(addresses)
    except Exception:
        located = None
    return located if isinstance(located, dict) else {}


def details(key, counts, clients, issues,
            elapsed, diagnostics=None, resolve=None):

    total = counts["requests"]

    lines = [
        f"Sampling interval: {elapsed:.1f} seconds",
        f"Observed requests: {total:,}",
        f"Tracked source IPs: {len(clients):,}",
        f"HTTP 4xx: {counts['4xx']:,}",
        f"HTTP 5xx: {counts['5xx']:,}",
        f"HTTP 429: {counts['429']:,}",
    ]

    rate = traffic_diagnostics.percentage(
        counts["4xx"], total
    )

    if rate is not None:
        lines.append(f"HTTP 4xx share: {rate:.2f}%")

    if diagnostics is not None:
        summary = traffic_diagnostics.summary(
            diagnostics
        )
        context = source_context(key, clients, summary, resolve)

        if key == "4xx":
            lines.extend([
                top_line(
                    "Top error sources",
                    summary["client_4xx"], context,
                ),
                top_line(
                    "Affected routers",
                    summary["router_4xx"],
                ),
            ])

        elif key == "5xx":
            lines.extend([
                top_line(
                    "Top affected sources",
                    summary["client_5xx"], context,
                ),
                top_line(
                    "Affected routers",
                    summary["router_5xx"],
                ),
            ])

        elif key == "429":
            lines.append(top_line(
                "Rate-limited sources",
                summary["client_429"], context,
            ))

        elif key in ("rps", "client_per_min"):
            lines.extend([
                top_line(
                    "Top request sources",
                    traffic_diagnostics.top(clients), context,
                ),
                top_line(
                    "Top routers",
                    summary["routers"],
                ),
            ])

        if key in ("4xx", "5xx", "429"):
            lines.append(top_line(
                "Observed HTTP statuses",
                summary["statuses"],
            ))

        if summary["unattributed"]:
            lines.append(
                "Requests without valid source IP: "
                + str(summary["unattributed"])
            )

        if summary["omitted"]:
            lines.append(
                "Diagnostic counter capacity reached; "
                "rankings may be incomplete."
            )

    if counts["client_cap"]:
        lines.append(
            "Source IP capacity reached; "
            "client counts may be incomplete."
        )

    if issues or counts["invalid"]:
        lines.append(
            "Log coverage degraded; observed rates "
            "may be incomplete."
        )

    return lines


ACTIONS = {
    "rps": (
        "Review request concentration and affected "
        "services."
    ),
    "client_per_min": (
        "Review the leading source before considering "
        "rate limiting."
    ),
    "4xx": (
        "Review for possible scanning, invalid routes "
        "or authentication failures."
    ),
    "5xx": (
        "Check affected application and upstream health."
    ),
    "429": (
        "Review rate-limit policies and legitimate "
        "client impact."
    ),
    "log_mb": (
        "Review access log growth and rotation health."
    ),
    "coverage": (
        "Check access log availability, rotation "
        "and collection limits."
    ),
}


def alert(key, level, value, rule, now,
          counts, clients, issues, elapsed,
          diagnostics=None, incident=None,
          previous_level=None, growth=None, rotation=None,
          resolve=None):

    extra = details(
        key, counts, clients, issues,
        elapsed, diagnostics, resolve=resolve,
    )

    if key == "log_mb":
        extra.extend([""] + log_growth.describe(
            growth, rule["critical"]
        ))
        extra.extend(
            log_growth.describe_rotation(rotation)
        )

    if incident:
        extra.extend([""] + incident_lifecycle.describe(
            key, incident, now, previous_level
        ))

    extra.extend(["", "Recommended action:"])

    if level == "normal":
        extra.append(
            "Continue monitoring; metric has "
            "returned below its recovery threshold."
        )
    else:
        extra.append(ACTIONS.get(
            key, "Review observed activity."
        ))

    message = notifications.metric_alert(
        "Traffic", key, level, value,
        rule, now, extra=extra,
    )

    if len(message) > 3800:
        message = (
            message[:3700]
            + "\n[Diagnostic details truncated]"
            + "\nMonitoring only — no automated remediation"
        )

    return message
