"""Common plain-text notification formatting."""

import datetime as dt
import math

SGT = dt.timezone(dt.timedelta(hours=8), "SGT")

LEVELS = {
    "warning": ("⚠️", "WARNING"),
    "critical": ("🔴", "CRITICAL"),
    "normal": ("🟢", "RECOVERED"),
    "recovery": ("🟢", "RECOVERED"),
    "info": ("ℹ️", "INFO"),
    "test": ("🧪", "TEST ONLY"),
}

SECURITY_METRICS = {
    "cpu": ("CPU utilisation", "%"),
    "memory": ("Memory utilisation", "%"),
    "disk": ("Root disk utilisation", "%"),
    "swap": ("Swap utilisation", "%"),
    "rx": ("Inbound network traffic", "B/s"),
    "tx": ("Outbound network traffic", "B/s"),
    "rx_ratio": ("Inbound traffic baseline ratio", "x"),
    "tx_ratio": ("Outbound traffic baseline ratio", "x"),
    "errors": ("Network errors and drops", "/s"),
}

TRAFFIC_METRICS = {
    "rps": ("HTTP request rate", "req/s"),
    "client_per_min": ("Highest client request rate", "req/min"),
    "4xx": ("HTTP client error rate", "errors/min"),
    "5xx": ("HTTP server error rate", "errors/min"),
    "429": ("HTTP rate-limit responses", "responses/min"),
    "log_mb": ("Access log size", "MiB"),
    "coverage": ("Access log coverage issue", ""),
}


def timestamp(epoch):
    return dt.datetime.fromtimestamp(
        epoch, SGT
    ).strftime("%Y-%m-%d %H:%M:%S SGT")


def format_value(value, unit=""):
    if not isinstance(value, (int, float)):
        return "UNKNOWN"

    if not math.isfinite(value):
        return "UNKNOWN"

    number = f"{value:,.2f}"

    if unit in ("%", "x", "/s"):
        return number + unit

    return f"{number} {unit}".strip()


def notification(component, level, title, now, details=None):
    icon, label = LEVELS[level]

    lines = [
        f"{icon} Keepwatch {component} — {label}",
        timestamp(now),
        "",
        title,
    ]

    if details:
        lines.append("")
        lines.extend(str(line) for line in details)

    return "\n".join(lines)


def metric_alert(component, key, level, value, rule, now,
                 extra=None):

    catalog = {
        "Security": SECURITY_METRICS,
        "Traffic": TRAFFIC_METRICS,
    }.get(component, {})

    label, unit = catalog.get(key, (key, ""))

    details = [
        "Observed: " + format_value(value, unit),
        "Warning threshold: " +
        format_value(rule["warning"], unit),
        "Critical threshold: " +
        format_value(rule["critical"], unit),
        "Recovery threshold: Below " +
        format_value(rule["recovery"], unit),
        f"Required duration: {rule['seconds']} seconds",
    ]

    if extra:
        details.extend([""] + list(extra))

    details.extend([
        "",
        "Monitoring only — no automated remediation",
    ])

    return notification(
        component, level, label, now, details
    )


def safe_render(renderer, fallback):
    """Render lazily and preserve essential notification delivery."""
    def valid(message):
        return (
            isinstance(message, str)
            and bool(message.strip())
            and len(message.encode("utf-16-le")) // 2 <= 3900
        )

    try:
        message = renderer()

        if not valid(message):
            raise ValueError("Invalid rendered notification")

        return message

    except Exception as exc:
        print(
            "Notification enrichment failed:",
            type(exc).__name__,
        )

    try:
        message = fallback() if callable(fallback) else fallback

        if not valid(message):
            raise ValueError("Invalid fallback notification")

    except Exception as exc:
        print(
            "Notification fallback failed:",
            type(exc).__name__,
        )

        message = (
            "Keepwatch — WARNING"
            + chr(10)
            + "A monitoring notification could not be formatted."
            + chr(10)
            + "Inspect the relevant monitoring service journal."
        )

    return (
        message
        + chr(10)
        + "Notification diagnostics unavailable."
        + chr(10)
        + "Monitoring only — no automated remediation"
    )


def metric_fallback(component, key, level, value, now):
    labels = (
        SECURITY_METRICS if component == "Security"
        else TRAFFIC_METRICS
    )

    label, unit = labels.get(key, (key, ""))

    return (
        f"Keepwatch {component} — "
        f"{LEVELS.get(level, ('', level.upper()))[1]}"
        f"\n{timestamp(now)}"
        f"\n{label}"
        f"\nObserved: {format_value(value, unit)}"
    )
