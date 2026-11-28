"""Sanitised authentication notification formatting."""

import collections
import ipaddress
import re
from urllib.error import HTTPError

import notifications


def source(value):
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        return "UNKNOWN"


def identifier(value):
    if (
        isinstance(value, str)
        and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value)
    ):
        return value

    return "UNKNOWN"


def render(level, title, now, lines, action):
    severity = level.lower()
    details = list(lines)

    if severity == "high":
        severity = "warning"
        details.insert(0, "Event severity: HIGH")

    return notifications.notification(
        "Auth", severity, title, now,
        details=details + [
            "",
            "Recommended action:",
            action,
            "",
            "Monitoring only — no automated remediation",
        ],
    )


def suspicious(ip, count, seconds, level, now,
               warning, critical, events, intelligence=None):

    groups = collections.defaultdict(set)

    for event in events:
        if (
            event.get("ip") == ip
            and now - seconds <= event["time"] <= now
        ):
            kind = event.get("kind")

            if kind in ("failure", "preauth"):
                groups[kind].add(event["connection"])

    failed = groups["failure"]
    preauth = groups["preauth"] - failed

    intelligence = intelligence or {}
    location = " ".join(filter(None, (
        intelligence.get("country_flag"),
        intelligence.get("country_code"),
        intelligence.get("country_name"),
    ))) or "UNAVAILABLE"
    asn = intelligence.get("asn")
    owner = intelligence.get("network_owner") or "UNAVAILABLE"
    ban = intelligence.get("fail2ban")
    details = [
            "Source IP: " + source(ip),
            "Country: " + location,
            "Network: " + (
                (f"AS{asn} " if asn is not None else "") + owner
            ),
            f"Unique connections: {count:,}",
            f"Observation window: {seconds // 60} min",
            f"Failed authentication connections: {len(failed):,}",
            f"Pre-authentication only: {len(preauth):,}",
            f"Warning threshold: {warning} connections",
            f"Critical threshold: {critical} connections",
        ]
    if ban is None:
        details.append("Fail2Ban observation: UNAVAILABLE")
    else:
        details.extend([
            "Fail2Ban jail: " + ban["jail"],
            "Fail2Ban currently banned: " + ("YES" if ban["banned"] else "NO"),
            f"Fail2Ban recorded bans: {ban['ban_count']:,}",
        ])

    prefix = " ".join(filter(None, (
        intelligence.get("country_flag"),
        intelligence.get("country_code"),
    )))
    title = (prefix + " — " if prefix else "") + "Suspicious SSH connections"

    return render(
        level, title, now, details,
        "Review SSH activity and existing Fail2Ban "
        "enforcement for this source.",
    )


def located(ip, intelligence):
    """A source with its read-only location context, when known.

    Enrichment is context only, never an authorization decision. Without an
    intelligence snapshot the bare source is kept; with one, a source it does
    not describe is marked explicitly.
    """
    if intelligence is None or ip == "UNKNOWN":
        return ip
    item = intelligence.get(ip) or {}
    parts = [part for part in (
        item.get("country_flag"), item.get("country_code"),
    ) if part]
    if item.get("asn") is not None:
        parts.append(f"AS{item['asn']}")
    return ip + " " + (" ".join(parts) if parts else "location unavailable")


def top_sources(counts, intelligence=None):
    if not counts:
        return "UNKNOWN"

    return ", ".join(
        f"{located(ip, intelligence)} ({count:,})"
        for ip, count in sorted(
            counts.items(),
            key=lambda item: (-item[1], item[0])
        )[:3]
    )


def distributed(events, level, now, intelligence=None):
    connections = collections.defaultdict(set)

    for event in events:
        if (
            event["kind"] != "success"
            and now - 900 <= event["time"] <= now
        ):
            connections[source(event["ip"])].add(
                event["connection"]
            )

    counts = {
        ip: len(ids)
        for ip, ids in connections.items()
    }

    return render(
        level, "Possible distributed SSH scanning", now,
        [
            f"Observed unique sources: {len(counts):,}",
            f"Unique connections: {sum(counts.values()):,}",
            "Observation window: 15 min",
            "Warning threshold: 20 sources",
            "Critical threshold: 50 sources",
            "Top sources: " + top_sources(counts, intelligence),
        ],
        "Review SSH exposure and distributed connection "
        "activity. Source count alone does not prove "
        "a coordinated attack.",
    )


def failed_logins(events, level, now, intelligence=None):
    counts = collections.Counter(
        source(event.get("ip"))
        for event in events
    )

    return render(
        level, "Authentik failed logins", now,
        [
            f"Failed login events: {len(events):,}",
            f"Identified source IPs: "
            f"{len(set(counts) - {'UNKNOWN'}):,}",
            "Observation window: 5 min",
            "Warning threshold: 5 failures",
            "Critical threshold: 10 failures",
            "Top sources: " + top_sources(counts, intelligence),
        ],
        "Review authentication activity and affected "
        "accounts in Authentik.",
    )


def sensitive_event(event, level, now):
    return render(
        level, "Sensitive Authentik security event", now,
        [
            "Action: " + identifier(event.get("action")),
            "Model: " + identifier(event.get("model")),
            "Source IP: " + source(event.get("ip")),
            "Event time: " + notifications.timestamp(
                event["time"]
            ),
        ],
        "Verify that this security-related activity "
        "was authorised.",
    )


def api_failure(exc, failures, retry_seconds,
                last_poll, now, coverage_gap=False):

    title = (
        "Authentik audit coverage incomplete"
        if coverage_gap
        else "Authentik API unavailable"
    )

    lines = [
        "Failure type: " + identifier(type(exc).__name__),
        f"Consecutive failures: {failures:,}",
        f"Next retry: {retry_seconds:.0f} seconds",
        "Audit coverage: PARTIAL",
        "Last successful poll: " + (
            notifications.timestamp(last_poll)
            if last_poll is not None
            else "UNKNOWN"
        ),
    ]

    if isinstance(exc, HTTPError):
        lines.append(f"HTTP status: {exc.code}")

    return render(
        "warning", title, now, lines,
        "Review API connectivity, audit coverage and "
        "token permissions. Monitoring failure does "
        "not establish an Authentik service outage.",
    )


def api_recovered(failures, last_poll, now):
    lines = [
        f"Consecutive failures before recovery: {failures:,}",
        "Audit API polling restored",
        "Previous audit gaps may remain incomplete.",
    ]

    if last_poll is not None:
        lines.append(
            "Previous successful poll: "
            + notifications.timestamp(last_poll)
        )

    return render(
        "normal", "Authentik API recovered", now,
        lines,
        "Continue monitoring and review any outstanding "
        "audit coverage gaps.",
    )


def ssh_login(event, known_ips, now):
    root = bool(event.get("root"))
    known = event.get("ip") in known_ips

    level = (
        "critical" if root
        else "info" if known
        else "warning"
    )

    classification = (
        "ROOT" if root
        else "KNOWN" if known
        else "UNKNOWN"
    )

    return render(
        level, "Successful SSH login", now,
        [
            "Source IP: " + source(event.get("ip")),
            "Classification: " + classification,
            "Known source: " + ("YES" if known else "NO"),
            "Root access: " + ("YES" if root else "NO"),
            "Event time: " + notifications.timestamp(
                event["time"]
            ),
        ],
        "Verify that this login was authorised."
        if root or not known
        else "No action required if this login was expected.",
    )


def credential(label, date, today, message, now,
               last_rotated=None, interval=None):

    import datetime as dt

    days = (dt.date.fromisoformat(date) - today).days

    level = (
        "critical" if days < 0
        else "warning" if days <= 7
        else "info"
    )

    lines = [
        message,
        "Due date: " + date,
        "Assessment date: " + today.isoformat(),
    ]

    if last_rotated is not None:
        lines.append("Last rotated: " + last_rotated)

    if interval is not None:
        lines.append(f"Rotation interval: {interval} days")

    return render(
        level, label + " reminder", now,
        lines,
        "Rotate or renew the API token and verify "
        "audit API access."
        if days <= 0
        else "Schedule credential maintenance before "
        "the due date.",
    )


def coverage(title, now, failure_type=None):
    lines = ["Monitoring coverage: PARTIAL"]

    if failure_type is not None:
        lines.append(
            "Failure type: " + identifier(failure_type)
        )

    return render(
        "warning", title, now, lines,
        "Review collector health and investigate "
        "missing monitoring coverage.",
    )


def invalid_credentials(now):
    return render(
        "warning",
        "Invalid credential lifecycle configuration",
        now,
        ["Credential reminder configuration is invalid."],
        "Verify the configured expiry date, last rotation "
        "date and rotation interval.",
    )


FAMILY_LABELS = {
    "ssh_auth": "SSH authentication failures",
    "authentik_login": "Authentik failed logins",
}


def threat_proposal(record, now, intelligence=None):
    """An observe-only proposal: context for a person, never an action."""
    families = record["families"]
    span = max(0, int(record["last"] - record["first"]))
    lines = [
        "Source IP: " + located(record["target"], intelligence or {}),
        f"Observations: {sum(families.values()):,} across "
        f"{len(families)} independent event families in "
        f"{span // 60} min {span % 60} s",
    ]
    for family, count in sorted(families.items()):
        lines.append(f"  {FAMILY_LABELS.get(family, 'Other')}: {count:,}")
    lines.extend([
        "First observed: " + notifications.timestamp(record["first"]),
        "Last observed: " + notifications.timestamp(record["last"]),
        "Proposal: " + identifier(record["id"])[:12],
        "Proposal expires: " + notifications.timestamp(record["expires"]),
        "Mode: OBSERVE ONLY — no block, ban or firewall change was made",
    ])
    return render(
        "warning", "Threat response proposal", now, lines,
        "Review this source's SSH and Authentik activity. Any block "
        "remains a manual operator decision; country and network "
        "context are not evidence.",
    )
