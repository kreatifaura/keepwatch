"""Read-only infrastructure diagnostic notifications."""

import math
import notifications
import disk_growth

GIB = 1024 ** 3
MIB = 1024 ** 2


def number(value):
    return (
        type(value) in (int, float)
        and math.isfinite(value)
        and value >= 0
    )


def capacity(value):
    return notifications.format_value(
        value / GIB if number(value) else None,
        "GiB",
    )


def throughput(value):
    return notifications.format_value(
        value / MIB if number(value) else None,
        "MiB/s",
    )


ACTIONS = {
    "cpu": (
        "Review CPU-intensive processes and container "
        "resource consumption."
    ),
    "memory": (
        "Review memory-intensive processes, container "
        "resource consumption and swap activity."
    ),
    "disk": (
        "Review filesystem usage, backups, container "
        "images and log growth."
    ),
    "swap": (
        "Review memory pressure and sustained "
        "swap utilisation."
    ),
    "rx_ratio": (
        "Review inbound network activity and correlate "
        "with traffic monitoring."
    ),
    "tx_ratio": (
        "Review outbound network activity and "
        "expected service transfers."
    ),
    "errors": (
        "Review interface errors, dropped packets "
        "and network connectivity."
    ),
}


def details(key, current, previous, values,
            baselines=None):

    d = current.get("diagnostic", {})
    lines = []

    if key == "cpu":
        lines.append(
            "Logical CPU count: " +
            str(d.get("cpu_count") or "UNKNOWN")
        )

        load = d.get("load_average")

        if isinstance(load, list) and len(load) == 3:
            lines.append(
                "Load average (1/5/15 min): " +
                " / ".join(
                    notifications.format_value(x)
                    for x in load
                )
            )

    elif key == "memory":
        total = d.get("memory_total_bytes")
        available = d.get("memory_available_bytes")

        lines.extend([
            "Total RAM: " + capacity(total),
            "Available RAM: " + capacity(available),
            "Estimated used RAM: " + capacity(
                total - available
                if number(total) and number(available)
                else None
            ),
            "Swap utilisation: " +
            notifications.format_value(
                values.get("swap"), "%"
            ),
        ])

    elif key == "swap":
        lines.extend([
            "Total swap: " +
            capacity(d.get("swap_total_bytes")),
            "Free swap: " +
            capacity(d.get("swap_free_bytes")),
            "RAM utilisation: " +
            notifications.format_value(
                values.get("memory"), "%"
            ),
        ])

    elif key == "disk":
        lines.extend([
            "Used disk space: " +
            capacity(d.get("disk_used_bytes")),
            "Free disk space: " +
            capacity(d.get("disk_free_bytes")),
            "Usable disk capacity: " +
            capacity(d.get("disk_usable_bytes")),
        ])

    elif key in ("rx", "tx", "rx_ratio", "tx_ratio"):
        direction = key.split("_")[0]
        baseline = (baselines or {}).get(direction)

        lines.extend([
            "Current throughput: " +
            throughput(values.get(direction)),
            "Effective historical baseline: " +
            throughput(baseline),
        ])

        if number(baseline):
            lines.append(
                "Baseline: seven-day median with "
                "configured minimum floor"
            )

    elif key == "errors":
        counters = d.get("network_counters", {})
        old = (previous or {}).get(
            "diagnostic", {}
        ).get("network_counters", {})

        elapsed = (
            current["time"] - previous["time"]
            if previous else 0
        )

        valid = (
            previous
            and previous["boot"] == current["boot"]
            and previous.get("diagnostic", {}).get(
                "interface"
            ) == d.get("interface")
            and 0 < elapsed <= 120
        )

        lines.append(
            "Interface: " +
            str(d.get("interface", "UNKNOWN"))
        )

        for field,label in (
            ("rx_errors", "Receive errors"),
            ("tx_errors", "Transmit errors"),
            ("rx_dropped", "Receive drops"),
            ("tx_dropped", "Transmit drops"),
        ):
            value = counters.get(field)
            before = old.get(field)

            rate = (
                (value-before)/elapsed
                if valid and number(value)
                and number(before) and value>=before
                else None
            )

            lines.append(
                label + ": " +
                notifications.format_value(rate, "/s")
            )

    return lines


def alert(key, level, value, rule, now,
          current, previous, values,
          baselines=None, incident_details=None):

    extra = details(
        key,current,previous,values,baselines
    )

    if key=="disk":
        growth=disk_growth.observe(current,previous)
        extra.extend(
            [""]+disk_growth.describe(
                growth,rule["critical"]
            )
        )

    if incident_details:
        extra.extend([""] + incident_details)

    action = (
        "Continue monitoring after recovery."
        if level == "normal"
        else ACTIONS.get(
            key,"Review infrastructure monitoring."
        )
    )

    extra.extend([
        "",
        "Recommended action:",
        action,
    ])

    return notifications.metric_alert(
        "Security",key,level,value,rule,now,
        extra=extra,
    )
