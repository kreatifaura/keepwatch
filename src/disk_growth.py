"""Advisory root filesystem growth projections."""

import math

import notifications

MIB=1024**2
MIN_INTERVAL=10
MAX_INTERVAL=120
MAX_PROJECTION=30*86400


def valid_number(value):
    return (
        type(value) in (int,float)
        and math.isfinite(value)
        and value>=0
    )


def observe(current,previous):
    result={
        "rate":None,
        "used":None,
        "free":None,
        "capacity":None,
        "status":"Insufficient sampling history",
    }

    d=current.get("diagnostic",{})

    for key,field in (
        ("used","disk_used_bytes"),
        ("free","disk_free_bytes"),
        ("capacity","disk_usable_bytes"),
    ):
        value=d.get(field)
        if valid_number(value):
            result[key]=value

    if not previous:
        return result

    if previous.get("boot")!=current.get("boot"):
        result["status"]="Host reboot detected"
        return result

    elapsed=current["time"]-previous["time"]

    if not MIN_INTERVAL<=elapsed<=MAX_INTERVAL:
        result["status"]="Sampling interval unsuitable"
        return result

    old=previous.get("diagnostic",{})
    before=old.get("disk_used_bytes")
    old_capacity=old.get("disk_usable_bytes")

    if not all(valid_number(v) for v in (
        before,result["used"],
        old_capacity,result["capacity"],
    )):
        return result

    if old_capacity!=result["capacity"]:
        result["status"]="Usable capacity changed"
        return result

    result["rate"]=(result["used"]-before)/elapsed
    result["status"]="Measured over recent sample interval"

    return result


def estimate(result,target_percent):
    rate=result.get("rate")
    used=result.get("used")
    capacity=result.get("capacity")

    if not all(valid_number(v) for v in (
        used,capacity,target_percent,
    )):
        return None

    if capacity<=0 or target_percent>100:
        return None

    remaining=capacity*target_percent/100-used

    if remaining<=0:
        return 0

    if not valid_number(rate) or rate<=0:
        return None

    return remaining/rate


def format_eta(seconds):
    if seconds is None:
        return "UNKNOWN"

    if seconds<=0:
        return "Already reached"

    if seconds>MAX_PROJECTION:
        return "More than 30 days"

    if seconds<60:
        return "Less than 1 minute"

    minutes=int(seconds//60)
    days,minutes=divmod(minutes,1440)
    hours,minutes=divmod(minutes,60)

    parts=[]

    if days:
        parts.append(f"{days}d")

    if hours:
        parts.append(f"{hours}h")

    parts.append(f"{minutes}m")

    return " ".join(parts)


def describe(result,critical_percent):
    rate=result.get("rate")

    lines=[
        "Disk growth assessment: "+result["status"],
    ]

    if rate is None:
        lines.append("Net disk growth rate: UNKNOWN")
        return lines

    if rate<0:
        lines.append(
            "Net disk reclamation rate: "+
            notifications.format_value(
                abs(rate)*60/MIB,"MiB/min"
            )
        )
        lines.append(
            "Capacity forecast: No positive net growth"
        )
        return lines

    lines.append(
        "Net disk growth rate: "+
        notifications.format_value(
            rate*60/MIB,"MiB/min"
        )
    )

    if rate==0:
        lines.append(
            "Capacity forecast: No positive net growth"
        )
        return lines

    lines.extend([
        "Estimated time to critical utilisation: "+
        format_eta(estimate(result,critical_percent)),
        "Estimated time to usable capacity exhaustion: "+
        format_eta(estimate(result,100)),
        "Projection assumes the recent growth rate "
        "continues unchanged; not a long-term forecast.",
    ])

    return lines
