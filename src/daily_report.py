"""Read-only report preview. No notification or legacy schedule changes in RC1."""
import argparse, datetime as dt, json, time
from pathlib import Path
import aggregates
import notifications

def load(root,name):
    try:
        # The watchdog's directory is named outright; see keepwatch.state_dir.
        p=root/('keepwatch' if name=='guardian' else 'keepwatch-'+name)/'state.json'
        with p.open() as f: raw=f.read(16*1024*1024+1)
        if len(raw)>16*1024*1024: return {}
        s=json.loads(raw); return s if isinstance(s,dict) else {}
    except (OSError,ValueError): return {}

def snapshot(root,name,now,interval):
    try:
        p=root/'keepwatch-report-feed'/(name+'.json')
        with p.open() as f: data=json.loads(f.read(16384))
        if not 0<=now-data['updated']<=interval: return {}
        return data
    except (OSError,ValueError,KeyError,TypeError): return {}
def fresh(stamp,now,limit):
    try: return 0<=now-dt.datetime.strptime(stamp,'%Y-%m-%d %H:%M:%S SGT').replace(tzinfo=aggregates.SGT).timestamp()<=limit
    except (TypeError,ValueError): return False

def safe_text(value,limit=80):
    text=" ".join(str(value).split())
    return text[:limit]


def count_value(bucket,key):
    if not bucket.get("samples"):
        return "UNKNOWN"

    value=bucket.get("counts",{}).get(key,0)

    if type(value) is not int or value<0:
        return "UNKNOWN"

    return f"{value:,}"


def percentage(bucket,key,total="requests"):
    if not bucket.get("samples"):
        return "UNKNOWN"

    counts=bucket.get("counts",{})
    n=counts.get(key,0)
    d=counts.get(total,0)

    if (
        type(n) is not int
        or type(d) is not int
        or not 0<=n<=d
        or d==0
    ):
        return "N/A"

    return notifications.format_value(100*n/d,"%")


def coverage_line(name,bucket):
    return (
        name+": "+bucket["coverage"].upper()
        +" | samples "+str(bucket["samples"])
        +" | gaps "+str(bucket["gaps"])
    )


def limited_items(items,limit=8):
    result=list(items.items())[:limit]

    omitted=max(0,len(items)-limit)

    return result,omitted


BANS_MAX_BYTES = 8 * 1024 * 1024
BANS_MAX_AGE = 600
BANS_TOP_COUNTRIES = 5


def ban_entries(section):
    """Validated entries of one ban-list section, or None if unusable."""
    if not isinstance(section, dict) or section.get("state") != "AVAILABLE":
        return None
    entries = section.get("entries")
    if not isinstance(entries, list) or len(entries) > 20000:
        return None
    return [entry for entry in entries if isinstance(entry, dict)]


def country_summary(entries):
    counts = {}
    for entry in entries:
        code = entry.get("country_code")
        if not (isinstance(code, str) and len(code) == 2
                and code.isascii() and code.isupper()):
            code = "unresolved"
        counts[code] = counts.get(code, 0) + 1
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    shown = ", ".join(f"{code} {count:,}" for code, count
                      in ordered[:BANS_TOP_COUNTRIES])
    more = len(ordered) - BANS_TOP_COUNTRIES
    return shown + (f", +{more} more" if more > 0 else "")


def blocking(root, now):
    """Read-only blocking summary from the ban collector's latest state.

    Returns (lines, attention). Counts and countries only; no addresses.
    Absent means the collector is not active; anything unreadable, invalid
    or stale is reported explicitly and never treated as "no bans".
    """
    path = root / "keepwatch-ban-collector" / "bans.json"
    try:
        with path.open("rb") as handle:
            raw = handle.read(BANS_MAX_BYTES + 1)
    except FileNotFoundError:
        return ["Ban list: NOT COLLECTED"], []
    except OSError:
        return ["Ban list: UNAVAILABLE"], ["Ban list unavailable."]
    try:
        if len(raw) > BANS_MAX_BYTES:
            raise ValueError("ban list too large")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or data.get("schema") != 1:
            raise ValueError("unsupported ban list")
        generated = data.get("generated_at")
        if type(generated) not in (int, float):
            raise ValueError("invalid ban list time")
    except (UnicodeDecodeError, ValueError):
        return ["Ban list: INVALID"], ["Ban list unreadable."]
    if not 0 <= now - generated <= BANS_MAX_AGE:
        return ["Ban list: STALE"], ["Ban list stale; collector may be stopped."]

    lines, attention = [], []
    permanent = ban_entries(data.get("permanent"))
    if permanent is None:
        lines.append("Permanent blocks: UNAVAILABLE")
        attention.append("Permanent block list unavailable.")
    else:
        lines.append(f"Permanent blocks: {len(permanent):,}"
                     + (" (" + country_summary(permanent) + ")"
                        if permanent else ""))
        unpersisted = sum(1 for entry in permanent
                          if entry.get("persisted") is not True)
        if unpersisted:
            lines.append(f"Not persisted across reload: {unpersisted:,}")
            attention.append(
                f"{unpersisted:,} permanent blocks are not persisted.")
    temporary = ban_entries(data.get("temporary"))
    if temporary is None:
        lines.append("Fail2Ban active bans: UNAVAILABLE")
        attention.append("Fail2Ban ban state unavailable.")
    else:
        lines.append(f"Fail2Ban active bans: {len(temporary):,}"
                     + (" (" + country_summary(temporary) + ")"
                        if temporary else ""))
        jails = data["temporary"].get("jails")
        for jail in (jails if isinstance(jails, list) else [])[:8]:
            if (isinstance(jail, dict) and isinstance(jail.get("name"), str)
                    and type(jail.get("count")) is int):
                lines.append("  " + safe_text(jail["name"], 64)
                             + f": {jail['count']:,}")
    lines.append("Source: read-only ban collector; Keepwatch never "
                 "changes bans.")
    return lines, attention


def historical_snapshot(root,start,now):
    auth=load(root,"auth")
    traffic=aggregates.summary(
        load(root,"traffic"),start,now,120
    )
    ssh=aggregates.summary(
        auth.get("ssh_daily",{}),start,now,120
    )
    audit=aggregates.summary(
        auth.get("audit_daily",{}),start,now,180
    )
    host=aggregates.summary(
        load(root,"security"),start,now,120
    )

    return {
        "traffic":traffic,
        "ssh":ssh,
        "audit":audit,
        "host":host,
    }


def render(root,now,history=None):
    end=aggregates.boundary(now)
    start=aggregates.shift_boundary(end, -1)

    fmt=notifications.timestamp

    history = (
        historical_snapshot(root,start,now)
        if history is None else history
    )

    traffic = history["traffic"]
    ssh = history["ssh"]
    audit = history["audit"]
    host = history["host"]

    coverage=[
        ("HTTP traffic",traffic),
        ("SSH",ssh),
        ("Authentik audit",audit),
        ("Host metrics",host),
    ]

    attention=[]
    health=[]
    maintenance=[]

    # Latest service reachability.
    guardian=load(root,"guardian")
    targets=guardian.get("targets",{})

    healthy=0
    failed=0
    unknown=0

    health.append("Service availability:")

    if not targets:
        health.append("  UNKNOWN")
        attention.append(
            "Service availability unavailable."
        )

    else:
        items,omitted=limited_items(targets)

        for name,item in targets.items():
            if not fresh(
                item.get("checked"),now,180
            ):
                unknown+=1
            elif item.get("ok") is True:
                healthy+=1
            elif item.get("ok") is False:
                failed+=1
            else:
                unknown+=1

        health.append(
            f"  {healthy}/{len(targets)} reachable"
            f" | {failed} failed | {unknown} unknown"
        )

        for name,item in items:
            if not fresh(item.get("checked"),now,180):
                status="UNKNOWN / STALE"
            elif item.get("ok") is True:
                status="REACHABLE"
            elif item.get("ok") is False:
                status="NOT REACHABLE"
            else:
                status="UNKNOWN"

            health.append(
                "  "+safe_text(name,60)+": "+status
            )

        if omitted:
            health.append(
                f"  {omitted} additional targets omitted"
            )

        if failed:
            attention.append(
                f"{failed} monitored service(s) unreachable."
            )

        if unknown:
            attention.append(
                f"{unknown} service observation(s) stale or unknown."
            )

    # UniFi latest observation.
    u=load(root,"unifi")
    health.append("UniFi:")

    devices=u.get("devices",{})

    devices_valid=(
        u.get("latest_poll")=="SUCCESS"
        and fresh(u.get("devices_checked"),now,420)
        and bool(devices)
    )

    if devices_valid:
        online=sum(
            v=="ONLINE" for v in devices.values()
        )

        health.append(
            f"  {online}/{len(devices)} devices ONLINE"
        )

        items,omitted=limited_items(devices)

        for name,status in items:
            health.append(
                "  "+safe_text(name,60)+": "
                +safe_text(status,30)
            )

        if omitted:
            health.append(
                f"  {omitted} additional devices omitted"
            )

        if online!=len(devices):
            attention.append(
                "One or more UniFi devices not confirmed online."
            )
    else:
        health.append(
            "  Device health: UNKNOWN / STALE or API failure"
        )
        attention.append(
            "UniFi device health unavailable."
        )

    if (
        u.get("latest_poll")=="SUCCESS"
        and u.get("baseline")
        and fresh(u.get("network_checked"),now,720)
    ):
        lan=(
            "MATCH" if
            u.get("network")==u.get("baseline")
            else "DRIFT"
        )
    else:
        lan="UNKNOWN / STALE"

    health.append("  LAN configuration: "+lan)

    if lan!="MATCH":
        attention.append(
            "LAN configuration: "+lan
        )

    # Latest backup and log rotation assessments.
    b=snapshot(root,"backup",now,2400)
    backup_status=safe_text(
        b.get("job_status","UNKNOWN"),30
    )
    incidents=b.get("active_incidents","UNKNOWN")

    maintenance.extend([
        "Backup: "+backup_status,
        "Active incidents: "+safe_text(incidents,100),
        "Backup age at assessment: "+
        notifications.format_value(
            b.get("age_hours"),"hours"
        ),
        "Archive presence/size checked; restore not verified.",
    ])

    if backup_status!="SUCCESS":
        attention.append(
            "Backup assessment: "+backup_status
        )

    if incidents not in (0,[],{}):
        attention.append(
            "Backup incidents present or assessment incomplete."
        )

    r=snapshot(root,"logrotate",now,420)

    rotation=(
        "SUCCESS" if r.get("check_success") is True
        else "FAILED" if r.get("check_success") is False
        else "UNKNOWN"
    )

    maintenance.extend([
        "Logrotate check: "+rotation,
        "Last rotation (host time): "+
        safe_text(
            r.get("rotation_host_time") or "UNKNOWN",40
        ),
    ])

    if rotation!="SUCCESS":
        attention.append(
            "Logrotate assessment: "+rotation
        )

    # Historical authentication and traffic findings.
    for key,label in (
        ("unknown","Unknown-source SSH logins"),
        ("root","Root SSH logins"),
    ):
        n=ssh.get("counts",{}).get(key,0)

        if type(n) is int and n>0:
            attention.append(
                f"{label}: {n:,} observed."
            )

    n=traffic.get("counts",{}).get("5xx",0)

    if type(n) is int and n>0:
        attention.append(
            f"HTTP 5xx: {n:,} observed responses."
        )

    n=audit.get("counts",{}).get("sensitive",0)

    if type(n) is int and n>0:
        attention.append(
            f"Authentik sensitive audit events: {n:,}; review if unexpected."
        )

    blocking_lines,blocking_attention=blocking(root,now)
    attention.extend(blocking_attention)

    partial=[
        name for name,bucket in coverage
        if bucket["coverage"]!="observed"
    ]

    if partial:
        attention.append(
            "Partial monitoring coverage: "
            +", ".join(partial)+"."
        )

    # Present important observations first.
    lines=[
        "Keepwatch — REPORT PREVIEW",
        fmt(start)+" to",
        fmt(end),
        "",
        "ATTENTION SUMMARY",
    ]

    if attention:
        lines.extend("- "+item for item in attention)
    else:
        lines.append(
            "No attention items identified by this report."
        )

    lines.extend([
        "",
        "INFRASTRUCTURE — Latest observation",
        *health,
        "",
        "RESOURCE UTILISATION — 24h peaks",
    ])

    for key in ("cpu","memory","disk","swap"):
        lines.append(
            key+" peak: "+
            notifications.format_value(
                host["peaks"].get(key),"%"
            )
        )

    lines.extend([
        "",
        "HTTP TRAFFIC — 24h observed",
        "Total requests: "+count_value(traffic,"requests"),
        "HTTP 4xx: "+count_value(traffic,"4xx")
        +" ("+percentage(traffic,"4xx")+")",
        "HTTP 5xx: "+count_value(traffic,"5xx")
        +" ("+percentage(traffic,"5xx")+")",
        "HTTP 429: "+count_value(traffic,"429"),
        "",
        "AUTHENTICATION — 24h observed",
        "SSH pre-auth activity: "+count_value(ssh,"preauth"),
        "SSH failed connections: "+count_value(ssh,"failure"),
        "SSH known-source logins: "+count_value(ssh,"known"),
        "SSH unknown-source logins: "+count_value(ssh,"unknown"),
        "SSH root logins: "+count_value(ssh,"root"),
        "Authentik logins: "+count_value(audit,"login"),
        "Authentik failed logins: "+count_value(audit,"login_failed"),
        "Authentik sensitive events: "+count_value(audit,"sensitive"),
        "",
        "BLOCKING — Latest observation",
        *blocking_lines,
        "",
        "MAINTENANCE — Latest observation",
        *maintenance,
        "",
        "MONITORING COVERAGE",
    ])

    lines.extend(
        coverage_line(name,bucket)
        for name,bucket in coverage
    )

    lines.extend([
        "",
        "Partial coverage may undercount events.",
        "HTTP completion time estimated from StartUTC + Duration.",
        "Missing Duration uses ingestion time and marks coverage partial.",
        "Latest health does not establish 24h availability.",
        "No overall health verdict.",
    ])

    return chr(10).join(lines)


if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--root',type=Path,default=Path('/var/lib')); a=p.parse_args(); print(render(a.root,time.time()))
