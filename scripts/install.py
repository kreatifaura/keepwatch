#!/usr/bin/env python3
"""Install a fresh, disabled host-monitoring setup on Linux with systemd."""

import argparse
import grp
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


SOURCE = Path(__file__).resolve().parents[1]
ACCOUNT = "keepwatch"
PORTAL_ACCOUNT = "keepwatch-portal"
APP = Path("/opt/keepwatch")
CONFIG = Path("/etc/keepwatch")
UNITS = Path("/etc/systemd/system")
CLI = Path("/usr/local/bin/keepwatch")
SERVICE = "keepwatch-security.service"
TIMER = "keepwatch-security.timer"
REPORT_UNITS = ("keepwatch-daily-report.service", "keepwatch-daily-report.timer")
TRAFFIC_UNITS = ("keepwatch-traffic.service", "keepwatch-traffic.timer")
ROTATION_UNITS = ("keepwatch-logrotate.service", "keepwatch-logrotate.timer")
AUTH_UNITS = ("keepwatch-auth.service", "keepwatch-auth.timer",
              "keepwatch-ssh-collector.service", "keepwatch-ssh-collector.timer")
UNIFI_UNITS = ("keepwatch-unifi.service", "keepwatch-unifi-init.service")
WATCHDOG_UNIT = "keepwatch.service"
BAN_UNITS = ("keepwatch-ban-collector.service", "keepwatch-ban-collector.timer")
GEOIP_UNITS = ("keepwatch-geoip-update.service", "keepwatch-geoip-update.timer")
PORTAL_UNITS = ("keepwatch-portal-feed.service", "keepwatch-portal-feed.timer",
                "keepwatch-portal-push.service", "keepwatch-portal-push.timer")
SSH_STATE = Path("/var/lib/keepwatch-ssh-collector")
SSH_FEED = Path("/var/lib/keepwatch-ssh-feed")
BACKUP_UNITS = tuple(
    "keepwatch-" + name + suffix
    for name in ("backup", "backup-check", "backup-report")
    for suffix in (".service", ".timer")
)
BACKUP_STATE = Path("/var/lib/keepwatch-backup")
REPORT_FEED = Path("/var/lib/keepwatch-report-feed")
CALENDAR = {
    REPORT_UNITS[1]: "*-*-* *:00/2:00",
    "keepwatch-backup.timer": "*-*-* 01:30:00",
    "keepwatch-backup-report.timer": "*-*-* 08:00:00",
}
MODULES = (
    "aggregates", "alert_graph", "daily_report", "disk_growth", "keepwatch", "incident_lifecycle",
    "notifications", "security", "security_alerts",
)
ADMIN_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
TOOLS = ("systemctl", "systemd-analyze", "useradd", "userdel", "runuser")


def run(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True).stdout.strip()


def account_exists(lookup, account):
    try:
        lookup(account)
    except KeyError:
        return False
    return True


def read_backup_config(path):
    sys.path.insert(0, str(SOURCE / "src"))
    try:
        from backup import parse_settings, read_regular
        raw = read_regular(path, 16384)
        mount, destination, targets, _ = parse_settings(raw)
    finally:
        sys.path.pop(0)
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(mount)):
        raise ValueError("Backup mount contains characters unsupported by the installer")
    return raw, mount, destination, targets


def read_unifi_config(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as config:
        info = os.fstat(config.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 4096:
            raise ValueError("UniFi configuration must be a regular file up to 4096 bytes")
        raw = config.read(4097)
        if len(raw) != info.st_size:
            raise ValueError("UniFi configuration changed during read")
    data = json.loads(raw)
    if not isinstance(data, dict) or set(data) != {"expected_subnet", "network_id", "devices"}:
        raise ValueError("UniFi configuration requires the subnet, network ID, and devices")
    return raw


def payload(interface, timezone, daily_report, backup_config=None, *,
            traffic_log=None, rotate_container=None, authentik_api=None, ssh_monitor=False, unifi_config=None,
            https_targets=(), ban_sets=(), geoip=False, portal=None):
    config = json.loads((SOURCE / "config/security.example.json").read_bytes())
    config["interface"] = interface
    modules = MODULES
    units = (SERVICE, TIMER)
    if daily_report:
        modules += ("report_corrections", "report_delivery")
        units += REPORT_UNITS
    if backup_config is not None:
        modules += ("backup", "publish_health")
        units += BACKUP_UNITS
    if traffic_log is not None:
        modules += ("traffic", "traffic_alerts", "traffic_diagnostics",
                    "auth_alerts", "log_growth", "threat_intelligence_collector")
        units += TRAFFIC_UNITS
    if rotate_container is not None:
        modules += ("publish_health",)
        units += ROTATION_UNITS
    if ssh_monitor or authentik_api is not None:
        modules += ("auth", "auth_alerts", "ssh_collector", "threat_intelligence_collector")
        units += AUTH_UNITS
    if unifi_config is not None:
        modules += ("unifi",)
        units += UNIFI_UNITS
    if https_targets:
        modules += ("guardian",)
        units += (WATCHDOG_UNIT,)
    if ban_sets:
        modules += ("ban_collector",)
        units += BAN_UNITS
    if geoip:
        units += GEOIP_UNITS
    if portal is not None:
        modules += ("portal_feed", "portal_push")
        units += PORTAL_UNITS
    files = {
        APP / (name + ".py"): ((SOURCE / "src" / (name + ".py")).read_bytes(), 0o644)
        for name in dict.fromkeys(modules)
    }
    files[CONFIG / "security.json"] = (json.dumps(config, indent=2).encode() + b"\n", 0o640)
    profile = {"profile": "host-monitoring", "schema": 1, "timezone": timezone,
               "daily_report": daily_report, "backup": backup_config is not None,
               "traffic": traffic_log is not None, "logrotate": rotate_container is not None,
               "auth": ssh_monitor or authentik_api is not None, "unifi": unifi_config is not None,
               "watchdog": bool(https_targets), "bans": bool(ban_sets), "geoip": geoip,
               "portal": portal is not None}
    files[CONFIG / "standalone.json"] = (json.dumps(profile).encode() + b"\n", 0o644)
    files[CLI] = ((SOURCE / "bin/keepwatch").read_bytes(), 0o755)
    if backup_config is not None:
        raw, mount, _, _ = backup_config
        files[CONFIG / "backup.json"] = (raw, 0o600)
    if traffic_log is not None:
        traffic = json.loads((SOURCE / "config/traffic.example.json").read_bytes())
        traffic["log"] = traffic_log
        files[CONFIG / "traffic.json"] = (json.dumps(traffic, indent=2).encode() + b"\n", 0o640)
    if ssh_monitor or authentik_api is not None:
        auth = {"api_url": authentik_api, "known_ssh_ips": [], "token_expiry": None}
        if authentik_api is None:
            auth["authentik_enabled"] = False
        files[CONFIG / "auth.json"] = (json.dumps(auth, indent=2).encode() + b"\n", 0o640)
    if unifi_config is not None:
        files[CONFIG / "unifi.json"] = (unifi_config, 0o640)
    if https_targets:
        watchdog = {
            "targets": [{"name": url.removeprefix("https://"), "url": url,
                         "accepted_statuses": [200]} for url in https_targets],
            "interval_seconds": 60, "timeout_seconds": 10,
            "failure_threshold": 3, "daily_report_enabled": False,
        }
        files[CONFIG / "config.json"] = (json.dumps(watchdog, indent=2).encode() + b"\n", 0o640)
    if ban_sets:
        files[CONFIG / "ban-collector.json"] = (
            json.dumps({"sets": list(ban_sets)}, indent=2).encode() + b"\n", 0o640,
        )
    if geoip:
        files[APP / "geoip-updater.py"] = ((SOURCE / "scripts/geoip-updater.py").read_bytes(), 0o755)
    if portal is not None:
        host_id, url = portal
        files[CONFIG / "portal-feed.json"] = (json.dumps({"host_id": host_id}).encode() + b"\n", 0o644)
        files[CONFIG / "portal-push.json"] = (json.dumps({"url": url}).encode() + b"\n", 0o640)
    if rotate_container is not None:
        template = (SOURCE / "config/traefik-logrotate.conf").read_text()
        header, body = template.split("\n", 1)
        if not header.endswith(" {"):
            raise ValueError("Could not render Traefik rotation configuration")
        content = traffic_log + " {\n" + body
        files[CONFIG / "traefik-logrotate.conf"] = (content.encode(), 0o644)
    for name in units:
        template = UNIFI_UNITS[0] if name == UNIFI_UNITS[1] else name
        content = (SOURCE / "systemd" / template).read_text()
        if name == ROTATION_UNITS[0]:
            content = content.replace(
                "Environment=TRAEFIK_ACCESS_LOG=/opt/pangolin/config/traefik/logs/access.json\n",
                f"Environment=TRAEFIK_ACCESS_LOG={traffic_log}\n",
            ).replace(
                "Environment=TRAEFIK_CONTAINER=traefik\n",
                f"Environment=TRAEFIK_CONTAINER={rotate_container}\n",
            )
        if name == AUTH_UNITS[0] and authentik_api is None:
            content = content.replace("EnvironmentFile=/etc/keepwatch/authentik.env\n", "")
        if name == UNIFI_UNITS[0]:
            content = content.replace(
                "[Unit]\n", "[Unit]\nConditionPathExists=/var/lib/keepwatch-unifi/state.json\n", 1,
            )
        if name == UNIFI_UNITS[1]:
            content = content.split("\n[Install]", 1)[0]
            content = content.replace("Type=simple\n", "Type=oneshot\n")
            content = content.replace("Restart=always\n", "")
            content = content.replace("RestartSec=15\n", "")
            command = "ExecStart=/usr/bin/python3 /opt/keepwatch/unifi.py\n"
            if content.count(command) != 1:
                raise ValueError("Could not render UniFi baseline unit")
            content = content.replace(command, command.rstrip("\n") + " --init\nStandardOutput=null\n")
        if name in CALENDAR:
            original = "OnCalendar=" + CALENDAR[name] + " Asia/Singapore\n"
            if content.count(original) != 1:
                raise ValueError("Could not render calendar timer: " + name)
            content = content.replace(original, "OnCalendar=" + CALENDAR[name] + " " + timezone + "\n")
        if name == "keepwatch-backup.service":
            original = "RequiresMountsFor=/mnt/roms\n"
            if content.count(original) != 1:
                raise ValueError("Could not render backup mount dependency")
            content = content.replace(original, "RequiresMountsFor=" + str(mount) + "\n")
            content = content.replace("Authentik and Pangolin application backup", "application backup")
        if name == "keepwatch-backup-report.timer":
            content = content.replace("08:00 Singapore time", "08:00 " + timezone)
        if name == ROTATION_UNITS[0]:
            drop_in = SOURCE / "systemd" / (name + ".d") / "report.conf"
            content += "\n" + drop_in.read_text()
        files[UNITS / name] = (content.encode(), 0o644)
    return files


def preflight(interface, timezone, daily_report, backup_config=None, *,
              traffic_log=None, rotate_container=None, authentik_api=None, ssh_monitor=False, unifi_config=None,
              https_targets=(), ban_sets=(), geoip=False, portal=None):
    if sys.platform != "linux" or not Path("/run/systemd/system").is_dir():
        raise ValueError("A booted Linux system with systemd is required")
    for tool in TOOLS[:2]:
        if not shutil.which(tool):
            raise ValueError("Required command is missing: " + tool)
    # Administrative tools may be outside an unprivileged user's PATH.
    for tool in TOOLS[2:]:
        if not shutil.which(tool, path=ADMIN_PATH):
            raise ValueError("Required command is missing: " + tool)
    if not Path("/usr/bin/python3").is_file():
        raise ValueError("/usr/bin/python3 is required by the service")
    try:
        if not re.fullmatch(r"[A-Za-z0-9_+/-]+", timezone):
            raise ValueError("Invalid time zone")
        ZoneInfo(timezone)
    except (ValueError, ZoneInfoNotFoundError):
        raise ValueError("Choose an available IANA time zone, such as UTC") from None
    if interface not in os.listdir("/sys/class/net") or interface == "lo":
        raise ValueError("Select an existing non-loopback interface")
    accounts = (ACCOUNT, PORTAL_ACCOUNT) if portal is not None else (ACCOUNT,)
    for account in accounts:
        if account_exists(pwd.getpwnam, account) or account_exists(grp.getgrnam, account):
            raise ValueError("The service account or group already exists: " + account)
    if traffic_log is not None and (
        not re.fullmatch(r"/[A-Za-z0-9_./-]+", traffic_log)
        or Path(traffic_log).anchor != "/" or str(Path(traffic_log)) != traffic_log
        or ".." in Path(traffic_log).parts
    ):
        raise ValueError("Specify a canonical absolute access-log path without spaces")
    if rotate_container is not None:
        if traffic_log is None or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", rotate_container):
            raise ValueError("Rotation requires an access-log path and a valid container name")
        for tool in (Path("/usr/sbin/logrotate"), Path("/usr/bin/docker")):
            if not os.access(tool, os.X_OK):
                raise ValueError("Rotation requires " + str(tool))
    if authentik_api is not None:
        endpoint = urlsplit(authentik_api)
        if (any(not 33 <= ord(char) <= 126 for char in authentik_api)
                or endpoint.scheme != "https" or not endpoint.hostname
                or endpoint.username is not None or "\\" in authentik_api or "?" in authentik_api
                or "#" in authentik_api or not endpoint.path.endswith("/api/v3/events/events/")):
            raise ValueError("Specify an HTTPS Authentik events URL without credentials")
        if endpoint.port == 0:
            raise ValueError("Invalid Authentik endpoint port")
    if len(https_targets) > 16 or len(set(https_targets)) != len(https_targets):
        raise ValueError("Choose at most 16 distinct HTTPS targets")
    for url in https_targets:
        target = urlsplit(url)
        if (not url.startswith("https://") or not target.hostname
                or len(url) > 512 or any(not 33 <= ord(char) <= 126 for char in url)
                or target.username is not None or any(char in url for char in "\\?#")
                or target.port == 0):
            raise ValueError("Specify an HTTPS target without credentials, query, or fragment")
    if (len(ban_sets) > 8 or len(set(ban_sets)) != len(ban_sets)
            or any(not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", name) for name in ban_sets)):
        raise ValueError("Choose at most eight distinct, valid ban set names")
    if portal is not None:
        host_id, url = portal
        if not host_id or not url or not re.fullmatch(r"[a-z0-9-]{1,32}", host_id):
            raise ValueError("Portal staging requires a host ID and HTTPS ingest URL")
        endpoint = urlsplit(url)
        if (not url.startswith("https://") or not endpoint.hostname
                or len(url) > 512 or any(not 33 <= ord(char) <= 126 for char in url)
                or endpoint.username is not None or any(char in url for char in "\\?#")
                or endpoint.port == 0):
            raise ValueError("Specify a portal HTTPS ingest URL without credentials, query, or fragment")
    files = payload(interface, timezone, daily_report, backup_config,
                    traffic_log=traffic_log, rotate_container=rotate_container,
                    authentik_api=authentik_api, ssh_monitor=ssh_monitor, unifi_config=unifi_config,
                    https_targets=https_targets, ban_sets=ban_sets, geoip=geoip, portal=portal)
    units = [path.name for path in files if path.parent == UNITS]
    states = [Path("/var/lib/keepwatch-security")]
    if daily_report:
        states.append(Path("/var/lib/keepwatch-daily-report"))
    if backup_config is not None:
        states.extend((BACKUP_STATE, REPORT_FEED))
    if traffic_log is not None:
        states.append(Path("/var/lib/keepwatch-traffic"))
    if rotate_container is not None:
        states.extend((Path("/var/lib/keepwatch-logrotate"), REPORT_FEED))
    if ssh_monitor or authentik_api is not None:
        states.extend((Path("/var/lib/keepwatch-auth"), SSH_STATE, SSH_FEED))
    if unifi_config is not None:
        states.append(Path("/var/lib/keepwatch-unifi"))
    if https_targets:
        states.append(Path("/var/lib/keepwatch"))
    if ban_sets:
        states.append(Path("/var/lib/keepwatch-ban-collector"))
    if geoip:
        states.append(Path("/var/lib/keepwatch-geoip-update"))
    if portal is not None:
        states.append(Path("/var/lib/keepwatch-portal-feed"))
    for path in (
        APP, CONFIG, CLI, CLI.parent.parent / "sbin" / CLI.name,
        *states, *(UNITS / unit for unit in units),
    ):
        if os.path.lexists(path):
            raise ValueError("Existing path: " + str(path))
    for parent in (APP.parent, CONFIG.parent, UNITS, CLI.parent, BACKUP_STATE.parent):
        info = parent.stat()
        if parent.resolve() != parent or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Unsafe system directory: " + str(parent))
    for unit in units:
        if run("systemctl", "show", "--property=LoadState", "--value", unit) != "not-found":
            raise ValueError("Existing systemd unit: " + unit)
        if unit in CALENDAR:
            run("systemd-analyze", "calendar", CALENDAR[unit] + " " + timezone)
    if backup_config is not None and run(
        "systemctl", "show", "--property=LoadState", "--value", "docker.service"
    ) != "loaded":
        raise ValueError("The backup profile requires docker.service to be installed")
    return files


def install(files):
    created = []
    accounts_created = []
    units = [path for path in files if path.parent == UNITS]
    directories = {APP: 0o755, CONFIG: 0o755}
    if CONFIG / "backup.json" in files:
        directories[BACKUP_STATE] = 0o700
    if CONFIG / "backup.json" in files or CONFIG / "traefik-logrotate.conf" in files:
        directories[REPORT_FEED] = 0o2750
    if CONFIG / "auth.json" in files:
        directories.update({SSH_STATE: 0o700, SSH_FEED: 0o2750})
    try:
        portal_push_config = CONFIG / "portal-push.json"
        accounts = (ACCOUNT, PORTAL_ACCOUNT) if portal_push_config in files else (ACCOUNT,)
        for account in accounts:
            run(shutil.which("useradd", path=ADMIN_PATH),
                "--system", "--user-group", "--no-create-home",
                "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", account)
            accounts_created.append(account)
        gid = grp.getgrnam(ACCOUNT).gr_gid
        for directory, mode in directories.items():
            directory.mkdir(mode=0o700)
            created.append(directory)
            if directory in (REPORT_FEED, SSH_FEED):
                os.chown(directory, 0, gid)
            directory.chmod(mode)
        for path, (content, mode) in files.items():
            with path.open("xb") as output:
                created.append(path)
                group = gid if path.parent == CONFIG else 0
                if path == portal_push_config:
                    group = grp.getgrnam(PORTAL_ACCOUNT).gr_gid
                os.fchown(output.fileno(), 0, group)
                os.fchmod(output.fileno(), mode)
                output.write(content)
                output.flush()
                os.fsync(output.fileno())
            if path.read_bytes() != content:
                raise ValueError("Installed file failed verification: " + str(path))
        if shutil.which("restorecon"):
            run("restorecon", *(str(path) for path in created))
        for module in ("security.py", "auth.py"):
            if APP / module in files:
                run(shutil.which("runuser", path=ADMIN_PATH), "-u", ACCOUNT, "--",
                    "/usr/bin/python3", "-B", str(APP / module), "--dry-run")
        if CONFIG / "unifi.json" in files:
            run(shutil.which("runuser", path=ADMIN_PATH), "-u", ACCOUNT, "--",
                "/usr/bin/python3", "-I", "-B", "-c",
                "import runpy; runpy.run_path(" + repr(str(APP / "unifi.py")) + ")['load_config']()")
        if CONFIG / "ban-collector.json" in files:
            run("/usr/bin/python3", "-I", "-B", "-c",
                "import runpy; runpy.run_path(" + repr(str(APP / "ban_collector.py")) + ")['load_sets']()")
        if APP / "geoip-updater.py" in files:
            run("/usr/bin/python3", "-I", "-B", str(APP / "geoip-updater.py"), "--help")
        if portal_push_config in files:
            run(shutil.which("runuser", path=ADMIN_PATH), "-u", PORTAL_ACCOUNT, "--",
                "/usr/bin/python3", "-I", "-B", "-c",
                "import runpy; runpy.run_path(" + repr(str(APP / "portal_push.py")) + ")['load_config']()")
        run("systemd-analyze", "verify", *(str(path) for path in units))
        run("systemctl", "daemon-reload")
        for unit in units:
            if ((unit.suffix == ".timer" or unit.name in (UNIFI_UNITS[0], WATCHDOG_UNIT)) and
                    run("systemctl", "show", "--property=UnitFileState", "--value", unit.name) != "disabled"):
                raise ValueError("Installed unit is not disabled: " + unit.name)
            if run("systemctl", "show", "--property=ActiveState", "--value", unit.name) != "inactive":
                raise ValueError("Installed unit is not inactive: " + unit.name)
        doctor = json.loads(run(str(CLI), "doctor", "--json")).get("data", {})
        if (doctor.get("profile") != "host-monitoring"
                or doctor.get("monitoring") != "STAGED"):
            raise ValueError("Installed CLI did not verify the staged profile")
    except (OSError, ValueError, subprocess.CalledProcessError):
        for path in reversed(created):
            if path in directories:
                path.rmdir()
            else:
                path.unlink()
        if any(path.parent == UNITS for path in created):
            run("systemctl", "daemon-reload")
        for account in reversed(accounts_created):
            run(shutil.which("userdel", path=ADMIN_PATH), account)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply"))
    parser.add_argument("--interface", required=True, help="Network interface to monitor")
    parser.add_argument("--timezone", default="UTC", help="IANA display time zone (default UTC)")
    parser.add_argument("--daily-report", action="store_true", help="Stage the consolidated daily report")
    parser.add_argument("--backup-config", type=Path, help="Stage backup using this JSON configuration")
    parser.add_argument("--traffic-log", help="Stage Traefik monitoring for this absolute access-log path")
    parser.add_argument("--rotate-traefik-container", help="Also stage log rotation for this Docker container")
    parser.add_argument("--ssh-monitor", action="store_true", help="Stage SSH login monitoring without Authentik")
    parser.add_argument("--authentik-api", help="Stage sign-in monitoring for this Authentik events URL")
    parser.add_argument("--unifi-config", type=Path, help="Stage UniFi with this network and device JSON")
    parser.add_argument("--https-target", action="append", default=[], help="Stage a watchdog target (repeatable)")
    parser.add_argument("--ban-set", action="append", default=[], help="Stage ban-list collection for this set")
    parser.add_argument("--geoip", action="store_true", help="Stage the guarded GeoIP updater")
    parser.add_argument("--portal-host-id", help="Host ID for a signed portal snapshot")
    parser.add_argument("--portal-url", help="HTTPS destination for the portal snapshot")
    args = parser.parse_args()
    try:
        if args.action == "apply" and os.geteuid() != 0:
            raise ValueError("Run apply with sudo")
        backup_config = read_backup_config(args.backup_config) if args.backup_config else None
        unifi_config = read_unifi_config(args.unifi_config) if args.unifi_config else None
        portal = None
        if args.portal_host_id is not None or args.portal_url is not None:
            portal = (args.portal_host_id, args.portal_url)
        files = preflight(args.interface, args.timezone, args.daily_report, backup_config,
                          traffic_log=args.traffic_log, rotate_container=args.rotate_traefik_container,
                          authentik_api=args.authentik_api, ssh_monitor=args.ssh_monitor, unifi_config=unifi_config,
                          https_targets=args.https_target, ban_sets=args.ban_set,
                          geoip=args.geoip, portal=portal)
        if args.action == "plan":
            print("Fresh host monitoring install")
            print("Interface:", args.interface)
            print("Display time zone:", args.timezone)
            if args.daily_report:
                print("Daily report: 08:00 local window boundary, checked every two minutes")
            if args.traffic_log is not None:
                print("Traefik access log:", args.traffic_log)
            if args.rotate_traefik_container is not None:
                print("Rotation signals container:", args.rotate_traefik_container)
            if args.authentik_api is not None:
                print("Sign-in monitoring: SSH journal and", args.authentik_api)
            elif args.ssh_monitor:
                print("Sign-in monitoring: SSH journal only")
                print("Before enabling sign-in monitoring: configure the Authentik token.")
            if unifi_config is not None:
                print("UniFi: configure credentials and capture the first baseline before enabling monitoring.")
            for target in args.https_target:
                print("HTTPS watchdog target:", target)
            if args.ban_set:
                print("Ban-list sets:", ", ".join(args.ban_set))
            if args.geoip:
                print("GeoIP: install the updater client and configure credentials before activation.")
            if portal is not None:
                print("Portal host and destination:", *portal)
                print("Portal service account and group:", PORTAL_ACCOUNT)
                print("Before enabling the portal: configure a signing key and register its public key.")
            if backup_config is not None:
                _, mount, destination, targets = backup_config
                print("Backup mount:", mount)
                print("Backup destination:", destination)
                print("Backup targets:", ", ".join(targets))
                print("Backup: 01:30 local, status report: 08:00 local")
                print("Before enabling backups: mount storage and configure age recipients.")
            print("System account and group:", ACCOUNT)
            print("Files:")
            for path in files:
                print(" ", path)
            print("Units stay inactive. Configure Telegram before enabling the timer.")
        else:
            install(files)
            print("Selected monitoring modules installed and verified. Units remain inactive.")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        detail = getattr(error, "stderr", None)
        print("Install stopped:", detail.strip() if detail else error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
