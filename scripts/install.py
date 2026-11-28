#!/usr/bin/env python3
"""Install a fresh, disabled host-monitoring setup on Linux with systemd."""

import argparse
import grp
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys


SOURCE = Path(__file__).resolve().parents[1]
ACCOUNT = "keepwatch"
APP = Path("/opt/keepwatch")
CONFIG = Path("/etc/keepwatch")
UNITS = Path("/etc/systemd/system")
CLI = Path("/usr/local/bin/keepwatch")
SERVICE = "keepwatch-security.service"
TIMER = "keepwatch-security.timer"
MODULES = (
    "aggregates", "alert_graph", "daily_report", "disk_growth", "keepwatch", "incident_lifecycle",
    "notifications", "security", "security_alerts",
)
ADMIN_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
TOOLS = ("systemctl", "systemd-analyze", "useradd", "userdel", "runuser")


def run(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True).stdout.strip()


def account_exists(lookup):
    try:
        lookup(ACCOUNT)
    except KeyError:
        return False
    return True


def payload(interface):
    config = json.loads((SOURCE / "config/security.example.json").read_bytes())
    config["interface"] = interface
    files = {
        APP / (name + ".py"): ((SOURCE / "src" / (name + ".py")).read_bytes(), 0o644)
        for name in MODULES
    }
    files[CONFIG / "security.json"] = (json.dumps(config, indent=2).encode() + b"\n", 0o640)
    files[CONFIG / "standalone.json"] = (b'{"profile":"host-monitoring","schema":1}\n', 0o644)
    files[CLI] = ((SOURCE / "bin/keepwatch").read_bytes(), 0o755)
    for name in (SERVICE, TIMER):
        files[UNITS / name] = ((SOURCE / "systemd" / name).read_bytes(), 0o644)
    return files


def preflight(interface):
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
    if interface not in os.listdir("/sys/class/net") or interface == "lo":
        raise ValueError("Select an existing non-loopback interface")
    if account_exists(pwd.getpwnam) or account_exists(grp.getgrnam):
        raise ValueError("The service account or group already exists")
    for path in (
        APP, CONFIG, Path("/var/lib/keepwatch-security"), UNITS / SERVICE,
        UNITS / TIMER, CLI, CLI.parent.parent / "sbin" / CLI.name,
    ):
        if os.path.lexists(path):
            raise ValueError("Existing path: " + str(path))
    for parent in (APP.parent, CONFIG.parent, UNITS, CLI.parent):
        info = parent.stat()
        if parent.resolve() != parent or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Unsafe system directory: " + str(parent))
    for unit in (SERVICE, TIMER):
        if run("systemctl", "show", "--property=LoadState", "--value", unit) != "not-found":
            raise ValueError("Existing systemd unit: " + unit)
    return payload(interface)


def install(files):
    created = []
    account_created = False
    units_written = False
    try:
        run(shutil.which("useradd", path=ADMIN_PATH),
            "--system", "--user-group", "--no-create-home",
            "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", ACCOUNT)
        account_created = True
        gid = grp.getgrnam(ACCOUNT).gr_gid
        for directory in (APP, CONFIG):
            directory.mkdir(mode=0o755)
            created.append(directory)
            directory.chmod(0o755)
        for path, (content, mode) in files.items():
            with path.open("xb") as output:
                created.append(path)
                os.fchown(output.fileno(), 0, gid if path.parent == CONFIG else 0)
                os.fchmod(output.fileno(), mode)
                output.write(content)
                output.flush()
                os.fsync(output.fileno())
            if path.read_bytes() != content:
                raise ValueError("Installed file failed verification: " + str(path))
        units_written = True
        if shutil.which("restorecon"):
            run("restorecon", *(str(path) for path in created))
        run(shutil.which("runuser", path=ADMIN_PATH), "-u", ACCOUNT, "--",
            "/usr/bin/python3", "-B", str(APP / "security.py"), "--dry-run")
        run("systemd-analyze", "verify", str(UNITS / SERVICE), str(UNITS / TIMER))
        run("systemctl", "daemon-reload")
        if run("systemctl", "show", "--property=UnitFileState", "--value", TIMER) != "disabled":
            raise ValueError("Installed timer is not disabled")
        for unit in (SERVICE, TIMER):
            if run("systemctl", "show", "--property=ActiveState", "--value", unit) != "inactive":
                raise ValueError("Installed unit is not inactive: " + unit)
        doctor = json.loads(run(str(CLI), "doctor", "--json")).get("data", {})
        if (doctor.get("profile") != "host-monitoring"
                or doctor.get("monitoring") != "STAGED"):
            raise ValueError("Installed CLI did not verify the staged profile")
    except (OSError, ValueError, subprocess.CalledProcessError):
        for path in reversed(created):
            if path in (APP, CONFIG):
                path.rmdir()
            else:
                path.unlink()
        if units_written:
            run("systemctl", "daemon-reload")
        if account_created:
            run(shutil.which("userdel", path=ADMIN_PATH), ACCOUNT)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply"))
    parser.add_argument("--interface", required=True, help="Network interface to monitor")
    args = parser.parse_args()
    try:
        if args.action == "apply" and os.geteuid() != 0:
            raise ValueError("Run apply with sudo")
        files = preflight(args.interface)
        if args.action == "plan":
            print("Fresh host monitoring install")
            print("Interface:", args.interface)
            print("System account and group:", ACCOUNT)
            print("Files:")
            for path in files:
                print(" ", path)
            print("Units stay inactive. Configure Telegram before enabling the timer.")
        else:
            install(files)
            print("Host monitoring installed and verified. The timer is disabled.")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        detail = getattr(error, "stderr", None)
        print("Install stopped:", detail.strip() if detail else error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
