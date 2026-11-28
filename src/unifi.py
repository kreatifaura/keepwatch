#!/usr/bin/python3
import argparse
import datetime as dt
import email.utils
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

SGT = dt.timezone(dt.timedelta(hours=8), "SGT")
ROOT = Path("/var/lib/keepwatch-unifi")
FILE = ROOT / "state.json"
CONFIG = Path("/etc/keepwatch/unifi.json")
CONSOLE = os.environ.get("UNIFI_CONSOLE_ID", "")
SITE = os.environ.get("UNIFI_SITE_ID", "")
BASE = (
    "https://api.ui.com/v1/connector/consoles/"
    + urllib.parse.quote(CONSOLE, safe="")
    + "/proxy/network/integration/v1/sites/" + SITE
)

def stamp():
    return dt.datetime.now(SGT).strftime("%Y-%m-%d %H:%M:%S SGT")

def save(s):
    temporary = FILE.with_suffix(".tmp")
    with temporary.open("w") as output:
        json.dump(s, output, indent=2)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, FILE)

def queue(s, message):
    s["outbox"].append((message + "\n\n" + stamp())[:3900])

def deliver(s):
    while s["outbox"]:
        payload = urllib.parse.urlencode({
            "chat_id": os.environ["TELEGRAM_CHAT_ID"],
            "text": s["outbox"][0],
        }).encode()
        request = urllib.request.Request(
            "https://api.telegram.org/bot"
            + os.environ["TELEGRAM_BOT_TOKEN"] + "/sendMessage",
            data=payload,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                result = json.load(response)
            if not result.get("ok"):
                raise RuntimeError("Rejected")
        except Exception as exc:
            print("Telegram delivery pending:", type(exc).__name__, flush=True)
            return
        s["outbox"].pop(0)
        save(s)

class ApiError(Exception):
    pass

def api(path, s):
    request = urllib.request.Request(
        BASE + path,
        headers={"X-API-KEY": os.environ["UNIFI_API_KEY"],
                 "Accept": "application/json"}, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        # Respect Retry-After for all HTTP errors, including 429 and 503.
        header = exc.headers.get("Retry-After", "")
        delay = 0
        if header:
            try:
                delay = float(header)
            except ValueError:
                try:
                    delay = email.utils.parsedate_to_datetime(header).timestamp() - time.time()
                except Exception:
                    pass
        if delay > 0 and delay < float("inf"):
            s["blocked_until"] = max(s.get("blocked_until", 0), time.time() + delay)
        error = ApiError("UniFi API HTTP " + str(exc.code))
        error.status = exc.code
        raise error from None
    except Exception as exc:
        raise ApiError("UniFi API " + type(exc).__name__) from None

def inventory(s, devices):
    found = {}
    offset = 0
    while True:
        result = api(
            "/devices?" + urllib.parse.urlencode({
                "offset": offset, "limit": 100
            }), s
        )
        batch = result.get("data")
        if not isinstance(batch, list):
            raise ApiError("Unexpected device response")
        for item in batch:
            found[item["id"]] = item
        offset += len(batch)
        total = result.get("totalCount")
        if not batch or (total is not None and offset >= total):
            break
        if total is None and len(batch) < 100:
            break
    return {
        name: found.get(identifier, {}).get("state", "MISSING")
        for identifier, name in devices.items()
    }

def configuration(s, network_id):
    result = api("/networks/" + network_id, s)
    details = result
    if "ipv4Configuration" not in details:
        details = result.get("data")
    if not isinstance(details, dict):
        raise ApiError("Unexpected network response")
    ipv4 = details.get("ipv4Configuration")
    if not isinstance(ipv4, dict):
        raise ApiError("IPv4 configuration missing")
    try:
        subnet = str(ipaddress.ip_network(
            str(ipv4["hostIpAddress"]) + "/"
            + str(ipv4["prefixLength"]), strict=False
        ))
    except Exception:
        raise ApiError("Invalid or incomplete subnet data") from None
    return {
        "subnet": subnet,
        "gateway": ipv4["hostIpAddress"],
        "enabled": details.get("enabled"),
        "vlanId": details.get("vlanId"),
        "dhcp": ipv4.get("dhcpConfiguration"),
    }

def rule(s, key, bad, detail, threshold=3):
    item = s["rules"].setdefault(
        key, {"count": 0, "active": False}
    )
    if bad:
        item["count"] += 1
        if item["count"] >= threshold and not item["active"]:
            queue(s, "🚨 Keepwatch UniFi — " + key + "\n" + detail)
            item["active"] = True
    else:
        if item["active"]:
            queue(s, "✅ Keepwatch UniFi recovered — " + key + "\n" + detail)
        item.update(count=0, active=False)

def report(s, title, devices):
    lines = [title, "Scope: UniFi devices and LAN configuration", ""]
    for name in devices.values():
        lines.append(name + ": " + s.get("devices", {}).get(name, "UNKNOWN"))
    lines.append("Device data timestamp: " + s.get("devices_checked", "Never"))
    lines.append("")
    lines.append("Observed subnet: " + s.get("network", {}).get("subnet", "UNKNOWN"))
    lines.append("Configuration timestamp: " + s.get("network_checked", "Never"))
    lines.append("Latest polling result: " + s.get("latest_poll", "UNKNOWN"))
    active = [key for key, value in s["rules"].items() if value["active"]]
    lines.append("Active alerts: " + (", ".join(active) or "None"))
    lines.append("Timestamps identify last observations; stale data is not proof of health.")
    queue(s, "\n".join(lines))

def valid_id(value):
    try:
        return type(value) is str and str(uuid.UUID(value)) == value
    except ValueError:
        return False


def load_config():
    def unique_fields(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("Duplicate configuration field")
        return dict(pairs)

    try:
        fd = os.open(CONFIG, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as reader:
            info = os.fstat(reader.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_nlink != 1 or info.st_mode & 0o022
                    or not 0 < info.st_size <= 4096):
                raise ValueError("Unsafe configuration file")
            raw = reader.read(4097)
            if len(raw) != info.st_size:
                raise ValueError("Configuration changed")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
        if type(data) is not dict or set(data) != {"expected_subnet", "network_id", "devices"}:
            raise ValueError("Invalid configuration fields")
        subnet = data["expected_subnet"]
        if type(subnet) is not str or str(ipaddress.ip_network(subnet)) != subnet:
            raise ValueError("Expected a canonical CIDR")
        network_id = data["network_id"]
        devices = data["devices"]
        if not valid_id(network_id) or type(devices) is not dict or not devices:
            raise ValueError("Invalid network or device configuration")
        for identifier, name in devices.items():
            if (not valid_id(identifier) or type(name) is not str
                    or not name.strip() or not name.isprintable()):
                raise ValueError("Invalid device configuration")
        if len(set(devices.values())) != len(devices):
            raise ValueError("Device names must be unique")
        return subnet, network_id, devices
    except (OSError, ValueError):
        raise SystemExit("Missing or invalid unifi.json. Monitoring did not start.") from None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--init", action="store_true")
    args = parser.parse_args()
    for key in ("UNIFI_API_KEY", "UNIFI_CONSOLE_ID", "UNIFI_SITE_ID", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
        if not os.environ.get(key):
            raise SystemExit("Missing variable: " + key)

    subnet, network_id, configured_devices = load_config()

    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = (ROOT / "lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Another UniFi monitor is running.")

    if args.init:
        if FILE.exists():
            raise SystemExit("State already exists; baseline was NOT replaced.")
        s = {"outbox": [], "rules": {}, "last_report": None}
        try:
            devices = inventory(s, configured_devices)
            network = configuration(s, network_id)
        except ApiError as exc:
            raise SystemExit(str(exc))
        if network["subnet"] != subnet:
            raise SystemExit("Subnet mismatch; baseline was NOT saved.")
        if not all(value == "ONLINE" for value in devices.values()):
            raise SystemExit("Some devices are not ONLINE; baseline was NOT saved.")
        s.update(
            baseline=network, network=network, devices=devices,
            devices_checked=stamp(), network_checked=stamp(),
            latest_poll="SUCCESS",
        )
        report(s, "✅ Keepwatch UniFi monitoring baseline captured", configured_devices)
        save(s)
        deliver(s)
        print("Baseline saved. Telegram pending:", len(s["outbox"]))
        print(json.dumps(network, indent=2))
        return

    if not FILE.exists():
        raise SystemExit("Run --init before starting the service.")
    s = json.loads(FILE.read_text())
    # Keepwatch API backoff v1
    next_network = 0
    next_poll = 0
    while True:
        now = time.time()
        if now < s.get("blocked_until", 0):
            until = dt.datetime.fromtimestamp(s["blocked_until"], SGT)
            s["latest_poll"] = (
                "API retry paused until " + until.strftime("%Y-%m-%d %H:%M:%S SGT")
                + " — " + s.get("api_last_error", "previous API failure"))
        elif time.monotonic() >= next_poll:
            try:
                s["devices"] = inventory(s, configured_devices)
                s["devices_checked"] = stamp()
                for name, status in s["devices"].items():
                    rule(s, name, status != "ONLINE", "Observed state: " + status)
                if time.monotonic() >= next_network:
                    current = configuration(s, network_id)
                    s["network"] = current
                    s["network_checked"] = stamp()
                    changed = [key for key in s["baseline"]
                               if current.get(key) != s["baseline"][key]]
                    detail = "Changed fields: " + ", ".join(changed)
                    detail += "\nExpected subnet: " + s["baseline"]["subnet"]
                    detail += "\nObserved subnet: " + current["subnet"]
                    rule(s, "LAN configuration drift", bool(changed),
                         detail if changed else "Approved configuration restored.", 1)
                    next_network = time.monotonic() + 300
                s["latest_poll"] = "SUCCESS"
                s["api_failure_streak"] = 0
                s["blocked_until"] = 0
                s.pop("api_failure_since", None)
                s.pop("api_last_error", None)
                rule(s, "UniFi API access", False, "API communication restored.")
                next_poll = time.monotonic() + 180
                print(stamp(), "SUCCESS", flush=True)
            except ApiError as exc:
                streak = min(int(s.get("api_failure_streak", 0)) + 1, 1000)
                s["api_failure_streak"] = streak
                s.setdefault("api_failure_since", stamp())
                s["api_last_error"] = str(exc)
                # All failed cycles back off. No immediate retries or re-login.
                delay = min(900, 180 * (2 ** min(streak - 1, 3)))
                s["blocked_until"] = max(s.get("blocked_until", 0), time.time() + delay)
                until = dt.datetime.fromtimestamp(s["blocked_until"], SGT)
                s["latest_poll"] = str(exc)
                detail = (str(exc) + "\nConsecutive failed polls: " + str(streak)
                          + "\nFailures began: " + s["api_failure_since"]
                          + "\nNext retry: " + until.strftime("%Y-%m-%d %H:%M:%S SGT")
                          + "\nLast device observation: " + s.get("devices_checked", "Never")
                          + "\nInternal device health may be unknown.")
                rule(s, "UniFi API access", True, detail)
                print(stamp(), str(exc), "next retry", until.isoformat(), flush=True)

        current_time = dt.datetime.now(SGT)
        today = current_time.date().isoformat()
        if not Path("/etc/keepwatch/disable-legacy-daily-report").exists() and not Path("/etc/keepwatch/disable-unifi-daily-report").exists() and current_time.hour >= 8 and s["last_report"] != today:
            report(s, "📋 Keepwatch UniFi — daily report", configured_devices)
            s["last_report"] = today
        save(s)
        deliver(s)
        # Keep the daily report and Telegram outbox alive during API backoff.
        time.sleep(15)

if __name__ == "__main__":
    main()
