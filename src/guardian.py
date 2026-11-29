#!/usr/bin/python3
import argparse
import concurrent.futures
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import time
import urllib.error
import urllib.request
import security
import notifications

ROOT = Path("/var/lib/keepwatch")
STATE_FILE = ROOT / "state.json"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    NoRedirect(),
)

def now():
    return dt.datetime.now(notifications.display_timezone())

def stamp():
    return now().strftime("%Y-%m-%d %H:%M:%S %Z")

def save(state):
    temporary = STATE_FILE.with_suffix(".tmp")
    with temporary.open("w") as output:
        json.dump(state, output, indent=2)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, STATE_FILE)

def queue(state, message):
    state["outbox"].append(f"{message}\n\n{stamp()}")

def deliver(state):
    while state["outbox"]:
        if not security.deliver(
            state,STATE_FILE,
            token=os.environ.get("TELEGRAM_BOT_TOKEN"),
            chat=os.environ.get("TELEGRAM_CHAT_ID"),
            timeout=15,save=lambda _path,value: save(value),
        ):
            return

def probe(target, timeout):
    request = urllib.request.Request(
        target["url"],
        headers={"User-Agent": "Keepwatch/1.0"},
        method="GET",
    )
    try:
        try:
            with OPENER.open(request, timeout=timeout) as response:
                code = response.status
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
        return code in target["accepted_statuses"], f"HTTP {code}"
    except Exception as exc:
        return False, f"DNS/TLS/connection error ({type(exc).__name__})"

def update(state, target, ok, detail, threshold):
    item = state["targets"].setdefault(target["name"], {
        "failures": 0,
        "alerted": False,
        "last_success": None,
        "first_failure": None,
    })
    item["url"] = target["url"]
    # Keep the persisted format readable by the existing daily report.
    item["checked"] = now().astimezone(notifications.SGT).strftime("%Y-%m-%d %H:%M:%S SGT")
    item["detail"] = detail
    item["ok"] = ok

    if ok:
        if item["alerted"]:
            queue(state,
                f"✅ RECOVERED — {target['name']}\n"
                f"{target['url']}\n{detail}\n"
                f"Failure first observed: {item['first_failure']}")
        item.update(
            failures=0, alerted=False,
            last_success=stamp(), first_failure=None,
        )
    else:
        if item["failures"] == 0:
            item["first_failure"] = stamp()
        item["failures"] += 1
        if item["failures"] >= threshold and not item["alerted"]:
            queue(state,
                f"🚨 ENDPOINT FAILURE — {target['name']}\n"
                f"{target['url']}\n"
                f"{item['failures']} consecutive failed checks\n"
                f"{detail}\n"
                f"Last success: {item['last_success'] or 'Not observed'}")
            item["alerted"] = True

    print(
        f"{stamp()} {target['name']}: "
        f"{'REACHABLE' if ok else 'FAILED'} — {detail}",
        flush=True,
    )

def report(state, config, test=False):
    lines = [
        ("🧪 TEST REPORT" if test else "📋 DAILY REPORT")
        + " — Keepwatch Network Keepwatch",
        "Scope: external HTTPS reachability",
    ]
    for target in config["targets"]:
        item = state["targets"].get(target["name"], {})
        if not item:
            status = "UNKNOWN"
        elif item.get("ok"):
            status = "REACHABLE"
        elif item.get("alerted"):
            status = "FAILING"
        else:
            status = "DEGRADED — failure threshold not yet reached"
        lines.extend([
            "",
            f"{target['name']}: {status}",
            f"Result: {item.get('detail', 'Not checked')}",
            f"Checked: {item.get('checked', 'Never')}",
            f"Last success: {item.get('last_success') or 'Not observed'}",
        ])
    lines.extend([
        "",
        "Authentication responses establish reachability only.",
        "UniFi configuration and internal device health: not monitored yet.",
    ])
    queue(state, "\n".join(lines))

def self_test(state):
    # Exercise the production transition logic with isolated synthetic state.
    simulated = {"targets": {}, "outbox": []}
    target = {"name": "TEST ONLY — synthetic endpoint",
              "url": "https://example.invalid"}
    for _ in range(3):
        update(simulated, target, False, "SIMULATED failure", 3)
    assert len(simulated["outbox"]) == 1
    update(simulated, target, True, "SIMULATED recovery", 3)
    assert len(simulated["outbox"]) == 2
    state["outbox"].extend(simulated["outbox"])

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config",
                        default="/etc/keepwatch/config.json")
    parser.add_argument("--test-alerts", action="store_true")
    parser.add_argument("--report-now", action="store_true")
    args = parser.parse_args()

    # Prevent manual tests and the service from writing state concurrently.
    lock = (ROOT / "guardian.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Keepwatch already running; stop it before manual tests.")

    for key in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
        if not os.environ.get(key):
            raise SystemExit(f"Missing required variable: {key}")

    config = json.loads(Path(args.config).read_text())
    if STATE_FILE.exists():
        # Invalid state causes an explicit failure, rather than a silent reset.
        state = json.loads(STATE_FILE.read_text())
    else:
        state = {"targets": {}, "outbox": [], "last_report_date": None}

    if args.test_alerts:
        self_test(state)
        save(state)
        deliver(state)
        raise SystemExit(1 if state["outbox"] else 0)

    while True:
        started = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=len(config["targets"])
        ) as pool:
            futures = [
                pool.submit(probe, target, config["timeout_seconds"])
                for target in config["targets"]
            ]
            for target, future in zip(config["targets"], futures):
                ok, detail = future.result()
                update(state, target, ok, detail,
                       config["failure_threshold"])

        current = now()
        today = current.date().isoformat()
        if args.report_now:
            report(state, config, test=True)
        elif not Path("/etc/keepwatch/disable-legacy-daily-report").exists() and config.get("daily_report_enabled", True) and current.hour >= 8 and state["last_report_date"] != today:
            report(state, config)
            state["last_report_date"] = today

        # Save notification intent before attempting Telegram delivery.
        save(state)
        deliver(state)

        if args.report_now:
            raise SystemExit(1 if state["outbox"] else 0)

        remaining = config["interval_seconds"] - (
            time.monotonic() - started
        )
        time.sleep(max(1, remaining))

if __name__ == "__main__":
    main()
