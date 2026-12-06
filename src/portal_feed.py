#!/usr/bin/env python3
"""Build and sign a read-only Keepwatch snapshot for the Keepwatch Portal.

Runs as root without network access. It reuses the allowlisted keepwatch views,
adds current host values and sanitised configuration, signs the exact payload
bytes with Ed25519 through the system OpenSSL, and publishes the envelope for
the unprivileged push unit. See docs/portal-snapshot-contract.md.
"""

import base64
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time

from pathlib import Path

import keepwatch

SCHEMA = "keepwatch-portal-snapshot/1"

STATE_ROOT = Path("/var/lib")
CONFIG_ROOT = Path("/etc/keepwatch")
FEED_ROOT = Path("/var/lib/keepwatch-portal-feed")
KEY_PATH = CONFIG_ROOT / "portal-feed.key"
OPENSSL = "/usr/bin/openssl"

VIEWS = (
    "status", "health", "security", "traffic", "auth",
    "unifi", "backup", "outbox", "corrections",
    "credentials", "doctor", "report", "bans",
)

MAX_CONFIG = 65536
MAX_PAYLOAD = 1024 * 1024
MAX_REPORT = 20000
HOST_ID = re.compile(r"[a-z0-9-]{1,32}\Z")
THRESHOLD_FIELDS = ("warning", "critical", "recovery", "seconds")
LIVE_KEYS = ("cpu", "memory", "disk", "swap", "rx", "tx", "errors")


class FeedError(Exception):
    """Raised when a safe snapshot cannot be produced."""


def finite(value):
    return (
        type(value) in (int, float)
        and math.isfinite(value)
    )


def read_json(path, limit=MAX_CONFIG):
    try:
        with open(path, "rb") as handle:
            raw = handle.read(limit + 1)
    except OSError:
        return None

    if len(raw) > limit:
        return None

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None

    return data if isinstance(data, dict) else None


def thresholds(value):
    result = {}

    if not isinstance(value, dict):
        return result

    for key, rule in list(value.items())[:32]:
        if not isinstance(key, str) or not isinstance(rule, dict):
            continue

        clean = {
            field: rule[field]
            for field in THRESHOLD_FIELDS
            if finite(rule.get(field))
        }

        if clean:
            result[keepwatch.safe(key, 32)] = clean

    return result


def security_config(config_root):
    data = read_json(config_root / "security.json")

    if data is None:
        return None

    interface = data.get("interface")
    floor = data.get("network_floor_bytes_per_second")

    return {
        "interface": (
            keepwatch.safe(interface, 32)
            if isinstance(interface, str) else None
        ),
        "network_floor_bytes_per_second": (
            floor if finite(floor) else None
        ),
        "thresholds": thresholds(data.get("thresholds")),
    }


def traffic_config(config_root):
    data = read_json(config_root / "traffic.json")

    if data is None:
        return None

    limit = data.get("max_read_bytes")

    return {
        "max_read_bytes": limit if finite(limit) else None,
        "thresholds": thresholds(data.get("thresholds")),
        "client_attribution_enabled": isinstance(
            data.get("client_attribution"), dict
        ),
    }


def auth_config(config_root):
    data = read_json(config_root / "auth.json")

    if data is None:
        return None

    ips = data.get("known_ssh_ips")
    expiry = data.get("token_expiry")

    return {
        **({"authentik_enabled": False} if data.get("authentik_enabled") is False else {}),
        "known_ssh_ips": [
            keepwatch.safe(ip, 64)
            for ip in (ips if isinstance(ips, list) else [])[:64]
            if isinstance(ip, str)
        ],
        "token_expiry": (
            keepwatch.safe(expiry, 32)
            if isinstance(expiry, str) else None
        ),
    }


def live_values(state_root, config_root, sampler=None):
    """Current host values, using the security monitor's last raw sample."""
    try:
        import security
    except ImportError:
        return {}

    cfg = security_config(config_root) or {}
    interface = cfg.get("interface")

    if not interface:
        return {}

    state = read_json(
        state_root / "keepwatch-security" / "state.json",
        keepwatch.MAX_STATE,
    )
    previous = (state or {}).get("previous")

    try:
        current = (sampler or security.sample)(interface)
        values = security.metrics(
            current,
            previous if isinstance(previous, dict) else None,
        )
    except (OSError, ValueError, KeyError, TypeError,
            ZeroDivisionError, IndexError):
        return {}

    return {
        key: round(values[key], 2)
        for key in LIVE_KEYS
        if finite(values.get(key))
    }


def collect_views(state_root, config_root, now):
    views = {}

    for name in VIEWS:
        try:
            data = keepwatch.collect(name, state_root, config_root, now)
        except Exception:  # noqa: BLE001 - never export exception text
            data = {"error": "UNAVAILABLE"}

        if name == "report" and isinstance(data, dict):
            preview = data.get("preview")
            data = {
                "preview": (
                    preview[:MAX_REPORT]
                    if isinstance(preview, str) else None
                ),
            }

        views[name] = data

    return views


def next_seq(feed_root, now):
    """Strictly increasing, and still increasing if feed state is lost."""
    path = feed_root / "seq"

    try:
        previous = int(path.read_text().strip())
    except (OSError, ValueError):
        previous = 0

    seq = max(previous + 1, int(now * 1000))
    atomic_write(path, (str(seq) + "\n").encode("ascii"), 0o600)
    return seq


def atomic_write(path, data, mode):
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-")

    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(tmp, str(path))
        directory = os.open(str(path.parent), os.O_RDONLY)

        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def openssl(args, data=None, openssl_path=OPENSSL):
    try:
        result = subprocess.run(
            [openssl_path] + args,
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin"},
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise FeedError("openssl unavailable")

    if result.returncode != 0 or not result.stdout:
        raise FeedError("openssl failed")

    return result.stdout


def key_id(key_path, openssl_path=OPENSSL):
    der = openssl(
        ["pkey", "-in", str(key_path), "-pubout", "-outform", "DER"],
        openssl_path=openssl_path,
    )
    return hashlib.sha256(der).hexdigest()[:16]


def sign(payload, key_path, work_dir, openssl_path=OPENSSL):
    fd, tmp = tempfile.mkstemp(dir=str(work_dir), prefix=".payload-")

    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)

        signature = openssl(
            ["pkeyutl", "-sign", "-rawin",
             "-inkey", str(key_path), "-in", tmp],
            openssl_path=openssl_path,
        )
    finally:
        os.unlink(tmp)

    if len(signature) != 64:
        raise FeedError("unexpected signature length")

    return signature


def encode(payload):
    return json.dumps(
        payload,
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")


def build_payload(host_id, seq, now, state_root, config_root,
                  sampler=None):
    views = collect_views(state_root, config_root, now)

    payload = {
        "schema": SCHEMA,
        "host_id": host_id,
        "seq": seq,
        "generated_at": round(now, 3),
        "release": views.get("version"),
        "views": views,
        "live": live_values(state_root, config_root, sampler),
        "config": {
            "security": security_config(config_root),
            "traffic": traffic_config(config_root),
            "auth": auth_config(config_root),
        },
    }

    try:
        raw = encode(payload)
    except (TypeError, ValueError):
        raise FeedError("snapshot not serialisable")

    if len(raw) > MAX_PAYLOAD:
        views["report"] = {"preview": None, "truncated": True}
        raw = encode(payload)

    if len(raw) > MAX_PAYLOAD:
        raise FeedError("snapshot too large")

    return raw


def run(now=None, state_root=STATE_ROOT, config_root=CONFIG_ROOT,
        feed_root=FEED_ROOT, key_path=KEY_PATH, openssl_path=OPENSSL,
        sampler=None):
    now = time.time() if now is None else now

    feed_cfg = read_json(config_root / "portal-feed.json") or {}
    host_id = feed_cfg.get("host_id")

    if not isinstance(host_id, str) or not HOST_ID.match(host_id):
        raise FeedError("invalid host_id")

    seq = next_seq(feed_root, now)
    payload = build_payload(
        host_id, seq, now, state_root, config_root, sampler
    )
    signature = sign(payload, key_path, feed_root, openssl_path)

    envelope = {
        "schema": SCHEMA,
        "key_id": key_id(key_path, openssl_path),
        "payload": base64.b64encode(payload).decode("ascii"),
        "signature": base64.b64encode(signature).decode("ascii"),
    }

    atomic_write(
        feed_root / "envelope.json",
        json.dumps(envelope, separators=(",", ":")).encode("ascii"),
        0o640,
    )
    return seq


def main():
    try:
        seq = run()
    except FeedError as exc:
        print("Keepwatch portal feed: " + str(exc), file=sys.stderr)
        return 2

    print("Keepwatch portal feed: published seq " + str(seq))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
