#!/usr/bin/env python3
"""Build bounded local IP intelligence without network access or mutation."""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import time
from pathlib import Path


FEED = Path("/var/lib/keepwatch-ssh-feed/feed.json")
OUTPUT = Path("/var/lib/keepwatch-ssh-feed/intelligence.json")
ENABLED = Path("/var/lib/keepwatch-ssh-feed/threat-intelligence.enabled")
COUNTRY_DB = Path("/usr/share/GeoIP/GeoLite2-Country.mmdb")
ASN_DB = Path("/usr/share/GeoIP/GeoLite2-ASN.mmdb")
PROVENANCE = Path("/usr/share/GeoIP/keepwatch-provenance.json")
MMDBLOOKUP = "/usr/bin/mmdblookup"
FAIL2BAN = "/usr/bin/fail2ban-client"
MAX_FEED_BYTES = 4 * 1024 * 1024
MAX_SOURCES = 256
TIMEOUT = 5
MAX_DATABASE_BYTES = 256 * 1024 * 1024
MAX_DATABASE_AGE = 45 * 86400


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def enabled(path=ENABLED):
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
        raise ValueError("Invalid intelligence activation marker")
    if stat.S_IMODE(info.st_mode) != 0o640:
        raise ValueError("Invalid intelligence activation mode")
    return True


def trusted_file(path, executable=False):
    path = Path(path)
    info = path.lstat()
    if not path.is_absolute() or not stat.S_ISREG(info.st_mode):
        raise ValueError("Invalid trusted file")
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("Unsafe trusted file")
    if executable and not info.st_mode & 0o111:
        raise ValueError("Trusted executable is not executable")
    return path


def file_identity(path, maximum=MAX_DATABASE_BYTES):
    descriptor = os.open(Path(path), os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= maximum:
            raise ValueError("Invalid database file")
        digest = hashlib.sha256()
        total = 0
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            total += len(block)
            if total > maximum:
                raise ValueError("Database file too large")
            digest.update(block)
    finally:
        os.close(descriptor)
    return {"size": total, "sha256": digest.hexdigest()}


def validate_provenance(data, now, trust=trusted_file):
    if (
        not isinstance(data, dict)
        or set(data) != {"schema", "provider", "license", "databases"}
        or data.get("schema") != 1
        or data.get("provider") != "MaxMind"
        or data.get("license") != "GeoLite2-EULA"
    ):
        raise ValueError("Invalid GeoIP provenance")
    databases = data.get("databases")
    expected = {
        "country": (COUNTRY_DB, "GeoLite2-Country"),
        "asn": (ASN_DB, "GeoLite2-ASN"),
    }
    if not isinstance(databases, dict) or set(databases) != set(expected):
        raise ValueError("Invalid GeoIP database inventory")
    for name, (path, edition) in expected.items():
        item = databases[name]
        if not isinstance(item, dict) or set(item) != {
            "path", "edition", "sha256", "size", "build_epoch"
        }:
            raise ValueError("Invalid GeoIP database record")
        built = item["build_epoch"]
        if (
            item["path"] != str(path)
            or item["edition"] != edition
            or not isinstance(item["sha256"], str)
            or re.fullmatch(r"[a-f0-9]{64}", item["sha256"]) is None
            or type(item["size"]) is not int
            or type(built) not in (int, float)
            or isinstance(built, bool)
            or not 0 <= now - built <= MAX_DATABASE_AGE
        ):
            raise ValueError("Invalid GeoIP database identity")
        trust(path)
        if file_identity(path) != {
            "size": item["size"], "sha256": item["sha256"]
        }:
            raise ValueError("GeoIP database identity mismatch")
    return True


def validate_runtime(now):
    trusted_file(PROVENANCE)
    validate_provenance(read_json(PROVENANCE, 16384), now)
    for path in (MMDBLOOKUP, FAIL2BAN):
        trusted_file(path, executable=True)


def read_json(path, maximum):
    descriptor = os.open(Path(path), os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise ValueError("Invalid input file")
        raw = os.read(descriptor, maximum + 1)
    finally:
        os.close(descriptor)
    if len(raw) > maximum:
        raise ValueError("Input file too large")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Invalid input JSON")


def observed_sources(feed, now):
    if not isinstance(feed, dict) or not 0 <= now - feed.get("updated", -1) <= 120:
        raise ValueError("Stale SSH feed")
    events = feed.get("events")
    if not isinstance(events, list) or len(events) > 5000:
        raise ValueError("Invalid SSH feed")
    latest = {}
    for event in events:
        if not isinstance(event, dict) or event.get("kind") == "success":
            continue
        try:
            address = str(ipaddress.ip_address(event.get("ip")))
            timestamp = event.get("time")
        except (TypeError, ValueError):
            continue
        if not ipaddress.ip_address(address).is_global:
            continue
        if not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool):
            continue
        if now - 7200 <= timestamp <= now:
            latest[address] = max(timestamp, latest.get(address, 0))
    return [address for address, _ in sorted(
        latest.items(), key=lambda item: (-item[1], item[0])
    )[:MAX_SOURCES]]


def command(arguments, timeout=TIMEOUT):
    result = subprocess.run(
        arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True, timeout=timeout,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, check=False,
    )
    if result.returncode:
        raise RuntimeError("Local intelligence command failed")
    return result.stdout


def mmdb(path, address, *query, timeout=TIMEOUT):
    output = command(
        [MMDBLOOKUP, "--file", str(path), "--ip", address] + list(query),
        timeout=timeout,
    )
    match = re.fullmatch(
        r'\s*(?:"([^"\r\n]{1,128})"|([0-9]{1,10}))\s*<[^>]+>\s*', output
    )
    return (match.group(1) or match.group(2)) if match else None


def geoip(address):
    code = mmdb(COUNTRY_DB, address, "country", "iso_code")
    name = mmdb(COUNTRY_DB, address, "country", "names", "en")
    number = mmdb(ASN_DB, address, "autonomous_system_number")
    owner = mmdb(ASN_DB, address, "autonomous_system_organization")
    if not code or not re.fullmatch(r"[A-Z]{2}", code):
        raise ValueError("Invalid GeoIP country")
    if number is None or not number.isdigit():
        raise ValueError("Invalid GeoIP ASN")
    return {
        "country_code": code,
        "country_name": name,
        "asn": int(number),
        "network_owner": owner,
    }


LOCATE_MAX_SOURCES = 9
LOCATE_BUDGET = 6.0
LOCATE_TIMEOUT = 1


def geoip_brief(address):
    """Country code and ASN only, with a short per-command timeout."""
    code = mmdb(COUNTRY_DB, address, "country", "iso_code",
                timeout=LOCATE_TIMEOUT)
    number = mmdb(ASN_DB, address, "autonomous_system_number",
                  timeout=LOCATE_TIMEOUT)
    return {"country_code": code,
            "asn": int(number) if number and number.isdigit() else None}


def validate_geoip(now):
    trusted_file(PROVENANCE)
    validate_provenance(read_json(PROVENANCE, 16384), now)
    trusted_file(MMDBLOOKUP, executable=True)


def locate(addresses, now, lookup=geoip_brief, validate=validate_geoip,
           clock=time.monotonic, budget=LOCATE_BUDGET):
    """Read-only country and ASN context for a few public sources.

    Context only: it never authorizes or escalates anything. Returns None
    when the validated databases are unavailable; otherwise a mapping of
    each located public address. Unresolved addresses are simply absent.
    """
    try:
        validate(now)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return None
    deadline = clock() + budget
    result = {}
    for value in list(addresses)[:LOCATE_MAX_SOURCES]:
        if clock() >= deadline:
            break
        try:
            address = ipaddress.ip_address(value)
        except (TypeError, ValueError):
            continue
        if str(address) != value:
            continue
        mapped = getattr(address, "ipv4_mapped", None)
        target = mapped if mapped is not None else address
        if not target.is_global:
            continue
        try:
            item = lookup(str(target))
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            continue
        code = item.get("country_code") if isinstance(item, dict) else None
        asn = item.get("asn") if isinstance(item, dict) else None
        if not isinstance(code, str) or not re.fullmatch(r"[A-Z]{2}", code):
            continue
        if type(asn) is not int or not 1 <= asn <= 4294967295:
            asn = None
        result[value] = {
            "country_code": code,
            "country_flag": "".join(chr(127397 + ord(c)) for c in code),
            "asn": asn,
        }
    return result


def banned_sources():
    output = command([FAIL2BAN, "get", "sshd", "banip"])
    result = set()
    for value in output.split():
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise ValueError("Invalid Fail2Ban response")
        if address.is_global:
            result.add(str(address))
    return result


def prior_sources(path):
    try:
        data = read_json(path, 1024 * 1024)
    except (OSError, ValueError):
        return {}
    return data.get("sources", {}) if isinstance(data, dict) else {}


def build(feed, prior, now, geo_lookup=geoip, bans_lookup=banned_sources):
    observed = observed_sources(feed, now)
    banned = bans_lookup()
    sources = {}
    for address in observed:
        item = geo_lookup(address)
        if not isinstance(item, dict):
            raise ValueError("Invalid GeoIP result")
        was = prior.get(address, {}).get("fail2ban", {})
        current = address in banned
        count = was.get("ban_count", 0)
        if type(count) is not int or not 0 <= count <= 1000000000:
            count = 0
        if current and not was.get("banned", False):
            count = min(count + 1, 1000000000)
        item["fail2ban"] = {
            "jail": "sshd", "banned": current, "ban_count": count,
        }
        sources[address] = item
    return {"version": 1, "generated_at": now, "sources": sources}


def save(path, data):
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640
    )
    try:
        os.fchmod(descriptor, 0o640)
        with os.fdopen(descriptor, "w") as output:
            json.dump(data, output, sort_keys=True, separators=(",", ":"))
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except Exception:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    arguments = parser.parse_args()
    now = time.time()
    validate_runtime(now)
    feed = read_json(FEED, MAX_FEED_BYTES)
    data = build(feed, prior_sources(OUTPUT), now)
    if arguments.dry_run:
        print("Threat intelligence readable; no state changes")
        return
    save(OUTPUT, data)


if __name__ == "__main__":
    main()
