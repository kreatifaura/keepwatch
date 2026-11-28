#!/usr/bin/env python3
"""Record which addresses this host currently blocks, read-only.

Two sources:

* permanent: named nftables sets (firewalld ipsets), by default
  ``guardian-manual-block``; firewalld's permanent ipset file says whether an
  entry survives a reload.
* temporary: every Fail2Ban jail's current bans with start, duration and end.

Each address gets a country from the local GeoLite2-Country database through
``mmdblookup``. Lookups are cached per database build, so a large list is
resolved gradually. Nothing is changed on the host and no network is used.
"""

import ipaddress
import json
import os
import re
import stat
import subprocess
import time
import xml.etree.ElementTree as ElementTree
from pathlib import Path


STATE_DIR = Path("/var/lib/keepwatch-ban-collector")
OUTPUT = STATE_DIR / "bans.json"
CONFIG = Path("/etc/keepwatch/ban-collector.json")
FIREWALLD_IPSETS = Path("/etc/firewalld/ipsets")
COUNTRY_DB = Path("/usr/share/GeoIP/GeoLite2-Country.mmdb")
FAIL2BAN = "/usr/bin/fail2ban-client"
NFT = "/usr/sbin/nft"
MMDBLOOKUP = "/usr/bin/mmdblookup"

DEFAULT_SETS = ("guardian-manual-block",)
SCHEMA = 1
TIMEOUT = 10
MAX_OUTPUT = 8 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_LOOKUPS = 400
MAX_PRIOR = 16 * 1024 * 1024
MAX_SETS = 8

NAME = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
COUNTRY_CODE = re.compile(r"[A-Z]{2}\Z")
COUNTRY_NAME = re.compile(r"[A-Za-z0-9 .,'()&-]{1,80}\Z")
STAMP = r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)"
BANIP_LINE = re.compile(
    r"(\S+)(?:\s+" + STAMP + r"\s*\+\s*(-?\d+)\s*=\s*(" + STAMP[1:-1] + r"|\S+))?\s*\Z"
)


class CollectorError(Exception):
    """A source could not be read safely."""


def trusted(path, executable=False):
    """Root-owned regular file that nobody else can modify."""
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise CollectorError("untrusted file")
    if executable and not info.st_mode & 0o111:
        raise CollectorError("not executable")


def run(args):
    trusted(args[0], executable=True)
    try:
        result = subprocess.run(
            args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=TIMEOUT, check=False,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        raise CollectorError("command failed") from None
    if result.returncode or len(result.stdout) > MAX_OUTPUT:
        raise CollectorError("command failed")
    return result.stdout.decode("utf-8", "replace")


def address_of(value):
    """Canonical address or network text, or None for anything else."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        if "/" in value:
            network = ipaddress.ip_network(value, strict=False)
            return str(network.network_address if network.prefixlen == network.max_prefixlen else network)
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def local_epoch(text):
    try:
        return time.mktime(time.strptime(text, "%Y-%m-%d %H:%M:%S"))
    except (ValueError, OverflowError):
        return None


# --- Fail2Ban ---------------------------------------------------------------

def jail_names(status_text):
    match = re.search(r"Jail list:\s*(.*)", status_text)
    if not match:
        raise CollectorError("unexpected fail2ban status")
    names = [n.strip() for n in match.group(1).split(",") if n.strip()]
    if not all(NAME.match(n) for n in names):
        raise CollectorError("unexpected jail name")
    return names


def parse_banip(text, jail):
    """Lines of ``IP  YYYY-mm-dd HH:MM:SS + SECONDS = YYYY-mm-dd HH:MM:SS``."""
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        match = BANIP_LINE.match(line)
        address = address_of(match.group(1)) if match else None
        if address is None:
            raise CollectorError("unexpected fail2ban ban line")
        banned_at = local_epoch(match.group(2)) if match.group(2) else None
        duration = int(match.group(3)) if match.group(3) else None
        expires_at = None
        if duration is not None and duration >= 0 and banned_at is not None:
            expires_at = banned_at + duration
        entries.append({
            "address": address,
            "jail": jail,
            "banned_at": banned_at,
            "duration": duration,
            "expires_at": expires_at,
        })
    return entries


def read_fail2ban(runner=run):
    jails = []
    entries = []
    for jail in jail_names(runner([FAIL2BAN, "status"])):
        bantime = runner([FAIL2BAN, "get", jail, "bantime"]).strip()
        found = parse_banip(runner([FAIL2BAN, "get", jail, "banip", "--with-time"]), jail)
        jails.append({
            "name": jail,
            "bantime": int(bantime) if re.fullmatch(r"-?\d{1,12}", bantime) else None,
            "count": len(found),
        })
        entries.extend(found)
    return jails, entries[:MAX_ENTRIES]


# --- nftables / firewalld ---------------------------------------------------

def element_address(element):
    if isinstance(element, dict) and "elem" in element:
        element = element["elem"].get("val") if isinstance(element["elem"], dict) else None
    if isinstance(element, str):
        return address_of(element)
    if isinstance(element, dict) and isinstance(element.get("prefix"), dict):
        prefix = element["prefix"]
        if isinstance(prefix.get("len"), int):
            return address_of("%s/%d" % (prefix.get("addr"), prefix["len"]))
    if isinstance(element, dict) and isinstance(element.get("range"), list):
        low, high = (element["range"] + [None, None])[:2]
        low, high = address_of(low), address_of(high)
        return low + "-" + high if low and high and "/" not in low + high else None
    return None


def set_locations(listing, names):
    """(family, table, name) of each wanted set in ``nft -j list sets``."""
    found = []
    for item in listing.get("nftables", []) if isinstance(listing, dict) else []:
        entry = item.get("set") if isinstance(item, dict) else None
        if isinstance(entry, dict) and entry.get("name") in names:
            family, table = entry.get("family"), entry.get("table")
            if isinstance(family, str) and isinstance(table, str) and NAME.match(family) and NAME.match(table):
                found.append((family, table, entry["name"]))
    return found


def set_elements(listing):
    for item in listing.get("nftables", []) if isinstance(listing, dict) else []:
        entry = item.get("set") if isinstance(item, dict) else None
        if isinstance(entry, dict):
            return entry.get("elem", [])
    return []


def persisted_entries(name, root=FIREWALLD_IPSETS):
    """Entries of firewalld's permanent ipset, or None if there is no file."""
    path = Path(root) / (name + ".xml")
    try:
        trusted(path)
        if os.path.getsize(path) > MAX_OUTPUT:
            raise CollectorError("ipset file too large")
        tree = ElementTree.parse(path)
    except FileNotFoundError:
        return None
    except (OSError, ElementTree.ParseError):
        raise CollectorError("unreadable ipset file") from None
    return {a for a in (address_of((e.text or "").strip()) for e in tree.getroot().iter("entry")) if a}


def read_sets(names, runner=run, persisted=persisted_entries):
    listing = json.loads(runner([NFT, "-j", "list", "sets"]))
    locations = set_locations(listing, names)
    sets = []
    entries = []
    seen = set()
    for name in names:
        where = [loc for loc in locations if loc[2] == name]
        if not where:
            sets.append({"name": name, "state": "MISSING", "count": 0, "persisted": None})
            continue
        addresses = []
        for family, table, _ in where:
            detail = json.loads(runner([NFT, "-j", "list", "set", family, table, name]))
            for element in set_elements(detail):
                address = element_address(element)
                if address and (name, address) not in seen:
                    seen.add((name, address))
                    addresses.append(address)
        saved = persisted(name)
        sets.append({
            "name": name,
            "state": "AVAILABLE",
            "count": len(addresses),
            "persisted": None if saved is None else sum(1 for a in addresses if a in saved),
        })
        for address in addresses:
            entries.append({
                "address": address,
                "set": name,
                "persisted": None if saved is None else address in saved,
            })
    return sets, entries[:MAX_ENTRIES]


# --- GeoIP ------------------------------------------------------------------

def mmdb_value(output):
    match = re.match(r'\s*"([^"\r\n]{1,128})"\s*<utf8_string>', output)
    return match.group(1) if match else None


def database_build(runner=run, database=COUNTRY_DB):
    trusted(database)
    output = runner([MMDBLOOKUP, "--file", str(database), "--ip", "1.1.1.1", "--verbose"])
    match = re.search(r"Build epoch:\s*(\d{1,12})", output)
    if not match:
        raise CollectorError("unexpected database metadata")
    return int(match.group(1))


def lookup_country(address, runner=run, database=COUNTRY_DB):
    target = address.split("/")[0].split("-")[0]
    code = name = None
    for field in ("country", "registered_country"):
        try:
            code = mmdb_value(runner([MMDBLOOKUP, "--file", str(database), "--ip", target, field, "iso_code"]))
        except CollectorError:
            code = None
        if code and COUNTRY_CODE.match(code):
            try:
                name = mmdb_value(runner([MMDBLOOKUP, "--file", str(database), "--ip", target, field, "names", "en"]))
            except CollectorError:
                name = None
            break
        code = None
    if name is not None and not COUNTRY_NAME.match(name):
        name = None
    return code, name


# --- Assembly ---------------------------------------------------------------

def load_sets(path=CONFIG):
    try:
        trusted(path)
        with open(path, "rb") as handle:
            data = json.loads(handle.read(65537))
    except FileNotFoundError:
        return list(DEFAULT_SETS)
    except (OSError, ValueError, CollectorError):
        raise CollectorError("invalid ban collector configuration") from None
    names = data.get("sets") if isinstance(data, dict) else None
    if not isinstance(names, list) or not 1 <= len(names) <= MAX_SETS or not all(
        isinstance(n, str) and NAME.match(n) for n in names
    ):
        raise CollectorError("invalid ban collector configuration")
    return list(dict.fromkeys(names))


def load_prior(path=OUTPUT):
    try:
        with open(path, "rb") as handle:
            data = json.loads(handle.read(MAX_PRIOR))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) and data.get("schema") == SCHEMA else {}


def prior_index(prior, section):
    result = {}
    items = prior.get(section, {}).get("entries", []) if isinstance(prior.get(section), dict) else []
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict) and isinstance(item.get("address"), str):
            result[item["address"]] = item
    return result


def build(now, sets_reader, fail2ban_reader, build_reader, country_reader, prior):
    """Assemble the state file. Each source fails on its own."""
    geoip = {"state": "AVAILABLE", "database": "GeoLite2-Country", "built_at": None}
    try:
        geoip["built_at"] = build_reader()
    except FileNotFoundError:
        geoip["state"] = "MISSING"
    except (OSError, CollectorError):
        geoip["state"] = "UNAVAILABLE"

    prior_build = (prior.get("geoip") or {}).get("built_at") if isinstance(prior.get("geoip"), dict) else None
    reuse = geoip["state"] == "AVAILABLE" and prior_build == geoip["built_at"]
    budget = [MAX_LOOKUPS]

    def enrich(entry, previous):
        first = previous.get("first_seen")
        entry["first_seen"] = first if type(first) in (int, float) and first <= now else now
        if reuse and "country_code" in previous and previous.get("country_state") == "RESOLVED":
            entry["country_code"] = previous.get("country_code")
            entry["country_name"] = previous.get("country_name")
            entry["country_state"] = "RESOLVED"
        elif geoip["state"] == "AVAILABLE" and budget[0] > 0:
            budget[0] -= 1
            entry["country_code"], entry["country_name"] = country_reader(entry["address"])
            entry["country_state"] = "RESOLVED"
        else:
            entry["country_code"] = entry["country_name"] = None
            entry["country_state"] = "PENDING" if geoip["state"] == "AVAILABLE" else "UNAVAILABLE"
        return entry

    permanent = {"state": "AVAILABLE", "sets": [], "entries": []}
    try:
        permanent["sets"], found = sets_reader()
        index = prior_index(prior, "permanent")
        permanent["entries"] = [enrich(e, index.get(e["address"], {})) for e in found]
    except (OSError, ValueError, CollectorError):
        permanent["state"] = "UNAVAILABLE"

    temporary = {"state": "AVAILABLE", "jails": [], "entries": []}
    try:
        temporary["jails"], found = fail2ban_reader()
        index = prior_index(prior, "temporary")
        temporary["entries"] = [enrich(e, index.get(e["address"], {})) for e in found]
    except (OSError, ValueError, CollectorError):
        temporary["state"] = "UNAVAILABLE"

    return {
        "schema": SCHEMA,
        "generated_at": now,
        "geoip": geoip,
        "permanent": permanent,
        "temporary": temporary,
    }


def save(path, data):
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    try:
        temporary.unlink()
    except FileNotFoundError:
        pass
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    try:
        os.fchmod(descriptor, 0o640)
        with os.fdopen(descriptor, "w") as output:
            json.dump(data, output, sort_keys=True, separators=(",", ":"), allow_nan=False)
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
    now = time.time()
    names = load_sets()
    data = build(
        now,
        sets_reader=lambda: read_sets(names),
        fail2ban_reader=read_fail2ban,
        build_reader=database_build,
        country_reader=lookup_country,
        prior=load_prior(),
    )
    save(OUTPUT, data)
    print(
        "Keepwatch ban collector: %d permanent, %d temporary"
        % (len(data["permanent"]["entries"]), len(data["temporary"]["entries"]))
    )


if __name__ == "__main__":
    main()
