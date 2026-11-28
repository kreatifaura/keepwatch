"""Bounded diagnostic counters for Traefik traffic."""

import collections
import ipaddress
import re

MAX_IPS = 10000
MAX_ROUTERS = 256
MAX_STATUSES = 500
TOP_N = 5


def new():
    return {
        "statuses": collections.Counter(),
        "routers": collections.Counter(),
        "router_4xx": collections.Counter(),
        "router_5xx": collections.Counter(),
        "client_4xx": collections.Counter(),
        "client_5xx": collections.Counter(),
        "client_429": collections.Counter(),
        "omitted": collections.Counter(),
        "unattributed": 0,
    }


def increment(d, key, value, limit):
    counter = d[key]

    if value in counter or len(counter) < limit:
        counter[value] += 1
    else:
        d["omitted"][key] += 1


def record(d, entry, status, address=None):
    if 100 <= status <= 599:
        increment(d, "statuses", status, MAX_STATUSES)
    else:
        d["omitted"]["statuses"] += 1

    router = entry.get("RouterName")

    if (
        not isinstance(router, str)
        or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", router)
    ):
        router = "UNKNOWN"

    increment(d, "routers", router, MAX_ROUTERS)

    if 400 <= status < 500:
        increment(d, "router_4xx", router, MAX_ROUTERS)

    if 500 <= status < 600:
        increment(d, "router_5xx", router, MAX_ROUTERS)

    if address is None:
        try:
            address = str(ipaddress.ip_address(entry["ClientHost"]))
        except (KeyError, ValueError, TypeError):
            d["unattributed"] += 1
            return
    else:
        try:
            address = str(ipaddress.ip_address(address))
        except (ValueError, TypeError):
            d["unattributed"] += 1
            return

    if 400 <= status < 500:
        increment(d, "client_4xx", address, MAX_IPS)

    if 500 <= status < 600:
        increment(d, "client_5xx", address, MAX_IPS)

    if status == 429:
        increment(d, "client_429", address, MAX_IPS)


def percentage(count, total):
    return 100 * count / total if total > 0 else None


def top(counter, limit=TOP_N):
    return sorted(
        counter.items(),
        key=lambda item: (-item[1], str(item[0]))
    )[:limit]


def summary(d):
    keys = (
        "statuses",
        "routers",
        "router_4xx",
        "router_5xx",
        "client_4xx",
        "client_5xx",
        "client_429",
    )

    result = {key: top(d[key]) for key in keys}

    result["unattributed"] = d["unattributed"]
    result["omitted"] = dict(d["omitted"])

    return result
