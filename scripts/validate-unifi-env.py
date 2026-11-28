#!/usr/bin/env python3
"""Validate the restricted UniFi environment file."""

import os
import re
import stat
import sys
from pathlib import Path

REQUIRED = (
    "UNIFI_API_KEY",
    "UNIFI_CONSOLE_ID",
    "UNIFI_SITE_ID",
)


def validate(path, expected_uid=0):
    path = Path(path)
    try:
        info = path.lstat()

        if not stat.S_ISREG(info.st_mode):
            return False, "Not a regular file"

        if info.st_uid != expected_uid:
            return False, "Incorrect file owner"

        if stat.S_IMODE(info.st_mode) != 0o600:
            return False, "Permissions must be 0600"

        values = {}

        for line in path.read_text().splitlines():
            line = line.strip()

            if not line or line.startswith(("#", ";")):
                continue

            key, sep, value = line.partition("=")
            key = key.strip()

            if key not in REQUIRED:
                continue

            if not sep or key in values:
                return False, "Invalid or duplicate: " + key

            value = value.strip()

            if not re.fullmatch(r"[A-Za-z0-9_.:+/=-]+", value):
                return False, "Unsupported value format: " + key

            values[key] = value

        for key in REQUIRED:
            value = values.get(key, "")

            if not value or value.startswith("REPLACE_"):
                return False, "Missing or placeholder: " + key

        return True, "UniFi environment validation passed"

    except (OSError, UnicodeError):
        return False, "Cannot read environment file"


if __name__ == "__main__":
    path = (
        sys.argv[1] if len(sys.argv) > 1
        else "/etc/keepwatch/unifi.env"
    )

    ok, message = validate(path)
    print(message)
    sys.exit(0 if ok else 1)
