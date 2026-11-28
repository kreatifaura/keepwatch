#!/usr/bin/env python3
"""Find private values before a repository (or a copy of it) is made public.

Run from the repository root:

    python3 scripts/privacy-scan.py                 # tracked files now
    python3 scripts/privacy-scan.py --history       # every commit as well
    python3 scripts/privacy-scan.py --tree DIR      # an exported copy (no git)

Checks:

* your own values, one per line, from a file that is never committed
  (default ``~/.config/keepwatch/private-values.txt``; ``re:`` prefix for
  a regular expression, ``#`` for comments): hostnames, IPs, usernames;
* public IPv4 addresses outside documentation, private and well-known ranges;
* e-mail addresses outside example domains;
* Telegram bot tokens, private key blocks, GitHub and AWS keys.

Matches are printed masked so the report itself does not leak them. Exit
status is 1 when anything is found. Accepted findings go in
``.privacy-allow`` (one ``path:rule`` or ``rule:value`` per line).
"""

import argparse
import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path

DEFAULT_VALUES = Path.home() / ".config" / "keepwatch" / "private-values.txt"
ALLOW_FILE = ".privacy-allow"
SKIP_DIRS = {".git", "node_modules", "dist", "__pycache__", ".venv"}
MAX_FILE = 2 * 1024 * 1024

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
SECRETS = {
    "telegram-token": re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{30,}"),
    "private-key": re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    "aws-key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
}
SAFE_NETWORKS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
)]
WELL_KNOWN = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "1.2.3.4"}
# Public resolver networks (Cloudflare, Google, Quad9): global addresses that
# belong to no deployment, so tests may use them where a public source is needed.
WELL_KNOWN_NETWORKS = [ipaddress.ip_network(n) for n in (
    "1.0.0.0/24", "1.1.1.0/24", "8.8.4.0/24", "8.8.8.0/24", "9.9.9.0/24",
)]
SAFE_EMAIL = re.compile(r"@(?:[a-z0-9-]+\.)*(?:example\.(?:com|org|net|test)|example|localhost|test|invalid)$|^noreply@anthropic\.com$", re.I)


def mask(value):
    value = str(value)
    return value[:3] + "…" if len(value) > 4 else "…"


def load_values(path):
    rules = []
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return rules
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("re:"):
            rules.append(re.compile(line[3:]))
        else:
            rules.append(re.compile(re.escape(line), re.I))
    return rules


def load_allow(root):
    try:
        return {l.strip() for l in (Path(root) / ALLOW_FILE).read_text().splitlines() if l.strip() and not l.startswith("#")}
    except FileNotFoundError:
        return set()


def public_ip(text):
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return text not in WELL_KNOWN and not any(address in n for n in SAFE_NETWORKS + WELL_KNOWN_NETWORKS)


def scan_text(text, values):
    for number, line in enumerate(text.splitlines(), 1):
        for rule in values:
            for match in rule.finditer(line):
                yield number, "private-value", match.group(0)
        for match in IPV4.finditer(line):
            if public_ip(match.group(0)):
                yield number, "public-ip", match.group(0)
        for match in EMAIL.finditer(line):
            if not SAFE_EMAIL.search(match.group(0)):
                yield number, "email", match.group(0)
        for name, rule in SECRETS.items():
            for match in rule.finditer(line):
                yield number, name, match.group(0)


def tracked_files(root):
    output = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
    return [p for p in output.decode().split("\0") if p]


def tree_files(root):
    for directory, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            yield os.path.relpath(os.path.join(directory, name), root)


def read(path):
    try:
        if os.path.getsize(path) > MAX_FILE:
            return None
        data = Path(path).read_bytes()
    except OSError:
        return None
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", "replace")


def history(root, values):
    """Added lines in every commit, reported as commit:path."""
    log = subprocess.run(
        ["git", "log", "--all", "-p", "--no-color", "--format=commit %H", "--no-ext-diff"],
        cwd=root, capture_output=True, check=True,
    ).stdout.decode("utf-8", "replace")
    commit = path = ""
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line[7:19]
        elif line.startswith("+++ b/"):
            path = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            for _, rule, value in scan_text(line[1:], values):
                yield "%s:%s" % (commit, path), 0, rule, value


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--values", default=str(DEFAULT_VALUES), help="file with your private values")
    parser.add_argument("--history", action="store_true", help="also scan every commit")
    parser.add_argument("--tree", help="scan this directory instead of git-tracked files")
    args = parser.parse_args()

    root = Path(args.tree or ".").resolve()
    values = load_values(args.values)
    allow = load_allow(root)
    if not values:
        print("note: no private values loaded from %s; only generic checks run" % args.values, file=sys.stderr)

    findings = []
    files = tree_files(root) if args.tree else tracked_files(root)
    for rel in files:
        text = read(root / rel)
        if text is None:
            continue
        for number, rule, value in scan_text(text, values):
            findings.append((rel, number, rule, value))
    if args.history and not args.tree:
        seen = set()
        for where, number, rule, value in history(root, values):
            key = (where.split(":", 1)[1], rule, value)
            if key not in seen:
                seen.add(key)
                findings.append(("history " + where, number, rule, value))

    shown = [
        f for f in findings
        if "%s:%s" % (f[0].split(":")[-1] if f[0].startswith("history") else f[0], f[2]) not in allow
        and "%s:%s" % (f[2], f[3]) not in allow
    ]
    for rel, number, rule, value in shown:
        print("%s%s  %s  %s" % (rel, ":%d" % number if number else "", rule, mask(value)))
    print("%d finding(s)" % len(shown), file=sys.stderr)
    return 1 if shown else 0


if __name__ == "__main__":
    sys.exit(main())
