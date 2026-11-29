#!/usr/bin/env python3
"""Journaled rotation of Keepwatch's Authentik monitoring token key.

Phase 1 of docs/authentik-rotation-contract.md (approved 2026-11-25). Run as
root on the monitored host:

    /usr/bin/python3 -I -B authentik-rotate.py plan      # read-only
    /usr/bin/python3 -I -B authentik-rotate.py rotate    # type ROTATE
    /usr/bin/python3 -I -B authentik-rotate.py recover   # after an interruption
    /usr/bin/python3 -I -B authentik-rotate.py status    # read-only
    /usr/bin/python3 -I -B authentik-rotate.py rotate-if-due  # scheduled path

Authentik's tokens API is owner-scoped, so the token rotates itself: the
current key sets the new key through POST /core/tokens/<id>/set_key/. That
needs the object permission "Set a token's key" on the token, granted to its
own user. The old key stops working at once, so every step is journaled
(root 0600) and an interrupted rotation is finished, or safely abandoned,
by `recover`. No key is ever printed, logged or sent anywhere but Authentik.
"""

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time
import urllib.error
import urllib.request
import uuid

ENV = "/etc/keepwatch/authentik.env"
CONFIG = "/etc/keepwatch/auth.json"
AUTH_LOCK = "/var/lib/keepwatch-auth/auth.lock"
STATE = "/var/lib/keepwatch-authentik-rotate"
IDENTIFIER = "keepwatch-audit-token"
SGT = dt.timezone(dt.timedelta(hours=8))
TIMEOUT = 10
LOCK_WAIT = 60
VERIFY_ATTEMPTS = 5
VERIFY_DELAY = 2.0
KEY_LINE = re.compile(r'^AUTHENTIK_TOKEN=(?P<q>"?)(?P<key>[^"\r\n]*)(?P=q)$')
ROTATED = re.compile(r'("token_last_rotated"\s*:\s*")(\d{4}-\d{2}-\d{2})(")')
PHASES = ("INTENT", "KEY_SET", "PUBLISHED")
ROOT_UID = 0
ROOT_GID = 0


class Stop(Exception):
    """A refusal with a message that is safe to print."""


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def now():
    return time.time()


# --- files -------------------------------------------------------------

def read_file(path, uid=None, gid=None, mode=None, maximum=65536):
    uid = ROOT_UID if uid is None else uid
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        raise Stop("missing " + path)
    except OSError:
        raise Stop("cannot open " + path + " safely")
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != uid
                or (gid is not None and info.st_gid != gid)
                or (mode is not None and stat.S_IMODE(info.st_mode) != mode)):
            raise Stop("unsafe ownership or mode on " + path)
        raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        raise Stop(path + " is too large")
    return raw, info


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace_file(path, payload, uid, gid, mode):
    """Atomic, fsynced, same-directory replacement with exact ownership."""
    temporary = path + ".keepwatch-rotate.tmp"
    try:
        os.unlink(temporary)
    except FileNotFoundError:
        pass
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                 | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchown(stream.fileno(), uid, gid)
            os.fchmod(stream.fileno(), mode)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    fsync_dir(os.path.dirname(path))


def read_env():
    raw, info = read_file(ENV, uid=ROOT_UID, gid=ROOT_GID, mode=0o600)
    text = raw.decode("utf-8")
    matches = [m for m in (KEY_LINE.match(line) for line in text.split("\n")) if m]
    if len(matches) != 1 or not matches[0].group("key"):
        raise Stop(ENV + " must contain exactly one non-empty AUTHENTIK_TOKEN= line")
    return text, matches[0].group("key"), matches[0].group("q")


def env_with_key(text, quote, key):
    lines = text.split("\n")
    out = []
    for line in lines:
        if KEY_LINE.match(line):
            line = "AUTHENTIK_TOKEN=" + quote + key + quote
        out.append(line)
    return "\n".join(out)


def publish_env(new_key):
    text, current, quote = read_env()
    if current == new_key:
        return False
    updated = env_with_key(text, quote, new_key)
    replace_file(ENV, updated.encode("utf-8"), ROOT_UID, ROOT_GID, 0o600)
    if read_env()[1] != new_key:
        raise Stop("authentik.env read-back mismatch")
    return True


def read_config():
    raw, info = read_file(CONFIG, uid=ROOT_UID, mode=0o640)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Stop("auth.json is not valid JSON")
    if not isinstance(data, dict):
        raise Stop("auth.json is not an object")
    return raw.decode("utf-8"), data, info


def events_url(config):
    url = config.get("api_url")
    if (not isinstance(url, str) or not url.startswith("https://")
            or not url.endswith("/api/v3/events/events/")):
        raise Stop("auth.json api_url is not an https Authentik events URL")
    return url


def record_rotation_date(today):
    """Update token_last_rotated only if the operator already uses it."""
    text, data, info = read_config()
    if "token_last_rotated" not in data:
        return "not configured"
    if len(ROTATED.findall(text)) != 1:
        raise Stop("token_last_rotated is not a single plain date in auth.json")
    updated = ROTATED.sub(lambda m: m.group(1) + today + m.group(3), text)
    expected = dict(data, token_last_rotated=today)
    if json.loads(updated) != expected:
        raise Stop("auth.json date update would change more than the date")
    if updated != text:
        replace_file(CONFIG, updated.encode("utf-8"), info.st_uid, info.st_gid, 0o640)
    return today


# --- Authentik API -----------------------------------------------------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Api:
    """Minimal Authentik client. Keys go only into the Authorization
    header or the set_key body."""

    def __init__(self, events):
        self.events = events
        self.base = events[: -len("events/events/")]
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect())

    def _call(self, method, url, key, body=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": "Bearer " + key, "Accept": "application/json",
            "Content-Type": "application/json"})
        try:
            with self.opener.open(request, timeout=TIMEOUT) as response:
                raw = response.read(1024 * 1024)
                return response.status, raw
        except urllib.error.HTTPError as error:
            return error.code, b""
        except (urllib.error.URLError, OSError):
            return None, b""

    def probe(self, key):
        """True if the key reads events, False if rejected, None if unknown."""
        status, _ = self._call("GET", self.events + "?page_size=1", key)
        if status == 200:
            return True
        if status in (401, 403):
            return False
        return None

    def set_key(self, key, identifier, new_key):
        status, _ = self._call(
            "POST", self.base + "core/tokens/%s/set_key/" % identifier, key,
            {"key": new_key})
        return status

    def own_tokens(self, key):
        status, raw = self._call("GET", self.base + "core/tokens/?page_size=100", key)
        if status != 200:
            return None
        try:
            return sorted(str(item["identifier"]) for item in json.loads(raw)["results"])
        except (ValueError, KeyError, TypeError):
            return None


# --- journal -----------------------------------------------------------

def journal_path():
    return os.path.join(STATE, "journal.json")


def ensure_state():
    try:
        os.mkdir(STATE, 0o700)
        fsync_dir(os.path.dirname(STATE))
    except FileExistsError:
        pass
    info = os.lstat(STATE)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != ROOT_UID
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise Stop("unsafe state directory " + STATE)
    history = os.path.join(STATE, "history")
    try:
        os.mkdir(history, 0o700)
    except FileExistsError:
        pass
    info = os.lstat(history)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != ROOT_UID
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise Stop("unsafe history directory")


def load_journal():
    try:
        raw, _ = read_file(journal_path(), uid=ROOT_UID, mode=0o600)
    except Stop as error:
        if str(error).startswith("missing "):
            return None
        raise
    data = json.loads(raw)
    if (data.get("schema") != 1 or data.get("phase") not in PHASES
            or sha256(data.get("new_key", "")) != data.get("new_key_sha256")):
        raise Stop("journal is invalid; do not delete it, recover manually")
    return data


def write_journal(data):
    data = dict(data, updated_at=now())
    replace_file(journal_path(), (json.dumps(data, sort_keys=True) + "\n").encode(),
                 ROOT_UID, ROOT_GID, 0o600)
    return data


def close_journal(data, outcome):
    """Archive the transaction without any key, then remove the journal."""
    record = {k: v for k, v in data.items() if k != "new_key"}
    record.update(outcome=outcome, closed_at=now())
    path = os.path.join(STATE, "history", data["transaction_id"] + ".json")
    replace_file(path, (json.dumps(record, sort_keys=True) + "\n").encode(), ROOT_UID, ROOT_GID, 0o600)
    os.unlink(journal_path())
    fsync_dir(STATE)


# --- lock --------------------------------------------------------------

class AuthLock:
    """Hold the Auth monitor's own lock so no run reads a half-switched key."""

    def __enter__(self):
        try:
            self.fd = os.open(AUTH_LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            raise Stop("cannot open the Auth monitor lock " + AUTH_LOCK)
        if not stat.S_ISREG(os.fstat(self.fd).st_mode):
            os.close(self.fd)
            raise Stop("Auth monitor lock is not a regular file")
        deadline = time.monotonic() + LOCK_WAIT
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    os.close(self.fd)
                    raise Stop("Auth monitor stayed busy; nothing changed")
                time.sleep(0.5)

    def __exit__(self, *exc):
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)


# --- operations --------------------------------------------------------

def confirm(word, prompt):
    if not sys.stdin.isatty():
        raise Stop("confirmation needs an interactive terminal")
    if input(prompt + " Type " + word + " to continue: ").strip() != word:
        raise Stop("not confirmed; nothing changed")


def check_tokens(api, key, identifier):
    tokens = api.own_tokens(key)
    if tokens is None:
        return "UNAVAILABLE"
    extra = [t for t in tokens if t != identifier]
    if identifier not in tokens:
        return "MONITORING TOKEN NOT LISTED"
    return ("EXTRA TOKENS: " + ", ".join(extra)) if extra else "only " + identifier


def plan(api_factory=Api, identifier=IDENTIFIER):
    _, data, _ = read_config()
    api = api_factory(events_url(data))
    _, key, _ = read_env()
    journal = load_journal() if os.path.isdir(STATE) else None
    print("journal:", journal["phase"] if journal else "none")
    working = api.probe(key)
    print("current key reads events:", {True: "YES", False: "REJECTED", None: "UNKNOWN"}[working])
    print("tokens of this user:", check_tokens(api, key, identifier))
    print("token_last_rotated in auth.json:",
          data.get("token_last_rotated", "not configured"))
    if journal:
        print("NEXT: run recover")
        return 1
    if working is not True:
        print("NEXT: fix the current key first; rotate would refuse")
        return 1
    print("NEXT: rotate is ready")
    return 0


def finish(api, journal, identifier):
    """Drive an open journal to COMPLETED or a safe stop. Holds the lock."""
    new_key = journal["new_key"]
    if journal["phase"] == "INTENT":
        _, current, _ = read_env()
        new_ok, old_ok = api.probe(new_key), api.probe(current)
        if new_ok is True:
            journal = write_journal(dict(journal, phase="KEY_SET"))
        elif old_ok is True and new_ok is False:
            close_journal(journal, "ABORTED: key was never changed")
            print("ABORTED: the key was never changed; nothing to do")
            return 0
        else:
            raise Stop("cannot tell which key is live; see the manual recovery runbook")
    if journal["phase"] == "KEY_SET":
        for attempt in range(VERIFY_ATTEMPTS):
            if api.probe(new_key) is True:
                break
            time.sleep(VERIFY_DELAY)
        else:
            raise Stop("new key was accepted but does not read events; "
                       "journal kept; see the manual recovery runbook")
        publish_env(new_key)
        journal = write_journal(dict(journal, phase="PUBLISHED"))
    if journal["phase"] == "PUBLISHED":
        if read_env()[1] != new_key:
            raise Stop("authentik.env does not hold the published key")
        today = dt.datetime.fromtimestamp(now(), SGT).date().isoformat()
        date = record_rotation_date(today)
        close_journal(journal, "COMPLETED")
        print("COMPLETED transaction", journal["transaction_id"])
        print("token_last_rotated:", date)
        print("tokens of this user:", check_tokens(api, new_key, identifier))
    return 0


def require_closed_journal():
    if load_journal():
        raise Stop("an earlier rotation is open; run recover")


def rotate_locked(data, api_factory, identifier):
    """Rotate with the Auth monitor lock held by the caller."""
    api = api_factory(events_url(data))
    _, current, _ = read_env()
    if api.probe(current) is not True:
        raise Stop("the current key does not read events; nothing changed")
    new_key = secrets.token_urlsafe(48)
    journal = write_journal({
        "schema": 1, "transaction_id": uuid.uuid4().hex, "phase": "INTENT",
        "identifier": identifier, "old_key_sha256": sha256(current),
        "new_key": new_key, "new_key_sha256": sha256(new_key),
        "started_at": now()})
    status = api.set_key(current, identifier, new_key)
    if status == 204:
        journal = write_journal(dict(journal, phase="KEY_SET"))
    elif status in (400, 401, 403, 404):
        close_journal(journal, "ABORTED: set_key refused (%s)" % status)
        raise Stop("Authentik refused set_key (%s); the key is unchanged. "
                   "Check the token's Set a token's key permission." % status)
    # Unknown status: finish() works out whether the change landed.
    return finish(api, journal, identifier)


def rotate(api_factory=Api, identifier=IDENTIFIER, confirmer=confirm):
    ensure_state()
    require_closed_journal()
    config_before, _, _ = read_config()
    key_before = read_env()[1]
    confirmer("ROTATE", "Rotate the key of " + identifier + "?")
    with AuthLock():
        require_closed_journal()
        config_after, data, _ = read_config()
        if config_before != config_after or key_before != read_env()[1]:
            raise Stop("rotation inputs changed after confirmation; run plan again")
        return rotate_locked(data, api_factory, identifier)


def rotate_if_due(api_factory=Api, identifier=IDENTIFIER):
    ensure_state()
    with AuthLock():
        require_closed_journal()
        text, data, _ = read_config()
        today = dt.datetime.fromtimestamp(now(), SGT).date()
        try:
            interval = data["token_rotation_days"]
            last = dt.date.fromisoformat(data["token_last_rotated"])
            dates = ROTATED.findall(text)
            # Confirm the date can be safely replaced before changing the key.
            if (type(interval) is not int or not 1 <= interval <= 365
                    or last > today or len(dates) != 1 or dates[0][1] != last.isoformat()):
                raise ValueError("invalid rotation schedule")
            due = last + dt.timedelta(days=interval)
        except (KeyError, TypeError, ValueError, OverflowError):
            raise Stop("auth.json must contain a valid scheduled rotation date and interval") from None
        if today < due:
            print("NOT DUE:", due.isoformat())
            return 0
        return rotate_locked(data, api_factory, identifier)


def recover(api_factory=Api, identifier=IDENTIFIER):
    ensure_state()
    with AuthLock():
        journal = load_journal()
        if not journal:
            print("no open rotation; nothing to recover")
            return 0
        _, data, _ = read_config()
        api = api_factory(events_url(data))
        return finish(api, journal, identifier)


def status():
    journal = load_journal() if os.path.isdir(STATE) else None
    print("open rotation:", journal["phase"] if journal else "none")
    history = os.path.join(STATE, "history")
    if os.path.isdir(history):
        for name in sorted(os.listdir(history))[-5:]:
            raw, _ = read_file(os.path.join(history, name), uid=ROOT_UID, mode=0o600)
            item = json.loads(raw)
            print(" ", item.get("transaction_id"), item.get("outcome"),
                  dt.datetime.fromtimestamp(item.get("closed_at", 0), SGT)
                  .strftime("%Y-%m-%d %H:%M SGT"))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("command", choices=("plan", "rotate", "rotate-if-due", "recover", "status"))
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("STOP: run as root")
        return 2
    try:
        return {"plan": plan, "rotate": rotate, "recover": recover,
                "rotate-if-due": rotate_if_due, "status": status}[args.command]()
    except Stop as error:
        print("STOP: " + str(error))
        return 1


if __name__ == "__main__":
    sys.exit(main())
