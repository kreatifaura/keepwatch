"""End-to-end: the real scripts/authentik-rotate.py against throwaway Authentik.

Production-shaped setup: service account `keepwatch` inheriting a
view_event role through a group, token `keepwatch-audit-token`. The real
Api class does real HTTP. Only file paths, root ids, and the https-only URL
check (the local server is http) are overridden. Prints statuses only.
"""
import datetime as dt
import importlib.util
import io
import json
import os
import secrets
import sys
import tempfile
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path

REPO, ENVFILE = Path(sys.argv[1]), sys.argv[2]
ENV = dict(l.strip().split("=", 1) for l in open(ENVFILE) if "=" in l)
ADMIN = ENV["AUTHENTIK_BOOTSTRAP_TOKEN"]
API = "http://127.0.0.1:19000/api/v3/"
EVENTS = API + "events/events/"

spec = importlib.util.spec_from_file_location("rot", REPO / "scripts" / "authentik-rotate.py")
rot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rot)
results = []


def ok(label, cond, detail=""):
    results.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + label + (" — " + str(detail) if detail != "" else ""))


def call(method, path, key, body=None):
    req = urllib.request.Request(API + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + key,
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, None


def admin(method, path, body=None):
    s, d = call(method, path, ADMIN, body)
    assert s in (200, 201, 204), (method, path, s)
    return d


# --- production-shaped Authentik ---------------------------------------
user = admin("POST", "core/users/", {"username": "keepwatch", "name": "keepwatch",
                                     "type": "service_account", "path": "rehearsal"})["pk"]
reader = admin("POST", "rbac/roles/", {"name": "Keepwatch Audit Reader"})["pk"]
admin("POST", "rbac/permissions/assigned_by_roles/%s/assign/" % reader,
      {"permissions": ["authentik_events.view_event"]})
admin("POST", "core/groups/", {"name": "keepwatch-readers", "users": [user], "roles": [reader]})
token = admin("POST", "core/tokens/", {"identifier": rot.IDENTIFIER, "user": user,
                                       "intent": "api", "expiring": False})
key = secrets.token_urlsafe(48)
admin("POST", "core/tokens/%s/set_key/" % rot.IDENTIFIER, {"key": key})

# --- local files laid out like production --------------------------------
fixture = tempfile.TemporaryDirectory()
tmp = Path(fixture.name)
(tmp / "etc").mkdir(); (tmp / "auth").mkdir()
env, config, lock = tmp / "etc/authentik.env", tmp / "etc/auth.json", tmp / "auth/auth.lock"
env.write_text("AUTHENTIK_TOKEN=%s\n" % key); os.chmod(env, 0o600)
config.write_text(json.dumps({"api_url": "https://check.example/api/v3/events/events/",
                              "token_expiry": None, "token_last_rotated": "2026-09-01",
                              "token_rotation_days": 90})); os.chmod(config, 0o640)
lock.write_text(""); os.chmod(lock, 0o600)
for name, value in {"ENV": str(env), "CONFIG": str(config), "AUTH_LOCK": str(lock),
                    "STATE": str(tmp / "state"), "ROOT_UID": os.getuid(),
                    "ROOT_GID": os.getgid(), "events_url": lambda cfg: EVENTS}.items():
    setattr(rot, name, value)


def run(op, **kw):
    out = io.StringIO()
    with redirect_stdout(out):
        try:
            code = op(**kw)
        except rot.Stop as stop:
            code = "STOP: " + str(stop)
    return code, out.getvalue()


def env_key():
    return rot.read_env()[1]


# 1. Without the permission: plan ready, rotate refused, nothing changes.
code, text = run(rot.plan)
ok("plan reports ready with only the monitoring token",
   code == 0 and "only " + rot.IDENTIFIER in text, code)
code, text = run(rot.rotate, confirmer=lambda *a: None)
ok("rotate without the permission is refused and changes nothing",
   isinstance(code, str) and "refused set_key (403)" in code and env_key() == key, code)
ok("the key still reads events after the refusal", call("GET", "events/events/?page_size=1", key)[0] == 200)

# 2. Grant the one object permission to the token's own user, directly.
setter = admin("POST", "rbac/roles/", {"name": "Keepwatch Token Key"})["pk"]
admin("POST", "rbac/permissions/assigned_by_roles/%s/assign/" % setter,
      {"permissions": ["authentik_core.set_token_key"], "model": "authentik_core.token",
       "object_pk": str(token["pk"])})
admin("POST", "rbac/roles/%s/add_user/" % setter, {"pk": user})

code, text = run(rot.rotate, confirmer=lambda *a: None)
new = env_key()
ok("rotate completes", code == 0 and "COMPLETED transaction" in text, code)
ok("authentik.env holds a different key", new != key)
ok("the new key reads events", call("GET", "events/events/?page_size=1", new)[0] == 200)
ok("the old key is rejected", call("GET", "events/events/?page_size=1", key)[0] in (401, 403))
ok("token_last_rotated updated", '"token_last_rotated": "20' in config.read_text()
   and "2026-09-01" not in config.read_text())
ok("output never shows a key", key not in text and new not in text)

# 3. Rotating again works from the new key.
code, text = run(rot.rotate, confirmer=lambda *a: None)
third = env_key()
ok("a second rotation also completes", code == 0 and third not in (key, new), code)
ok("only the latest key works", call("GET", "events/events/?page_size=1", third)[0] == 200
   and call("GET", "events/events/?page_size=1", new)[0] in (401, 403))

# 4. A token minted with the key is reported.
admin("POST", "core/tokens/", {"identifier": "minted-extra", "user": user, "intent": "api"})
code, text = run(rot.plan)
ok("plan reports an extra token of this user", "EXTRA TOKENS: minted-extra" in text, text.strip().splitlines()[2:3])

# Scheduled checks use the real Authentik API only once the configured date is due.
code, text = run(rot.rotate_if_due)
ok("scheduled run skips before the due date", code == 0 and "NOT DUE:" in text
   and env_key() == third)

def set_due():
    data = json.loads(config.read_text())
    today = dt.datetime.fromtimestamp(rot.now(), rot.SGT).date()
    data["token_last_rotated"] = (today - dt.timedelta(days=data["token_rotation_days"])).isoformat()
    config.write_text(json.dumps(data))

set_due()
code, text = run(rot.rotate_if_due)
scheduled = env_key()
ok("scheduled change completes and replaces the key", code == 0
   and "COMPLETED transaction" in text and scheduled != third
   and call("GET", "events/events/?page_size=1", scheduled)[0] == 200
   and call("GET", "events/events/?page_size=1", third)[0] in (401, 403))

set_due()
publish = rot.publish_env

def interrupt_publication(_):
    raise rot.Stop("synthetic interruption before env publication")

try:
    rot.publish_env = interrupt_publication
    code, _ = run(rot.rotate_if_due)
finally:
    rot.publish_env = publish
ok("interrupted scheduled change keeps the recovery journal",
   code == "STOP: synthetic interruption before env publication"
   and (rot.load_journal() or {}).get("phase") == "KEY_SET"
   and env_key() == scheduled
   and call("GET", "events/events/?page_size=1", scheduled)[0] in (401, 403))
code, _ = run(rot.rotate_if_due)
ok("scheduled retry defers to operator recovery",
   isinstance(code, str) and "run recover" in code)
code, text = run(rot.recover)
recovered = env_key()
ok("operator recovery publishes the working scheduled key",
   code == 0 and recovered != scheduled and not rot.load_journal()
   and call("GET", "events/events/?page_size=1", recovered)[0] == 200
   and recovered not in text and scheduled not in text)

# 5. Which events key resets leave (does rotation trigger Keepwatch's HIGH alert?).
s, d = call("GET", "events/events/?ordering=-created&page_size=40", ADMIN)
seen = []
for e in (d or {}).get("results", []):
    model = (e.get("context") or {}).get("model") or {}
    tag = "%s %s.%s %s" % (e.get("action"), model.get("app"), model.get("model_name"), model.get("name", ""))
    if "token" in tag.lower() and tag not in seen:
        seen.append(tag)
print("token-related events:", seen[:8])

code, text = run(rot.status)
print(text.strip())
print("\nSUMMARY: %d passed, %d failed" % (sum(results), len(results) - sum(results)))
sys.exit(0 if all(results) else 1)
