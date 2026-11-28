"""Prove the two-permission rotator role on a throwaway Authentik 2026.8.6.

Synthetic users and tokens only. Mirrors production:
- monitoring service account in a group whose role has global "Can view Event";
- its non-expiring API token (the one to rotate);
- an unrelated token that the rotator must not touch;
- rotator service account in a group whose role holds only
  view_token + set_token_key on the monitoring token object.
Prints statuses only; never prints a key.
"""
import json
import secrets
import sys
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:19000/api/v3"
ENV = dict(line.strip().split("=", 1) for line in open(sys.argv[1]) if "=" in line)
P = sys.argv[2] if len(sys.argv) > 2 else "rehearsal"
ADMIN = ENV["AUTHENTIK_BOOTSTRAP_TOKEN"]
results = []


def call(method, path, token, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method, headers={
        "Authorization": "Bearer " + token, "Accept": "application/json",
        "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw[:200].decode(errors="replace")


def ok(label, condition, detail=""):
    results.append((label, bool(condition)))
    print(("PASS " if condition else "FAIL ") + label + (" — " + detail if detail else ""))


def admin(method, path, body=None, expect=(200, 201, 204)):
    status, data = call(method, path, ADMIN, body)
    if status not in expect:
        print("SETUP FAILED", method, path, status, data)
        sys.exit(2)
    return data


def service_account(name):
    return admin("POST", "/core/users/", {"username": name, "name": name,
                                          "type": "service_account", "path": "rehearsal"})["pk"]


def role(name):
    return admin("POST", "/rbac/roles/", {"name": name})["pk"]


def group(name, user_pk, role_pk):
    return admin("POST", "/core/groups/", {"name": name, "users": [user_pk], "roles": [role_pk]})


def token(identifier, user_pk, key):
    data = admin("POST", "/core/tokens/", {"identifier": identifier, "user": user_pk,
                                           "intent": "api", "expiring": False})
    admin("POST", "/core/tokens/%s/set_key/" % identifier, {"key": key})
    return data


# --- set up the production-shaped state ---------------------------------
version = admin("GET", "/admin/version/")
print("authentik version:", version.get("version_current"))

monitor = service_account(P + "-monitor")
reader_role = role(P + "-audit-reader")
admin("POST", "/rbac/permissions/assigned_by_roles/%s/assign/" % reader_role,
      {"permissions": ["authentik_events.view_event"]})
group(P + "-audit-readers", monitor, reader_role)
old_key = secrets.token_urlsafe(48)
mon_token = token(P + "-monitor-token", monitor, old_key)

other_user = service_account(P + "-other")
token(P + "-other-token", other_user, secrets.token_urlsafe(48))

rotator = service_account(P + "-rotator")
rotator_role = role(P + "-token-rotator")
admin("POST", "/rbac/permissions/assigned_by_roles/%s/assign/" % rotator_role,
      {"permissions": ["authentik_core.view_token", "authentik_core.set_token_key"],
       "model": "authentik_core.token", "object_pk": str(mon_token["pk"])})
admin("POST", "/rbac/roles/%s/add_user/" % rotator_role, {"pk": rotator})  # direct, not via a group
rot_key = secrets.token_urlsafe(48)
token(P + "-rotator-token", rotator, rot_key)

# --- baseline ----------------------------------------------------------
s, _ = call("GET", "/events/events/?page_size=1", old_key)
ok("monitor reads events with its key (baseline)", s == 200, str(s))

# --- what the rotator must be able to do ----------------------------
new_key = secrets.token_urlsafe(48)
s, _ = call("POST", "/core/tokens/" + P + "-monitor-token/set_key/", rot_key, {"key": new_key})
ok("rotator sets the monitoring token's key", s == 204, str(s))
s, _ = call("GET", "/events/events/?page_size=1", new_key)
ok("monitor reads events with the new key", s == 200, str(s))
s, _ = call("GET", "/events/events/?page_size=1", old_key)
ok("old key is rejected immediately (no overlap)", s in (401, 403), str(s))
s, _ = call("POST", "/core/tokens/" + P + "-monitor-token/set_key/", rot_key, {"key": old_key})
ok("rotator can roll the key back", s == 204, str(s))
s, _ = call("GET", "/events/events/?page_size=1", old_key)
ok("monitor reads events again with the restored key", s == 200, str(s))

# --- what the rotator must NOT be able to do ------------------------
s, _ = call("GET", "/core/tokens/" + P + "-monitor-token/view_key/", rot_key)
ok("rotator cannot read the monitoring key", s in (403, 404), str(s))
s, d = call("GET", "/core/tokens/", rot_key)
visible = sorted(t["identifier"] for t in (d or {}).get("results", [])) if s == 200 else []
ok("rotator sees only its own and the monitoring token",
   set(visible) <= {P + "-monitor-token", P + "-rotator-token"}, str(visible))
s, _ = call("POST", "/core/tokens/" + P + "-other-token/set_key/", rot_key, {"key": secrets.token_urlsafe(48)})
ok("rotator cannot set another token's key", s in (403, 404), str(s))
s, _ = call("PATCH", "/core/tokens/" + P + "-monitor-token/", rot_key, {"expiring": True})
ok("rotator cannot change the monitoring token", s in (403, 404), str(s))
s, _ = call("DELETE", "/core/tokens/" + P + "-monitor-token/", rot_key)
ok("rotator cannot delete the monitoring token", s in (403, 404), str(s))
s, _ = call("POST", "/core/tokens/", rot_key, {"identifier": P + "-new", "user": rotator, "intent": "api"})
ok("rotator cannot create tokens for itself", s in (400, 403), str(s))
s, d = call("GET", "/events/events/?page_size=5", rot_key)
count = len((d or {}).get("results", [])) if s == 200 else 0
ok("rotator cannot read events", s in (403,) or (s == 200 and count == 0), "%s, %d visible" % (s, count))
s, d = call("GET", "/core/users/", rot_key)
users = [u["username"] for u in (d or {}).get("results", [])] if s == 200 else []
ok("rotator cannot list other users", s == 403 or set(users) <= {P + "-rotator"}, "%s %s" % (s, users))

# --- what the monitor must NOT be able to do ------------------------
s, _ = call("POST", "/core/tokens/" + P + "-monitor-token/set_key/", old_key, {"key": secrets.token_urlsafe(48)})
ok("monitoring token cannot set its own key", s in (403, 404), str(s))

failed = [label for label, passed in results if not passed]
print("\nSUMMARY: %d passed, %d failed" % (len(results) - len(failed), len(failed)))
sys.exit(1 if failed else 0)
