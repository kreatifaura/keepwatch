# Authentik monitoring-token rotation contract

Status: design contract; not implemented and not authorized for production.
Drafted 2026-11-24 for the recovered backlog item "Automate Authentik
service-account credential rotation".

## Today

- The Auth monitor (`keepwatch-auth.service`, user `keepwatch`) reads
  `AUTHENTIK_TOKEN` from `/etc/keepwatch/authentik.env` and only reads the
  events API.
- `auth.json` holds `token_expiry`, and optionally `token_last_rotated` and
  `token_rotation_days`. Keepwatch sends reminders at 30, 14, 7, 1 and 0 days
  and weekly when overdue. `keepwatch credentials` shows the configured
  lifecycle, not token validity.
- Rotation is manual: create or reset the key in Authentik, edit the env file,
  update the dates.

## Goals and limits

- Replace only the monitoring token's key, on schedule or on demand.
- Never widen what the monitoring token can do, and never give the
  `keepwatch` service user any way to mint or change credentials.
- Never print, log, alert, commit or persist key material outside the
  root-only files that already hold it.
- Never touch other lines of `authentik.env`, other tokens, other users, or
  Telegram, MaxMind, portal or backup credentials.
- Keep the manual path working and documented as the recovery anchor.

## Upstream facts to rely on (verify on the production version first)

From the Authentik API reference:

- `POST /api/v3/core/tokens/{identifier}/set_key/` sets a token's key, is
  logged as an event and needs `authentik_core.set_token_key`.
- `GET /api/v3/core/tokens/{identifier}/view_key/` returns a key and logs the
  access. Rotation does not need it and must not call it.
- Tokens carry `expiring` and `expires`.

A token has one key, so `set_key` invalidates the old key immediately. There
is no overlap window; the design must recover from a failed switch rather
than rely on one.

## Design

**Separate rotator identity (superseded 2026-11-25; see "Rehearsal findings").** A second Authentik service account,
`guardian-rotator`, is the only member of a role `guardian-token-rotator`.
That role holds two object-level permissions on the monitoring token only:
`Can view Token`, which the API needs to look the token up, and `Set a
token's key`. It holds no other permission: not `View token's key`, not
`Can change Token` (the token is non-expiring, so no expiry update is
needed), and nothing on any other token or user. Its
token lives in `/etc/keepwatch/authentik-rotator.env`, root `0600`. It is
not readable by `keepwatch` and is outside every monitor's sandbox. If
Authentik cannot scope the permission to one object, stop: do not grant it
globally.

**Root oneshot helper** `keepwatch-authentik-rotate.service` and a monthly timer,
both installed disabled. A root-owned `0640` activation marker is required,
as for the GeoIP updater. Steps:

1. Validate ownership, modes, link counts and the closed schema of both env
   files and `auth.json`. Take an exclusive lock that the Auth monitor also
   honours, so it never reads a half-switched state.
2. Generate the new key locally with `secrets.token_urlsafe(48)`.
3. Write a root `0600` journal with the transaction ID, phase `INTENT`, the
   SHA-256 of the old key and the new key itself. It needs the new key
   because, once step 4 lands, the old one is gone. fsync it.
4. `set_key` as the rotator, then phase `KEY_SET`.
5. Verify the new key with the same read-only events call the monitor makes.
   If that fails, `set_key` back to the old key (still in `authentik.env`) as
   the rotator, then phase `ROLLED_BACK` and alert.
6. Replace only the `AUTHENTIK_TOKEN=` line of `authentik.env`, atomically,
   root `0600`, with fsync, and read it back. Then phase `PUBLISHED`.
7. Update `token_last_rotated` (and `token_expiry`, if expiry was extended
   through the API) in a separate root-owned lifecycle file the monitor
   reads, then phase `COMPLETED`. Shred the journal's key field.
8. Send an alert stating that rotation happened, with the transaction ID and
   timestamps only.

**Restart recovery** reads the journal:

- `INTENT` means the key was never set. Discard.
- `KEY_SET` or `PUBLISHED`: probe which of the old and new keys works, using
  the hash to identify the old one. Finish publishing the working key, or
  roll back.
- If neither key works, stop, alert, and point to the manual recovery
  runbook.

It never generates a third key while a journal is open.

**Status.** `keepwatch credentials` gains the last rotation transaction, its
phase, a bounded failure class and the next due date. It shows no key, hash
or token identifier.

## Rotating the rotator

The rotator's own token is manual only, with a longer interval and its own
reminder. Automating it would make the tool its own trust anchor.

## Acceptance gates

- Unit tests with a fake Authentik: every phase boundary, a crash after each
  fsync, a failed verify and rollback, both keys dead, a foreign or modified
  env file, and no key in any output, log, exception or state.
- Disposable-Linux tests for root-only modes, the lock shared with the Auth
  monitor, line-preserving env replacement, and the journal.
- A rehearsal against a disposable Authentik of the production version, with
  object-scoped permissions proven: the rotator cannot read events, change
  other tokens or view keys.
- Separate approvals for creating the rotator account, deployment,
  activation and the first rotation. The manual recovery runbook is tested
  before activation.

## Production facts confirmed (2026-11-25, operator, read-only)

- Authentik 2026.8.6.
- The monitoring token is `keepwatch-audit-token`, owned by user
  `keepwatch`, intent API Access, **non-expiring**. Keepwatch's
  `token_expiry` in `auth.json` is therefore an operator reminder date, not
  an Authentik expiry.
- The only other tokens are the two authentik-managed
  `ak-outpost-…-api` tokens. Rotation must never select them; it addresses
  the monitoring token by exact identifier.
- Object permissions are opened from the token row's lock icon ("Update
  Object Permission"). They are granted to **roles** ("Assign Role Object
  Permission"), with per-token permissions Can change Token, Can delete
  Token, **Set a token's key**, Can view Token and View token's key. So the
  key-setting permission can be scoped to this single token.
- Currently the role `authentik Read-only` holds only `Can view Token` on
  it.
- `keepwatch` is an active **service account**, not a superuser, with no
  directly assigned roles. Through group membership it inherits one role,
  **Keepwatch Audit Reader**. That role has exactly one global permission,
  `authentik Events / Can view Event`, and no object permissions. The
  monitoring identity is read-only and cannot change its own token, so the
  separate rotator identity is required, as designed.
- The operator confirms that `keepwatch-audit-token` and the
  `keepwatch` user are used only by Keepwatch, so rotation breaks no
  other consumer.

## Rehearsal findings (2026-11-25, disposable Authentik 2026.8.6)

Disposable PostgreSQL 16 and Authentik 2026.8.6 server and worker
containers, synthetic users and tokens only, reachable only on loopback.
Removed afterwards, with their images and secrets. Script:
`prove_rotator.py`. The production shape was reproduced: the monitoring
service account inherits a role with global `Can view Event` through a
group.

| Check | Result |
|---|---|
| Separate rotator account, role with object `view_token` + `set_token_key` on the monitoring token, through a **group** | `set_key` **403**; the token is not even listed |
| The same, with the role assigned **directly** to the rotator | `set_key` **403** |
| Second token of the **same user** as the monitoring token, after that user is granted object `set_token_key` on the monitoring token | `set_key` **204**; new key works at once (200), old key rejected at once (403) |
| That second token setting its own key (no permission on it) | 403 |
| The monitoring token setting its own key (same user permission) | 204 |
| `view_key` on the monitoring token | 403 |
| Any token creating another token for its own user, with no extra permission | **201** |
| Any token deleting its own user's token, with no extra permission | **204** |
| Rotator changing or deleting another user's token | 404 (not in its queryset) |
| Rotator reading events or listing users | 403 |

**Conclusions:**
- The tokens API is **owner-scoped** for non-superusers: object
  permissions cannot reach another user's token. A separate rotator
  identity is therefore impossible without superuser, which is rejected.
- Key rotation must be done by the token's own user.
- Owner rights are already broad. A holder of the monitoring key can,
  today, create additional tokens for `keepwatch` and delete its token.
  So granting `keepwatch` `Set a token's key` on its own token adds no
  meaningful power to a thief: they could already lock Keepwatch out by
  deleting the token, and already persist by minting a token.
- Consequently, rotation limits key age but cannot by itself evict a thief
  who minted a token. Detection covers that: the Auth monitor raises HIGH
  for any `model_created`, `model_updated` or `model_deleted` on
  `authentik_core.token` (`src/auth.py` `HIGH`, `severity`).

## Revised design (approved by the operator, 2026-11-25)

- **No second account or secret.** Grant `keepwatch` the single object
  permission `Set a token's key` on `keepwatch-audit-token`, through a
  dedicated role assigned directly to that user.
- The **root helper** reads the current key from `authentik.env` (root,
  outside the monitor sandbox). It journals the new key, calls `set_key`
  with the current key, and verifies the new key with the monitor's
  read-only events call. It then replaces only the `AUTHENTIK_TOKEN=` line
  and records the rotation date.
- **Rollback limits.** Once `set_key` succeeds, the old key is dead at
  once. If verifying the new key fails, the helper retries the verify.
  Only a working key can set another key, so if the new key really does not
  work, recovery is manual: the operator sets a key in the Authentik admin
  UI and in `authentik.env`. The journal keeps the new key so recovery never
  guesses. This is weaker than the original design's rollback and is the
  main thing to accept.
- After each rotation, the helper (or the operator) checks the Authentik
  token list for **unexpected extra `keepwatch` tokens**, the
  persistence a stolen key allows. Any extra token is reported.

## Phase 1 implemented (2026-11-25)

`scripts/authentik-rotate.py` is operator-run and not in the Keepwatch
release inventory. It has four commands: `plan` and `status` (read-only),
and `rotate` and `recover`. The procedure is in
`docs/runbooks/12-authentik-rotation.md`.

**Evidence:**
- **28 portable tests** cover the happy path, preservation of other env
  lines and of auth.json, and quoting. They cover refusal without the
  permission, a rejected current key and a declined confirmation. They
  cover a reply lost after the change or a request lost before it, and a
  new key that never verifies. They cover every recovery phase, a
  tampered journal, a busy lock, and the file-safety refusals (mode,
  symlink, hard link, duplicate key line, non-https URL). They also check
  that no key appears in output.
- **5 genuine-Linux tests as real root** cover exact `root:root 0600` and
  `root:<group> 0640` preservation, refusal of a non-root owner or group,
  a lock held by another process, and refusal for non-root callers.
- **12 end-to-end checks** ran the real script, with its real HTTP client,
  against a disposable Authentik 2026.8.6 shaped like production:
  - refused and unchanged without the permission;
  - completed with it;
  - new key works and old key is rejected;
  - date recorded, and a second rotation also works;
  - a minted extra token reported;
  - no key in output.
  The disposable environment was removed afterwards.
- **`set_key` records `model_updated authentik_core.token <identifier>`**,
  so every rotation raises Keepwatch's HIGH "Sensitive Authentik security
  event" alert. The runbook tells the operator to expect it.

Phase 2 adds a root-only `rotate-if-due` entry point. It checks the
configured date and interval under the Auth monitor lock before making any
network call. On a due date it uses the existing journaled rotation.
An open journal requires operator recovery. The candidate systemd timer
checks daily at 06:15 Singapore time and skips missed activations. The
service uses the recovery maintenance marker, the existing Auth lock,
and a root-private state directory. The proposed time keeps it after
the 01:30 backup and before the 08:00 daily report.

The candidate units passed systemd syntax and calendar checks on
disposable AlmaLinux. Release Manager integration still needs to accept
existing Keepwatch inventories and checkpoint timer sets, capture and
restore the new timer, and drain the rotation service before release
mutation. Rehearse those paths and run the installed service against a
disposable Authentik before shipping the units disabled.

## First production rotation (2026-11-25, 12:09 SGT)

Run by the operator under explicit approval.

**One-time setup, in the Authentik admin:**
- Role `Keepwatch Token Key` created.
- Through the token's lock icon, it was given **only** the object
  permission "Set a token's key" on `keepwatch-audit-token`. The
  existing `authentik Read-only` row is unchanged (Can view Token only).
- The role is assigned **directly** to `keepwatch`, and its Assigned
  Roles shows it.

**Rotation:**
1. The copied script matched the committed version (SHA-256 `10407201…`,
   commit `e5fa391`).
2. `plan` reported no journal, the current key reading events, only
   `keepwatch-audit-token`, and `token_last_rotated` 2026-11-19.
3. `rotate` (typed `ROTATE`) completed as transaction
   `3be5b7e01a6d443a9214340c93ae87d2`. It recorded `token_last_rotated`
   2026-11-25, with still only the one token.

**Afterwards:**
- Every `keepwatch-auth.service` run finished successfully with the new key.
- `status` lists the transaction as COMPLETED, with no open rotation.
- `keepwatch credentials` shows rotation due 2027-02-23 (90 days).
- A second `plan` shows the new key reading events.

