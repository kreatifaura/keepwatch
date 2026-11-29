# Authentik monitoring token rotation

Rotates the key of `keepwatch-audit-token`, the token Keepwatch's Auth
monitor uses to read Authentik's event log, using
`scripts/authentik-rotate.py`. You run it by hand; nothing here runs on a
schedule. (`systemd/` also has units for scheduled rotation. The installer
doesn't install them, and this runbook doesn't cover them yet.)

It was tested against Authentik 2026.8.6. Run `plan` first on other
versions: it checks everything and changes nothing.

## How it works

Authentik lets a token's **own user** reset its key; no other
non-superuser account can. The script uses the current key to set a random
new one, checks the new key reads events, then replaces only the
`AUTHENTIK_TOKEN=` line of `/etc/keepwatch/authentik.env`. It also updates
`token_last_rotated` in `auth.json`, but only if that field already exists.

- The old key stops working the moment the new one is set. Every step is
  written to a root-only journal in `/var/lib/keepwatch-authentik-rotate`, so an
  interruption is finished or safely abandoned by `recover`.
- It holds the Auth monitor's own lock while switching, so no monitor run
  sees half a change.
- It never prints, logs or sends a key anywhere except to Authentik.
- Each rotation makes Authentik record `model_updated` on the token. Keepwatch
  reports that as a **HIGH "Sensitive Authentik security event"** alert.
  **That alert is expected after every rotation.** An unexpected one, at a
  time you did not rotate, is worth investigating.

## One-time setup in the Authentik admin

It grants exactly one permission, on exactly one token. The script expects
the monitoring token to be named `keepwatch-audit-token`, owned by the
Authentik user `keepwatch`.

1. **Directory → Roles → Create.** Name it `Keepwatch Token Key`.
2. **Directory → Tokens and App passwords.** On the
   `keepwatch-audit-token` row, click the **lock icon**, then **Assign
   Role Object Permission**. Choose `Keepwatch Token Key` and tick **only**
   "Set a token's key". Save.
3. Open the role (**Directory → Roles → Keepwatch Token Key**). Add the
   user `keepwatch` on its **Users** tab. Assign it directly, not through
   a group; direct assignment is the tested setup.
4. Do **not** grant "View token's key", "Can change Token" or "Can delete
   Token", and do not touch the two `ak-outpost-…` tokens.

## Rotate

Copy `scripts/authentik-rotate.py` from your clone of this repository to
your home directory on the monitored host.

On the host, check first. This only reads and changes nothing; it should end
with `NEXT: rotate is ready`:

```bash
sudo /usr/bin/python3 -I -B ~/authentik-rotate.py plan
```

Rotate, typing `ROTATE` when asked:

```bash
sudo /usr/bin/python3 -I -B ~/authentik-rotate.py rotate
```

It must end with `COMPLETED transaction …`. Then confirm the Auth monitor
works with the new key: no "Authentik audit polling failed" alert, and runs
finishing successfully:

```bash
sudo journalctl -u keepwatch-auth.service --since '-3 min' --no-pager | tail -6
```

Expect one HIGH "Sensitive Authentik security event" Telegram alert for the
token update.

## If it stops

- **`STOP: Authentik refused set_key (403)`.** The one-time setup is missing
  or incomplete. Nothing changed.
- **`STOP: an earlier rotation is open; run recover`**, or any stop after
  `ROTATE`, run:

```bash
sudo /usr/bin/python3 -I -B ~/authentik-rotate.py recover
```

  It works out which key is live and finishes or abandons the rotation.

- **`STOP: cannot tell which key is live`**, or **`new key was accepted but
  does not read events`**, needs manual recovery:
  1. Leave the journal in place. It holds the new key, so nothing is lost.
  2. In the Authentik admin, as an administrator, copy the current key of
     `keepwatch-audit-token`. Put it on the `AUTHENTIK_TOKEN=` line of
     `/etc/keepwatch/authentik.env`, keeping the file `root:root 0600`.
  3. Run `plan`. It must say `current key reads events: YES`.
  4. Run `recover`.

Read-only history of past rotations:

```bash
sudo /usr/bin/python3 -I -B ~/authentik-rotate.py status
```

## After each rotation

- `plan` and `rotate` list the tokens of `keepwatch`. **Any token other
  than `keepwatch-audit-token` is unexpected.** Someone holding the key
  could have created it; investigate and delete it in the admin.
- Keepwatch's reminders follow `token_last_rotated` and `token_rotation_days`
  in `auth.json`, when those are configured. Setting them up is a separate
  config change.
- Remove the copy: `rm ~/authentik-rotate.py`.
