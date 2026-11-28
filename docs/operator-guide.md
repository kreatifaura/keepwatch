# Keepwatch operator guide

How to run Keepwatch day to day once it is installed: what to check, the
on/off switches, and how to put each one back. Each section says what a
feature does, how to check it, and the exact commands. The runbooks in
`docs/runbooks/` have the full detail for each monitor.

To install, follow `docs/runbooks/fresh-install.md`. Its installer sets up
the security monitor and the `keepwatch` command; the other modules are
installed by hand for now (section 3).

Run every command on the monitored host unless it says otherwise.

**Rules that always apply**

- Keep a second SSH session open while you change SSH, the firewall or the
  reverse proxy, so a mistake cannot lock you out.
- Run one command at a time and read its output first. Stop at any `STOP:`,
  `failed` or unexpected result.
- Keepwatch is read-only: it watches and alerts, and never changes the host.
  Every change in this guide is one you make yourself.
- On many distributions `sudo` does not search `/usr/local/bin`. Type the
  full path, for example `/usr/local/bin/keepwatch`.

---

## 1. Where things live

| What | Where | Owner |
|---|---|---|
| Program files | `/opt/keepwatch/` | root |
| Configuration | `/etc/keepwatch/` | root; files the service user reads are group `keepwatch`, mode `0640` |
| Telegram bot token and chat | `/etc/keepwatch/telegram.env` | root, `0600` |
| State and history | `/var/lib/keepwatch-*` | the service that writes it |
| Command-line tool | `/usr/local/bin/keepwatch` | root |
| Services and timers | `keepwatch-*.service`, `keepwatch-*.timer` | systemd |

Most monitors run from a timer and exit. Two run all the time:
`keepwatch.service` (the HTTPS watchdog) and `keepwatch-unifi.service` (UniFi
polling, if you use UniFi).

---

## 2. Daily health check

Takes a minute. All of these only read.

Keepwatch's own self-check. Read the summary at the end:

```bash
sudo /usr/local/bin/keepwatch doctor
```

Expect no output (no failed units):

```bash
systemctl --failed --no-legend
```

Every Keepwatch timer, when it last ran and when it runs next:

```bash
systemctl list-timers 'keepwatch-*' --all
```

Expect a recent successful backup and no open backup incidents:

```bash
sudo /usr/local/bin/keepwatch backup
```

Credentials that are due for rotation soon:

```bash
sudo /usr/local/bin/keepwatch credentials
```

`keepwatch` has more views (`status`, `security`, `traffic`, `auth`, `unifi`,
`bans`, `outbox`, `report` and others). Add `--json` to any of them for
machine-readable output; `keepwatch --help` lists them all.
`docs/runbooks/08-operational-cli.md` covers `status`, `health` and
`credentials` in detail.

---

## 3. Modules: what each one needs

Each module is a unit plus its configuration. Leave out what you don't run:
keep its timer disabled and skip its configuration.

| Module | Unit | Configuration in `/etc/keepwatch/` | Runbook |
|---|---|---|---|
| Security (disk, memory, services) | `keepwatch-security.timer` | `security.json` | `04-security-monitoring.md` |
| Traffic (reverse-proxy access log) | `keepwatch-traffic.timer` | `traffic.json` | `05-traffic-monitoring.md` |
| Sign-ins (SSH and Authentik) | `keepwatch-auth.timer`, `keepwatch-ssh-collector.timer` | `auth.json` | `06-auth-monitoring.md` |
| UniFi network | `keepwatch-unifi.service` | `unifi.json`, `unifi.env` | `06-unifi-api-recovery.md` |
| HTTPS watchdog | `keepwatch.service` | `config.json` | — |
| Daily report | `keepwatch-daily-report.timer` | — | `07-daily-security-report.md` |
| Backups | `keepwatch-backup.timer`, `keepwatch-backup-check.timer`, `keepwatch-backup-report.timer` | `backup-recipients.txt` | `11-backup-encryption.md` |
| Ban lists | `keepwatch-ban-collector.timer` | `ban-collector.json` | `10-portal-feed.md` |
| Country and network lookups | `keepwatch-geoip-update.timer` | `GeoIP.conf`, `geoip-update.enabled` | — |
| Portal feed | `keepwatch-portal-feed.timer`, `keepwatch-portal-push.timer` | `portal-feed.json`, `portal-push.json` | `10-portal-feed.md` |
| Threat proposals | part of the sign-in monitor | `threat-proposals.json` | section 4 below |

The `config/*.example.*` files in the repository are starting points for
each configuration file.

To switch a timer-based module off, then back on:

```bash
sudo systemctl disable --now keepwatch-traffic.timer
```

```bash
sudo systemctl enable --now keepwatch-traffic.timer
```

**Not yet configurable.** Some values are still fixed in this version, so
check them before you rely on a module:

- times are shown in UTC+8, and the backup, backup-report and daily-report
  timers run on Singapore time;
- backups are written to `/mnt/roms/keepwatch-backups`, and the backup module
  expects the Authentik and Pangolin containers and folders;
- the backup and health-report code expect Pangolin under `/opt/pangolin`.

---

## 4. Threat proposals (observe only)

When one public address fails both SSH and Authentik sign-in within 15
minutes, Keepwatch sends a Telegram "Threat response proposal". It never
blocks anything itself.

**Check.** Expect `"policy": "ACTIVE"` when on, or `"DISABLED"` when off:

```bash
sudo /usr/local/bin/keepwatch auth --json | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["data"]["threat_proposals"], indent=2))'
```

**Turn on.** Create the file with the right owner and mode first, then
write its content:

```bash
sudo install -o root -g keepwatch -m 0640 /dev/null /etc/keepwatch/threat-proposals.json
```

```bash
echo '{"schema": 1, "trusted_exceptions": []}' | sudo tee /etc/keepwatch/threat-proposals.json >/dev/null
```

Check that the service user can read it. Expect `POLICY-OK 0`:

```bash
sudo -u keepwatch /usr/bin/python3 -B -c 'import sys; sys.path.insert(0, "/opt/keepwatch"); import auth; p = auth.threat_policy(); print("POLICY-OK", len(p["networks"]))'
```

**Never propose some addresses.** List networks in `trusted_exceptions`,
for example `["198.51.100.0/24", "203.0.113.5/32"]`, using the same `tee`
command. Your `known_ssh_ips` (section 5) are always excluded.

**Turn off:**

```bash
sudo rm /etc/keepwatch/threat-proposals.json
```

---

## 5. SSH login alerts from your own addresses

Every successful SSH login raises a Telegram alert. Logins from the
addresses in `known_ssh_ips` are marked KNOWN, and you can mute those while
still logging and counting them. Logins from any other address, and root
logins, always alert.

**Check.** Expect `ON`, or `OFF (Telegram muted; still logged and
counted)`:

```bash
sudo /usr/local/bin/keepwatch auth --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["known_login_alerts"])'
```

**Change a setting in `auth.json` safely.** Edit only the `KEY = …` and
`VALUE = …` lines, then paste the whole block. It keeps the file's owner and
mode, writes atomically, and refuses an invalid value.

```bash
sudo /usr/bin/python3 -I - <<'EOF'
KEY = "notify_known_ssh_logins"
VALUE = True
import json, os, stat
P = "/etc/keepwatch/auth.json"
info = os.stat(P)
if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o640 or info.st_nlink != 1:
    raise SystemExit("STOP: unsafe auth.json")
data = json.load(open(P))
if KEY == "known_ssh_ips" and not (isinstance(VALUE, list) and all(isinstance(v, str) for v in VALUE)):
    raise SystemExit("STOP: known_ssh_ips must be a list of addresses")
if KEY == "notify_known_ssh_logins" and type(VALUE) is not bool:
    raise SystemExit("STOP: use True or False")
data[KEY] = VALUE
tmp = P + ".edit.tmp"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "w") as f:
    os.fchown(f.fileno(), info.st_uid, info.st_gid); os.fchmod(f.fileno(), 0o640)
    json.dump(data, f); f.flush(); os.fsync(f.fileno())
os.replace(tmp, P)
print("SET", KEY, "=", json.dumps(VALUE))
EOF
```

- **KNOWN alerts on:** `KEY = "notify_known_ssh_logins"`, `VALUE = True`.
- **KNOWN alerts off:** the same key with `VALUE = False`.
- **Your address changed:** `KEY = "known_ssh_ips"`, `VALUE =
  ["203.0.113.7"]` with your new address. Do this before you next log in
  from it, or that login alerts as unknown.

---

## 6. Blocking an address by hand

Keepwatch never blocks. If you block addresses with a firewalld ipset named
`guardian-manual-block`, the ban-list collector reads it and shows its
entries in reports and the portal. Creating the ipset, and the firewall
rules that drop its addresses, is your firewall's setup.

**Block** (saved permanently, and applied now):

```bash
sudo firewall-cmd --permanent --ipset=guardian-manual-block --add-entry=203.0.113.9 && sudo firewall-cmd --ipset=guardian-manual-block --add-entry=203.0.113.9
```

**Unblock:**

```bash
sudo firewall-cmd --permanent --ipset=guardian-manual-block --remove-entry=203.0.113.9 && sudo firewall-cmd --ipset=guardian-manual-block --remove-entry=203.0.113.9
```

**Check.** The two counts must match:

```bash
sudo firewall-cmd --ipset=guardian-manual-block --get-entries | wc -l; sudo firewall-cmd --permanent --ipset=guardian-manual-block --get-entries | wc -l
```

---

## 7. Backups

Backups are encrypted with `age` to the public keys in
`/etc/keepwatch/backup-recipients.txt` (one per line, `root:root 0644`).
Keep the matching private key **off** the host, with a second protected
copy elsewhere. **If every copy of the private key is lost, no encrypted
backup can be read.** Key setup and rotation are in
`docs/runbooks/11-backup-encryption.md`.

**Prove restores work, monthly.** Only a restore proves a backup is usable.
`scripts/rehearse-copied-backup.py` restores a copied backup into
network-isolated throwaway containers on another machine and checks every
file; nothing is restored to production. The outline:

1. Copy the newest backup folder from the host, keeping its timestamp name.
2. Export the exact database images listed in the backup's
   `manifest.json`, and load them on the rehearsal machine.
3. Run the rehearsal with the opt-in variable and your private key. It
   must end with `"result": "PASS"` and `"encrypted": true`:

   ```bash
   KEEPWATCH_REAL_BACKUP_REHEARSAL=1 python3 scripts/rehearse-copied-backup.py ./restore-copy/*/ --identity ~/backup-identity.txt
   ```

4. Delete the copies and images on both machines.

---

## 8. Authentik token rotation (every 90 days)

If you monitor Authentik, Keepwatch reads its event log with an API token.
`keepwatch credentials` and the daily report remind you as rotation comes due.
Missing it breaks nothing; the token does not expire. Copy
`scripts/authentik-rotate.py` to the host, then:

```bash
sudo /usr/bin/python3 -I -B ~/authentik-rotate.py plan
```

It must end `NEXT: rotate is ready`. Then rotate, typing `ROTATE` when
asked:

```bash
sudo /usr/bin/python3 -I -B ~/authentik-rotate.py rotate
```

If it ever stops part-way:

```bash
sudo /usr/bin/python3 -I -B ~/authentik-rotate.py recover
```

Expect one HIGH "Sensitive Authentik security event" alert afterwards; that
is the rotation itself. Full steps: `docs/runbooks/12-authentik-rotation.md`.

---

## 9. Alerts you will see

| Alert | Meaning | What to do |
|---|---|---|
| Successful SSH login, UNKNOWN | A login from an address not in `known_ssh_ips` | If it was not you, act now |
| Successful SSH login, KNOWN | One of your own addresses (only while KNOWN alerts are on) | Nothing |
| Threat response proposal | One address failed both SSH and Authentik sign-in | Review it; block by hand (section 6) if warranted |
| Sensitive Authentik security event, about the token | Expected right after a token rotation | If you did not rotate, investigate |
| Backup failed or stale | The last scheduled backup did not complete | Run the checks in section 2; see the backup runbook |
| Rate-limited sources (traffic) | Your reverse proxy answered a source with HTTP 429 | If it is a real user, review your proxy's limits |
| Credential reminder | A rotation, such as Authentik's, is due soon | Section 8 |

The daily report sums up the last 24 hours. A missing report is itself a
sign to run section 2.
