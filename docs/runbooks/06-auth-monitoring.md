# Sign-in monitoring

Alerts on SSH logins and failures, and on Authentik sign-in and security
events if you run Authentik. Logins from addresses you list as known are
marked as yours. It never blocks anything.

| | |
|---|---|
| Units | `keepwatch-ssh-collector.timer` (reads the journal, as root) and `keepwatch-auth.timer` (the monitor, as `keepwatch`), each 30 seconds after the last run |
| Configuration | `/etc/keepwatch/auth.json` (example: `config/auth.example.json`); `/etc/keepwatch/authentik.env` for the token |
| State | `/var/lib/keepwatch-auth`; the collector's feed in `/var/lib/keepwatch-ssh-feed` |
| Installed by | `scripts/install.py --ssh-monitor` for SSH only, or `--authentik-api <events URL>` for both |

## How it works

The SSH collector runs as root with systemd sandboxing. It reads only the
`sshd.service` journal and writes a small feed (owned `root:keepwatch`, mode
`0640`) for the monitor. The monitor reads that feed and Authentik's events
API with a read-only token. No raw audit data is stored.

## Configure

For SSH only, use `--ssh-monitor` on a fresh installation. Its auth
configuration explicitly sets `authentik_enabled` to `false`. The service
uses the existing Telegram credentials and skips Authentik polling.
On an existing installation, stage the auth modules, config, SSH state
directories and units as an additive change with the same SSH-only
settings. Preserve the existing monitoring installation and credentials.

For combined monitoring, configure Authentik as follows.

1. **Authentik token.** In Authentik, create a service account whose token
   can only read events. Put the key in `/etc/keepwatch/authentik.env`,
   owned `root:root`, mode `0600`:

   ```
   AUTHENTIK_TOKEN=...
   ```

2. **`auth.json`.** `api_url` is your events endpoint (the installer sets
   it). Add your own addresses to `known_ssh_ips`. Set `token_expiry` to the
   token's expiry date: Keepwatch reminds you at 30, 14, 7, 1 and 0 days, then
   weekly while overdue. The date is what you configure, not a check of the
   token itself. Optional: `token_last_rotated` and `token_rotation_days` for
   rotation reminders ([runbook 12](12-authentik-rotation.md)).

## Enable and check

Send a test alert as described in the
[security runbook](04-security-monitoring.md#send-a-test-alert), using
`auth.py`. Then start the collector first, then the monitor:

```bash
sudo systemctl enable --now keepwatch-ssh-collector.timer
```

```bash
sudo systemctl enable --now keepwatch-auth.timer
```

```bash
sudo /usr/local/bin/keepwatch auth
```

The first Authentik poll sets a starting point from the newest page of
events; older events are not alerted. Later polls overlap by ten minutes so
nothing is missed between runs.

## Coverage

`sudo /usr/local/bin/keepwatch auth --json` shows coverage counters: reason names, counts
and when each last happened, with no events, addresses or secrets. If a poll
can't reach the overlap (very high volume or a long outage), it reports
partial coverage and keeps its checkpoint. A journal rotation or reboot can
also leave a gap.

## Threat proposals

When one public address fails both SSH and Authentik sign-in within 15
minutes, Keepwatch sends a "Threat response proposal". It is off until you
create `/etc/keepwatch/threat-proposals.json`, and it never blocks anything.
See section 4 of the [operator guide](../operator-guide.md).

## Country and ban context (optional)

With the GeoIP module installed, the collector can add country, network and
Fail2Ban context to alerts about failed SSH sources. It is off until
`/var/lib/keepwatch-ssh-feed/threat-intelligence.enabled` exists (owned by
root, mode `0640`). The context never changes an alert's severity. If it is
missing or stale, alerts say so and carry on without it.

## Turn it off

```bash
sudo systemctl disable --now keepwatch-auth.timer keepwatch-ssh-collector.timer
```
