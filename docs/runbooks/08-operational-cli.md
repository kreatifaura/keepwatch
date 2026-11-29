# The `keepwatch` command

A read-only view of what Keepwatch has saved and of its systemd units. It
doesn't change monitoring state, send alerts, rotate credentials or restart
anything.

```bash
sudo /usr/local/bin/keepwatch status
```

## Commands

| Command | Shows |
|---|---|
| `status` | Monitored units, the host, and alert queues |
| `health` | The latest HTTPS watchdog results |
| `security` | Saved resource incidents and 24-hour metrics |
| `traffic` | Saved traffic incidents and 24-hour counts |
| `auth` | SSH and Authentik observations, coverage, threat-proposal policy |
| `unifi` | The latest device list and LAN baseline |
| `backup` | Backup and log-rotation checks |
| `bans` | Current firewall and Fail2Ban bans |
| `report` | A preview of the daily report, without sending it |
| `corrections` | Details of report corrections kept for review |
| `outbox` | Queued alert counts, without their contents |
| `credentials` | Configured credential dates |
| `geoip-update` | The country-database updater's last result |
| `doctor` | Whether each module is installed, staged or active, and what's wrong |
| `version` | The installed version |

`keepwatch --help` lists every command. Add `--json` for machine-readable
output, for example `sudo /usr/local/bin/keepwatch status --json`.

## Reading the output

- Missing or unreadable state is shown as unknown, never as healthy.
- `UNKNOWN` queue counts are not zero.
- A delivery status of `sending` left from an earlier run means Keepwatch
  can't tell whether Telegram got it; `may_duplicate` says so openly.
  `accepted` is cleaned up on the next run without resending.
- Saved incidents are what the monitors recorded, not a live check.
- An inactive oneshot service is normal between timer runs.
- Partial coverage can undercount events.
- Backup checks don't prove a backup can be restored.
- Credential dates are what you configured, not a check that a token works.
- A report preview is rebuilt now; it isn't a copy of a message already sent.

## Security

The installer puts the command and its modules in root-owned files that other
users can't write. Don't give unrestricted passwordless `sudo` just to run it,
and never expose it through a web endpoint. For a web view, use
`keepwatch-portal`. The `--root` and `--config` options are for
development and troubleshooting (`--root` defaults to `/var/lib`, `--config`
to `/etc/keepwatch`).
