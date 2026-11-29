# Daily report

One Telegram summary a day of what every installed module saw: host
resources, traffic, sign-ins, the HTTPS watchdog, UniFi, bans and backups.

| | |
|---|---|
| Unit | `keepwatch-daily-report.service`, run by `keepwatch-daily-report.timer` every two minutes |
| Runs as | `keepwatch` |
| State | `/var/lib/keepwatch-daily-report` |
| Installed by | `scripts/install.py --daily-report` |

## How it works

The report covers 08:00 to 08:00 in the time zone you chose with
`--timezone`. The timer checks every two minutes and sends the report once
the window has closed. Retries resend the queued report rather than build a
new one. A correction is sent only if late data changes a closed window.

Sections for modules you haven't installed show as partial or unknown.
That's expected on a minimal install, and the report says so rather than
showing zeros. Availability and UniFi figures are point-in-time checks.
Backup figures show that backups ran and passed their checks, not that they
can be restored.

## Preview and enable

Preview the report as it stands now, without sending anything:

```bash
sudo /usr/local/bin/keepwatch report
```

Configure Telegram first, then:

```bash
sudo systemctl enable --now keepwatch-daily-report.timer
```

The first report after enabling may be partial, because the window started
before monitoring did.

## Check delivery

```bash
sudo /usr/local/bin/keepwatch outbox
```

An empty queue means Telegram accepted the message. It doesn't prove someone
read it.

## Turn it off

```bash
sudo systemctl disable --now keepwatch-daily-report.timer
```

The backup report (`keepwatch-backup-report.timer`) is separate and also
runs the backup health check, so leave it on if you use backups.
