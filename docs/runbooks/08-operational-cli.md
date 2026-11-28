# Keepwatch Operational CLI

## Purpose

keepwatch provides read-only access to persisted Keepwatch
monitoring observations and systemd service status.

It does not modify monitoring state, deliver notifications,
rotate credentials or execute recovery operations.

## Production invocation

    sudo /usr/local/bin/keepwatch status

## Command reference

| Command | Purpose |
|---|---|
| status | Monitored units, host and notification queues |
| health | Latest service reachability |
| security | Persisted resource incidents and 24h metrics |
| traffic | Persisted traffic incidents and 24h counts |
| auth | Historical SSH and Authentik observations |
| unifi | Latest device inventory and LAN baseline |
| backup | Backup and logrotate assessments |
| report | Read-only daily report preview |
| corrections | Retained report revision metadata |
| outbox | Notification counts without payloads |
| credentials | Configured credential lifecycle |
| doctor | State availability and maintenance diagnostics |
| version | Installed release metadata |

## JSON output

    sudo keepwatch status --json
    sudo keepwatch health --json
    sudo keepwatch credentials --json

## Interpretation

- Missing or unreadable state is not a healthy observation.
- UNKNOWN queue counts are not zero.
- Delivery status `sending` from a previous run means acknowledgement may be
  ambiguous. `may_duplicate` is explicit and does not expose message contents.
- Delivery status `accepted` is cleaned up without resending on the next run.
- Persisted incidents are not live probes.
- Inactive oneshot services may be operating normally.
- Partial historical coverage can undercount events.
- Backup assessment does not verify restorability.
- Configured credential dates do not verify API token validity.
- Report previews do not reproduce an immutable past message.

## Security requirements

Install the executable and Python modules as root-owned
files that are not writable by unprivileged users.

Use isolated Python execution with trusted module paths.

Do not grant unrestricted passwordless sudo access.

The root and config override arguments are intended for
development and controlled troubleshooting.

Do not expose keepwatch through a public web endpoint.

## Recovery

keepwatch is separate from the pinned RC8 emergency-recovery CLI.
It provides no rollback, restart or recovery commands.

Release metadata is installed at `/etc/keepwatch/release.json`; `keepwatch`
accepts a maximum of 64 KiB and still validates the complete record. Update the
deployment and recovery inventory before production installation.
