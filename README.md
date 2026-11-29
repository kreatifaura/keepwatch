# Keepwatch

Read-only monitoring and alerting for a single Linux server. Keepwatch
watches the host's resources, sign-ins, web traffic and backups, and tells
you on Telegram when something needs attention. It never changes the host:
it doesn't block addresses, restart services or edit configuration. Every
action is yours.

It runs as a set of small systemd services and timers written in plain
Python 3, with no third-party Python packages.

## Who this is for

You run one Linux server yourself, perhaps a VPS behind a reverse proxy
with a few self-hosted apps, and want to know quickly when it is struggling,
when someone signs in, or when a backup didn't run. You are comfortable with
SSH, `sudo` and systemd, and you would rather get a clear Telegram message
than run a monitoring stack.

## What it watches

Each part is a module with its own systemd unit and configuration file.
Install only what you need.

| Module | Watches |
|---|---|
| Security | CPU, memory, disk, swap, network traffic against its own baseline, and interface errors. Alerts on sustained warning and critical levels, and again on recovery |
| Sign-ins | SSH logins and failures from the system journal, and Authentik sign-in events if you run Authentik. Marks logins from your own addresses as known |
| Threat proposals | Suggests (never applies) a block when one public address fails both SSH and Authentik sign-in within 15 minutes |
| Traffic | Your reverse proxy's access log: request rates, errors, rate-limited sources |
| HTTPS watchdog | HTTPS endpoints you list, checked from the host |
| UniFi | Devices and network of a UniFi site, through the UniFi cloud API |
| Backups | Encrypted (`age`) backups of application databases and folders, with freshness checks |
| Ban lists | Addresses your firewall and Fail2Ban currently block, with their countries |
| Country lookups | Keeps a local MaxMind GeoLite2 database current for country and network context |
| Daily report | One summary message a day |
| Portal feed | A signed snapshot for the companion read-only dashboard, `keepwatch-portal` |

Alerts go to a Telegram chat through your own bot. Each monitor saves
unsent alerts with its state and sends them on its next run, so a network
outage delays them instead of losing them (up to 100 queued per monitor;
beyond that the oldest are dropped). Some alerts include a small graph of
the last hour.

## Requirements

- A Linux host with systemd, and Python 3.9 or later at `/usr/bin/python3`.
  Keepwatch is developed on a RHEL-family distribution with SELinux and
  firewalld, and tested on AlmaLinux.
- Root access to install it.
- A Telegram bot and a chat for alerts.
- For some modules: Docker (backups), `age` (backup encryption),
  Fail2Ban and firewalld (ban lists), a MaxMind account (country lookups),
  Authentik (sign-in events), a UniFi site (UniFi).

## Install

The installer sets up a fresh host in one run. It stages each module you ask
for with its configuration and units, leaves every timer disabled, and runs a
local sample as the service user without sending alerts.

### Before you start

- **Choose every module now.** The installer only runs on a host where
  Keepwatch has never been installed: it stops if the `keepwatch` account,
  `/etc/keepwatch`, `/opt/keepwatch` or any unit already exists. A module you
  leave out has to be set up by hand later.
- **Don't create anything in `/etc/keepwatch` yet.** Secrets and module
  settings (Telegram, Authentik, GeoIP, backup keys) are added after `apply`.
  The exception is `backup.json`, which you pass to the installer.
- **Pick the network interface.** Run `ip -brief link` and use the host's own
  network card, usually the one that is `UP` and isn't `lo`, `docker0`,
  `br-…`, `veth…` or a VPN such as `tailscale0`. On cloud hosts it is often
  `enp0s6` or `ens3` rather than `eth0`.
- **Get what each module needs ready,** using the table below and the
  module's runbook in [docs/runbooks/](docs/runbooks/).

### Plan, then apply

From a clone of this repository, on the latest release tag
(for example `git checkout v1.13.0`), review the plan. `plan` changes nothing:

```bash
python3 scripts/install.py plan --interface enp0s6 --timezone Europe/London
```

Then apply it with exactly the same options:

```bash
sudo python3 scripts/install.py apply --interface enp0s6 --timezone Europe/London
```

That installs the Security module, the service account and the `keepwatch`
command at `/usr/local/bin/keepwatch`. Times default to UTC if you leave out
`--timezone`. Add an option to both commands for each other module:

| Option | Module | Needs first |
|---|---|---|
| `--daily-report` | Daily report | nothing |
| `--backup-config ./backup.json` | Encrypted backups | a separate backup disk, PostgreSQL containers with fixed names ([runbook 11](docs/runbooks/11-backup-encryption.md)) |
| `--traffic-log <path>` | Traffic, from a Traefik access log | the access log turned on ([runbook 05](docs/runbooks/05-traffic-monitoring.md)); add `--rotate-traefik-container <name>` to rotate it |
| `--authentik-api <events URL>` | Sign-ins (SSH journal and Authentik) | an Authentik on this host or one you monitor from here ([runbook 06](docs/runbooks/06-auth-monitoring.md)) |
| `--unifi-config ./unifi.json` | UniFi | a UniFi API key ([runbook 06-unifi](docs/runbooks/06-unifi-api-recovery.md)) |
| `--https-target <url>` (repeatable) | HTTPS watchdog | the URLs ([runbook 13](docs/runbooks/13-https-watchdog.md)) |
| `--ban-set <ipset>` (repeatable) | Ban lists | the firewall ipset you block with ([runbook 10](docs/runbooks/10-portal-feed.md#ban-lists)) |
| `--geoip` | Country lookups | a free MaxMind account ([runbook 14](docs/runbooks/14-geoip.md)) |
| `--portal-host-id <id> --portal-url <url>` | Portal feed | a running `keepwatch-portal` ([runbook 10](docs/runbooks/10-portal-feed.md)) |

### Telegram

Put your bot's token and chat ID in `/etc/keepwatch/telegram.env`, owned by
root with mode `0600`:

```bash
sudo install -o root -g root -m 0600 /dev/null /etc/keepwatch/telegram.env && sudo nano /etc/keepwatch/telegram.env
```

```
TELEGRAM_BOT_TOKEN=...
TELEGRAM_CHAT_ID=...
```

No quotes or spaces around the values. In a private chat, send the bot
`/start` once first. In a group, add the bot to the group. In a **channel**,
make the bot an administrator with **Post Messages**.

To check that Telegram accepts messages from this host, without the token
appearing on screen or in the process list:

```bash
sudo sh -c '. /etc/keepwatch/telegram.env; printf "url = \"https://api.telegram.org/bot%s/sendMessage\"\ndata = \"chat_id=%s\"\ndata = \"text=Keepwatch test\"\n" "$TELEGRAM_BOT_TOKEN" "$TELEGRAM_CHAT_ID" | curl -sS -K -'; echo
```

`"ok":true` means it works. Otherwise Telegram's `description` says why,
for example `need administrator rights in the channel chat`.

Alerts don't include the host's name. If several hosts share one chat, give
each host its own chat, or you won't know which one an alert came from.

### Turn modules on

Send a test alert first
([runbook 04](docs/runbooks/04-security-monitoring.md#send-a-test-alert)),
then enable each module as its runbook describes, starting with Security:

```bash
sudo systemctl enable --now keepwatch-security.timer
```

Check the install at any time:

```bash
sudo /usr/local/bin/keepwatch doctor
```

A new install reports `STAGED` until you enable a timer, then `ACTIVE`.
Modules you haven't installed show as `NOT INSTALLED`.

Most files in `/etc/keepwatch` and the state Keepwatch keeps can only be read
by root, so use `sudo` to read them. `sudo` on RHEL-family systems doesn't
search `/usr/local/bin`, so call the CLI by its full path,
`/usr/local/bin/keepwatch`.

## Using it

- [docs/operator-guide.md](docs/operator-guide.md): the daily check, every
  on/off switch, backups and restore checks, and what each alert means.
- `keepwatch` is a read-only CLI: `keepwatch status`, `health`, `security`,
  `traffic`, `auth`, `backup`, `bans`, `doctor` and more, each with `--json`.
  `keepwatch --help` lists them all.
- [docs/runbooks/](docs/runbooks/): one runbook per monitor.

## Security model

- **Read-only.** Keepwatch reads logs, system state and APIs, and writes only
  its own state and alert queue. It never changes the host or the services
  it watches.
- **Least privilege where possible.** The monitors that only read (security,
  traffic, sign-ins, UniFi, the HTTPS watchdog and the daily report) run as
  the unprivileged `keepwatch` account. Jobs that need root (backups, the
  SSH journal collector, firewall ban lists, the GeoIP update, log rotation
  and signing the portal feed) run as separate units, most with systemd
  sandboxing; the backup unit is not sandboxed yet.
- **Secrets stay on the host.** Bot tokens and API keys are root-owned files
  in `/etc/keepwatch/`. Alerts and error messages are written to leave them
  out.
- **Nothing listens.** Keepwatch opens no ports. The portal feed pushes
  signed snapshots outbound, so the dashboard never connects to the host.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## What it does not do

- **It doesn't act.** No automatic blocking, restarts or fixes. Threat
  proposals and alerts tell you what to look at; you decide.
- **One host.** Each installation watches the server it runs on.
- **Not a metrics system.** It keeps the state and history its alerts need,
  not long-term time series or dashboards. For a web view, use
  `keepwatch-portal`.
- **No upgrade tool yet.** The installer is for fresh hosts. To update an
  existing install, compare and copy files by hand until an upgrade path
  exists.

## Limits in this version

- **Install with the installer.** The unit files in `systemd/` still carry
  the original host's schedule time zone and backup mount; the installer
  rewrites both for yours. If you copy units by hand, change the
  `OnCalendar=` time zone and `RequiresMountsFor=` yourself.
- **The backup unit is not sandboxed yet** (see Security model).
- **No upgrade tool yet** (see What it does not do).

## Development

Python 3.9 or later, standard library only.

```bash
python3 -m unittest discover -s tests
```

Tests that need a real Linux host (root, systemd, SELinux) skip themselves
elsewhere.

| Path | What |
|---|---|
| `src/` | The monitors and the `keepwatch` CLI |
| `systemd/` | Service and timer units |
| `config/` | Example configuration files |
| `scripts/` | Installer, backup rehearsal, GeoIP updater and other tools |
| `docs/runbooks/` | One runbook per monitor |
| `tests/` | Unit tests |

## License

Apache License 2.0; see [LICENSE](LICENSE).
