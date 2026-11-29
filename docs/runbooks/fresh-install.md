# Fresh host monitoring install

Use the installer on a Linux host with systemd and Python 3.9 or later.
Choose the network interface you want to monitor from `ip -brief link`.
From the verified release checkout, review the plan and then apply it
with the same interface. Replace `eth0` if the host uses another name.

```sh
python3 scripts/install.py plan --interface eth0
sudo python3 scripts/install.py apply --interface eth0
```

Displayed times default to UTC on a fresh install. To choose another IANA
time zone, pass the same option to both commands, for example
`--timezone Europe/London`. This setting applies to the standalone
host-monitoring profile.

To include the optional consolidated daily report, add `--daily-report`
to both commands. Its timer checks every two minutes and reports the
08:00-to-08:00 local window using the selected time zone. A minimal install
has only host monitoring data, so sections for other modules can be partial
or unknown. The installer stages the report timer disabled. Configure
Telegram before enabling it.

To stage encrypted PostgreSQL backups, prepare a JSON profile from the
[backup configuration runbook](11-backup-encryption.md) and add
`--backup-config ./backup.json` to both commands. Docker's systemd service
must be installed. Plan shows the mount, destination, target labels, and
schedule. Apply stages the backup at 01:30 and backup report at 08:00 in
the selected time zone, plus the periodic health check. All three timers
stay disabled. Before enabling them, mount the destination, verify the
source paths and PostgreSQL containers, and configure age recipients and
Telegram. Apply runs no containers and creates no backup.

To stage Traefik access-log monitoring, add
`--traffic-log /var/log/traefik/access.json` to both commands. If Keepwatch
should also rotate that file, add `--rotate-traefik-container traefik` with
the actual Docker container name. Rotation requires Docker and logrotate.
The installer puts the selected path in the traffic and rotation
configuration. Before enabling the timers, set up Traefik logging and
give the service account read access. Leave rotation disabled if another
tool already manages the file.

To stage sign-in monitoring, add
`--authentik-api https://auth.example.com/api/v3/events/events/`
with your Authentik events endpoint to both commands. Apply stages the
authentication monitor and the restricted SSH journal collector disabled.
Before enabling them, configure Telegram, set `AUTHENTIK_TOKEN` in
`/etc/keepwatch/authentik.env` (root-owned, mode `0600`), and review
`known_ssh_ips` and token expiry in `auth.json`. The collector expects SSH
events in the local `sshd.service` journal. Apply checks config readability
as the service account without contacting Authentik.

To stage UniFi, use `config/unifi.example.json` as a template for your
network, devices, and expected subnet. Pass `--unifi-config ./unifi.json`
to plan and apply. The full config check runs as the service account during
apply. Before the first start, configure Telegram and create the
root-owned `/etc/keepwatch/unifi.env` (mode `0600`) using
`config/unifi.env.example` as a template. Then capture the initial baseline
and enable monitoring on the new host:

```sh
sudo systemctl start keepwatch-unifi-init.service && \
  sudo systemctl enable --now keepwatch-unifi.service
```

The first command contacts UniFi and sends a baseline notification through
Telegram. Run the second only after the first succeeds. The init unit
refuses to replace saved state, and the monitor requires an existing
baseline.

To stage the HTTPS watchdog, add `--https-target https://www.example.com/health`
to both commands. Repeat the flag for each endpoint. The generated config
checks for HTTP 200 every 60 seconds and alerts after three consecutive
failures. Adjust `accepted_statuses` in `/etc/keepwatch/config.json` if
the endpoint has another expected response. After configuring Telegram,
enable `keepwatch.service` to start probing. The optional consolidated
report includes watchdog results.

To stage read-only firewall and Fail2Ban collection, add
`--ban-set YOUR_SET_NAME` to both commands. Repeat the flag for each
configured nftables set. Before enabling the collector timer, verify the
host has nftables, Fail2Ban, and the named sets. The collector does not
modify firewall rules.

Add `--geoip` to stage the guarded GeoLite2 updater. Before enabling the
timer, install `geoipupdate` and `mmdblookup`, prepare the root-owned
`/usr/share/GeoIP` directory, and configure the root-owned mode-`0600`
`/etc/keepwatch/GeoIP.conf` for the Country and ASN editions. To opt
into updates, create the root-owned mode-`0640`
`/etc/keepwatch/geoip-update.enabled` marker and enable the timer.
Apply does not create the marker or download databases.

To stage the signed portal feed and outbound push, add
`--portal-host-id example-host --portal-url https://ingest.example.com:8443/ingest`
to both commands. Apply creates the separate portal service account,
validates its destination config without connecting, and leaves both
timers disabled. Before activation, follow the key setup and activation
instructions in the [portal feed runbook](10-portal-feed.md). The signing
key stays on the monitored host. Register only its public key with the
portal.

Apply creates the service account and configuration, verifies a local sample
as the service user, and checks that the systemd units are inactive and the
timer is disabled. The local sample sends no alerts.

Run `keepwatch doctor` to check the installation again. A fresh install reports
`STAGED` and lists omitted modules as `NOT INSTALLED`.

Before enabling `keepwatch-security.timer`, configure `/etc/keepwatch/telegram.env`
with `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`. Keep the file root-owned
and mode `0600`. You can leave the install staged until you are ready to
start monitoring.

This installer is for fresh hosts. It stops if the service account,
application directory, configuration directory, state directory, or either
unit already exists.
