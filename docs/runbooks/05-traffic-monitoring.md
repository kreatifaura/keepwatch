# Traffic monitoring v1.2.0

Requires v1.1.0 security.py. No automatic blocking. Run Mac commands in ~/Documents/GitHub/Personal/keepwatch. Import files without deleting existing content. Run `python3 -m unittest discover -s tests -v` in repository. On OCI run tests with `PYTHONPATH=/opt/keepwatch python3 -m unittest discover -s tests -v`.

## Install on OCI

```bash
sudo bash scripts/install-traffic.sh
```

## Activate logging (maintenance window)

```bash
cd /opt/pangolin
sudo cp -a config/traefik/traefik_config.yml config/traefik/traefik_config.yml.before-traffic-activation
sudo test ! -e config/traefik/logs/access.json
sudo install -o root -g keepwatch -m 0640 /dev/null config/traefik/logs/access.json
sudo restorecon config/traefik/logs/access.json
```

Inspect the existing YAML and ensure no accessLog key exists. Append the supplied top-level config/traefik-access.example.yml from the extracted package:

```bash
{ printf '\n'; cat ~/keepwatch-v1.2.0/config/traefik-access.example.yml; } | sudo tee -a /opt/pangolin/config/traefik/traefik_config.yml >/dev/null
sudo docker restart traefik
sudo docker logs --tail 40 traefik
sudo systemctl enable --now keepwatch-logrotate.timer
```

Check external application connectivity. Generate HTTPS requests; check log size and permissions without printing raw IP addresses.

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://app.example.com/
sudo stat -c '%a %U %G %s' /opt/pangolin/config/traefik/logs/access.json
sudo -u keepwatch test -r /opt/pangolin/config/traefik/logs/access.json
sudo systemctl start keepwatch-traffic.service
sudo journalctl -u keepwatch-traffic.service -n 20 --no-pager
```

Test rotation before enabling monitoring: `sudo logrotate -d -s /var/lib/keepwatch-logrotate/status /etc/keepwatch/traefik-logrotate.conf` (debug only). Run the rotation unit once first to create state directory. Force rotation with `sudo logrotate -f -s /var/lib/keepwatch-logrotate/status /etc/keepwatch/traefik-logrotate.conf` only after stopping rotation timer to avoid races, then generate fresh requests and verify new file grows and monitor can read. Restart rotation timer immediately. If reopening fails, restart Traefik and investigate.

Test Telegram with temporary runtime drop-in as in v1.1.0, substituting keepwatch-traffic and traffic.py. Remove drop-in before enabling timer.

```bash
sudo systemctl enable --now keepwatch-traffic.timer
sudo systemctl start keepwatch-traffic.service
sleep 70
sudo journalctl -u keepwatch-traffic.service -n 30 --no-pager
systemctl list-timers --all | grep keepwatch
```

## Rollback

Restore the pre-activation YAML before disabling rotation, and restart Traefik. Verify external connectivity. Then run uninstall-traffic.sh from extracted directory. Logs and config/state retained; never commit production logs. If the backup includes unrelated later changes, reconcile manually instead of overwriting.

## Limitations

Rates are estimates from completed logged requests per sampling interval, not exact rolling windows or live connections. First sample starts at EOF. Older requests and long streams are not reliable flood indicators. Rotation gaps and bounded-reader backlog may lose coverage; only latest uncompressed rotated file is recoverable. 25 MB is a rotation trigger not a hard cap. Rotation unit failures are visible in systemd, not directly sent to Telegram. ClientHost may be a proxy address; do not trust arbitrary forwarded headers. No direct DDoS attribution. IP addresses in raw logs remain personal data.

## Optional trusted-proxy attribution

Forwarded attribution is disabled by default. A null or absent
`client_attribution` setting uses only Traefik `ClientHost`, even if a forwarded
field is present in a log record.

Do not enable the policy until the exact immediate proxy networks and Traefik
header-retention field have been independently reviewed. The configuration is:

```json
"client_attribution": {
  "trusted_proxies": ["CANONICAL_CIDR"],
  "forwarded_field": "request_X-Forwarded-For",
  "max_hops": 8
}
```

CIDRs must be canonical network addresses. The field name must be an explicit
Traefik `request_*` access-log field. The immediate `ClientHost` must fall inside
a trusted CIDR before the forwarded chain is considered. The chain is bounded
to 1–16 valid IP addresses and is walked from the trusted peer toward the
client, selecting the closest untrusted address. An untrusted peer,
invalid/missing chain, or all-trusted chain never supplies a forwarded client:
the monitor falls back to `ClientHost`, and trusted-peer chain failures mark
coverage partial.

Never add broad container, private, or internet CIDRs merely to make attribution
appear complete. IP addresses remain personal data regardless of attribution.

## v1.2.1 compatibility update

Traefik produces nanosecond timestamps that Python 3.9
cannot parse directly using datetime.fromisoformat().

The traffic monitor truncates fractional seconds to
microsecond precision before parsing.

No Traefik restart is required for this Python hotfix.

Validate using:

    python3 -m unittest discover -s tests -v

The coverage metric is a binary gap indicator:

- 0: No processing gap detected.
- 1: Processing gap or invalid records detected.

Local GitHub repository:

    ~/Documents/GitHub/Personal/keepwatch

OCI Docker Compose project:

    /opt/pangolin

