# UniFi monitoring

Polls one UniFi site through the UniFi cloud API (Site Manager and Network
integration). It alerts when a listed device goes offline or comes back, and
when the network's subnet drifts from the one you expect. It never changes
UniFi.

| | |
|---|---|
| Unit | `keepwatch-unifi.service` (a long-running service); `keepwatch-unifi-init.service` captures the first baseline |
| Runs as | `keepwatch` |
| Configuration | `/etc/keepwatch/unifi.json` (example: `config/unifi.example.json`) and `/etc/keepwatch/unifi.env` (example: `config/unifi.env.example`) |
| State | `/var/lib/keepwatch-unifi` |
| Installed by | `scripts/install.py --unifi-config ./unifi.json` |

## Configure

1. **`unifi.json`.** `expected_subnet` is your LAN's network address in CIDR
   form, `network_id` the UniFi network's ID, and `devices` maps each device ID
   to the name used in alerts. Keep the names stable: saved observations and
   alert state are keyed by them.
2. **`unifi.env`**, owned `root:root`, mode `0600`:
   - `UNIFI_API_KEY`: an API key from UniFi Site Manager;
   - `UNIFI_CONSOLE_ID`: the console's host ID, as listed by `GET /v1/hosts`;
   - `UNIFI_SITE_ID`: the Network site ID.

   `scripts/validate-unifi-env.py` checks the file's format without
   contacting UniFi.

## First baseline and start

```bash
sudo systemctl start keepwatch-unifi-init.service && \
  sudo systemctl enable --now keepwatch-unifi.service
```

The first command contacts UniFi and sends a baseline message to Telegram.
It refuses to replace saved state, so it is safe to run only once. The
monitor needs a baseline and won't start without one. Never re-run `--init`
on a working install just to clear an alert: it would replace the baseline
that drift is measured against.

```bash
sudo /usr/local/bin/keepwatch unifi
```

## When polling fails

UniFi can start returning HTTP 403 or "host not found". A known cause is that
the console's host ID changed, or the API key stopped working for Site
Manager. To recover:

1. Check that the console is reachable in UniFi Site Manager.
2. Check that the API key can list hosts (`GET /v1/hosts`), and compare the
   host ID with `UNIFI_CONSOLE_ID`.
3. Check that the site and its device and network lists are returned.
4. Keep a copy of `unifi.env`, then update the key or IDs. Keep the file
   `root:root 0600`, and run `restorecon` on it on SELinux hosts.
5. Restart only `keepwatch-unifi.service`, and let the existing API backoff
   run out. Keepwatch respects `Retry-After`.
6. Confirm that `keepwatch unifi` shows a successful poll, a failure streak
   of zero and the expected devices.

Keep the existing baseline. Never adopt a newly discovered host
automatically, and never put the API key in logs or Git.

## Turn it off

```bash
sudo systemctl disable --now keepwatch-unifi.service
```
