# Traffic monitoring

Reads a Traefik JSON access log and alerts on request rate, requests per
client, 4xx, 5xx and 429 (rate-limited) responses, the log's size, and gaps in
coverage. It never blocks anything.

| | |
|---|---|
| Unit | `keepwatch-traffic.service`, run by `keepwatch-traffic.timer` 30 seconds after each run ends |
| Runs as | `keepwatch` |
| Configuration | `/etc/keepwatch/traffic.json` (example: `config/traffic.example.json`) |
| State | `/var/lib/keepwatch-traffic` |
| Optional rotation | `keepwatch-logrotate.timer`, `/etc/keepwatch/traefik-logrotate.conf` |
| Installed by | `scripts/install.py --traffic-log <path>` (add `--rotate-traefik-container <name>` for rotation) |

## 1. Turn on Traefik's access log

Keepwatch needs only a few fields. Add the `accessLog` block from
`config/traefik-access.example.yml` to Traefik's static configuration, at the
top level. Check first that there is no `accessLog` key already. The example
writes to `/var/log/traefik/access.json` inside the container. Mount that
directory to a host path, and pass the host path to the installer as
`--traffic-log`.

Before restarting Traefik, create the log file so the `keepwatch` group can
read it, then restart and check that Traefik logs to it:

```bash
sudo install -o root -g keepwatch -m 0640 /dev/null /srv/traefik/logs/access.json
```

Replace `/srv/traefik/logs/access.json` with your path.

**If Traefik is set up with command-line flags** rather than a YAML file, as
Coolify's proxy is, add the same settings as flags to Traefik's command, for
example in Coolify under **Servers → your server → Proxy**:

```
--accesslog=true
--accesslog.filepath=/var/log/traefik/access.json
--accesslog.format=json
--accesslog.bufferingsize=0
--accesslog.fields.defaultmode=drop
--accesslog.fields.names.StartUTC=keep
--accesslog.fields.names.DownstreamStatus=keep
--accesslog.fields.names.ClientHost=keep
--accesslog.fields.names.RouterName=keep
--accesslog.fields.names.Duration=keep
--accesslog.fields.headers.defaultmode=drop
```

Point `filepath` at a folder the container already mounts from the host. To
see the proxy's mounts:

```bash
sudo docker inspect <proxy container> --format '{{range .Mounts}}{{println .Source "->" .Destination}}{{end}}'
```

Restarting the proxy briefly interrupts every site behind it. On SELinux hosts, also
run `sudo restorecon` on the file. Then confirm the service account can read
it:

```bash
sudo -u keepwatch test -r /srv/traefik/logs/access.json && echo readable
```

## 2. Rotation (optional)

With `--rotate-traefik-container`, the installer writes
`/etc/keepwatch/traefik-logrotate.conf` for your log path. It rotates at
25 MB, keeps four old files, and signals the container with `USR1` so Traefik
reopens the file. Leave it off if another tool already rotates the log.

Dry-run it, then enable it:

```bash
sudo logrotate -d -s /var/lib/keepwatch-logrotate/status /etc/keepwatch/traefik-logrotate.conf
```

```bash
sudo systemctl enable --now keepwatch-logrotate.timer
```

## 3. Enable and check

Send a test alert as described in the
[security runbook](04-security-monitoring.md#send-a-test-alert), using
`traffic.py`. Then:

```bash
sudo systemctl enable --now keepwatch-traffic.timer
```

```bash
sudo /usr/local/bin/keepwatch traffic
```

The first run starts at the end of the log; earlier requests are not counted.

## Limits

- Rates are estimates from completed requests in each sample, not exact
  rolling windows or live connections. Long-running requests are counted
  when they finish.
- A rotation, or a backlog larger than `max_read_bytes`, can leave a gap;
  the `coverage` metric shows it (0 for no gap, 1 for a gap). Only the newest
  uncompressed rotated file can be caught up.
- 25 MB is when rotation starts, not a hard limit on the file.
- Rotation failures show in systemd, not in Telegram.
- `ClientHost` may be a proxy's address. Forwarded headers are ignored unless
  you set up trusted proxies (below).
- Access logs contain IP addresses, which are personal data.

## Why records are rejected

If `coverage` shows a gap, the traffic service's journal says why. Each
sample logs `invalid_records` and `rejection_reasons`, with counts for
`invalid_json`, `invalid_record_type` (a line that isn't a JSON object),
`invalid_start_utc`, `invalid_downstream_status` and
`record_processing_error`. `source_limit_records` counts requests from new
client addresses after 10,000 were already seen in one run: they still count
towards the totals, but not towards any single client's rate. That's a
capacity limit, not a bad record. Only counts and these fixed names are
logged:

```bash
sudo journalctl -u keepwatch-traffic.service -n 5 --no-pager
```

Rejected `StartUTC` or `DownstreamStatus` values usually mean Traefik's
access-log fields don't match step 1.

## Trusted-proxy attribution (optional)

Off by default: with `"client_attribution": null`, only Traefik's
`ClientHost` is used. If Traefik sits behind your own proxy, you can let
Keepwatch read the forwarded chain:

```json
"client_attribution": {
  "trusted_proxies": ["198.51.100.0/28"],
  "forwarded_field": "request_X-Forwarded-For",
  "max_hops": 8
}
```

Use canonical network addresses for your proxies only, and keep the named
header in Traefik's access-log fields. The chain is used only when
`ClientHost` falls inside a trusted network. It is walked from that proxy
toward the client and gives the nearest untrusted address. Anything invalid
falls back to `ClientHost` and marks coverage as partial. Never add broad
private or internet ranges just to make attribution look complete.

## Turn it off

```bash
sudo systemctl disable --now keepwatch-traffic.timer keepwatch-logrotate.timer
```

If you added the `accessLog` block only for Keepwatch, remove it and restart
Traefik.
