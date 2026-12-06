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

Keepwatch needs only five fields per request. The simplest setup that works
with any Traefik, including platform-managed ones such as Coolify's proxy,
is a log in `/var/log/traefik` on the host, mounted into the container at the
same path. Don't put the log inside the platform's own proxy folder: Coolify's
`/data/coolify/proxy`, for example, is readable only by Coolify's user, so
the `keepwatch` account can never read a log there.

**Create the folder and an empty log file** before restarting Traefik, so the
file belongs to the `keepwatch` group. Traefik appends to it and keeps its
owner and mode:

```bash
sudo install -d -o root -g root -m 0755 /var/log/traefik && sudo install -o root -g keepwatch -m 0640 /dev/null /var/log/traefik/access.json
```

On a fresh host the `keepwatch` group doesn't exist until the installer has
run. Either run `apply` first and turn on the log before enabling the traffic
timer, or create the file now and change its group after `apply` with
`sudo chgrp keepwatch /var/log/traefik/access.json`.

**Mount the folder into the Traefik container** at the same path, for example
in its Compose `volumes:` (in Coolify: **Servers → your server → Proxy**):

```
- '/var/log/traefik:/var/log/traefik'
```

If `sudo docker info --format '{{.SecurityOptions}}'` lists `name=selinux`,
Traefik may need `:z` on the mount to write there. `:z` relabels the folder,
so check afterwards that the rotation in step 2 still succeeds.

**Turn the log on.** For Traefik configured from a YAML file, add the
`accessLog` block from `config/traefik-access.example.yml` at the top level,
after checking there is no `accessLog` key already. For Traefik configured
with command-line flags, as Coolify's proxy is, add these to its command:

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

Restart the proxy; every site behind it is briefly unavailable. Then open a
site and check the log. This shows the field names, not their values:

```bash
sudo stat -c '%s bytes, %U:%G %a' /var/log/traefik/access.json; sudo tail -n 1 /var/log/traefik/access.json | python3 -c 'import json,sys; print(sorted(json.load(sys.stdin)))'
```

Expect a size above 0, `root:keepwatch 640`, and at least `ClientHost`,
`DownstreamStatus`, `Duration`, `RouterName` and `StartUTC`. Traefik v3 also
adds `level`, `msg` and `time`, which Keepwatch ignores. Pass
`/var/log/traefik/access.json` to the installer as `--traffic-log`, and the
proxy's container name as `--rotate-traefik-container`.

### Adding traffic to an existing install

The installer only runs on a fresh host, so it can't add traffic to a host
that is already installed. Until it can, traffic can be added by hand with
the same files the installer would create:

- the modules `traffic`, `traffic_alerts`, `traffic_diagnostics`,
  `auth_alerts`, `log_growth`, `threat_intelligence_collector` and, for
  rotation, `publish_health`, copied from `src/` to `/opt/keepwatch`
  (`root:root 0644`);
- `/etc/keepwatch/traffic.json` from `config/traffic.example.json` with `log`
  set to your path (`root:keepwatch 0640`), and for rotation
  `/etc/keepwatch/traefik-logrotate.conf` from `config/traefik-logrotate.conf`
  with your path and container name (`root:keepwatch 0644`);
- the units `keepwatch-traffic.service` and `.timer`, and for rotation
  `keepwatch-logrotate.service` (with `keepwatch-logrotate.service.d/report.conf`
  appended) and `.timer`, in `/etc/systemd/system` (`root:root 0644`);
- the folder `/var/lib/keepwatch-report-feed` (`root:keepwatch 2750`) if it
  doesn't exist;
- `"traffic": true` and `"logrotate": true` in
  `/etc/keepwatch/standalone.json`, so `keepwatch doctor` checks them.

Then run `restorecon` on the new files, `sudo systemctl daemon-reload`, and
continue with step 2 below. The safest way to get exactly these files is to
let `scripts/install.py`'s `payload()` build them: call it with your current
options and again with `traffic_log` and `rotate_container` added, and
install only the difference.

## 2. Rotation (optional)

With `--rotate-traefik-container`, the installer writes
`/etc/keepwatch/traefik-logrotate.conf` for your log path. It rotates at
25 MB, keeps four old files, and the systemd service signals the container with `USR1` after it detects
a new active log inode. Leave it off if another tool already rotates the log.

Dry-run it, then enable it:

```bash
sudo logrotate -d -s /var/lib/keepwatch-logrotate/status /etc/keepwatch/traefik-logrotate.conf
```

```bash
sudo systemctl enable --now keepwatch-logrotate.timer
```


## SELinux and rotation verification

On an enforcing SELinux host, check the active file, its archives and their
directory with `ls -ldZ`. If the audit log shows `logrotate_t` denied access
to files labeled `usr_t`, use the standard host log type for a dedicated
directory when Traefik has a writable bind mount and Docker reports empty
`ProcessLabel` and `MountLabel`. Check existing local rules first
(`sudo semanage fcontext -l -C`). In this example, run `-a` for a new rule
or `-m` to update the same existing rule.

```bash
sudo semanage fcontext -a -t var_log_t '/var/log/traefik(/.*)?'
sudo restorecon -Rv /var/log/traefik
```

For an existing installation, stop `keepwatch-logrotate.timer` and back up the
rotation config and service before upgrading. Remove the old Docker
`postrotate` block from `/etc/keepwatch/traefik-logrotate.conf`. Install the
updated base service and set its `TRAEFIK_ACCESS_LOG` and `TRAEFIK_CONTAINER`
environment entries to match the existing log path and container name.
If an earlier local drop-in already adds the inode check and sends `USR1`,
remove that drop-in when adopting the updated service. Preserve other
drop-ins. Run `sudo systemctl daemon-reload` and
`sudo systemd-analyze verify keepwatch-logrotate.service`.

To test immediately, make a request so the active log contains an entry.
With the timer stopped, temporarily override `ExecStart` in a separate
runtime systemd drop-in, clearing it first and then copying the existing
command with `-f` after `/usr/sbin/logrotate`. Reload systemd and start
`keepwatch-logrotate.service`. This performs a real rollover under the configured
retention limit. Remove the temporary drop-in, reload systemd and start
the timer again, including if the test fails.

Check the service journal for `Traefik access log rotated, sending USR1`
and a successful exit. Make another request through Traefik and use
`stat` to confirm that the new active file grows while the archive stays
the same size. If Docker signaling failed after rotation, run
`sudo docker kill --signal=USR1 traefik` with the configured container
name to restore access logging while investigating the service journal
and recent SELinux audit events.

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
