# HTTPS watchdog

Checks the HTTPS URLs you list, from the monitored host itself. It sends
`🚨 ENDPOINT FAILURE` after several failed checks in a row, and `✅ RECOVERED`
when the URL answers as expected again.

| | |
|---|---|
| Unit | `keepwatch.service`, a long-running service that restarts itself if it stops |
| Runs as | `keepwatch` |
| Configuration | `/etc/keepwatch/config.json` |
| State | `/var/lib/keepwatch` |
| Installed by | `scripts/install.py --https-target <url>`, repeated for each URL |

## Configuration

The installer writes one target for each `--https-target`:

```json
{
  "targets": [
    {"name": "www.example.com/health", "url": "https://www.example.com/health", "accepted_statuses": [200]}
  ],
  "interval_seconds": 60,
  "timeout_seconds": 10,
  "failure_threshold": 3,
  "daily_report_enabled": false
}
```

Every 60 seconds it requests each URL. A check fails if the response status
isn't in `accepted_statuses`, or if the request errors or takes longer than
10 seconds. Three failures in a row send an alert.

**Redirects are not followed.** A redirect is reported as its own status, for
example `HTTP 302`, so a login redirect can't hide a broken site. If a URL
always redirects, choose one of these:

- **Check a page that doesn't redirect,** such as the app's health page
  (often `/health` or `/api/health`). This is the best check, because it shows
  the app itself is working.
- **Accept the redirect.** For a site behind a sign-in proxy such as
  Authentik, `302` to the login page shows that the proxy and the route are
  up, but not that the app behind them works:

  ```bash
  sudo python3 -c 'import json; p="/etc/keepwatch/config.json"; d=json.load(open(p)); [t.update(accepted_statuses=[200, 302]) for t in d["targets"] if t["url"]=="https://www.example.com/"]; open(p,"w").write(json.dumps(d, indent=2)+"\n")' && sudo grep -A3 accepted /etc/keepwatch/config.json
  ```

  Replace the URL with yours. The installer writes each list over several
  lines, so a one-line `sed` pattern won't match it; this edits the file as
  JSON and keeps its owner and mode.

To see where a URL redirects to:

```bash
curl -sI https://www.example.com/ | grep -i -E '^HTTP|^location'
```

After any change to `config.json`, check that the file is still owned by
`root keepwatch`, then restart the watchdog:

```bash
sudo ls -lZ /etc/keepwatch/config.json && sudo systemctl restart keepwatch.service
```

## Enable and check

Configure Telegram first (see the README), then:

```bash
sudo systemctl enable --now keepwatch.service
```

```bash
sudo /usr/local/bin/keepwatch health
```

`--test-alerts` sends a simulated failure and recovery. Stop the service
before using it, because only one watchdog may run at a time.

To include the watchdog in the daily report, install the daily report
module; `daily_report_enabled` is the watchdog's own older summary and stays
`false`.

## Turn it off

```bash
sudo systemctl disable --now keepwatch.service
```
