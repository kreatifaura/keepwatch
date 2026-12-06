# Portal feed and ban lists

## Portal feed

For a standalone dashboard, deploy [Keepwatch Portal](https://github.com/kreatifaura/keepwatch-portal).
If you already operate a multi-site Guardian Portal, it can receive this
Keepwatch feed alongside its primary Guardian feed. Give this host its own
site ID, signing key and ingest source allowlist. Register the public key
under the new site entry. Use the existing HTTPS ingest URL and test a
single snapshot before enabling the timers. See the
[Guardian Portal multi-site runbook](https://github.com/kreatifaura/gml-guardian-portal/blob/main/docs/multi-site.md).

`keepwatch-portal-feed` builds a signed snapshot of what Keepwatch has saved
every 30 seconds, from an allowlist of fields. `keepwatch-portal-push` sends
it outbound to a compatible portal. Nothing listens on the monitored
host, nothing is written to Keepwatch's own state, and anything in the
portal's reply is ignored. The format is in
[docs/portal-snapshot-contract.md](../portal-snapshot-contract.md).

| Unit | Runs as | Network | Reads | Writes |
|---|---|---|---|---|
| `keepwatch-portal-feed` | root, group `keepwatch-portal` | none (`PrivateNetwork`) | Keepwatch state and config, `/proc`, the signing key | `/var/lib/keepwatch-portal-feed` |
| `keepwatch-portal-push` | `keepwatch-portal` | outbound IPv4 only | the signed snapshot, push config | nothing |

Installed by `scripts/install.py --portal-host-id <id> --portal-url <url>`.
The installer creates the `keepwatch-portal` account,
`/etc/keepwatch/portal-feed.json` (the host ID) and
`/etc/keepwatch/portal-push.json` (the URL), and leaves both timers disabled.

### 1. Create the signing key

On the monitored host, as root:

```bash
sudo sh -c 'umask 077 && openssl genpkey -algorithm ed25519 -out /etc/keepwatch/portal-feed.key'
sudo chmod 0600 /etc/keepwatch/portal-feed.key
sudo openssl pkey -in /etc/keepwatch/portal-feed.key -pubout
```

The last command prints the public key. For standalone Keepwatch Portal,
set it as `FEED_PUBLIC_KEY`. For Guardian Portal, register it in the additional
site entry as described in the multi-site runbook. The private key never
leaves the host.

### 2. First run, then enable

```bash
sudo systemctl start keepwatch-portal-feed.service
sudo systemctl start keepwatch-portal-push.service
sudo journalctl -u keepwatch-portal-push.service -n 5 --no-pager
```

Expect `Keepwatch portal push: accepted seq …`. Then:

```bash
sudo systemctl enable --now keepwatch-portal-feed.timer keepwatch-portal-push.timer
```

### If the push fails

- `snapshot stale; not sent`: the feed timer stopped or failed; check
  `journalctl -u keepwatch-portal-feed`.
- `rejected: HTTP 401 signature` or `unknown_key`: the portal's
  `FEED_PUBLIC_KEY` doesn't match `/etc/keepwatch/portal-feed.key`.
- `rejected: HTTP 409 stale`: the two hosts' clocks differ by more than
  120 seconds; check `chronyc tracking` on both.
- `rejected: HTTP 403 forbidden`: the portal doesn't see this host's address.
  Check `INGEST_ALLOWED_IPS`, your proxy's allowlist, and that the ingest DNS
  record isn't behind a CDN.
- `delivery failed`: TLS, DNS or a firewall. From the monitored host, run
  `curl -sS https://ingest.example.com:8443/healthz` with your ingest address.

### Rotate the key

Create a new key the same way, under `umask 077`, at a temporary path in
`/etc/keepwatch`. Update `FEED_PUBLIC_KEY` on the portal, then move the new key
into place with mode `0600`. Snapshots signed with the old key are rejected
from then on; the portal's watch alerts you if the swap takes longer than
three minutes.

### Turn it off

```bash
sudo systemctl disable --now keepwatch-portal-feed.timer keepwatch-portal-push.timer
```

Monitoring and Telegram alerts are unaffected.

## Ban lists

`keepwatch-ban-collector` runs every minute as root, with no IP networking
(only `AF_UNIX` and `AF_NETLINK`, and only `CAP_NET_ADMIN`). It never changes
a ban. Installed by `scripts/install.py --ban-set <name>`, once for each set.

### Which set to pass

`--ban-set` is the name of the firewall ipset that holds the addresses **you**
block by hand. Fail2Ban's bans don't need one: the collector reads every
Fail2Ban jail anyway. See which ipsets exist:

```bash
sudo firewall-cmd --get-ipsets
```

If there is none, create one before `apply`, here called `keepwatch-block`,
whose addresses are dropped:

```bash
sudo firewall-cmd --permanent --new-ipset=keepwatch-block --type=hash:ip
```

```bash
sudo firewall-cmd --permanent --zone=drop --add-source=ipset:keepwatch-block && sudo firewall-cmd --reload
```

For IPv6 addresses, create a second set with `--option=family=inet6` and pass
`--ban-set` for each. Section 6 of the [operator guide](../operator-guide.md)
shows how to add and remove addresses.

To check that Fail2Ban is installed and which jails it runs:

```bash
rpm -q fail2ban; systemctl is-active fail2ban; sudo fail2ban-client status
```

### What it reads

- **Permanent bans:** the nftables sets named in
  `/etc/keepwatch/ban-collector.json`, for example
  `{"sets": ["my-blocklist"]}`, via `nft -j list set`. If
  `/etc/firewalld/ipsets/<name>.xml` exists, each entry is marked as saved or
  runtime-only. Without the file, the collector reads a set named
  `guardian-manual-block`.
- **Temporary bans:** every Fail2Ban jail, via
  `fail2ban-client get <jail> banip --with-time`.
- **Countries:** from `/usr/share/GeoIP/GeoLite2-Country.mmdb` via
  `mmdblookup` if the GeoIP module is installed. It does at most 400 new
  lookups per run, and caches them until the database changes.

It writes `/var/lib/keepwatch-ban-collector/bans.json`. `keepwatch bans` shows
it, and the portal feed sends it to the portal.

```bash
sudo systemctl start keepwatch-ban-collector.service
sudo /usr/local/bin/keepwatch bans
sudo systemctl enable --now keepwatch-ban-collector.timer
```

If `permanent` shows `UNAVAILABLE`, check `sudo nft -j list sets`; if
`temporary` does, check `sudo fail2ban-client status`.


## Review repeat SSH offenders

From the repository checkout, run the read-only Fail2Ban report on the
monitored host:

```bash
sudo python3 scripts/repeat-offenders.py
```

The default review threshold is five distinct SSH ban records across at
least three calendar days in a 30-day window. It reads the current and
rotated Fail2Ban files, skips private and other non-public sources, and
deduplicates overlapping records. Specify trusted or already blocked
IPv4 addresses or CIDRs with repeated `--exclude` arguments. Use
`--log` for another log target or `--json` to compare reports across hosts.

Treat matches as candidates for review. Verify the source and trusted
exceptions before making any permanent change. Counts reflect the logs
retained on the host.
