# Keepwatch Portal Feed

## Purpose

`keepwatch-portal-feed` builds a signed, allowlisted snapshot of Keepwatch's
persisted observations every 30 s. `keepwatch-portal-push` sends it outbound to the
Keepwatch Portal on the portal host. Nothing listens on the monitored host, nothing is
written to Keepwatch state, and proposals in the portal's reply are ignored
until milestone M3. Contract: `docs/portal-snapshot-contract.md`.

| Unit | User | Network | Reads | Writes |
|---|---|---|---|---|
| `keepwatch-portal-feed` | root, group `keepwatch-portal` | none (`PrivateNetwork`) | Keepwatch state, config, `/proc`, signing key | `/var/lib/keepwatch-portal-feed` |
| `keepwatch-portal-push` | `keepwatch-portal` | outbound IPv4 only | envelope, push config | nothing |

## Release status

The source, units and tests are bound into the v1.6.0 release inventory.
Use the Release Manager on managed hosts. On a fresh host, the
[standalone installer](fresh-install.md) can stage the feed and push
account, configuration and units.

The Release Manager treats these four units as an optional, closed lifecycle
surface. They may be absent before the first v1.6.0 installation. Every release
transaction stops and disables the portal timers; v1.6.0 installation must
then prove that all four units are loaded and quiescent and that both timers
remain disabled. This keeps deployment separate from activation and avoids
changing the historical recovery checkpoint schema.

Both installed Python modules are root-owned mode `0755`. This keeps
`portal_push.py` readable and executable by the unprivileged `keepwatch-portal` user
without granting that account write access to the installed source.

## One-time host preparation (operator, root)

The standalone installer already creates the service account and both JSON
files. For a standalone install, skip those commands below and complete
the signing-key setup before activation.

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin keepwatch-portal
sudo install -d -m 0755 -o root -g root /etc/keepwatch
sudo sh -c 'umask 077 && openssl genpkey -algorithm ed25519 -out /etc/keepwatch/portal-feed.key'
sudo chmod 0600 /etc/keepwatch/portal-feed.key
sudo openssl pkey -in /etc/keepwatch/portal-feed.key -pubout
```

The last command prints the public key. Put it in Coolify as
`FEED_PUBLIC_KEY`. The private key never leaves the monitored host.

```bash
echo '{"host_id":"example-host"}' | sudo tee /etc/keepwatch/portal-feed.json
echo '{"url":"https://ingest.example.com:8443/ingest"}' | sudo tee /etc/keepwatch/portal-push.json
sudo chown root:root /etc/keepwatch/portal-feed.json
sudo chown root:keepwatch-portal /etc/keepwatch/portal-push.json
sudo chmod 0644 /etc/keepwatch/portal-feed.json
sudo chmod 0640 /etc/keepwatch/portal-push.json
```

## Activation (after the release is installed)

Activation is a separate operator change. Repeat this gate after every
Keepwatch release transaction because the Release Manager intentionally leaves
the portal timers disabled.

```bash
sudo systemctl start keepwatch-portal-feed.service
sudo ls -l /var/lib/keepwatch-portal-feed
sudo systemctl start keepwatch-portal-push.service
sudo journalctl -u keepwatch-portal-push.service -n 5 --no-pager
```

Expect `Keepwatch portal push: accepted seq …`. Then enable the timers:

```bash
sudo systemctl enable --now keepwatch-portal-feed.timer keepwatch-portal-push.timer
```

## Interpretation

- `snapshot stale; not sent`: the feed timer stopped or failed; check
  `journalctl -u keepwatch-portal-feed`.
- `rejected: HTTP 401 signature` or `unknown_key`: `FEED_PUBLIC_KEY` does not
  match `/etc/keepwatch/portal-feed.key`.
- `rejected: HTTP 409 stale`: host clocks differ by more than 120 s; check
  `chronyc tracking` on both hosts.
- `rejected: HTTP 403 forbidden`: the portal does not see the monitored host's IP;
  check `INGEST_ALLOWED_IPS`, the Traefik allowlist, and that the ingest DNS
  record is not CDN-proxied.
- `delivery failed`: TLS, DNS or firewall. Run
  `curl -sS https://ingest.example.com:8443/healthz` from the monitored host.

## Key rotation

Generate a new key (as above, under `umask 077` so it is never readable by
others) to a temporary path in `/etc/keepwatch`, update `FEED_PUBLIC_KEY` in
Coolify and redeploy, then move the new key into place with mode `0600`.
Snapshots signed by the old key are rejected from the redeploy onwards; the
dead-man watch will alert if the swap takes longer than three minutes.

## Removal

```bash
sudo systemctl disable --now keepwatch-portal-feed.timer keepwatch-portal-push.timer
```

Keepwatch monitoring and Telegram delivery are unaffected.

## Ban lists (`keepwatch-ban-collector`)

`keepwatch-ban-collector` runs every minute as root without IP networking
(`AF_UNIX`, `AF_NETLINK`, `IPAddressDeny=any`, only `CAP_NET_ADMIN`). It reads:

- **Permanent:** the nftables sets named in
  `/etc/keepwatch/ban-collector.json` (`{"sets": ["guardian-manual-block"]}`,
  which is also the default without the file), via `nft -j list set`. If
  `/etc/firewalld/ipsets/<name>.xml` exists, each entry is marked as persisted
  or runtime-only.
- **Temporary:** every Fail2Ban jail, via
  `fail2ban-client get <jail> banip --with-time` (start, duration, end).
- **Country:** `/usr/share/GeoIP/GeoLite2-Country.mmdb` via `mmdblookup`, at
  most 400 new lookups per run, cached until the database build changes. The
  portal shows the database build date; an old database gives old countries.

It writes `/var/lib/keepwatch-ban-collector/bans.json` (0640) and never changes a
ban. `keepwatch bans` shows it; the portal feed sends it as the `bans` view.

Activation, after the release is installed:

```bash
sudo systemctl start keepwatch-ban-collector.service
sudo journalctl -u keepwatch-ban-collector.service -n 3 --no-pager
sudo keepwatch bans
sudo systemctl enable --now keepwatch-ban-collector.timer
```

Expect `Keepwatch ban collector: N permanent, M temporary`. If `permanent` shows
`UNAVAILABLE`, check `sudo nft -j list sets`; if `temporary` does, check
`sudo fail2ban-client status`.

