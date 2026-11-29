# Country lookups (GeoIP)

Keeps MaxMind's free GeoLite2 Country and ASN databases current. The ban
lists and the sign-in monitor's alert context use them to show which country
and network an address belongs to. Keepwatch doesn't ship or share the
databases; it downloads them with your own MaxMind account.

| | |
|---|---|
| Unit | `keepwatch-geoip-update.service`, run by `keepwatch-geoip-update.timer` on Mondays and Thursdays at 03:20 |
| Runs as | root |
| Configuration | `/etc/keepwatch/GeoIP.conf` (mode `0600`) and the opt-in marker `/etc/keepwatch/geoip-update.enabled` (mode `0640`) |
| Databases | `/usr/share/GeoIP` |
| Installed by | `scripts/install.py --geoip` |

Do all of this **after** `apply`: the installer stops if `/etc/keepwatch`
already exists.

## 1. Install the tools

The updater needs `/usr/bin/geoipupdate` (MaxMind's download client) and
`/usr/bin/mmdblookup` (from `libmaxminddb`), at exactly those paths.

```bash
sudo dnf install -y geoipupdate libmaxminddb
```

On RHEL-family systems `geoipupdate` comes from EPEL. Some EPEL mirrors don't
have it; Oracle Linux's, for one, didn't for `aarch64` in our tests. In that
case, use MaxMind's own package from
<https://github.com/maxmind/geoipupdate/releases>:

1. Open the latest release and note its version.
2. Pick the **Linux** `.rpm` for your processor. `uname -m` shows it:
   `x86_64` needs `linux_amd64`, `aarch64` needs `linux_arm64`. Don't use the
   `darwin` (macOS) or `386` files.
3. Download it and the release's `geoipupdate_<version>_checksums.txt`, check
   the file, then install it:

```bash
cd /tmp && curl -fLO 'https://github.com/maxmind/geoipupdate/releases/download/v<version>/geoipupdate_<version>_linux_arm64.rpm' && curl -fLO 'https://github.com/maxmind/geoipupdate/releases/download/v<version>/geoipupdate_<version>_checksums.txt'
```

```bash
sha256sum -c --ignore-missing geoipupdate_<version>_checksums.txt
```

It must print `geoipupdate_<version>_linux_arm64.rpm: OK` and nothing else.

```bash
sudo dnf install -y ./geoipupdate_<version>_linux_arm64.rpm && ls -l /usr/bin/geoipupdate /usr/bin/mmdblookup
```

A package installed this way doesn't get updates through `dnf`, so check the
releases page now and then.

## 2. MaxMind account and key

Sign up for GeoLite2 at maxmind.com (free), then go to **Manage License Keys
→ Generate new license key**. Note your account ID and the key; the key is
shown only once.

## 3. `GeoIP.conf`

```bash
sudo install -o root -g root -m 0600 /dev/null /etc/keepwatch/GeoIP.conf && sudo nano /etc/keepwatch/GeoIP.conf
```

It must contain exactly these three settings, separated by spaces, not `=`.
Comments are allowed, but other `geoipupdate` settings such as
`DatabaseDirectory` are refused:

```
AccountID 123456
LicenseKey your_licence_key
EditionIDs GeoLite2-Country GeoLite2-ASN
```

To check the format without showing the key:

```bash
sudo awk '{print NR": "$1" ("length($2)" chars)"}' /etc/keepwatch/GeoIP.conf
```

## 4. Database folder

`/usr/share/GeoIP` must be owned by root and writable only by root:

```bash
sudo install -d -o root -g root -m 0755 /usr/share/GeoIP
```

**Remove databases your distribution installed.** The updater only replaces
a set it published itself: `GeoLite2-Country.mmdb`, `GeoLite2-ASN.mmdb` and
`keepwatch-provenance.json` together. Anything else there makes it stop with
`unsafe_state`, without changing anything. RHEL-family systems often ship
old (2019) GeoLite2 files in packages:

```bash
sudo ls -la /usr/share/GeoIP; rpm -qf /usr/share/GeoIP/*.mmdb
```

If they belong to `geolite2-country` (and `geolite2-city`), remove the
packages so they can't come back with an update. Leave out `-y`, and confirm
only if nothing else would be removed:

```bash
sudo dnf remove geolite2-country geolite2-city
```

Once the updater manages the folder, it keeps the previous files on each
update so it can restore them if an update fails.

## 5. Opt in, first update, timer

```bash
sudo install -o root -g root -m 0640 /dev/null /etc/keepwatch/geoip-update.enabled
```

```bash
sudo systemctl start keepwatch-geoip-update.service; sudo /usr/local/bin/keepwatch geoip-update
```

Expect `CURRENT`. Then:

```bash
sudo systemctl enable --now keepwatch-geoip-update.timer
```

`sudo /usr/local/bin/keepwatch bans` shows the new database's build date
after the ban collector's next run, within a minute. If the update shows
`FAILED`, its reason names the step: `client` (download), `inventory` or
`metadata` (the downloaded files), `unsafe_state` (the files already in
`/usr/share/GeoIP`, see step 4), `publication`. The journal has a little more:

```bash
sudo journalctl -u keepwatch-geoip-update.service -n 20 --no-pager
```

## Turn it off

```bash
sudo systemctl disable --now keepwatch-geoip-update.timer && sudo rm /etc/keepwatch/geoip-update.enabled
```

The databases stay in place and simply stop being updated.
