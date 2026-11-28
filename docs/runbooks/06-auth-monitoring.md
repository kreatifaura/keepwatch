# Authentication monitoring — RC3 validation
Test on Mac (full repository) and OCI (PYTHONPATH=/opt/keepwatch:$PWD/src). Installer does not enable timers. Do not install until reviewed. After installation start collector manually, verify feed ownership root:keepwatch and mode 640, then start auth service manually. Inspect journal for errors. Initial API poll establishes baseline, latest page only. Later polls scan descending pages with 10-minute overlap, up to eight pages plus a head recheck. If the scan cannot reach the overlap boundary, reports incomplete coverage and preserves checkpoint; operator intervention may be needed during sustained high volume or prolonged outages. Offset pagination cannot guarantee a consistent snapshot under arbitrary concurrent deletion/insertion. No raw audit context persisted. Severity defaults in source. Journal reads retain up to 5000 events; memory and runtime bounded by systemd. Journal rotation/reboot and actual new-event retrieval still require live validation. Uninstaller retains config and state. No automatic blocking. Token expiry assumes configured date. Linux sandbox behavior requires OCI validation.

## Coverage diagnostics

Use `sudo keepwatch auth --json` to review bounded coverage-reason counters. The
output contains only allowlisted reason names, occurrence counts, and the last
observed timestamp; it does not expose audit events, IP addresses, credentials,
exception text, or arbitrary persisted keys. Treat the counters as evidence for
investigation, not permission to increase pagination, overlap, retention, or
capacity limits without a separate bounded-runtime review.

## Read-only IP intelligence contract

Authentication monitoring may consume
`/var/lib/keepwatch-ssh-feed/intelligence.json`. Keepwatch never performs a remote
lookup and never writes to Fail2Ban. The optional local file is limited to 1
MiB, 10,000 canonical public IP addresses, schema version 1, and a 15-minute
maximum age. It is opened without following symbolic links and must be a regular
file.

Each source may contain an ISO country code and name, ASN, bounded network-owner
label, and an observed Fail2Ban jail, current-ban boolean, and cumulative ban
count. Invalid, stale, private, non-canonical, injected, or oversized data is
discarded as a whole. Alerting continues without enrichment and says that
country/network or Fail2Ban observation is unavailable. Intelligence can add a
country flag and country prefix to a suspicious-source alert, but cannot change
severity, suppress the underlying IP evidence, or trigger remediation.

The trusted producer, GeoIP database provenance/update procedure, Fail2Ban
collector privileges, and genuine Linux file-ownership integration remain
separate acceptance gates. Do not manually populate production state or enable
enforcement from this consumer contract.

The local producer is constructed in `src/threat_intelligence_collector.py`
and is invoked by the existing restricted SSH collector. It remains closed
unless `/var/lib/keepwatch-ssh-feed/threat-intelligence.enabled` is a root-owned,
single-link regular file with exact mode `0640`.
It considers at most the 256 most recently observed public, non-successful SSH
sources from the last two hours. It uses only the fixed local
`/usr/bin/mmdblookup`, GeoLite2 Country/ASN databases, and the `sshd` jail's
read-only `banip` query. Executables and databases must be root-owned regular
files without group/world write permission. Commands use a closed environment,
discard standard error, and have five-second timeouts. A collection failure
does not replace the prior snapshot; the consumer subsequently rejects it when
it becomes stale.

The producer counts observed transitions into the current Fail2Ban ban set. It
does not claim to reconstruct bans that occurred between collections or before
Keepwatch began observing a source. It has no unban, ban, reload, network, or
remote-database operation. The collector is bound into the exact release
inventory without adding another timer or privileged service. The historical
v1.4.0 bootstrap is normalized only by recording this newly managed file as
originally absent; its pinned RC8 checksum and content remain unchanged.
The licensed Country/ASN pair, provenance, `mmdblookup`, and read-only Fail2Ban
compatibility were accepted on OCI for v1.6.2. The root-owned mode `0640`
activation marker was created after separate operator approval. See
`../deployment-evidence-v1.6.2.md` for the exact release and verification.

### GeoLite2 provenance gate

Keepwatch does not download or redistribute MaxMind databases. Before every
enabled collection, it requires the root-owned, non-writable regular file
`/usr/share/GeoIP/keepwatch-provenance.json`. The strict schema identifies
provider `MaxMind`, license `GeoLite2-EULA`, and exactly the Country and ASN
editions. Each record binds the fixed absolute path, expected edition, byte
size, SHA-256 digest, and build epoch. Database files are read without following
links, are limited to 256 MiB each, and must be root-owned and not group/world
writable. Builds older than 45 days or dated in the future are rejected.

Database replacement and provenance publication use the separately activated,
guarded `/opt/keepwatch/geoip-updater.py` and official `geoipupdate` client.
The root-owned mode `0600` credential stays outside the release and collector
sandbox. The updater stages and validates the complete pair, publishes the
matching manifest last, and retains recovery state. Release deployment never
creates either activation marker. Do not manually publish database files or
provenance; use the guarded service and check `keepwatch geoip-update --json`.
