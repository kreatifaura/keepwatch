# Portal Snapshot Contract — schema `keepwatch-portal-snapshot/1`

Shared by `src/portal_feed.py`, `src/portal_push.py` (this repository) and the
Keepwatch Portal ingest endpoint. Any incompatible change requires a new schema
identifier.

## Envelope (HTTP body of `POST /ingest`)

```json
{
  "schema": "keepwatch-portal-snapshot/1",
  "key_id": "<first 16 hex chars of SHA-256 over the DER public key>",
  "payload": "<base64 of the exact payload bytes>",
  "signature": "<base64 Ed25519 signature over the exact payload bytes>"
}
```

The signature covers the raw payload bytes, not a re-serialisation, so no
cross-language JSON canonicalisation is required. Content type
`application/json`; the envelope must not exceed 2 MiB.

## Payload

UTF-8 JSON, ASCII-escaped, no NaN/Infinity, at most 1 MiB.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `keepwatch-portal-snapshot/1` |
| `host_id` | string | `[a-z0-9-]{1,32}`, from the feed configuration |
| `seq` | integer | Strictly increasing per host, persisted by the feed |
| `generated_at` | number | Unix epoch seconds when the snapshot was built |
| `release` | object | `keepwatch version` view |
| `views` | object | Map of `keepwatch` command → its `--json` `data`, or `{"error": "UNAVAILABLE"}` |
| `live` | object | Current host values: `cpu`, `memory`, `disk`, `swap` (%), `rx`, `tx` (B/s), `errors` (/s); a key is absent when it cannot be computed |
| `config` | object | Sanitised configuration (below) |

`views` keys: `status`, `health`, `security`, `traffic`, `auth`, `unifi`,
`backup`, `outbox`, `corrections`, `credentials`, `doctor`, `report`, `bans`.

`bans` (`keepwatch bans`, added within schema `keepwatch-portal-snapshot/1` as an
optional view; a portal must tolerate its absence) is built from
`/var/lib/keepwatch-ban-collector/bans.json`:

| Field | Meaning |
|---|---|
| `state` | `CURRENT`, `STALE` (collector older than 300 s) or `UNKNOWN` |
| `geoip` | `{state, database: "GeoLite2-Country", built_at}`; `built_at` is the database build epoch |
| `permanent` | `{state, sets[{name, state, count, persisted}], total, invalid, truncated, countries{CC: n}, entries[]}` |
| `permanent.entries[]` | `{address, set, persisted, first_seen, country_code, country_name, country_state}` |
| `temporary` | `{state, jails[{name, bantime, count}], total, invalid, truncated, countries{CC: n}, entries[]}` |
| `temporary.entries[]` | `{address, jail, banned_at, duration, expires_at, first_seen, country_code, country_name, country_state}` |

`address` is an IP, a CIDR network or `low-high` range. `first_seen` is when
Keepwatch first observed the entry, not when it was added. `persisted` is
`null` when firewalld has no permanent ipset file. `country_state` is
`RESOLVED`, `PENDING` (lookup budget reached this run) or `UNAVAILABLE`.
Entries are capped at 1000 per list (newest first); `total` and `countries`
count all of them. `??` in `countries` means no country.
`report.preview` is truncated to 20,000 characters.

`config` contents:

- `security`: `interface`, `network_floor_bytes_per_second`, `thresholds`.
- `traffic`: `max_read_bytes`, `thresholds`, `client_attribution_enabled`
  (boolean; the attribution policy itself is not exported).
- `auth`: `known_ssh_ips`, `token_expiry`.

Each `config` section is `null` when its file is missing or unreadable. No
credential, token, chat identifier, message body, outbox payload or exception
text is ever included.

## Ingest acceptance rules

The portal accepts an envelope only when all of these hold:

1. `schema` matches and the envelope parses within the size limit.
2. `key_id` matches the pinned public key, and the Ed25519 signature verifies.
3. The payload parses, `schema` matches, `host_id` equals the configured host.
4. `|now − generated_at| ≤ 120` seconds.
5. `seq` is greater than the last accepted `seq`; an equal `seq` is answered
   as a duplicate (HTTP 200, `{"accepted": false, "reason": "duplicate"}`)
   and not stored again.

Response body (HTTP 200): `{"accepted": true, "seq": <n>, "proposals": []}`.
Rejections use HTTP 400/401/409/413 with `{"accepted": false, "reason": "<code>"}`
and never echo payload content. `proposals` stays empty until milestone M3,
when its entries will carry a portal Ed25519 signature.

## Key management

- Feed private key: `/etc/keepwatch/portal-feed.key`, root `0600`, created
  with `openssl genpkey -algorithm ed25519`.
- Public key for the portal: `openssl pkey -in <key> -pubout`, supplied to the
  portal as `FEED_PUBLIC_KEY`.
- Rotation: generate a new key, update `FEED_PUBLIC_KEY`, restart the portal,
  then replace the feed key. Snapshots signed by the old key are rejected.
