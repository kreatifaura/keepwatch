# Keepwatch Portal — Design Proposal

Status: proposal for operator review, 2026-11-20. Nothing here authorises
production access, deployment, or a change to the Keepwatch release inventory.

Visual concept (laptop, phone, settings, data path):
https://claude.ai/artifact/GD4pmiWHuRWqsXAMJmcFwL

## 1. Goal

A web portal, viewable on a laptop and a phone, that shows what Keepwatch on
the monitored host is observing and doing: posture, incidents, host/traffic/auth/
backup/UniFi/delivery signals, timers, release identity, credential dates, and
the configured thresholds. It also lets the operator *propose* setting changes
visually.

The portal runs on Coolify on the separate OCI instance portal-host.example.com.

## 2. Constraints taken from this repository

- Keepwatch is read-only monitoring and must stay so (README, decision 24).
- `keepwatch` is read-only and must not be exposed through a public web endpoint
  (`docs/runbooks/08-operational-cli.md`).
- Production mutation requires the trusted launcher, Linux root, an
  interactive terminal and exact confirmation (README Safety).
- Missing state is not healthy; UNKNOWN is not zero; partial coverage
  undercounts (runbook 08 Interpretation).
- Prefer existing modules over new layers; Python 3.9 stdlib on the host
  (AGENTS.md).
- Administrative interfaces should move behind private access (backlog P3).

## 3. Cross-host data path (the core question)

**Recommendation: the monitored host pushes signed snapshots outbound. Nothing new
listens on the monitored host.**

```
The monitored host (guarded host)                         the portal host (Coolify)
┌──────────────────────────────┐                  ┌─────────────────────────────┐
│ Keepwatch monitors (unchanged)│                  │ guardian-portal container   │
│   /var/lib/keepwatch-*/state.json  │                  │  POST /ingest  (public route│
│            │ keepwatch.collect()│                  │   IP-restricted, sig check) │
│ keepwatch-portal-feed  (root, 30s) │                  │  Hono API + React SPA       │
│   allowlisted JSON + Ed25519 │                  │  SQLite on Coolify volume   │
│            │ file hand-off   │   HTTPS POST     │  dead-man watch → Telegram  │
│ keepwatch-portal-push (unpriv.)  ──┼─────────────────►│  UI route: tailnet + passkey│
│   reply carries proposals  ◄─┼──────────────────┤                             │
│ keepwatch-config apply (human)  │                  └─────────────────────────────┘
└──────────────────────────────┘
```

Why this over the alternatives:

| Option | Verdict |
|---|---|
| Portal pulls from an HTTP API on the monitored host | Rejected: adds an inbound listener on the guarded host and contradicts runbook 08. |
| WireGuard/Tailscale between hosts, portal pulls | Rejected for v1: puts a new network daemon on the monitored host and still needs a listener. |
| SSH from portal into the monitored host to run `keepwatch` | Rejected: a key on the portal host that reaches the monitored host is the worst blast radius. |
| **The monitored host pushes signed snapshots out** | **Chosen**: no inbound surface; a compromised portal can neither reach the monitored host nor forge snapshots (it holds only the public key). |

### 3.1 Feed components on the monitored host (new Keepwatch release, e.g. v1.6.0)

- `keepwatch-portal-feed.service` + timer (root, oneshot, every 30 s). Calls the
  existing `keepwatch.collect()` for `status health security traffic auth unifi
  backup outbox credentials doctor version`, plus a sanitised copy of
  `security.json`, `traffic.json` and the non-secret fields of `auth.json`.
  Applies a fixed key allowlist (same approach as decision 12), adds
  `host_id`, `seq` (monotonic, persisted), `generated_at`, and signs the
  canonical JSON with Ed25519 via the system `openssl` (no Python
  dependency). Writes atomically into `/var/lib/keepwatch-portal-feed/`, following
  the `publish_health.py` pattern.
- `keepwatch-portal-push.service` + timer (unprivileged `keepwatch-portal` user, network
  allowed). Reads the latest snapshot, POSTs it with a 10 s timeout, never
  retries more than the next tick. Writes any pending proposals from the reply
  into `/var/lib/keepwatch-portal-feed/inbox/` for the human to review. It cannot
  apply anything.
- `keepwatch-config apply <id>` (root, interactive TTY only). Shows the diff,
  validates (recovery < warning < critical, types, bounds), requires typing
  the proposal id, keeps a rollback copy, writes atomically. Lives outside
  `keepwatch` so `keepwatch` stays strictly read-only.
- All three go through the existing Release Manager inventory, builder,
  verifier and production gate. UniFi stays untouched.

### 3.2 Ingest rules on the portal

- Reject unless: signature valid for the pinned public key, `host_id`
  matches, `seq` > last accepted, `generated_at` within ±120 s.
- OCI security list (and Coolify Traefik `ipAllowList`) admit `/ingest` only
  from the monitored host's egress IP.
- Body limit 2 MiB; JSON schema validated before storage.

### 3.3 Dead-man watch

If no valid snapshot arrives for 3 minutes the portal sends its own Telegram
alert through a **separate bot token**. This gives you an outside-in signal
when the monitored host is down, cut off or compromised — something Keepwatch cannot
tell you about itself.

## 4. Settings: propose, don't write

The portal shows live values from the last snapshot and lets you edit them in
forms with validation and a "would have fired in the last 7 days" preview
computed from stored history. Saving produces a **change proposal** (JSON
diff, reason, author, expiry 24 h), confirmed with your passkey. The monitored host
picks it up on the next push; you apply it at the terminal with
`keepwatch-config apply`. The next snapshot proves whether it landed.

The terminal confirmation is the real authority. The portal-side signature is
for integrity and attribution, not trust — a compromised portal could queue a
bad proposal, but it cannot apply one.

Editable in v1: host thresholds, traffic thresholds, known SSH IPs, credential
expiry dates. Display-only: `client_attribution` (decision 20), threat-intel
opt-in marker, UniFi, Release Manager, RC8 recovery.

## 5. Portal access

Two routes, each with two independent checks:

| Route | Address | First check | Second check |
|---|---|---|---|
| Everyday | `https://portal.example.com` (public) | Authentik sign-in via Traefik forward auth, outpost on the portal host | Portal passkey |
| Break-glass | `https://portal-host.<tailnet>.ts.net` | Tailscale identity and device (Tailscale Serve to `127.0.0.1:3000`) | Portal passkey |

- Authentik runs on the monitored host, so the everyday route fails closed when
  the monitored host or Authentik is down. The break-glass route depends on nothing on
  the monitored host and is no weaker: it replaces Authentik with Tailscale.
- Pangolin SSO was rejected: it would route the UI through the monitored host and add
  a tunnel between the hosts.
- Passkeys are bound to one hostname, so each route has its own registered
  passkeys. Recovery codes work on both. Sessions are host-only cookies and are
  refused on any other hostname.
- The portal checks the gate it expects on each hostname (Authentik user
  header on `portal`, Tailscale login header on the tailnet name) and refuses
  unknown hostnames, so a missing proxy rule fails closed.
- Session cookie: random token stored hashed server-side,
  `HttpOnly; Secure; SameSite=Strict`, 12 h idle and 7 d absolute expiry;
  state-changing requests also need a custom header. In M3 every proposal
  will require a fresh passkey assertion.

## 6. Product design

### 6.1 Information architecture

| Area | Shows | Source |
|---|---|---|
| Posture (home) | Overall state, feed freshness and signature, six signal cards, open incidents, timer activity, "attention soon" | all |
| Incidents | Open/recovered list, timeline chart with thresholds and window, peak, Telegram state, notes and acks (portal-only) | security, traffic, auth |
| Host | CPU, memory, disk, swap, network, threshold overlays | security |
| Edge traffic | rps, 4xx/5xx/429, per-client rate, log size, attribution coverage | traffic |
| Access & identity | SSH and Authentik events, known IPs, coverage reasons, threat intel / Fail2Ban (read-only) | auth |
| Network (UniFi) | Device inventory, LAN baseline diff | unifi |
| Backups | Last run, checksum verification, restore rehearsal status | backup |
| Delivery & reports | Outbox, `may_duplicate`, daily report preview, corrections | outbox, report, corrections |
| Settings | Thresholds, credentials, flags, proposals | config + proposals |
| System & releases | Version, commit, transaction id, units/timers, doctor, feed key fingerprint | version, status, doctor |
| Audit log | Logins, proposals, acks | portal DB |

### 6.2 Design rules

- **Unknown is its own state.** Grey hatched, never green; label says why
  (missing state, stale feed, partial coverage). Mirrors runbook 08.
- **Status is not colour alone.** Every badge has a word (OK, WARNING,
  CRITICAL, PARTIAL, UNKNOWN); OK uses blue and warnings amber so the scale
  survives red/green colour blindness.
- **Freshness is always visible.** The header pill shows snapshot age and
  signature state; any card older than its timer period is dimmed.
- **Thresholds live on the chart.** Dashed warning/critical lines and a shaded
  incident window — the same graphs later reused for the Telegram alert-graph
  backlog item.
- **Mobile is a triage tool.** Bottom tab bar (Posture, Incidents, Signals,
  Settings), 44 px+ targets, incident detail one tap from home. Installable as
  a PWA.
- Dark-first, light theme supported. Inter for UI, JetBrains Mono for values.

## 7. Stack

| Layer | Choice |
|---|---|
| Frontend | React 18 + TypeScript + Vite, TanStack Router and Query, Tailwind + shadcn/ui, ECharts |
| API | Hono on Node 22, Zod schemas shared with the frontend |
| Storage | SQLite (better-sqlite3 + Drizzle) on a Coolify persistent volume; 90-day snapshot retention with hourly roll-ups |
| Auth | SimpleWebAuthn (passkeys) |
| Live updates | Server-Sent Events when a new snapshot is accepted |
| Deploy | One Dockerfile, one container, Coolify app from a Git repo; health check `/healthz` |
| Feed (the monitored host) | Python 3.9 stdlib + system `openssl`, inside this repository |

Repository: the portal in its own repo (`keepwatch-portal`); the feed and
`keepwatch-config` in this repo, because they ship through the Release Manager.

## 8. Delivery plan

1. **M0 — Contract.** Snapshot JSON schema, allowlist, signing format, test
   vectors. Shared by both repos.
2. **M1 — Read-only portal.** Ingest, storage, Posture, Incidents, signal
   pages, System page, dead-man watch, passkey login, Authentik and tailnet
   routes.
   Feed released as Keepwatch v1.6.0 through the normal gates.
3. **M2 — History and charts.** Roll-ups, threshold overlays, 7-day previews.
4. **M3 — Proposals.** Settings editor, proposal queue, `keepwatch-config apply`
   with rollback, audit log.
5. **Later.** PWA push notifications; reuse chart renderer for Telegram
   alert graphs.

## 9. Operator decisions

Confirmed 2026-11-20:

- UI access: public `portal.example.com` behind Authentik plus portal
  passkey; Tailscale plus portal passkey as break-glass (section 5).
  Supersedes the earlier tailnet-only decision.
- Ingest hostname: `ingest.example.com:8443`, Route 53 A record to
  the portal host, not proxied.
- Settings changes are proposal-and-terminal-apply only (section 4).

- The monitored host's outbound IPv4 has been provided. It is not stored in this
  repository; it is supplied at deploy time (below) and in the the portal host OCI
  security list. The push unit forces IPv4 so the allowlist stays one address.
- The dead-man watch uses a second Telegram bot whose token exists only on
  the portal host.

## 10. Portal deployment environment (Coolify)

| Variable | Purpose |
|---|---|
| `INGEST_ALLOWED_IPS` | The monitored host outbound IPv4 (comma-separated list) |
| `FEED_PUBLIC_KEY` | Ed25519 public key of `keepwatch-portal-feed` (PEM or base64) |
| `FEED_HOST_ID` | Expected `host_id` in snapshots, e.g. `example-host` |
| `WATCH_TELEGRAM_BOT_TOKEN` | Second bot token (Coolify secret) |
| `WATCH_TELEGRAM_CHAT_ID` | Chat that receives dead-man alerts |
| `WATCH_SILENCE_SECONDS` | Silence before alerting, default `180` |
| `PORTAL_ORIGINS` | Every UI address, e.g. `https://portal.example.com,https://portal-host.<tailnet>.ts.net` |
| `AUTHENTIK_HOSTS` / `AUTHENTIK_USERNAME` | Address that must carry Authentik's user header, and the expected user |
| `TAILSCALE_HOSTS` / `TAILSCALE_LOGIN` | Break-glass address and the expected `Tailscale-User-Login` |
| `SETUP_TOKEN` | One-time token to register the first passkey on each address; remove after setup (Coolify secret) |
| `TRUST_PROXY` | `true`: read the client IP from Traefik's `X-Real-Ip` |
| `DATA_DIR` | SQLite location on the persistent volume, default `/data` |
| `PORTAL_SIGNING_KEY` | M3 only: Ed25519 private key the portal signs push replies (proposals) with (Coolify secret) |

## 11. Snapshot delivery model

The feed is a periodic heartbeat, not event webhooks. Every 30 s the monitored host
POSTs one complete, signed snapshot of current state. Full snapshots (not
deltas) make each push idempotent and self-healing after a missed tick, and the
arrival itself is the liveness signal the dead-man watch relies on. Event-only
webhooks would be silent exactly when the host is down. The HTTP response to
each push is the only channel back to the monitored host and carries pending
proposals; the portal never initiates a connection.

## 12. Transport security

Layers, each covering a different failure:

| Layer | Protects against |
|---|---|
| TLS 1.3 only, Let's Encrypt cert, strict verification on the push side (system CA bundle, hostname check, no `-k`, no proxy env) | Eavesdropping and tampering in transit |
| Ed25519 snapshot signature (feed key; portal holds the public key) | Forged or altered snapshots even if TLS or the portal is compromised |
| Ed25519 reply signature (portal key; push unit holds the public key) | Proposals injected by anyone other than the portal |
| `seq` + `generated_at` window | Replay of captured snapshots |
| Field allowlist; no secrets, tokens or message bodies in snapshots | Limits what a leak could reveal |
| Dedicated ingest hostname and port, OCI rule to one source IP | Everyone else cannot even open a connection |

Ingest endpoint: `https://ingest.example.com:8443/ingest`, a separate
Traefik entrypoint from the UI. Its DNS record must not be proxied by a CDN
(for example Cloudflare "DNS only"), otherwise the source IP seen by OCI is the
CDN, not the monitored host, and the allowlist cannot work.

Optional later: encrypt the snapshot body to a portal X25519 key as well, so
it stays confidential even if TLS terminated somewhere unexpected. Not needed
for v1 because TLS terminates on the portal host itself.

## 13. The portal host network allowlist

OCI security lists filter by IP and port, not URL path, so ingest gets its own
port (8443) that only the monitored host may reach. Port 443 keeps serving other
Coolify apps and the public UI (`portal`), which Authentik protects.

1. OCI Console → Networking → Virtual cloud networks → the portal host's VCN →
   Subnets → the portal host's subnet → its Security List.
2. Add ingress rule: stateful, source CIDR `<the monitored host IPv4>/32`, protocol
   TCP, source port all, destination port `8443`, description
   `Keepwatch feed ingest from the monitored host`.
3. Confirm no rule opens 8443 (or all ports) to `0.0.0.0/0` in the security
   list or in any network security group on the instance's VNIC. Rules from
   both are combined, so one broad rule anywhere opens the port.
4. The host firewall needs no change. Coolify's proxy is a Docker container,
   and Docker forwards published ports around the host's `INPUT` rules
   (iptables or firewalld), so rules there have no effect on 8443. An optional
   host-level layer belongs in Docker's `DOCKER-USER` chain
   (`-m conntrack --ctorigdstport 8443 ! -s <the monitored host IPv4> -j DROP`),
   persisted separately because it is lost on reboot.
5. In Coolify's proxy configuration add a Traefik entrypoint on `:8443`; the
   portal's ingest router uses only that entrypoint plus an `ipAllowList` of
   the same IP. Certificates come from the existing HTTP-01 challenge on
   port 80.
6. Verify: from the monitored host, `curl -sS https://ingest.example.com:8443/healthz`
   succeeds; from any other network `nc -vz -w 5 ingest.example.com 8443`
   times out. The monitored host's
   own egress rules must allow TCP 8443 out (OCI default allows all egress).
