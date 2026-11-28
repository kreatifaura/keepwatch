# Active threat response contract

Status: design contract; not an implementation or production authorization.
Stage 1 (observe and propose) is implemented for v1.9.0; see
`docs/release-scope-v1.9.0.md`. Enforcement remains unimplemented.

## Purpose and separation

Active threat response is a future, narrowly bounded way to contain an exact
remote IP after corroborated local evidence. It is not GeoIP policy, a
replacement for Fail2Ban, progressive SSH banning, or permission for Keepwatch
to edit the existing `guardian-manual-block` set.

The current ban collector remains read-only. GeoIP, ASN, country, reputation,
and portal presentation may add context, but cannot increase severity, satisfy
an evidence threshold, or authorize an action. Progressive SSH enforcement has
its own thresholds and recovery design and must not share response state.

## Closed default

- The response engine, privileged helper, and timer are absent or disabled by
  default. Deploying Keepwatch does not activate them.
- The first release is observe-and-propose only. It may produce a bounded
  proposal, but cannot change nftables, firewalld, Fail2Ban, Traefik, OCI, or a
  container.
- A later enforcement profile requires its own signed activation purpose,
  interactive confirmation, isolated rehearsal, release identity, and
  production approval. Approval to deploy or activate another Keepwatch feature
  does not authorize response actions.
- Missing, stale, malformed, ambiguous, or contradictory evidence fails closed
  to an ordinary alert with no proposal or mutation.

## Evidence admission

A proposal may name one globally routable unicast IP address only. Hostnames,
CIDRs, ranges, countries, ASNs, usernames, and device identifiers are not
action targets. IPv4-mapped IPv6 is normalized before comparison.

The minimum admissible window is deliberately conservative:

- at least three qualifying observations;
- observations span at least 60 seconds and no more than 15 minutes;
- at least two independent event families, such as an authentication failure
  and an application or edge security event; and
- every observation binds the same normalized source IP and an allowlisted,
  non-secret event class.

Repeated lines derived from one upstream event, duplicate delivery, GeoIP or
ASN enrichment, portal replay, and a Fail2Ban decision derived from the same
SSH records do not count as independent evidence. A future implementation must
encode the accepted event-family relationships explicitly and regression-test
double-count rejection.

## Mandatory exclusions

Admission rejects loopback, unspecified, multicast, link-local, private,
carrier-grade NAT, documentation, benchmarking, and other non-global ranges.
It also rejects every exact address or network in a root-owned trusted-exception
file, including known operator access, monitoring, proxy, VPN, backup, and
recovery paths.

Before any enforcement action, the privileged boundary must prove that the
target is not the current administrative peer or a required recovery path. If
that proof is unavailable, enforcement stops. DNS resolution, reverse DNS,
country, ASN, and unverified forwarded headers never create an exception or an
authorization.

## Bounded action

Any future enforcement uses a new dedicated nftables set named
`guardian-auto-response`. It must not edit `guardian-manual-block`, Fail2Ban
jails, firewalld permanent configuration, Traefik configuration, OCI rules, or
container internals.

- exact IP entries only;
- default lifetime 15 minutes and hard maximum one hour;
- at most 32 simultaneously active entries;
- no renewal from the same evidence window;
- no escalation from an address to a CIDR or from host controls to cloud or
  proxy controls; and
- no permanent entry or action without a separate operator-managed workflow.

Capacity exhaustion, clock regression, unavailable nftables timeout support,
or disagreement between durable state and kernel state stops new actions and
raises a bounded alert. It never evicts an unrelated entry to make room.

## Durable state and audit

Each proposal and action has a random identifier and canonical record binding:

- normalized target IP;
- allowlisted evidence identifiers, families, first/last timestamps, and
  source-record fingerprints without raw payloads;
- matched threshold and policy version;
- exact release and configuration identity;
- approval identity when applicable;
- requested and observed expiry;
- state transitions and bounded failure class; and
- release, expiry, rollback, or recovery outcome.

State progresses monotonically through `PROPOSED`, `APPROVED`, `APPLYING`,
`ACTIVE`, and one terminal state: `EXPIRED`, `RELEASED`, `REJECTED`, or
`RECOVERED`. File publication and kernel mutation require an explicit durable
intent/read-back boundary. Secrets, raw request data, credentials, exception
messages, and unrestricted log text are never persisted or shown in status.

## Recovery and fail-safe behavior

The privileged helper owns only the dedicated set and exact transaction entry.
It validates root ownership, modes, link counts, non-symlink paths, policy
identity, and durable state before mutation. Startup reconciliation compares
durable intent with the dedicated kernel set:

- missing action after durable intent may be retried only while evidence and
  approval remain valid;
- an active entry with valid durable state is retained until its recorded
  expiry;
- a foreign, malformed, unbound, over-capacity, or non-expiring entry stops the
  helper and requires operator recovery; and
- recovery never flushes a table, chain, manual set, or unrelated entry.

Keepwatch alerting and monitoring continue if response is unavailable. RC8
emergency recovery, Manager transactions, credential lifecycle, portal feed,
and UniFi immutability remain outside this state machine.

## Acceptance gates

Before observe-only release:

- deterministic evidence-family, normalization, duplicate, time-window,
  trusted-exception, privacy, and bounded-status tests;
- historical state compatibility and complete portable regression; and
- genuine Linux parsing using synthetic logs only, with no firewall mutation.

Before any enforcement release:

- a minimal root helper with an exact command and fixed paths;
- genuine disposable-Linux nftables namespace tests for expiry, capacity,
  crash boundaries, idempotent reconciliation, and foreign-entry refusal;
- proof that manual sets, Fail2Ban, firewalld permanent state, OCI, Traefik,
  containers, and unrelated nftables objects remain byte-for-byte/logically
  unchanged;
- recovery rehearsal with the administrative path preserved;
- reproducible packaging and independent verification; and
- separate deployment, signed activation, and first-action approvals.
