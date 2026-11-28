# GeoLite2 automatic update design

Status: the guarded updater, official-client compatibility, complete-pair
rollback rehearsal, v1.6.2 deployment, updater timer, and read-only collector
activation have passed. See `deployment-evidence-v1.6.2.md` for production
evidence and the remaining scheduled-run observation.

## Trust and credential boundaries

Use the official `/usr/bin/geoipupdate` one-shot client with fixed arguments:
`-f /etc/keepwatch/GeoIP.conf -d <private-staging-directory>`. The root-owned
configuration has exact mode `0600`, contains only the MaxMind account ID,
license key, and `GeoLite2-Country GeoLite2-ASN` edition IDs, and is excluded
from Keepwatch releases, checkpoints, logs, Telegram, and ordinary backups.
The license-key validator accepts the underscore used by current MaxMind keys;
it still rejects whitespace, shell metacharacters, extra configuration fields,
and non-approved editions.
Keepwatch does not accept credential environment variables because they are more
easily inherited or exposed through process inspection.

The updater has network access only to perform the official client request. The
existing SSH/intelligence collector retains `PrivateNetwork=yes` and never sees
the credential file. Update and collection are separate services and locks.

## Durable update transaction

1. Acquire an exclusive root-only updater lock and reconcile any prior journal.
2. Validate the updater executable and credential configuration ownership,
   type, link count, mode, and fixed fields without logging contents.
3. Create a same-filesystem root-only staging directory under
   `/usr/share/GeoIP/.keepwatch-staging/`.
4. Invoke the official client once with a closed environment, fixed config and
   staging paths, bounded runtime, captured/discarded output, and no shell.
5. Require exactly the Country and ASN MMDB payloads plus documented updater
   bookkeeping; accept only the official client's empty, root-owned, mode-0600
   `.geoipupdate.lock`, remove it durably, and reject every other extra entry.
6. Use trusted `mmdblookup` metadata output to bind the exact database type and
   build epoch, then perform known-address lookups and the existing SHA-256,
   size, freshness, and permission checks.
7. Persist a journal binding old and new file identities before publication.
8. Retain the previous verified pair in a transaction-specific root-only
   directory. Publish Country and ASN from same-filesystem staging, syncing each
   file and directory. The old provenance remains active during this window, so
   the collector rejects a mixed pair.
9. Publish the new provenance manifest last and read it back through Keepwatch's
   normal verifier. Only then mark the transaction complete and prune older
   retained pairs according to a bounded retention policy.
10. On failure or interruption, restore the complete previous pair and its
    provenance from the journal. Never infer completion from filenames alone.

Deployment must not create the threat-intelligence activation marker. Database
updates may run before alert enrichment is activated, allowing freshness and
rollback evidence to accumulate independently.

## systemd policy

Use a root-only oneshot service and randomized timer no more than twice weekly.
The service receives network access, a private temporary directory, strict
filesystem write access limited to its state directory and `/usr/share/GeoIP`,
an empty capability bounding set, `NoNewPrivileges=yes`, bounded memory/tasks/
runtime, and no access to Keepwatch/Telegram/UniFi credentials. Successful
no-change runs remain successful; authentication, download, metadata, publish,
or recovery failures produce only bounded reason/status codes.

## Acceptance gates

- deterministic portable tests for config validation, command construction,
  inventory, metadata parsing, journal transitions, interrupted publication,
  restoration, retention, and secret redaction;
- genuine disposable-Linux tests for ownership, modes, locks, same-filesystem
  rename/fsync behavior, process timeout, interruption, and recovery;
- isolated compatibility with an official `geoipupdate` binary and licensed
  Country/ASN databases, explicitly distinguished from mocked command tests;
- update-status exposure through `keepwatch` without credential paths or output;
- manual rollback rehearsal before enabling the timer; and
- separate approval for timer enablement and later intelligence activation.

The operator separately approved deployment, timer enablement, and collector
activation on 2026-11-22. The first current database publication and service
user snapshot-consumer check passed. The next scheduled timer run remains an
observation gate; it does not block the present read-only enrichment.

## Construction progress

`scripts/geoip-updater.py` now enforces the root-owned `0600` three-field
credential contract without returning credential contents, constructs only the
fixed official-client `-f`/`-d` invocation, uses a closed environment with
discarded output and a five-minute timeout, rejects unsafe or unexpected staged
inventory, durably consumes only the exact official-client lock bookkeeping,
and strictly parses bounded MMDB type/build metadata. Its closed `run`
entrypoint requires a separate root-owned activation marker. Exact staged
Country and ASN bytes can
now be converted into the consumer's deterministic provenance schema only when
their inspected editions and non-negative build epochs match. A bounded,
fixed-enum updater status document is published atomically without credential
paths, command output, database contents, or exception text; `keepwatch
geoip-update` exposes only that allowlisted view.

The durable state machine now binds one transaction to the Country, ASN, and
provenance SHA-256 identities. It persists publication intent before each fixed
Country → ASN → provenance operation, supports identity-bound idempotent retry,
and restores published items in reverse order. Duplicate keys, skipped or
reordered progress, incomplete terminal states, invalid timestamps, and changed
identities are rejected. The filesystem publisher and durable journal storage
are separated: root-private journal storage is now implemented with no-follow,
single-link, exact-mode/ownership checks, atomic replacement, file and directory
`fsync`, strict read-back, and residue refusal. The filesystem publisher now
has identity-bound primitives that refuse foreign drift, publish only over
the exact recorded prior identity, treat the exact new identity as an
idempotent retry, require same-filesystem staging, sync bytes and the parent
directory, and restore only the bound retained identity. Transaction-specific
retention refuses partial prior installations, binds the complete prior
Country/ASN/provenance hashes into the journal identity, copies each file
through no-follow descriptors with exclusive mode `0600` creation and
file/directory `fsync`, and supports an all-absent first publication without
inventing a baseline. A real non-blocking file lock enforces one updater, and
bounded pruning validates every transaction directory and retained file before
removing only the oldest entries beyond the fixed retention count. Unknown or
unsafe residue blocks all pruning. Core orchestration now verifies the newly
published pair before marking the journal complete, automatically restores in
reverse order on ordinary failures, reports recovery without exception text,
and resumes a durable `PUBLISHING` or `RECOVERING` journal after process
termination. The closed operator entrypoint remains outstanding; these
primitives alone do not authorize mutation. Fixed production
paths and a strict root-owned activation marker are now defined. Preparation
builds deterministic staged provenance, rejects partial active installations,
persists the exact `PREPARED` identity before retaining prior files, and can
idempotently finish an interrupted retention copy before any publication.
The closed operator entrypoint and staging-residue reconciliation remain
outstanding. Terminal reconciliation now removes only transaction-bound staged
files with exact journal hashes, publishes immutable no-replace history with
read-back and directory durability, and unlinks the live journal last.
Conflicting history or foreign staging residue preserves the live record and
blocks cleanup. The staging-root reconciler now validates the entire root-owned
inventory before
mutation, preserves only the transaction named by a live journal, and removes
safe empty or partially downloaded unbound transaction directories. Any
unknown name, link, writable file, device, or nested residue blocks all cleanup.

The closed `run` entrypoint now acquires the real updater lock, reconciles and
recovers any live transaction before checking activation, and starts a fresh
official-client download only when the strict activation marker exists. It uses
fixed paths, a generated 128-bit transaction identifier, exact metadata and
inventory gates, terminal reconciliation, bounded retention, and redacted
status. The `status` entrypoint is read-only. Linux entrypoint tests use an
explicit command double and do not count as official-client or licensed-MMDB
compatibility evidence. The updater script and hardened root oneshot/twice-weekly
timer are now bound into the next release inventory. Release transactions treat
the timer as optional, stop and disable it, and require the installed unit pair
to remain quiescent. The release does not contain the activation marker,
credential configuration, or licensed databases; deployment therefore remains
closed until separate compatibility, rollback-rehearsal, and activation gates.
