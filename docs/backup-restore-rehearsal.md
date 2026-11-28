# Backup Restore Rehearsal

## Purpose and boundary

This workflow proves local restore mechanics using synthetic data. It must not
mount `/mnt/roms`, production application paths, Docker sockets inside the test
containers, production volumes, credentials, or host ports. It does not contact
OCI or any application API.

Run only with local Docker Desktop and explicit opt-in:

```text
KEEPWATCH_BACKUP_REHEARSAL=1 \
  scripts/rehearse-backup-restore.sh
```

Set `DOCKER_BIN` when the Docker CLI is not on `PATH`. The PostgreSQL image may
be overridden with `KEEPWATCH_POSTGRES_IMAGE`; pin and record its digest for
release evidence.

## Acceptance behavior

The script:

1. Starts a disposable source PostgreSQL container with networking disabled.
2. Creates a synthetic role, database, constrained table, and known records.
3. Produces a custom-format dump, role definition, and configuration archive.
4. Destroys the source container before restoration.
5. Starts a distinct disposable target with networking disabled.
6. Restores the role, database, and configuration archive.
7. Verifies row count, aggregate value, table ownership, and exact configuration
   bytes.
8. Removes both containers and its private temporary directory on success,
   failure, or interruption.

## Recorded local result

Date: 2026-11-20 (Asia/Singapore)

- Result: PASS
- Image: `postgres:16-alpine`
- Digest:
  `sha256:1d5b02d3a9941fbd52437db4107f8c52d6297dac553ca1e5c299ebb3756b4857`
- Local image size: 411,209,721 bytes
- Residual rehearsal containers: none
- Contract tests: five passed

This result does not prove that a current Authentik or Pangolin production dump
is restorable. That requires a separately authorised, independently copied real
artifact and compatible recorded database image, still with no production
restore target or network attachment.

## Independently copied artifact runner

`scripts/rehearse-copied-backup.py` implements the real-artifact side of the
isolated workflow but must not be pointed at a live backup mount. It refuses
paths under `/mnt`, `/opt`, `/etc`, `/var/lib`, `/var/run`, and `/run`, including
resolved aliases. It requires the manifest and every payload checksum to pass
the same validation used by backup monitoring.

The runner does not pull images. Each recorded database image must already be
present locally and its Docker image ID must exactly match the manifest. Restore
containers have networking disabled, no published ports, private temporary data
filesystems, and a read-only mount of the copied artifact. It restores roles and
every recorded custom-format database, executes a user-table consistency query,
and safely extracts the configuration archive after rejecting links, devices,
absolute paths, and traversal.

Run only after separately authorising access to an independent copy:

```text
KEEPWATCH_REAL_BACKUP_REHEARSAL=1 \
  scripts/rehearse-copied-backup.py /path/to/independent/copy
```

The resulting database names and table counts are operational evidence and may
be sensitive. Store evidence accordingly; never commit the artifact, output,
roles, database contents, configuration, or credentials.

## Recorded independently copied result

Date: 2026-11-20 (Asia/Singapore)

- Result: PASS.
- Scope: separately authorised current production backup, copied to a private
  local temporary directory and verified against every manifest checksum.
- Targets: exact recorded Linux/arm64 PostgreSQL 16 and PostgreSQL 18 image
  identities, imported read-only from production and run with networking
  disabled, no host ports, private tmpfs data roots, and a read-only backup
  mount.
- Verification: all recorded roles and databases restored; every user-table
  consistency query returned a valid count; the configuration archive passed
  link, traversal, type, and non-empty extraction checks.
- Cleanup: disposable containers, the sensitive backup copy, and both imported
  production images were removed; the pre-existing local PostgreSQL tag was
  restored.
- Evidence boundary: database names, table counts, payloads, roles,
  configuration contents, credentials, and raw runner output are intentionally
  not recorded here.

The rehearsal fixed and regression-tested standalone module loading, built-in
`postgres` database reuse, and PostgreSQL 18's version-specific data-root
layout. The runner requires an exact single `PG_MAJOR` image value and blocks
unknown or ambiguous layouts.
