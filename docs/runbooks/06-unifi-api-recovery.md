# UniFi API Recovery

## Incident

November 2026: Keepwatch experienced persistent HTTP 403
responses from the UniFi API. Device and LAN observations
became stale.

## Findings

- The original API key failed Site Manager API access.
- A newly generated key restored Site Manager access.
- Network integration requests initially returned:
  forbidden: host not found.
- Host discovery revealed that the cloud console identifier
  had changed.
- The existing Network site identifier remained valid.
- The new key and current host ID successfully returned
  the expected device and network inventories.

The underlying reason for the cloud identifier change
and original key failure remains unconfirmed.

## Configuration

The following variables are required:

- UNIFI_API_KEY
- UNIFI_CONSOLE_ID
- UNIFI_SITE_ID

Store them in /etc/keepwatch/unifi.env with root:root
ownership and permission 0600.

## Recovery procedure

1. Confirm console accessibility in UniFi Site Manager.
2. Validate API key access to GET /v1/hosts.
3. Compare the registered host ID with the configured ID.
4. Validate Network site discovery.
5. Validate device and network inventory endpoints.
6. Back up the existing credential file.
7. Update credentials and identifiers securely.
8. Restore the SELinux context.
9. Restart only keepwatch-unifi.service.
10. Allow the existing API backoff interval to expire.
11. Confirm successful polling and fresh observations.

## Acceptance criteria

- Latest polling result is SUCCESS.
- API failure streak is zero.
- Expected device inventory is present.
- Network configuration is refreshed.
- Existing LAN baseline remains unchanged.
- Consolidated reporting reflects current observations.

## Safety constraints

Do not expose API keys in logs or GitHub.
Do not delete monitoring state.
Do not run --init against an existing installation.
Do not automatically adopt a newly discovered host.
Preserve the approved LAN drift-detection baseline.
Respect Retry-After and existing API backoff.

Before deploying the release that externalizes UniFi IDs, create or update
`/etc/keepwatch/unifi.json` from `config/unifi.example.json`. Set
`expected_subnet` to the approved canonical CIDR, `network_id` to the existing
network UUID, and `devices` to the existing device UUID-to-name mapping.
Preserve the device names because the monitor uses them as keys in saved
observations and alert state. Keep the file root-owned and writable only by
root. The monitor reads these settings at startup. Existing installations
continue comparing against their saved baseline. Run `--init` only for a
fresh installation.

## Rollback

Restore the previous Python source and environment file
as a matching pair, then restart keepwatch-unifi.service.
Retain runtime monitoring state.

Rollback restores the previous implementation but
does not resolve revoked or obsolete API access.

## Future enhancements

- Explicit classification of host-not-found errors.
- Controlled host discovery and mismatch alerts.
- Configuration validation before deployment.
- Improved persistent API failure reporting.

## RC5 reporting rollback compatibility

Reporting rollback must preserve the RC4 UniFi monitor
and its working environment configuration.

The RC4 monitor has no dependency on the consolidated
aggregation or reporting modules.

The RC5 installer validates the configuration before
changing running services.

Never run the reporting rollback solely to recover
UniFi API connectivity.

The underlying reason for the original console ID
change remains unconfirmed.
