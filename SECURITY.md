# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the
repository's **Security** tab and choose **Report a vulnerability**. Do not
open a public issue, pull request or discussion for a suspected
vulnerability.

Include what you found, the version or commit, and the steps to reproduce
it. Leave out real host names, IP addresses, tokens and keys from your own
deployment; placeholders are enough.

You should get an acknowledgement within a week. Fixes are released as soon
as they are ready, and the advisory credits you unless you ask otherwise.

## Supported versions

Only the latest release receives security fixes.

## Scope

Keepwatch reads host state and sends alerts; the portal only displays
snapshots signed by the host. Reports are especially welcome about:

- a way to make Keepwatch or the portal change the monitored host;
- the portal accepting a snapshot that was not signed by the configured key,
  or replaying an old one;
- secrets (alert tokens, feed keys, credentials) leaking into logs, alerts,
  snapshots or the portal;
- bypassing the portal's sign-in.
