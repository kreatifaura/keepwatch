# RC1 local validation
Extract to a separate folder (not the repository and not OCI). From keepwatch run `python3 --version`, `python3 -m unittest discover -s tests -v`, and `python3 src/daily_report.py --root /nonexistent`. Expect partial/unknown values. Do not copy files into /opt or stop existing timers. Review changes against v1.3.0 before any merge. Existing test files may prefer /opt/keepwatch on OCI; run locally only. RC1 is an aggregation prototype; the final deployment runbook will follow after integration and coverage tests.

## RC2 local validation
Extract separately, run `python3 -m unittest discover -s tests -v` and `python3 src/daily_report.py --root /nonexistent`. No OCI installation. Root feed publisher is a prototype; production wiring and rollout follow in RC3.

## RC3 controlled deployment

Validate on Mac and OCI from extracted source (`python3 -m unittest discover -s tests -v`). Check production SHA256 against config/report-baseline.sha256 before installing; mismatch is a stop, not a reason to bypass preflight. Check Traefik static accessLog.fields.names includes `Duration: keep`; if absent review separate configuration change before relying on completion attribution. Installer does not modify Traefik. Ensure backup and check jobs idle and all existing timers active. Run `sudo bash scripts/install-report.sh` only after review. If interrupted, review status and use `sudo bash scripts/rollback-report.sh`; do not rerun blindly. Installer leaves new timer disabled and legacy reports active. Verify publishers after ordinary check runs; root feed directory 2750 root:keepwatch, files 0640, existing protected state unchanged. Preview as keepwatch using daily_report.py. Test delivery using isolated systemd-run with same user, group, Telegram env and StateDirectory as new service. Enable timer only after successful validation. It runs every two minutes, first daily attempt 08:02 SGT after boundary grace. Observe at least one full reporting window before root creates /etc/keepwatch/disable-legacy-daily-report; removing marker restores legacy scheduling. Do not disable backup report timer because it also assesses backup health. Rollback retains new state and backup checkpoint; reinstallation requires manual review of checkpoint.

Known limitations: latest availability and UniFi observations are not uptime totals; backup checks do not establish restore validity. Late records may revise stored buckets after delivery; no correction message. Retry queue holds seven reports and sends oldest first; longer outages can skip unqueued windows. No live SELinux or systemd installation test performed in development. SSH dedup bounded to 10,000 connections and two hours; overload marks partial. Audit pagination coverage remains limited by source API and overlap.

## RC5 deployment safeguards

Before upgrading from v1.3.0, ensure that
/etc/keepwatch/unifi.env contains:

- UNIFI_API_KEY
- UNIFI_CONSOLE_ID
- UNIFI_SITE_ID

The file must be owned by root with permission 0600.
Use unquoted KEY=VALUE assignments.

Run the read-only configuration validator on OCI:

    sudo /usr/bin/python3 scripts/validate-unifi-env.py

The installer performs this validation before stopping
any services. Validation does not expose credentials
or verify remote API connectivity.

### Rollback compatibility

The reporting rollback preserves the recovered UniFi
monitor and its current environment configuration.

Other reporting modules are restored from the original
rollback checkpoint. Legacy reporting is re-enabled.

Do not restore obsolete UniFi console identifiers or
revoked API credentials.

Rollback compatibility has been reviewed and tested
locally. End-to-end rollback remains unverified.

### Production validation — 2026-11-19

- Scheduled activation: 08:02 SGT.
- First consolidated report received: 08:04 SGT.
- Production outbox empty.
- Reporting checkpoint correct.
- All nine Guardian timers operational.
- No failed systemd units.
- Initial partial reporting coverage expected.

### Full reporting-window acceptance — 2026-11-20

- The first complete post-activation window covered 2026-11-19 08:00 SGT to
  2026-11-20 08:00 SGT.
- The scheduled service completed successfully with exit status zero.
- All expected report sections were persisted; the report truthfully marked
  HTTP, SSH, Authentik audit, and host-metric sampling gaps as partial.
- The daily report and all other monitoring outboxes were empty afterward, and
  no correction window remained queued.
- An empty outbox establishes that Telegram accepted the request; it does not
  provide an independent human-read receipt or exactly-once guarantee.

Full reporting-window acceptance is complete with the documented coverage and
delivery-acknowledgement limitations.

Existing RC3/RC4 installations must not rerun the
installer solely to obtain these deployment safeguards.
