# RC1 local validation
Extract to a separate folder (not the repository and not OCI). From keepwatch run `python3 --version`, `python3 -m unittest discover -s tests -v`, and `python3 src/daily_report.py --root /nonexistent`. Expect partial/unknown values. Do not copy files into /opt or stop existing timers. Review changes against v1.3.0 before any merge. Existing test files may prefer /opt/keepwatch on OCI; run locally only. RC1 is an aggregation prototype; the final deployment runbook will follow after integration and coverage tests.

## RC2 local validation
Extract separately, run `python3 -m unittest discover -s tests -v` and `python3 src/daily_report.py --root /nonexistent`. No OCI installation. Root feed publisher is a prototype; production wiring and rollout follow in RC3.

## Reporting operations

Use the Keepwatch release workflow for changes on the managed host. For
Traefik completion attribution, verify that the static access-log fields
retain `Duration`. Preview the report as the Keepwatch service user before
changing its schedule. The backup report timer also checks backup health,
so keep it available when changing legacy daily report settings.

Report coverage can be partial. Availability and UniFi observations are
point-in-time checks, and backup checks do not verify restoration.

### Production validation — 2026-11-19

- Scheduled activation: 08:02 SGT.
- First consolidated report received: 08:04 SGT.
- Production outbox empty.
- Reporting checkpoint correct.
- All nine Keepwatch timers operational.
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
