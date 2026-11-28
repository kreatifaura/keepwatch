#!/usr/bin/env bash
set -euo pipefail
[[ $EUID == 0 ]]
B=/var/lib/keepwatch-report-rollback-v1.4.0
D=/opt/keepwatch
[[ -d $B && -f $B/timers ]]
# Fail before stopping services if UniFi cannot be preserved.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
/usr/bin/python3 "$SCRIPT_DIR/validate-unifi-env.py"
[[ -f "$D/unifi.py" ]]
grep -q 'os.environ.get("UNIFI_CONSOLE_ID"' "$D/unifi.py"
grep -q 'os.environ.get("UNIFI_SITE_ID"' "$D/unifi.py"

mapfile -t timers < "$B/timers"
systemctl disable --now keepwatch-daily-report.timer 2>/dev/null || true
systemctl stop keepwatch-daily-report.service 2>/dev/null || true
systemctl stop "${timers[@]}"
for u in keepwatch-backup.service keepwatch-backup-check.service keepwatch-backup-report.service keepwatch-logrotate.service keepwatch-auth.service keepwatch-security.service keepwatch-traffic.service; do
  if [[ $(systemctl show -p ActiveState --value "$u") != inactive && $(systemctl show -p ActiveState --value "$u") != failed ]]; then systemctl start "${timers[@]}"; echo "Active job: $u; retry rollback later" >&2; exit 1; fi
done
systemctl stop keepwatch.service keepwatch-unifi.service
# Retain the independently recovered UniFi monitor.
# RC4 has no dependency on the reporting modules.
for source in "$B"/*.py; do
    [[ $(basename "$source") == unifi.py ]] && continue
    cp -a "$source" "$D/"
done
rm -f "$D"/{aggregates,daily_report,publish_health,report_delivery}.py /etc/systemd/system/keepwatch-daily-report.{service,timer} /etc/systemd/system/keepwatch-logrotate.service.d/report.conf /etc/keepwatch/disable-legacy-daily-report
restorecon -RF "$D"
systemctl daemon-reload
systemctl start keepwatch.service keepwatch-unifi.service "${timers[@]}"
echo 'Rollback complete; runtime state and checkpoint preserved.'
