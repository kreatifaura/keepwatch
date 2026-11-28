#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $EUID == 0 ]] || exit 1
# Validate UniFi configuration before changing services.
/usr/bin/python3 scripts/validate-unifi-env.py

D=/opt/keepwatch
B=/var/lib/keepwatch-report-rollback-v1.4.0
[[ ! -e $B && ! -e /etc/keepwatch/disable-legacy-daily-report ]]
BASE="$PWD/config/report-baseline.sha256"
(cd "$D" && sha256sum -c "$BASE")
for f in aggregates daily_report publish_health report_delivery; do [[ ! -e $D/$f.py ]]; done
for f in keepwatch-daily-report.service keepwatch-daily-report.timer keepwatch-logrotate.service.d/report.conf; do [[ ! -e /etc/systemd/system/$f ]]; done
# Do not interrupt a running backup. Stop scheduling, then check the jobs again.
timers=(keepwatch-security.timer keepwatch-traffic.timer keepwatch-auth.timer keepwatch-backup.timer keepwatch-backup-check.timer keepwatch-backup-report.timer keepwatch-logrotate.timer)
for u in "${timers[@]}"; do systemctl is-active --quiet "$u"; done
mkdir -m 700 "$B"
cp -a "$D"/*.py "$B/"
printf '%s\n' "${timers[@]}" > "$B/timers"
trap 'echo "Install interrupted: use scripts/rollback-report.sh; do not retry blindly" >&2' ERR
systemctl stop "${timers[@]}"
for u in keepwatch-backup.service keepwatch-backup-check.service keepwatch-backup-report.service keepwatch-logrotate.service keepwatch-auth.service keepwatch-security.service keepwatch-traffic.service; do
  if [[ $(systemctl show -p ActiveState --value "$u") != inactive && $(systemctl show -p ActiveState --value "$u") != failed ]]; then systemctl start "${timers[@]}"; echo "Active job: $u; rollback checkpoint retained" >&2; exit 1; fi
done
systemctl stop keepwatch.service keepwatch-unifi.service
install -d -o root -g keepwatch -m 2750 /var/lib/keepwatch-report-feed
for f in auth security traffic guardian unifi aggregates daily_report publish_health report_delivery; do install -o root -g root -m 755 "src/$f.py" "$D/$f.py"; done
install -o root -g root -m 700 src/backup.py "$D/backup.py"
install -m 644 systemd/keepwatch-daily-report.{service,timer} /etc/systemd/system/
install -D -m 644 systemd/keepwatch-logrotate.service.d/report.conf /etc/systemd/system/keepwatch-logrotate.service.d/report.conf
restorecon -RF "$D" /var/lib/keepwatch-report-feed /etc/systemd/system/keepwatch-daily-report.service /etc/systemd/system/keepwatch-daily-report.timer /etc/systemd/system/keepwatch-logrotate.service.d
systemctl daemon-reload
systemd-analyze verify keepwatch-daily-report.service keepwatch-daily-report.timer keepwatch-logrotate.service
systemctl start keepwatch.service keepwatch-unifi.service "${timers[@]}"
echo 'Installed; consolidated timer deliberately disabled. Legacy reports retained.'
