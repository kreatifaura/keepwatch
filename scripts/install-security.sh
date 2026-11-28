#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Secret files must be regular, single-link, root:root, mode 0600.
require_secret() {
  [[ -f $1 && ! -L $1 && $(stat -c '%u:%g:%a:%h' -- "$1") == 0:0:600:1 ]] \
    || { echo "Unsafe secret file: $1 (needs a regular root:root 0600 file)" >&2; exit 1; }
}
[[ $EUID == 0 ]] || { echo 'Run with sudo'; exit 1; }
id keepwatch >/dev/null
require_secret /etc/keepwatch/telegram.env
for path in /opt/keepwatch/security.py /opt/keepwatch/alert_graph.py /etc/systemd/system/keepwatch-security.service /etc/systemd/system/keepwatch-security.timer; do
  [[ ! -e "$path" ]] || { echo "Already exists: $path; refusing overwrite"; exit 1; }
done
install -o root -g root -m 0755 src/security.py /opt/keepwatch/security.py
install -o root -g root -m 0755 src/alert_graph.py /opt/keepwatch/alert_graph.py
if [[ ! -e /etc/keepwatch/security.json ]]; then
  install -o root -g keepwatch -m 0640 config/security.example.json /etc/keepwatch/security.json
fi
install -m 0644 systemd/keepwatch-security.{service,timer} /etc/systemd/system/
restorecon /opt/keepwatch/security.py /opt/keepwatch/alert_graph.py /etc/keepwatch/security.json /etc/systemd/system/keepwatch-security.{service,timer}
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/keepwatch-security.{service,timer}
runuser -u keepwatch -- /usr/bin/python3 /opt/keepwatch/security.py --dry-run
echo 'Installed; timer NOT enabled. Follow runbook.'
