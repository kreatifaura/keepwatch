#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Secret files must be regular, single-link, root:root, mode 0600.
require_secret() {
  [[ -f $1 && ! -L $1 && $(stat -c '%u:%g:%a:%h' -- "$1") == 0:0:600:1 ]] \
    || { echo "Unsafe secret file: $1 (needs a regular root:root 0600 file)" >&2; exit 1; }
}
[[ $EUID == 0 ]]
test -f /opt/keepwatch/security.py
require_secret /etc/keepwatch/telegram.env
for f in /opt/keepwatch/traffic.py /etc/keepwatch/traffic.json /etc/keepwatch/traefik-logrotate.conf /etc/systemd/system/keepwatch-{traffic,logrotate}.{service,timer}; do
 [[ ! -e "$f" ]] || { echo "Exists: $f"; exit 1; }
done
install -m 0755 src/traffic.py /opt/keepwatch/traffic.py
install -o root -g keepwatch -m 0640 config/traffic.example.json /etc/keepwatch/traffic.json
install -m 0644 config/traefik-logrotate.conf /etc/keepwatch/
install -m 0644 systemd/keepwatch-{traffic,logrotate}.{service,timer} /etc/systemd/system/
restorecon /opt/keepwatch/traffic.py /etc/keepwatch/{traffic.json,traefik-logrotate.conf} /etc/systemd/system/keepwatch-{traffic,logrotate}.{service,timer}
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/keepwatch-{traffic,logrotate}.{service,timer}
echo 'Installed; no timers enabled; no Traefik changes.'
