#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Secret files must be regular, single-link, root:root, mode 0600.
require_secret() {
  [[ -f $1 && ! -L $1 && $(stat -c '%u:%g:%a:%h' -- "$1") == 0:0:600:1 ]] \
    || { echo "Unsafe secret file: $1 (needs a regular root:root 0600 file)" >&2; exit 1; }
}
[[ $EUID == 0 ]]
for f in /opt/keepwatch/{auth,ssh_collector}.py /etc/systemd/system/keepwatch-{auth,ssh-collector}.{service,timer}; do [[ ! -e "$f" ]] || { echo "Exists: $f"; exit 1; }; done
test -f /opt/keepwatch/security.py
require_secret /etc/keepwatch/authentik.env
require_secret /etc/keepwatch/telegram.env
install -d -m 0700 -o root -g root /var/lib/keepwatch-ssh-collector
install -d -m 2750 -o root -g keepwatch /var/lib/keepwatch-ssh-feed
install -m 0755 src/{auth,ssh_collector}.py /opt/keepwatch/
[[ -e /etc/keepwatch/auth.json ]] || install -m 0640 -o root -g keepwatch config/auth.example.json /etc/keepwatch/auth.json
install -m 0644 systemd/keepwatch-{auth,ssh-collector}.{service,timer} /etc/systemd/system/
restorecon -R /var/lib/keepwatch-ssh-collector /var/lib/keepwatch-ssh-feed
restorecon /opt/keepwatch/{auth,ssh_collector}.py /etc/keepwatch/auth.json /etc/systemd/system/keepwatch-{auth,ssh-collector}.{service,timer}
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/keepwatch-{auth,ssh-collector}.{service,timer}
runuser -u keepwatch -- python3 /opt/keepwatch/auth.py --dry-run
echo 'Installed; timers NOT enabled'
