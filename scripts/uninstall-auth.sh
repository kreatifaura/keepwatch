#!/usr/bin/env bash
set -euo pipefail
systemctl disable --now keepwatch-auth.timer keepwatch-ssh-collector.timer
systemctl stop keepwatch-auth.service keepwatch-ssh-collector.service
rm -f /etc/systemd/system/keepwatch-{auth,ssh-collector}.{service,timer} /opt/keepwatch/{auth,ssh_collector}.py
systemctl daemon-reload
echo 'Configuration, credentials and state retained.'
