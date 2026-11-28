#!/bin/bash
set -euo pipefail
[[ $EUID == 0 ]]
systemctl disable --now keepwatch-traffic.timer keepwatch-logrotate.timer
systemctl stop keepwatch-traffic.service keepwatch-logrotate.service
rm -f /opt/keepwatch/traffic.py /etc/systemd/system/keepwatch-{traffic,logrotate}.{service,timer}
systemctl daemon-reload
echo 'Monitor removed. Restore Traefik config separately BEFORE leaving rotation disabled. Config and state retained.'
