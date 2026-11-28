#!/usr/bin/env bash
set -euo pipefail
[[ $EUID == 0 ]] || exit 1
systemctl disable --now keepwatch-security.timer
systemctl stop keepwatch-security.service
rm -f /etc/systemd/system/keepwatch-security.{service,timer} /opt/keepwatch/security.py
systemctl daemon-reload
echo 'Config and state retained for audit/reinstall.'
