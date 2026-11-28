# Keepwatch Security v1.1.0

## Scope
Host CPU, available memory, root filesystem, swap, external interface throughput and error/drop counters. Read-only monitoring, no automatic blocking. HTTP/authentication monitoring and daily security summaries are deferred. Network alerts use a rolling seven-day median with a 256 KiB/s floor and at least 1,000 five-minute samples; this is a heuristic, not DDoS classification.

## Local review (Mac)
Copy the release files into the feature/security-monitoring branch, preserving existing files. Review the diff and run:

```bash
python3 -m unittest discover -s tests -v
bash -n scripts/install-security.sh
bash -n scripts/uninstall-security.sh
```

## OCI installation
Extract the reviewed package into a new directory under the opc home directory. From that directory:

```bash
python3 -m unittest discover -s tests -v
sudo bash scripts/install-security.sh
```

Installer refuses to overwrite existing program/units, preserves existing config, and leaves timer disabled. On partial installation failure inspect output and paths before retrying. Check /etc/keepwatch/security.json interface and thresholds.

```bash
sudo systemctl start keepwatch-security.service
sudo journalctl -u keepwatch-security.service -n 20 --no-pager
sudo systemctl show keepwatch-security.service -p Result -p ExecMainStatus
```

Expected: Result=success, ExecMainStatus=0; first sample lacks counter-derived rates. To test Telegram without exposing credentials, create a temporary runtime-only drop-in while timer is disabled:

```bash
sudo mkdir -p /run/systemd/system/keepwatch-security.service.d
printf '[Service]\nExecStart=\nExecStart=/usr/bin/python3 /opt/keepwatch/security.py --test-alert\n' | sudo tee /run/systemd/system/keepwatch-security.service.d/90-test.conf >/dev/null
sudo systemctl daemon-reload
sudo systemctl start keepwatch-security.service
sudo journalctl -u keepwatch-security.service -n 20 --no-pager
sudo rm /run/systemd/system/keepwatch-security.service.d/90-test.conf
sudo systemctl daemon-reload
```

Confirm test notification in the alert chat. If delivery failed, inspect journal and resolve before enabling timer. A successful service exit alone does not guarantee delivery. Pending notifications retry on subsequent runs; at most 100 queued, oldest dropped on overflow; one attempted per run. Duplicate delivery is possible after an interrupted successful send.

```bash
sudo systemctl enable --now keepwatch-security.timer
sudo systemctl start keepwatch-security.service
systemctl list-timers --all | grep keepwatch-security
sudo journalctl -u keepwatch-security.service -n 30 --no-pager
sudo systemctl is-active keepwatch keepwatch-unifi
sudo docker ps
```

Timer runs 30 seconds after previous completion. Inspect state locally if needed; do not upload state or credentials. Review alert noise after seven days. No daily summary in this release.

## Rollback

```bash
sudo bash scripts/uninstall-security.sh
```

Only new units and code are removed. Configuration and state remain. Existing Keepwatch services are not restarted. Do not delete their directories.
