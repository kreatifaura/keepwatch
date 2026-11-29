# Security monitoring

Watches the host's CPU, available memory, root filesystem, swap, network
throughput and interface error and drop counters. It alerts when a value stays
above its warning or critical level, and again when it recovers. It never
changes the host.

| | |
|---|---|
| Unit | `keepwatch-security.service`, run by `keepwatch-security.timer` 30 seconds after each run ends |
| Runs as | `keepwatch` |
| Configuration | `/etc/keepwatch/security.json` (example: `config/security.example.json`) |
| State | `/var/lib/keepwatch-security` |
| Installed by | `scripts/install.py`, always |

## Configuration

`interface` is the network interface to watch; the installer sets it from
`--interface`. Each entry under `thresholds` has a `warning` and `critical`
level, a `recovery` level, and `seconds`, how long a value must stay past a
level before it alerts. CPU, memory, disk and swap are percentages.

Network alerts compare current throughput with a rolling seven-day median
(`rx_ratio`, `tx_ratio`). They need at least 1,000 five-minute samples first,
so expect no network alerts in the first few days, and they ignore traffic
below `network_floor_bytes_per_second` (256 KiB/s by default). This is a
heuristic for unusual traffic, not attack detection.

## Send a test alert

With the timer still disabled, add a temporary drop-in that runs the monitor
once with `--test-alert`, then remove it:

```bash
sudo mkdir -p /run/systemd/system/keepwatch-security.service.d
printf '[Service]\nExecStart=\nExecStart=/usr/bin/python3 /opt/keepwatch/security.py --test-alert\n' | sudo tee /run/systemd/system/keepwatch-security.service.d/90-test.conf >/dev/null
sudo systemctl daemon-reload
sudo systemctl start keepwatch-security.service
sudo rm /run/systemd/system/keepwatch-security.service.d/90-test.conf
sudo systemctl daemon-reload
```

A "TEST ONLY" message should reach your Telegram chat. If it doesn't, read
`sudo journalctl -u keepwatch-security.service -n 20 --no-pager` and fix that
before enabling the timer. Files under `/run` disappear at reboot, so a
forgotten drop-in can't stay.

The same method works for `keepwatch-traffic.service` (`traffic.py
--test-alert`) and `keepwatch-auth.service` (`auth.py --test-alert`).

## Enable and check

```bash
sudo systemctl enable --now keepwatch-security.timer
```

```bash
sudo /usr/local/bin/keepwatch security
```

The first sample has no rates yet, because rates need two readings.

## Delivery

Unsent alerts are kept with the monitor's state and retried on later runs,
one per run. Up to 100 are queued; beyond that the oldest are dropped. If a
send is interrupted after Telegram accepted it, the message can arrive twice.

## Turn it off

```bash
sudo systemctl disable --now keepwatch-security.timer
```

Configuration and state stay in place.
