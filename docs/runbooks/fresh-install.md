# Fresh host monitoring install

Use the installer on a Linux host with systemd and Python 3.9 or later.
Choose the network interface you want to monitor from `ip -brief link`.
From the verified release checkout, review the plan and then apply it
with the same interface. Replace `eth0` if the host uses another name.

```sh
python3 scripts/install.py plan --interface eth0
sudo python3 scripts/install.py apply --interface eth0
```

Apply creates the service account and configuration, verifies a local sample
as the service user, and checks that the systemd units are inactive and the
timer is disabled. The local sample sends no alerts.

Run `keepwatch doctor` to check the installation again. A fresh install reports
`STAGED` and lists omitted modules as `NOT INSTALLED`.

Before enabling `keepwatch-security.timer`, configure `/etc/keepwatch/telegram.env`
with `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`. Keep the file root-owned
and mode `0600`. You can leave the install staged until you are ready to
start monitoring.

This installer is for fresh hosts. It stops if the service account,
application directory, configuration directory, state directory, or either
unit already exists.
