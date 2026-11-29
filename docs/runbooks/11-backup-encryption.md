# Backup encryption and retention

Nightly Authentik and Pangolin backups are encrypted with
[age](https://age-encryption.org) to a public key. The private key lives only
on the operator's Mac and NAS, so the backup volume and the monitored host
cannot read the backups. Backups older than 14 days are deleted
automatically.

## What changes

- Database dumps, role definitions and the configuration archive are
  streamed straight into `age`; no plain copy is written to disk. Files are
  named `*.age`.
- Each dump is still checked with `pg_restore --list` while it streams.
- `manifest.json` stays readable. It records the public key used and, for
  every file, the size and SHA-256 of both the encrypted file and the
  original data, so the health check works without the key and a restore can
  prove it recovered exactly what was saved.
- A backup fails and alerts if `/usr/bin/age` or
  `/etc/keepwatch/backup-recipients.txt` is missing, invalid, or not
  root-owned. It never falls back to writing plain files.
- After each successful backup, completed backups that started more than 14
  days ago are deleted, except the newest valid one. Interrupted `.partial`
  directories are removed after two days. Other entries are left alone.
- Existing unencrypted backups stay valid for the health check and age out
  under the same 14-day rule. **Backups already older than 14 days are deleted
  by the first successful run.**

## Backup locations and targets

The backup commands accept a root-owned
`/etc/keepwatch/backup.json` (mode `0600`). With no file, the managed
host uses its original settings. A custom profile can look like this:

```json
{
  "mount": "/srv/archive",
  "destination": "/srv/archive/guardian-backups",
  "targets": {
    "app": {
      "container": "app-postgres",
      "path": "/srv/app",
      "layout": "tree"
    }
  }
}
```

Use absolute paths and a dedicated destination directly under the mount.
The destination is shared by backup creation, health checks, and retention.
`tree` archives the target directory under its label. The `pangolin` layout
keeps the configuration directory and top-level YAML and environment files,
excluding Traefik logs. The backup service's mount dependency must match
the selected mount before enabling it. The production unit still names the
existing host mount. The standalone installer generates a mount dependency
from the profile supplied with `--backup-config`.

## 1. Create the key pair (Mac, once)

```bash
brew install age
mkdir -p ~/.config/keepwatch && chmod 700 ~/.config/keepwatch
age-keygen -o ~/.config/keepwatch/backup-identity.txt
chmod 600 ~/.config/keepwatch/backup-identity.txt
age-keygen -y ~/.config/keepwatch/backup-identity.txt
```

The last command prints the public key (`age1…`). It is not secret.

The Mac copy is a plain file readable only by your user, protected at rest by
FileVault. Never copy the private key to the monitored host, the portal host,
or Git.

## 2. Protected copy on the NAS

Encrypt the key file with a passphrase, then copy the result to the NAS:

```bash
age -p -o ~/backup-identity.txt.age ~/.config/keepwatch/backup-identity.txt
```

Store the passphrase in your password manager. Copy
`~/backup-identity.txt.age` to the NAS, then delete the local copy of that
file. To use the NAS copy, decrypt it first to a private file:

```bash
(umask 077 && age -d -o ~/restore-identity.txt /path/on/nas/backup-identity.txt.age)
```

**If both the Mac file and the NAS copy (or its passphrase) are lost, every
encrypted backup is permanently unrecoverable.**

## 3. Prepare the monitored host (before deploying the release)

```bash
sudo dnf install -y age
```

```bash
echo 'age1…your public key…' | sudo tee /etc/keepwatch/backup-recipients.txt >/dev/null && sudo chown root:root /etc/keepwatch/backup-recipients.txt && sudo chmod 0644 /etc/keepwatch/backup-recipients.txt && sudo restorecon -v /etc/keepwatch/backup-recipients.txt
```

Check both:

```bash
ls -l /usr/bin/age /etc/keepwatch/backup-recipients.txt
```

Both must be owned by `root root`. The file may list up to ten public keys,
one per line; lines starting with `#` are comments.

## 4. Deploy

`src/backup.py` is release-managed. Deploy it with the next Keepwatch release
through the Release Manager; do not copy it by hand. Before deploying, note
how many backups exist and which are older than 14 days:

```bash
sudo ls /mnt/roms/keepwatch-backups
```

## 5. Verify the first encrypted backup

```bash
sudo systemctl start keepwatch-backup.service
```

This takes several minutes. Then:

```bash
systemctl show -p Result,ExecMainStatus keepwatch-backup.service
```

```bash
sudo ls -l "/mnt/roms/keepwatch-backups/$(sudo ls /mnt/roms/keepwatch-backups | grep -v partial | sort | tail -1)"
```

Expect `Result=success`, and only `*.age` files plus `manifest.json`. Then run
the health check:

```bash
sudo systemctl start keepwatch-backup-check.service; systemctl show -p Result keepwatch-backup-check.service
```

## 6. Restore rehearsal (Mac)

Copy one backup off the host into a folder outside `/mnt`, `/opt`, `/etc`,
`/var/lib` and `/run`, then run the rehearsal. It needs Docker and the exact
PostgreSQL images recorded in the manifest.

```bash
KEEPWATCH_REAL_BACKUP_REHEARSAL=1 python3 scripts/rehearse-copied-backup.py /path/to/copied/BACKUP_DIR --identity ~/.config/keepwatch/backup-identity.txt
```

The rehearsal decrypts into a private temporary directory, checks every file
against its recorded size and SHA-256, restores into network-isolated
containers, and deletes the decrypted copy afterwards. It prints
`"result": "PASS"` and `"encrypted": true`.

## Rollback

If encrypted backups fail, the backup alert fires. Restore the previous
Keepwatch release through the Release Manager; earlier releases write
unencrypted backups and ignore the recipients file.
