# Backups

Nightly backups of PostgreSQL databases running in Docker, together with
their application folders, encrypted with [age](https://age-encryption.org)
to public keys only. The private key never reaches the monitored host, so
neither the backup disk nor the host itself can read the backups. A health
check and a daily backup report alert you if a backup is missing, late or
damaged.

| | |
|---|---|
| Units | `keepwatch-backup.timer` (01:30), `keepwatch-backup-check.timer` (every 30 minutes), `keepwatch-backup-report.timer` (08:00), in your chosen time zone |
| Runs as | root (`keepwatch-backup` is not sandboxed yet) |
| Configuration | `/etc/keepwatch/backup.json`, `/etc/keepwatch/backup-recipients.txt` |
| Installed by | `scripts/install.py --backup-config ./backup.json` |

## What a backup contains

- For each target, a database dump, its role definitions and an archive of
  the target's folder. All of them are streamed straight into `age`; no
  plain copy is written to disk. Files are named `*.age`.
- Each dump is checked with `pg_restore --list` while it streams.
- `manifest.json` stays readable. It records the public keys used, and the
  size and SHA-256 of every file, both encrypted and original. That way the
  health check works without the key, and a restore can prove it got back
  exactly what was saved.
- A backup fails, and alerts, if `/usr/bin/age` or the recipients file is
  missing, invalid or not owned by root. It never falls back to plain files.

**Retention.** After each successful backup, completed backups that started
more than 14 days ago are deleted, except the newest valid one. Interrupted
`.partial` folders are removed after two days. Nothing else in the folder
is touched.

## 1. Write `backup.json`

Create it before running the installer, and pass it with `--backup-config`
to both `plan` and `apply`:

```json
{
  "mount": "/srv/archive",
  "destination": "/srv/archive/keepwatch-backups",
  "targets": {
    "app": {
      "container": "app-postgres",
      "path": "/srv/app",
      "layout": "tree"
    }
  }
}
```

- `mount` is a mounted filesystem for backups. Use a separate disk or
  volume: a backup on the same disk as the server is lost with it.
  `destination` must be a folder directly inside it. `findmnt` lists mounts.
- Each of the 1 to 16 targets has a label (lowercase letters, digits and
  `-`), the name of the target's PostgreSQL container, and the application
  folder to archive. `sudo docker ps --format '{{.Names}}  {{.Image}}'` lists
  containers.
- **The container name must stay the same.** Some platforms, Coolify among
  them, add a deploy timestamp to app container names, so the name changes on
  every redeploy and the next backup fails. Use a database whose container has
  a fixed name, or that platform's own database backups.
- `layout` is `tree`, which archives the whole folder, or `pangolin`, for a
  [Pangolin](https://github.com/fosrl/pangolin) install. `pangolin` keeps its
  configuration folder and top-level YAML and environment files, and leaves
  out Traefik logs.

The installer copies the file to `/etc/keepwatch/backup.json` and sets the
backup unit's mount dependency to your `mount`.

## 2. Create the key pair (on your own computer, once)

```bash
mkdir -p ~/.config/keepwatch && chmod 700 ~/.config/keepwatch
age-keygen -o ~/.config/keepwatch/backup-identity.txt
chmod 600 ~/.config/keepwatch/backup-identity.txt
age-keygen -y ~/.config/keepwatch/backup-identity.txt
```

The last command prints the public key (`age1…`), which isn't secret. Keep a
second copy of the private key somewhere safe, encrypted with a passphrase
(`age -p`), and the passphrase in your password manager. **If every copy of
the private key is lost, every backup is permanently unreadable.** Never copy
it to the monitored host, the portal host or Git.

## 3. Prepare the host

Install `age` from your distribution (on RHEL-family systems it is in EPEL).
Then add your public key:

```bash
echo 'age1…your public key…' | sudo tee /etc/keepwatch/backup-recipients.txt >/dev/null
sudo chown root:root /etc/keepwatch/backup-recipients.txt
sudo chmod 0644 /etc/keepwatch/backup-recipients.txt
```

On SELinux hosts, also run `sudo restorecon -v` on the file. It may list up
to ten public keys, one per line; lines starting with `#` are comments. Check
that both are owned by root:

```bash
ls -l /usr/bin/age /etc/keepwatch/backup-recipients.txt
```

## 4. First backup

Mount the backup disk, then run one backup by hand (it can take several
minutes):

```bash
sudo systemctl start keepwatch-backup.service
systemctl show -p Result,ExecMainStatus keepwatch-backup.service
```

Expect `Result=success`. The newest folder in your destination should hold
only `*.age` files and `manifest.json`. Then run the health check and enable
the timers:

```bash
sudo systemctl start keepwatch-backup-check.service
sudo /usr/local/bin/keepwatch backup
```

```bash
sudo systemctl enable --now keepwatch-backup.timer keepwatch-backup-check.timer keepwatch-backup-report.timer
```

## 5. Prove a restore

A backup that has never been restored is a hope. On your own computer, with
Docker, copy one backup folder off the host, then:

```bash
KEEPWATCH_REAL_BACKUP_REHEARSAL=1 python3 scripts/rehearse-copied-backup.py /path/to/copied/BACKUP_DIR --identity ~/.config/keepwatch/backup-identity.txt
```

It decrypts into a private temporary folder, checks every file against the
manifest, restores into containers without networking using the PostgreSQL
images recorded in the manifest, and deletes the decrypted copy afterwards.
It ends with `"result": "PASS"` and `"encrypted": true`. Its output names
your databases and tables, so don't share or commit it.

To try the restore steps first with made-up data only:

```bash
KEEPWATCH_BACKUP_REHEARSAL=1 scripts/rehearse-backup-restore.sh
```

## Turn it off

```bash
sudo systemctl disable --now keepwatch-backup.timer keepwatch-backup-check.timer keepwatch-backup-report.timer
```

Existing backups stay where they are.
