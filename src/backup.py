#!/usr/bin/python3
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import security
import notifications

UTC = dt.timezone.utc
MOUNT = Path("/mnt/roms")
ROOT = MOUNT / "keepwatch-backups"
STATE = Path("/var/lib/keepwatch-backup/state.json")
TARGETS = {
    "authentik": "authentik-postgresql-1",
    "pangolin": "postgres",
}
SOURCES = {
    "authentik": (Path("/opt/authentik"), "tree"),
    "pangolin": (Path("/opt/pangolin"), "pangolin"),
}
CONFIG = Path("/etc/keepwatch/backup.json")
MAX_MANIFEST = 1024 * 1024
MAX_BACKUP_FILES = 1000

# Backups are encrypted with age to public keys only. The private key never
# reaches this host, so a stolen backup volume, or this host itself, cannot
# read them. Restores decrypt on the operator's machine.
AGE = Path("/usr/bin/age")
RECIPIENTS = Path("/etc/keepwatch/backup-recipients.txt")
AGE_RECIPIENT = re.compile(r"age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}")
AGE_HEADER = b"age-encryption.org/v1\n"
MAX_RECIPIENTS = 10
FORMAT_ENCRYPTED = 2
RETENTION_DAYS = 14
PARTIAL_RETENTION_DAYS = 2
CHUNK = 1024 * 1024
PROCESS_TIMEOUT = 600


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate manifest key")
        result[key] = value
    return result


def read_regular(path, limit, *, root_owned=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as source:
        before = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or not 0 < before.st_size <= limit
            or (root_owned and (before.st_uid != 0 or before.st_mode & 0o022))
        ):
            raise ValueError("Unsafe backup file")
        raw = source.read(limit + 1)
        after = os.fstat(source.fileno())
    if (
        len(raw) != before.st_size
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
        or before.st_ctime_ns != after.st_ctime_ns
    ):
        raise ValueError("Backup file changed during read")
    return raw


def config_path(value):
    if not isinstance(value, str):
        raise ValueError("Backup paths must be absolute")
    path = Path(value)
    if (not path.is_absolute() or path.anchor != "/" or path == path.parent
            or ".." in path.parts or str(path) != value or not value.isprintable()):
        raise ValueError("Backup paths must be absolute and canonical")
    return path


def load_settings(path):
    return parse_settings(read_regular(path, 16384, root_owned=True))


def parse_settings(raw):
    data = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(data, dict) or set(data) != {"mount", "destination", "targets"}:
        raise ValueError("Invalid backup settings")
    mount = config_path(data["mount"])
    destination = config_path(data["destination"])
    if destination.parent != mount:
        raise ValueError("Backup destination must be a direct child of its mount")
    targets = data["targets"]
    if not isinstance(targets, dict) or not 0 < len(targets) <= 16:
        raise ValueError("Configure between one and sixteen backup targets")
    containers, sources = {}, {}
    for label, target in targets.items():
        if (not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", label)
                or not isinstance(target, dict)
                or set(target) != {"container", "path", "layout"}):
            raise ValueError("Invalid backup target")
        container = target["container"]
        layout = target["layout"]
        source = config_path(target["path"])
        if (not isinstance(container, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", container)
                or layout not in ("tree", "pangolin")
                or source == destination or source in destination.parents
                or destination in source.parents):
            raise ValueError("Invalid backup target configuration")
        containers[label] = container
        sources[label] = (source, layout)
    return mount, destination, containers, sources


def validate_destination(mount, destination):
    for path in (*reversed(mount.parents), mount, destination):
        try:
            info = path.lstat()
        except FileNotFoundError:
            if path == destination:
                return
            raise
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022):
            raise ValueError("Unsafe backup destination path")


def valid_digest(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def verify_file(path, details, encrypted=False):
    expected = {"bytes", "sha256"}
    if encrypted:
        expected |= {"plaintext_bytes", "plaintext_sha256"}
    if (
        type(details) is not dict
        or set(details) != expected
        or type(details["bytes"]) is not int
        or details["bytes"] <= 0
        or not valid_digest(details["sha256"])
        or (encrypted and (
            type(details["plaintext_bytes"]) is not int
            or details["plaintext_bytes"] <= 0
            or not valid_digest(details["plaintext_sha256"])
        ))
    ):
        raise ValueError("Invalid backup file identity")

    flags = os.O_RDONLY | os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags)
    digest = hashlib.sha256()
    with os.fdopen(fd, "rb") as source:
        before = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size != details["bytes"]
        ):
            raise ValueError("Unsafe backup payload")
        first = True
        for chunk in iter(lambda: source.read(CHUNK), b""):
            if first and encrypted and not chunk.startswith(AGE_HEADER):
                raise ValueError("Backup payload is not age-encrypted")
            first = False
            digest.update(chunk)
        after = os.fstat(source.fileno())
    if (
        before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
        or before.st_ctime_ns != after.st_ctime_ns
        or digest.hexdigest() != details["sha256"]
    ):
        raise ValueError("Backup payload verification failed")


def validate_backup(path):
    path = Path(path)
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or not re.fullmatch(r"\d{8}T\d{6}\.\d{6}Z", path.name)
    ):
        raise ValueError("Invalid backup directory")

    manifest = json.loads(
        read_regular(path / "manifest.json", MAX_MANIFEST),
        object_pairs_hook=unique_object,
    )
    if type(manifest) is not dict:
        raise ValueError("Invalid backup manifest")

    completed = dt.datetime.fromisoformat(manifest["completed_utc"])
    if completed.tzinfo is None:
        raise ValueError("Backup completion timezone required")

    encrypted = manifest.get("format") == FORMAT_ENCRYPTED
    if encrypted:
        encryption = manifest.get("encryption")
        if (
            type(encryption) is not dict
            or encryption.get("tool") != "age"
            or type(encryption.get("recipients")) is not list
            or not encryption["recipients"]
            or not all(
                type(item) is str and AGE_RECIPIENT.fullmatch(item)
                for item in encryption["recipients"]
            )
        ):
            raise ValueError("Invalid backup encryption record")
    elif "format" in manifest:
        raise ValueError("Unsupported backup format")

    files = manifest["files"]
    databases = manifest["databases"]
    if (
        type(files) is not dict
        or not files
        or len(files) > MAX_BACKUP_FILES
        or type(databases) is not list
        or not databases
    ):
        raise ValueError("Invalid backup inventory")

    for filename, details in files.items():
        if (
            type(filename) is not str
            or not filename
            or Path(filename).name != filename
            or filename == "manifest.json"
            or (encrypted and not filename.endswith(".age"))
        ):
            raise ValueError("Unsafe backup filename")
        verify_file(path / filename, details, encrypted)

    for database in databases:
        if (
            type(database) is not dict
            or type(database.get("file")) is not str
            or database["file"] not in files
        ):
            raise ValueError("Invalid database backup inventory")

    return completed

def utc():
    return dt.datetime.now(UTC)

def save(s):
    temporary = STATE.with_suffix(".tmp")
    with temporary.open("w") as output:
        json.dump(s, output, indent=2)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, STATE)

def queue(s, message):
    timestamp = notifications.timestamp(utc().timestamp())
    s["outbox"].append((message + "\n\n" + timestamp)[:3900])

def incident(s, key, bad, detail):
    active = s["incidents"].get(key, False)
    if bad and not active:
        queue(s, "🚨 Backup Keepwatch — " + key + "\n" + detail)
    elif active and not bad:
        queue(s, "✅ Backup Keepwatch recovered — " + key + "\n" + detail)
    s["incidents"][key] = bool(bad)

def deliver(s):
    env = {}
    for line in Path("/etc/keepwatch/telegram.env").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip().strip("\"'")
    while s["outbox"]:
        if not security.deliver(
            s,STATE,
            token=env.get("TELEGRAM_BOT_TOKEN"),
            chat=env.get("TELEGRAM_CHAT_ID"),
            timeout=15,save=lambda _path,value: save(value),
        ):
            return

def run(arguments, **kwargs):
    try:
        return subprocess.run(
            arguments, check=True, timeout=600,
            stderr=subprocess.PIPE, **kwargs
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(
            "Command failed: " + arguments[0]
            + " (exit " + str(exc.returncode) + ")"
        ) from None

def database(container, command, *arguments, **kwargs):
    return run(exec_arguments(container, command, *arguments), **kwargs)

def trusted_regular(path, executable=False):
    info = os.lstat(path)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o022
        or info.st_nlink != 1
        or (executable and not info.st_mode & 0o111)
    ):
        raise RuntimeError("Untrusted backup encryption file: " + str(path))


def load_recipients(path=RECIPIENTS, root_owned=True):
    """Public age recipients, one per line; comments and blank lines allowed."""
    try:
        if root_owned:
            trusted_regular(path)
        raw = read_regular(path, 64 * 1024)
        lines = raw.decode("ascii").splitlines()
    except (OSError, ValueError, UnicodeDecodeError):
        raise RuntimeError(
            "Backup encryption key missing or unreadable: " + str(path)
        ) from None
    recipients = [
        line.strip() for line in lines
        if line.strip() and not line.strip().startswith("#")
    ]
    if (
        not 0 < len(recipients) <= MAX_RECIPIENTS
        or not all(AGE_RECIPIENT.fullmatch(item) for item in recipients)
        or len(set(recipients)) != len(recipients)
    ):
        raise RuntimeError("Backup encryption key invalid: " + str(path))
    return recipients


class AgeOutput:
    """Write-only stream that age-encrypts into a new private file.

    Records the size and SHA-256 of the plaintext it received, so a restore
    can prove the decrypted bytes are exactly what was backed up.
    """

    def __init__(self, destination, recipients, age=None):
        age = AGE if age is None else age
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        self.destination = Path(destination)
        self.fd = os.open(self.destination, flags, 0o600)
        arguments = [str(age)]
        for recipient in recipients:
            arguments += ["-r", recipient]
        self.process = subprocess.Popen(
            arguments, stdin=subprocess.PIPE, stdout=self.fd,
            stderr=subprocess.DEVNULL,
        )
        self.digest = hashlib.sha256()
        self.total = 0
        self.closed = False

    def write(self, chunk):
        self.digest.update(chunk)
        self.total += len(chunk)
        self.process.stdin.write(chunk)
        return len(chunk)

    def abort(self):
        if not self.closed:
            self.closed = True
            self.process.kill()
            self.process.wait()
            os.close(self.fd)

    def close(self):
        self.closed = True
        try:
            self.process.stdin.close()
            code = self.process.wait(timeout=PROCESS_TIMEOUT)
            os.fsync(self.fd)
        finally:
            os.close(self.fd)
        if code != 0:
            raise RuntimeError("Backup encryption failed (exit " + str(code) + ")")
        with self.destination.open("rb") as written:
            if not written.read(len(AGE_HEADER)) == AGE_HEADER:
                raise RuntimeError("Backup encryption produced no age file")
        if self.total == 0:
            raise RuntimeError("Empty backup stream: " + self.destination.name)
        return {
            "plaintext_bytes": self.total,
            "plaintext_sha256": self.digest.hexdigest(),
        }


def exec_arguments(container, command, *arguments):
    shell = (
        'export PGPASSWORD="${POSTGRES_PASSWORD:-}"; '
        'exec ' + command + ' -U "${POSTGRES_USER:-postgres}" "$@"'
    )
    return (
        ["docker", "exec", container, "sh", "-c", shell, "backup"]
        + list(arguments)
    )


def stream_encrypted(producer, destination, recipients, validator=None):
    """Encrypt a command's output straight to disk; plaintext never lands.

    The optional validator receives the same bytes on stdin (for example
    pg_restore --list) and must exit successfully. It may stop reading early.
    """
    output = AgeOutput(destination, recipients)
    source = check = None
    try:
        source = subprocess.Popen(
            producer, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        if validator is not None:
            check = subprocess.Popen(
                validator, stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        checking = check is not None
        for chunk in iter(lambda: source.stdout.read(CHUNK), b""):
            output.write(chunk)
            if checking:
                try:
                    check.stdin.write(chunk)
                except BrokenPipeError:
                    checking = False
        source.stdout.close()
        if check is not None:
            try:
                check.stdin.close()
            except BrokenPipeError:
                pass
        if source.wait(timeout=PROCESS_TIMEOUT) != 0:
            raise RuntimeError("Command failed: " + producer[0]
                               + " (exit " + str(source.returncode) + ")")
        if check is not None and check.wait(timeout=PROCESS_TIMEOUT) != 0:
            raise RuntimeError("Backup validation failed: " + validator[0]
                               + " (exit " + str(check.returncode) + ")")
        return output.close()
    except BaseException:
        output.abort()
        for process in (source, check):
            if process is not None and process.poll() is None:
                process.kill()
                process.wait()
        raise


def create_backup():
    if not os.path.ismount(MOUNT):
        raise RuntimeError(str(MOUNT) + " is not mounted")
    if shutil.disk_usage(MOUNT).free < 5 * 1024**3:
        raise RuntimeError("Backup volume has less than 5 GiB free")
    try:
        trusted_regular(AGE, executable=True)
    except OSError:
        raise RuntimeError("age is not installed at " + str(AGE)) from None
    recipients = load_recipients()

    ROOT.mkdir(mode=0o700, exist_ok=True)
    os.chmod(ROOT, 0o700)
    timestamp = utc().strftime("%Y%m%dT%H%M%S.%fZ")
    staging = ROOT / (timestamp + ".partial")
    staging.mkdir(mode=0o700)

    manifest = {
        "format": FORMAT_ENCRYPTED,
        "encryption": {"tool": "age", "recipients": recipients},
        "started_utc": timestamp,
        "scope": "PostgreSQL and configuration for " + ", ".join(TARGETS),
        "databases": [],
        "containers": [],
        "files": {},
        "validation": (
            "Dumps checked with pg_restore --list while streaming; files "
            "age-encrypted before reaching disk; restore needs the private key"
        ),
    }
    plaintext = {}

    for label, container in TARGETS.items():
        print("Backing up:", label, flush=True)
        result = run(
            ["docker", "inspect", container],
            stdout=subprocess.PIPE, text=True,
        )
        info = json.loads(result.stdout)[0]
        manifest["containers"].append({
            "name": container,
            "image": info["Config"]["Image"],
            "image_id": info["Image"],
        })

        result = database(
            container, "psql", "-d", "postgres", "-At",
            "-c", "SELECT datname FROM pg_database "
                  "WHERE NOT datistemplate ORDER BY datname",
            stdout=subprocess.PIPE, text=True,
        )
        names = result.stdout.splitlines()
        if not names:
            raise RuntimeError("No databases found for " + label)

        filename = label + "-roles.sql.age"
        plaintext[filename] = stream_encrypted(
            exec_arguments(container, "pg_dumpall", "--globals-only"),
            staging / filename, recipients,
        )

        for index, name in enumerate(names, start=1):
            filename = label + "-database-" + str(index) + ".dump.age"
            plaintext[filename] = stream_encrypted(
                exec_arguments(
                    container, "pg_dump", "--dbname", name,
                    "--format=custom", "--lock-wait-timeout=30s",
                ),
                staging / filename, recipients,
                validator=["docker", "exec", "-i", container,
                           "pg_restore", "--list"],
            )
            manifest["databases"].append({
                "application": label, "database": name, "file": filename,
            })

    filename = "application-config.tar.gz.age"
    output = AgeOutput(staging / filename, recipients)
    try:
        with tarfile.open(fileobj=output, mode="w|gz") as archive:
            for label, (source, layout) in SOURCES.items():
                add_config_tree(archive, label, source, layout)
    except BaseException:
        output.abort()
        raise
    plaintext[filename] = output.close()

    for path in sorted(staging.iterdir()):
        digest = hashlib.sha256()
        with path.open("rb") as source:
            for chunk in iter(lambda: source.read(CHUNK), b""):
                digest.update(chunk)
        manifest["files"][path.name] = dict(
            bytes=path.stat().st_size,
            sha256=digest.hexdigest(),
            **plaintext[path.name],
        )

    manifest["completed_utc"] = utc().isoformat()
    (staging / "manifest.json").write_text(json.dumps(manifest, indent=2))
    completed = ROOT / timestamp
    staging.rename(completed)
    validate_backup(completed)
    print("BACKUP SUCCESS:", completed, flush=True)
    return str(completed)


def add_config_tree(archive, label, source, layout):
    if layout == "tree":
        archive.add(source, arcname=label)
        return

    prefix = label + "/config/traefik/logs"

    def filter_logs(member):
        if member.name == prefix or member.name.startswith(prefix + "/"):
            return None
        return member

    archive.add(source / "config", arcname=label + "/config", filter=filter_logs)
    for path in sorted(source.iterdir()):
        if path.is_file() and (
            path.suffix in (".yml", ".yaml")
            or path.name == ".env"
            or path.name.startswith(".env.")
        ):
            archive.add(path, arcname=label + "/" + path.name)


def backup_started(name):
    match = re.fullmatch(r"(\d{8}T\d{6}\.\d{6}Z)(\.partial)?", name)
    if match is None:
        return None, False
    started = dt.datetime.strptime(
        match.group(1), "%Y%m%dT%H%M%S.%fZ"
    ).replace(tzinfo=UTC)
    return started, match.group(2) is not None


def prune(now=None, keep_days=RETENTION_DAYS):
    """Delete backups older than keep_days; never the newest valid one.

    Interrupted .partial directories are removed after two days. Anything
    that is not a Keepwatch backup directory is left alone.
    """
    now = utc() if now is None else now
    if not ROOT.exists():
        return []
    latest = latest_backup()
    keep = latest[1] if latest else None
    removed = []
    for path in sorted(ROOT.iterdir()):
        if path.is_symlink() or not path.is_dir() or path.parent != ROOT:
            continue
        started, partial = backup_started(path.name)
        if started is None:
            continue
        limit = PARTIAL_RETENTION_DAYS if partial else keep_days
        if started >= now - dt.timedelta(days=limit) or path == keep:
            continue
        shutil.rmtree(path)
        removed.append(path.name)
    return removed

def latest_backup():
    candidates = []
    if not ROOT.exists():
        return None
    for path in ROOT.iterdir():
        if (
            path.is_symlink() or not path.is_dir()
            or not re.fullmatch(r"\d{8}T\d{6}\.\d{6}Z", path.name)
        ):
            continue
        try:
            completed = validate_backup(path)
            if completed > utc() + dt.timedelta(minutes=5):
                continue
            candidates.append((completed, path))
        except Exception:
            continue
    return max(candidates, key=lambda item: item[0]) if candidates else None

def assess(s, report=False):
    mounted = os.path.ismount(MOUNT)
    incident(s, "Backup volume unavailable", not mounted,
             str(MOUNT) + " must be mounted before backup jobs can run.")

    latest = latest_backup() if mounted else None
    age = (utc() - latest[0]).total_seconds() / 3600 if latest else None
    if mounted:
        incident(
            s, "Backup missing or overdue",
            age is None or age > 30,
            "Latest valid completed backup age: "
            + ("unknown" if age is None else f"{age:.1f} hours")
            + ". Threshold: 30 hours.",
        )
        free = shutil.disk_usage(MOUNT).free / 1024**3
        incident(s, "Backup volume low space", free < 5,
                 f"Available: {free:.1f} GiB. Minimum: 5 GiB.")

    failed = s.get("job_status") in ("FAILED", "RUNNING")
    incident(
        s, "Backup job failed or interrupted", failed,
        s.get("job_detail", "Previous run did not finish.")
        if s.get("job_status") != "RUNNING"
        else "Previous run did not record completion.",
    )

    root_usage = shutil.disk_usage("/")
    root_percent = root_usage.used / root_usage.total * 100
    incident(s, "Root disk space", root_percent >= 90,
             f"Root filesystem usage: {root_percent:.1f}%.")

    try:
        from publish_health import publish
        publish('backup', {'mounted': mounted, 'age_hours': age,
                           'job_status': s.get('job_status','UNKNOWN'),
                           'active_incidents': sum(bool(v) for v in s['incidents'].values())})
    except Exception as exc:
        print('Backup summary unavailable:', type(exc).__name__, flush=True)
    if report and not Path("/etc/keepwatch/disable-legacy-daily-report").exists():
        active = [key for key, value in s["incidents"].items() if value]
        queue(s,
            "📋 Backup Keepwatch — daily report\n"
            "Scope: local Authentik and Pangolin application backups\n"
            "Last completion: "
            + (latest[0].astimezone(notifications.display_timezone()).strftime("%Y-%m-%d %H:%M %Z")
               if latest else "UNKNOWN")
            + "\nBackup age: "
            + (f"{age:.1f} hours" if age is not None else "UNKNOWN")
            + "\nRoot disk usage: " + f"{root_percent:.1f}%"
            + "\nActive alerts: " + (", ".join(active) or "None")
            + "\nOCI volume backups and Home Assistant: not integrated yet."
        )

def main():
    global MOUNT, ROOT, TARGETS, SOURCES
    os.umask(0o077)
    action = sys.argv[1] if len(sys.argv) > 1 else "check"
    if action not in ("backup", "check", "report"):
        raise SystemExit("Use backup, check or report")
    lock = (STATE.parent / "lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("Another backup task is running; skipping this invocation.")
        return

    try:
        settings = load_settings(CONFIG)
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        raise SystemExit("Invalid backup.json: " + type(exc).__name__) from None
    else:
        mount, destination, _, _ = settings
        if os.path.ismount(mount):
            try:
                validate_destination(mount, destination)
            except (OSError, ValueError):
                raise SystemExit("Unsafe configured backup destination") from None
        MOUNT, ROOT, TARGETS, SOURCES = settings

    s = json.loads(STATE.read_text()) if STATE.exists() else {
        "outbox": [], "incidents": {},
    }
    exit_code = 0
    if action == "backup":
        s.update(job_status="RUNNING", job_detail="Backup started")
        save(s)
        try:
            location = create_backup()
            s.update(job_status="SUCCESS", job_detail=location)
            try:
                removed = prune()
                print("Retention removed:", len(removed), flush=True)
                incident(s, "Backup retention cleanup failed", False,
                         "Backups older than 14 days are being removed.")
            except Exception as exc:
                incident(s, "Backup retention cleanup failed", True,
                         "Old backups were not removed: "
                         + type(exc).__name__ + ".")
        except Exception as exc:
            detail = (
                str(exc) if isinstance(exc, RuntimeError)
                else type(exc).__name__
            )
            s.update(job_status="FAILED", job_detail=detail)
            print("BACKUP FAILED:", detail, flush=True)
            exit_code = 1

    assess(s, report=action == "report")
    save(s)
    deliver(s)
    raise SystemExit(exit_code)

if __name__ == "__main__":
    main()
