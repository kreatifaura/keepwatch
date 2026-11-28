#!/usr/bin/env python3
"""Restore an independently copied backup into isolated Docker containers."""

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
spec = importlib.util.spec_from_file_location("backup", ROOT / "src/backup.py")
backup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backup)

FORBIDDEN_ROOTS = tuple(Path(value) for value in (
    "/mnt", "/opt", "/etc", "/var/lib", "/var/run", "/run",
))
SAFE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(arguments, **kwargs):
    return subprocess.run(arguments, check=True, **kwargs)


def copied_path(value):
    supplied = Path(value).absolute()
    require(
        not any(supplied == root or root in supplied.parents for root in FORBIDDEN_ROOTS),
        "Refusing live or system backup path",
    )
    try:
        path = supplied.resolve(strict=True)
    except FileNotFoundError as exc:
        raise RuntimeError("Backup copy does not exist") from exc
    require(path.is_dir(), "Backup copy must be a directory")
    resolved_forbidden = tuple(root.resolve(strict=False) for root in FORBIDDEN_ROOTS)
    require(
        not any(path == root or root in path.parents for root in resolved_forbidden),
        "Refusing live or system backup path",
    )
    return path


def manifest(path):
    backup.validate_backup(path)
    return json.loads(
        backup.read_regular(path / "manifest.json", backup.MAX_MANIFEST),
        object_pairs_hook=backup.unique_object,
    )


def image_for(data, application):
    expected = backup.TARGETS[application]
    matches = [
        item for item in data.get("containers", [])
        if isinstance(item, dict) and item.get("name") == expected
    ]
    require(len(matches) == 1, "Missing recorded database container identity")
    item = matches[0]
    require(type(item.get("image")) is str and item["image"], "Invalid image")
    require(
        type(item.get("image_id")) is str
        and re.fullmatch(r"sha256:[0-9a-f]{64}", item["image_id"]),
        "Invalid image identity",
    )
    return item["image"], item["image_id"]


def postgres_data_path(environment):
    require(
        isinstance(environment, list)
        and all(type(item) is str for item in environment),
        "Invalid image environment",
    )
    majors = [
        item.removeprefix("PG_MAJOR=")
        for item in environment
        if item.startswith("PG_MAJOR=")
    ]
    require(
        len(majors) == 1 and re.fullmatch(r"[1-9][0-9]?", majors[0]),
        "Missing or invalid PostgreSQL image major version",
    )
    return (
        "/var/lib/postgresql"
        if int(majors[0]) >= 18
        else "/var/lib/postgresql/data"
    )


class Rehearsal:
    def __init__(self, docker, path):
        self.docker = docker
        self.path = path
        self.containers = []

    def command(self, *arguments, **kwargs):
        return run([self.docker, *arguments], **kwargs)

    def cleanup(self):
        for name in reversed(self.containers):
            subprocess.run(
                [self.docker, "rm", "-f", name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )

    def start(self, image, image_id):
        inspected = self.command(
            "image", "inspect", image, "--format", "{{.Id}}",
            capture_output=True, text=True,
        ).stdout.strip()
        require(inspected == image_id, "Local image identity mismatch")
        environment = json.loads(self.command(
            "image", "inspect", image, "--format", "{{json .Config.Env}}",
            capture_output=True, text=True,
        ).stdout)
        data_path = postgres_data_path(environment)
        name = "keepwatch-copied-restore-" + uuid.uuid4().hex[:12]
        self.command(
            "run", "-d", "--name", name,
            "--network", "none",
            "--tmpfs", data_path + ":rw,nosuid,nodev,size=2g",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m",
            "-v", str(self.path) + ":/backup:ro",
            "-e", "POSTGRES_USER=rehearsal_admin",
            "-e", "POSTGRES_PASSWORD=synthetic-rehearsal-only",
            image,
            stdout=subprocess.DEVNULL,
        )
        self.containers.append(name)
        for _ in range(60):
            ready = subprocess.run(
                [self.docker, "exec", name, "pg_isready", "-U", "rehearsal_admin"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                check=False,
            )
            if ready.returncode == 0:
                return name
            time.sleep(1)
        raise RuntimeError("Disposable database did not become ready")

    def restore_application(self, data, application, databases):
        image, image_id = image_for(data, application)
        name = self.start(image, image_id)
        roles = self.path / (application + "-roles.sql")
        require(roles.name in data["files"], "Missing roles inventory")
        with roles.open("rb") as source:
            self.command(
                "exec", "-i", name, "psql", "-v", "ON_ERROR_STOP=1",
                "-U", "rehearsal_admin", stdin=source,
                stdout=subprocess.DEVNULL,
            )
        results = []
        for item in databases:
            database = item.get("database")
            filename = item.get("file")
            require(
                type(database) is str and SAFE_NAME.fullmatch(database),
                "Unsafe database name",
            )
            require(filename in data["files"], "Missing database inventory")
            if database != "postgres":
                self.command(
                    "exec", name, "createdb", "-U", "rehearsal_admin", database,
                    stdout=subprocess.DEVNULL,
                )
            with (self.path / filename).open("rb") as source:
                self.command(
                    "exec", "-i", name, "pg_restore", "-U", "rehearsal_admin",
                    "--exit-on-error", "-d", database, stdin=source,
                    stdout=subprocess.DEVNULL,
                )
            tables = self.command(
                "exec", name, "psql", "-U", "rehearsal_admin", "-d", database,
                "-At", "-c",
                "SELECT count(*) FROM pg_class WHERE relkind IN ('r','p') "
                "AND relnamespace NOT IN (SELECT oid FROM pg_namespace "
                "WHERE nspname LIKE 'pg_%' OR nspname='information_schema')",
                capture_output=True, text=True,
            ).stdout.strip()
            require(re.fullmatch(r"[0-9]+", tables) is not None, "Invalid query result")
            results.append({"database": database, "user_tables": int(tables)})
        return results


def verify_config(path, work):
    archive_path = path / "application-config.tar.gz"
    require(archive_path.is_file(), "Missing configuration archive")
    destination = work / "configuration"
    destination.mkdir()
    count = 0
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive.getmembers():
            member_path = Path(member.name)
            require(
                not member_path.is_absolute()
                and ".." not in member_path.parts
                and not member.issym()
                and not member.islnk()
                and (member.isdir() or member.isfile()),
                "Unsafe configuration archive member",
            )
            if member.isfile():
                count += 1
        require(count > 0, "Empty configuration archive")
        archive.extractall(destination)
    return count


def private_identity(value):
    path = Path(value).expanduser().resolve(strict=True)
    info = path.stat()
    require(path.is_file(), "age identity must be a file")
    require(info.st_mode & 0o077 == 0,
            "age identity must not be readable by group or others (chmod 600)")
    return path


def decrypt_copy(path, data, identity, work, age="age"):
    """Decrypt an encrypted copy into a private directory and verify it.

    Every file must decrypt to exactly the size and SHA-256 recorded when
    the backup was taken. Returns the decrypted directory and a manifest
    view that uses the decrypted file names.
    """
    destination = work / "decrypted"
    destination.mkdir(mode=0o700)
    files = {}
    for name, details in sorted(data["files"].items()):
        require(name.endswith(".age"), "Unencrypted file in encrypted backup")
        plain = name[:-len(".age")]
        require(Path(plain).name == plain and plain, "Unsafe backup filename")
        target = destination / plain
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as output:
            result = subprocess.run(
                [age, "-d", "-i", str(identity), str(path / name)],
                stdout=output, stderr=subprocess.DEVNULL, check=False,
            )
        require(result.returncode == 0, "Decryption failed: " + name)
        digest = hashlib.sha256()
        with target.open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
        size = target.stat().st_size
        require(
            size == details["plaintext_bytes"]
            and digest.hexdigest() == details["plaintext_sha256"],
            "Decrypted content does not match the backup record: " + name,
        )
        files[plain] = {"bytes": size, "sha256": digest.hexdigest()}
    view = dict(data)
    view["files"] = files
    view["databases"] = [
        dict(item, file=item["file"][:-len(".age")])
        for item in data["databases"]
    ]
    return destination, view


def main(argv=None):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("backup")
    parser.add_argument("--docker", default="docker")
    parser.add_argument(
        "--identity",
        help="age private key file; required for encrypted backups",
    )
    parser.add_argument("--age", default="age")
    args = parser.parse_args(argv)
    require(
        os.environ.get("KEEPWATCH_REAL_BACKUP_REHEARSAL") == "1",
        "Explicit real-backup rehearsal opt-in required",
    )
    require(shutil.which(args.docker) is not None, "Docker CLI unavailable")
    path = copied_path(args.backup)
    data = manifest(path)
    encrypted = data.get("format") == backup.FORMAT_ENCRYPTED
    if encrypted:
        require(args.identity, "Encrypted backup: pass --identity KEYFILE")
        require(shutil.which(args.age) is not None, "age CLI unavailable")
        identity = private_identity(args.identity)
    with tempfile.TemporaryDirectory(prefix="keepwatch-copied-restore-") as temporary:
        work = Path(temporary)
        os.chmod(work, 0o700)
        if encrypted:
            path, data = decrypt_copy(path, data, identity, work, args.age)
        return rehearse(args, path, data, work, encrypted)


def rehearse(args, path, data, work, encrypted):
    grouped = {}
    for item in data["databases"]:
        application = item.get("application")
        require(application in backup.TARGETS, "Unexpected backup application")
        grouped.setdefault(application, []).append(item)
    require(set(grouped) == set(backup.TARGETS), "Incomplete application backup")
    rehearsal = Rehearsal(args.docker, path)
    try:
        restored = {
            application: rehearsal.restore_application(data, application, items)
            for application, items in sorted(grouped.items())
        }
        config_work = work / "configuration-check"
        config_work.mkdir(mode=0o700)
        config_files = verify_config(path, config_work)
        print(json.dumps({
            "configuration_files": config_files,
            "databases": restored,
            "encrypted": encrypted,
            "result": "PASS",
            "scope": "independently copied artifact; isolated targets",
        }, indent=2, sort_keys=True))
    finally:
        rehearsal.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
