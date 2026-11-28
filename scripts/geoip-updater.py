#!/usr/bin/env python3
"""Guarded GeoLite2 updater primitives; publication remains disabled."""

import os
import json
import hashlib
import contextlib
import fcntl
import argparse
import secrets
import time
import sys
import re
import stat
import subprocess
from pathlib import Path


CLIENT = Path("/usr/bin/geoipupdate")
LOOKUP = Path("/usr/bin/mmdblookup")
CONFIG = Path("/etc/keepwatch/GeoIP.conf")
ENABLED = Path("/etc/keepwatch/geoip-update.enabled")
STATE_ROOT = Path("/var/lib/keepwatch-geoip-update")
JOURNAL = STATE_ROOT / "transaction.json"
STATUS = STATE_ROOT / "status.json"
LOCK = STATE_ROOT / "update.lock"
RETAINED = STATE_ROOT / "retained"
HISTORY = STATE_ROOT / "history"
GEOIP_ROOT = Path("/usr/share/GeoIP")
STAGING_ROOT = GEOIP_ROOT / ".keepwatch-staging"
COUNTRY = "GeoLite2-Country.mmdb"
ASN = "GeoLite2-ASN.mmdb"
PROVENANCE = "keepwatch-provenance.json"
CLIENT_LOCK = ".geoipupdate.lock"
TIMEOUT = 300
ITEMS = ("country", "asn", "provenance")
PHASES = {"PREPARED", "PUBLISHING", "COMPLETED", "RECOVERING", "RESTORED"}
STATUS_STATES = {"IDLE", "UPDATING", "CURRENT", "FAILED", "RECOVERED"}
STATUS_REASONS = {
    "none", "client", "inventory", "metadata", "publication", "recovery",
    "unsafe_state", "busy",
}

ACTIVE_PATHS = {
    "country": GEOIP_ROOT / COUNTRY,
    "asn": GEOIP_ROOT / ASN,
    "provenance": GEOIP_ROOT / PROVENANCE,
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def activation_enabled(path=ENABLED, production=True):
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    require(path.is_absolute() and stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o640,
            "Invalid GeoIP update activation marker")
    if production:
        require(info.st_uid == 0 and info.st_gid == 0,
                "Unsafe GeoIP update activation marker")
    return True


def transaction_paths(transaction_id, staging_root=STAGING_ROOT,
                      retained_root=RETAINED):
    require(isinstance(transaction_id, str)
            and re.fullmatch(r"[a-f0-9]{32}", transaction_id) is not None,
            "Invalid transaction identifier")
    staging = Path(staging_root) / transaction_id
    retained = Path(retained_root) / transaction_id
    return {
        "staging": {
            "country": staging / COUNTRY,
            "asn": staging / ASN,
            "provenance": staging / PROVENANCE,
        },
        "retained": {
            name: retained / name for name in ITEMS
        },
    }


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate journal key")
        result[key] = value
    return result


def identity(value):
    require(isinstance(value, dict) and set(value) == {
        "transaction_id", "country_sha256", "asn_sha256", "provenance_sha256",
        "previous_country_sha256", "previous_asn_sha256",
        "previous_provenance_sha256",
    }, "Invalid update identity")
    require(re.fullmatch(r"[a-f0-9]{32}", value["transaction_id"]) is not None,
            "Invalid transaction identifier")
    for name in ("country_sha256", "asn_sha256", "provenance_sha256"):
        require(re.fullmatch(r"[a-f0-9]{64}", value[name]) is not None,
                "Invalid update checksum")
    previous = (
        value["previous_country_sha256"],
        value["previous_asn_sha256"],
        value["previous_provenance_sha256"],
    )
    require(
        all(item is None for item in previous)
        or all(
            isinstance(item, str)
            and re.fullmatch(r"[a-f0-9]{64}", item) is not None
            for item in previous
        ),
        "Invalid previous update identity",
    )
    return dict(value)


def prepare(value, now):
    value = identity(value)
    require(type(now) in (int, float) and not isinstance(now, bool) and now >= 0,
            "Invalid transaction timestamp")
    return {
        "schema": 1, "phase": "PREPARED", "identity": value,
        "created_at": now, "updated_at": now, "next_index": 0,
        "published": [], "restored": [],
    }


def validate_journal(state):
    require(isinstance(state, dict) and set(state) == {
        "schema", "phase", "identity", "created_at", "updated_at",
        "next_index", "published", "restored"
    }, "Invalid update journal")
    require(state["schema"] == 1 and state["phase"] in PHASES,
            "Invalid update journal phase")
    identity(state["identity"])
    for name in ("created_at", "updated_at"):
        require(type(state[name]) in (int, float)
                and not isinstance(state[name], bool) and state[name] >= 0,
                "Invalid update journal timestamp")
    require(state["updated_at"] >= state["created_at"],
            "Invalid update journal ordering")
    require(type(state["next_index"]) is int
            and 0 <= state["next_index"] <= len(ITEMS),
            "Invalid update journal index")
    require(isinstance(state["published"], list)
            and state["published"] == list(ITEMS[:len(state["published"])]),
            "Invalid published inventory")
    require(isinstance(state["restored"], list)
            and state["restored"] == list(reversed(
                state["published"][-len(state["restored"]):]
            )) if state["restored"] else state["restored"] == [],
            "Invalid restored inventory")
    require(state["next_index"] == len(state["published"]),
            "Invalid update journal progress")
    if state["phase"] == "PREPARED":
        require(not state["published"] and not state["restored"],
                "Prepared journal contains progress")
    if state["phase"] == "COMPLETED":
        require(state["published"] == list(ITEMS),
                "Incomplete terminal publication")
    if state["phase"] == "RESTORED":
        require(state["restored"] == list(reversed(state["published"])),
                "Incomplete terminal restoration")
    return state


def encode_journal(state):
    validate_journal(state)
    return (json.dumps(state, sort_keys=True, separators=(",", ":")) + "\n").encode()


def decode_journal(raw):
    require(isinstance(raw, bytes) and len(raw) <= 16384,
            "Invalid update journal bytes")
    try:
        state = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Invalid update journal JSON")
    return validate_journal(state)


def journal_directory(path, production=True):
    path = Path(path)
    require(path.is_absolute(), "Journal directory must be absolute")
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_nlink >= 2,
            "Invalid journal directory")
    require(stat.S_IMODE(info.st_mode) == 0o700,
            "Unsafe journal directory mode")
    if production:
        require(info.st_uid == 0 and info.st_gid == 0,
                "Unsafe journal directory ownership")
    return path


def save_journal(path, state, production=True):
    raw = encode_journal(state)
    path = Path(path)
    parent = journal_directory(path.parent, production=production)
    if path.exists() or path.is_symlink():
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                "Unsafe existing journal")
        require(stat.S_IMODE(info.st_mode) == 0o600,
                "Unsafe existing journal mode")
        if production:
            require(info.st_uid == 0 and info.st_gid == 0,
                    "Unsafe existing journal ownership")
    temporary = parent / (path.name + ".tmp")
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    try:
        os.fchmod(descriptor, 0o600)
        if production:
            os.fchown(descriptor, 0, 0)
        total = 0
        while total < len(raw):
            written = os.write(descriptor, raw[total:])
            require(written > 0, "Journal write failed")
            total += written
        os.fsync(descriptor)
    except Exception:
        os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise
    else:
        os.close(descriptor)
    os.replace(temporary, path)
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return state


def load_journal(path, production=True):
    path = Path(path)
    journal_directory(path.parent, production=production)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            "Unsafe update journal")
    require(stat.S_IMODE(info.st_mode) == 0o600,
            "Unsafe update journal mode")
    if production:
        require(info.st_uid == 0 and info.st_gid == 0,
                "Unsafe update journal ownership")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        raw = os.read(descriptor, 16385)
        require(len(raw) <= 16384, "Update journal is oversized")
        after = os.fstat(descriptor)
        require((after.st_dev, after.st_ino, after.st_size)
                == (info.st_dev, info.st_ino, info.st_size),
                "Update journal changed during read")
    finally:
        os.close(descriptor)
    return decode_journal(raw)


def regular_identity(path, maximum=256 * 1024 * 1024, production=True):
    path = Path(path)
    try:
        before = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "Unsafe publication file")
    require(not before.st_mode & 0o022, "Writable publication file")
    if production:
        require(before.st_uid == 0 and before.st_gid == 0,
                "Unsafe publication ownership")
    require(0 < before.st_size <= maximum, "Invalid publication size")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        digest = hashlib.sha256()
        total = 0
        while True:
            block = os.read(descriptor, 1024 * 1024)
            if not block:
                break
            total += len(block)
            require(total <= maximum, "Publication file is oversized")
            digest.update(block)
        after = os.fstat(descriptor)
        require((after.st_dev, after.st_ino, after.st_size)
                == (before.st_dev, before.st_ino, before.st_size),
                "Publication file changed during read")
    finally:
        os.close(descriptor)
    return {"sha256": digest.hexdigest(), "size": total,
            "mode": stat.S_IMODE(before.st_mode)}


def retain_file(source, destination, expected_sha256, production=True):
    source = Path(source)
    destination = Path(destination)
    require(destination.is_absolute(), "Retained path must be absolute")
    before = regular_identity(source, production=production)
    require(before is not None and before["sha256"] == expected_sha256,
            "Previous publication identity mismatch")
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    target_fd = None
    try:
        target_fd = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        os.fchmod(target_fd, 0o600)
        if production:
            os.fchown(target_fd, 0, 0)
        while True:
            block = os.read(source_fd, 1024 * 1024)
            if not block:
                break
            view = memoryview(block)
            while view:
                written = os.write(target_fd, view)
                require(written > 0, "Retained publication write failed")
                view = view[written:]
        os.fsync(target_fd)
    finally:
        os.close(source_fd)
        if target_fd is not None:
            os.close(target_fd)
    after = regular_identity(source, production=production)
    retained = regular_identity(destination, production=production)
    require(after == before and retained is not None
            and retained["sha256"] == expected_sha256,
            "Previous publication changed during retention")
    return retained


def retain_previous(paths, directory, production=True):
    require(isinstance(paths, dict) and set(paths) == set(ITEMS),
            "Invalid previous publication paths")
    directory = Path(directory)
    require(directory.is_absolute(), "Retention path must be absolute")
    parent = directory.parent
    parent_info = parent.lstat()
    require(stat.S_ISDIR(parent_info.st_mode)
            and not parent_info.st_mode & 0o022,
            "Unsafe retention parent")
    if production:
        require(parent_info.st_uid == 0 and parent_info.st_gid == 0,
                "Unsafe retention ownership")
    identities = {
        name: regular_identity(path, production=production)
        for name, path in paths.items()
    }
    present = {name for name, value in identities.items() if value is not None}
    require(not present or present == set(ITEMS),
            "Incomplete previous publication")
    if not present:
        return {
            "previous_country_sha256": None,
            "previous_asn_sha256": None,
            "previous_provenance_sha256": None,
        }
    try:
        os.mkdir(directory, 0o700)
    except FileExistsError:
        pass
    info = directory.lstat()
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700,
            "Unsafe retention directory")
    if production:
        os.chown(directory, 0, 0)
    require(directory.stat().st_dev == parent.stat().st_dev,
            "Retention must remain on one filesystem")
    existing = list(directory.iterdir())
    require({item.name for item in existing} <= set(ITEMS),
            "Invalid retained preparation inventory")
    for item in existing:
        expected = identities[item.name]["sha256"]
        actual = regular_identity(item, production=production)
        require(actual is not None and actual["mode"] == 0o600
                and actual["sha256"] == expected,
                "Invalid retained preparation identity")
    for name in ITEMS:
        destination = directory / name
        if not destination.exists():
            retain_file(
                paths[name], destination,
                identities[name]["sha256"], production=production,
            )
    sync_directory(directory)
    sync_directory(parent)
    return {
        "previous_" + name + "_sha256": identities[name]["sha256"]
        for name in ITEMS
    }


def sync_directory(path):
    descriptor = os.open(Path(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def private_directory(path, production=True):
    path = Path(path)
    require(path.is_absolute(), "Private path must be absolute")
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_nlink >= 2,
            "Invalid private directory")
    require(stat.S_IMODE(info.st_mode) == 0o700,
            "Unsafe private directory mode")
    if production:
        require(info.st_uid == 0 and info.st_gid == 0,
                "Unsafe private directory ownership")
    return path


def ensure_private_directory(parent, name, production=True):
    parent = Path(parent)
    require(isinstance(name, str)
            and re.fullmatch(r"[A-Za-z0-9._-]{1,80}", name) is not None,
            "Invalid private directory name")
    info = parent.lstat()
    require(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022,
            "Unsafe private directory parent")
    if production:
        require(info.st_uid == 0 and info.st_gid == 0,
                "Unsafe private directory parent ownership")
    path = parent / name
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    return private_directory(path, production=production)


@contextlib.contextmanager
def updater_lock(path, production=True):
    path = Path(path)
    parent = private_directory(path.parent, production=production)
    descriptor = os.open(
        path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
    )
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                "Unsafe updater lock")
        require(stat.S_IMODE(info.st_mode) == 0o600,
                "Unsafe updater lock mode")
        if production:
            require(info.st_uid == 0 and info.st_gid == 0,
                    "Unsafe updater lock ownership")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("GeoIP update already running")
        sync_directory(parent)
        yield descriptor
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def retention_inventory(root, production=True):
    root = private_directory(root, production=production)
    result = []
    for directory in root.iterdir():
        info = directory.lstat()
        require(re.fullmatch(r"[a-f0-9]{32}", directory.name) is not None
                and stat.S_ISDIR(info.st_mode)
                and stat.S_IMODE(info.st_mode) == 0o700,
                "Unsafe retained transaction")
        if production:
            require(info.st_uid == 0 and info.st_gid == 0,
                    "Unsafe retained transaction ownership")
        entries = list(directory.iterdir())
        require({item.name for item in entries} == set(ITEMS),
                "Invalid retained transaction inventory")
        for item in entries:
            item_info = item.lstat()
            require(stat.S_ISREG(item_info.st_mode)
                    and item_info.st_nlink == 1
                    and stat.S_IMODE(item_info.st_mode) == 0o600,
                    "Unsafe retained publication")
            if production:
                require(item_info.st_uid == 0 and item_info.st_gid == 0,
                        "Unsafe retained publication ownership")
            regular_identity(item, production=production)
        result.append((info.st_mtime_ns, directory.name, directory))
    return sorted(result)


def prune_retained(root, keep=4, production=True):
    require(type(keep) is int and 1 <= keep <= 16,
            "Invalid retention bound")
    inventory = retention_inventory(root, production=production)
    removed = []
    for _, name, directory in inventory[:-keep]:
        for item in ITEMS:
            (directory / item).unlink()
        directory.rmdir()
        removed.append(name)
    if removed:
        sync_directory(root)
    return removed


def publish_bound(source, destination, new_sha256, previous_sha256,
                  mode=0o644, production=True):
    require(re.fullmatch(r"[a-f0-9]{64}", new_sha256) is not None,
            "Invalid new publication identity")
    require(previous_sha256 is None or
            re.fullmatch(r"[a-f0-9]{64}", previous_sha256) is not None,
            "Invalid previous publication identity")
    source = Path(source)
    destination = Path(destination)
    require(source.is_absolute() and destination.is_absolute(),
            "Publication paths must be absolute")
    source_identity = regular_identity(source, production=production)
    require(source_identity is not None
            and source_identity["sha256"] == new_sha256,
            "Staged publication identity mismatch")
    current = regular_identity(destination, production=production)
    if current is not None and current["sha256"] == new_sha256:
        return False
    if previous_sha256 is None:
        require(current is None, "Unexpected existing publication")
    else:
        require(current is not None and current["sha256"] == previous_sha256,
                "Existing publication identity mismatch")
    parent = destination.parent
    require(parent.is_dir() and source.stat().st_dev == parent.stat().st_dev,
            "Publication must remain on one filesystem")
    parent_info = parent.lstat()
    require(stat.S_ISDIR(parent_info.st_mode) and not parent_info.st_mode & 0o022,
            "Unsafe publication directory")
    if production:
        require(parent_info.st_uid == 0 and parent_info.st_gid == 0,
                "Unsafe publication directory ownership")
    temporary = parent / ("." + destination.name + ".keepwatch-new")
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    target_fd = None
    try:
        target_fd = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            mode,
        )
        os.fchmod(target_fd, mode)
        if production:
            os.fchown(target_fd, 0, 0)
        while True:
            block = os.read(source_fd, 1024 * 1024)
            if not block:
                break
            view = memoryview(block)
            while view:
                written = os.write(target_fd, view)
                require(written > 0, "Publication write failed")
                view = view[written:]
        os.fsync(target_fd)
    except Exception:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise
    finally:
        os.close(source_fd)
        if target_fd is not None:
            os.close(target_fd)
    # Recheck the destination immediately before replacement.
    rechecked = regular_identity(destination, production=production)
    if previous_sha256 is None:
        require(rechecked is None, "Publication changed before replacement")
    else:
        require(rechecked is not None and rechecked["sha256"] == previous_sha256,
                "Publication changed before replacement")
    os.replace(temporary, destination)
    sync_directory(parent)
    require(regular_identity(destination, production=production)["sha256"]
            == new_sha256, "Published identity mismatch")
    return True


def restore_bound(retained, destination, new_sha256, previous_sha256,
                  mode=0o644, production=True):
    destination = Path(destination)
    current = regular_identity(destination, production=production)
    if previous_sha256 is None:
        if current is None:
            return False
        require(current["sha256"] == new_sha256,
                "Changed publication blocks removal")
        destination.unlink()
        sync_directory(destination.parent)
        return True
    retained_identity = regular_identity(retained, production=production)
    require(retained_identity is not None
            and retained_identity["sha256"] == previous_sha256,
            "Retained publication identity mismatch")
    if current is not None and current["sha256"] == previous_sha256:
        return False
    require(current is not None and current["sha256"] == new_sha256,
            "Changed publication blocks restoration")
    return publish_bound(
        retained, destination, previous_sha256, new_sha256,
        mode=mode, production=production,
    )


def publish_transaction(state, publish, save, now, verify=None):
    validate_journal(state)
    require(state["phase"] in ("PREPARED", "PUBLISHING"),
            "Update is not publishable")
    state = json.loads(json.dumps(state))
    state["phase"] = "PUBLISHING"
    state["updated_at"] = now
    save(state)
    while state["next_index"] < len(ITEMS):
        item = ITEMS[state["next_index"]]
        # The durable index is the mutation intent. Publisher retry must verify
        # the exact bound identity and be idempotent.
        save(state)
        publish(item, state["identity"])
        state["published"].append(item)
        state["next_index"] += 1
        state["updated_at"] = now
        save(state)
    if verify is not None:
        require(callable(verify), "Invalid publication verifier")
        verify(state["identity"])
    state["phase"] = "COMPLETED"
    save(state)
    return validate_journal(state)


def recover_transaction(state, restore, save, now):
    validate_journal(state)
    require(state["phase"] in ("PUBLISHING", "RECOVERING"),
            "Update is not recoverable")
    state = json.loads(json.dumps(state))
    state["phase"] = "RECOVERING"
    state["updated_at"] = now
    save(state)
    pending = list(reversed(state["published"]))
    for item in pending[len(state["restored"]):]:
        save(state)
        restore(item, state["identity"])
        state["restored"].append(item)
        save(state)
    state["phase"] = "RESTORED"
    save(state)
    return validate_journal(state)


def recover_incomplete(state, restore, save, verify, write_status, now):
    validate_journal(state)
    require(state["phase"] in {"PUBLISHING", "RECOVERING"},
            "Update does not require recovery")
    require(all(callable(item) for item in (
        restore, save, verify, write_status
    )), "Invalid recovery callback")
    transaction_id = state["identity"]["transaction_id"]
    try:
        recovered = recover_transaction(state, restore, save, now)
        verify(recovered["identity"])
        write_status(status_document(
            "RECOVERED", "recovery", now, transaction_id
        ))
        return recovered
    except Exception:
        write_status(status_document(
            "FAILED", "recovery", now, transaction_id
        ))
        raise


def execute_transaction(state, publish, restore, save, load,
                        verify_new, verify_previous, write_status, now):
    validate_journal(state)
    require(state["phase"] == "PREPARED", "Update is not prepared")
    require(all(callable(item) for item in (
        publish, restore, save, load, verify_new,
        verify_previous, write_status,
    )), "Invalid update callback")
    transaction_id = state["identity"]["transaction_id"]
    write_status(status_document(
        "UPDATING", "none", now, transaction_id
    ))
    try:
        completed = publish_transaction(
            state, publish, save, now, verify=verify_new
        )
    except Exception:
        current = load()
        try:
            recover_incomplete(
                current, restore, save, verify_previous,
                write_status, now,
            )
        except Exception as recovery_error:
            raise RuntimeError("GeoIP update recovery failed") from recovery_error
        raise
    write_status(status_document(
        "CURRENT", "none", now, transaction_id
    ))
    return completed


def trusted_file(path, mode, executable=False):
    path = Path(path)
    info = path.lstat()
    require(path.is_absolute(), "Path must be absolute")
    require(stat.S_ISREG(info.st_mode), "Trusted path must be a regular file")
    require(info.st_uid == 0 and info.st_nlink == 1, "Unsafe trusted identity")
    require(stat.S_IMODE(info.st_mode) == mode, "Unsafe trusted mode")
    if executable:
        require(bool(info.st_mode & 0o111), "Trusted executable is not executable")
    return path


def read_config(path=CONFIG):
    path = trusted_file(path, 0o600)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        require(info.st_size <= 4096, "GeoIP configuration is oversized")
        raw = os.read(descriptor, 4097)
    finally:
        os.close(descriptor)
    require(len(raw) <= 4096, "GeoIP configuration is oversized")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("Invalid GeoIP configuration")
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        require(len(parts) == 2 and parts[0] not in values,
                "Invalid GeoIP configuration")
        values[parts[0]] = parts[1].strip()
    require(set(values) == {"AccountID", "LicenseKey", "EditionIDs"},
            "Invalid GeoIP configuration fields")
    require(re.fullmatch(r"[1-9][0-9]{0,19}", values["AccountID"]) is not None,
            "Invalid GeoIP account identifier")
    require(re.fullmatch(r"[A-Za-z0-9_]{12,128}", values["LicenseKey"]) is not None,
            "Invalid GeoIP license credential")
    require(values["EditionIDs"].split() == ["GeoLite2-Country", "GeoLite2-ASN"],
            "Invalid GeoIP edition inventory")
    return True


def client_command(staging, config=CONFIG):
    staging = Path(staging)
    require(staging.is_absolute(), "Staging path must be absolute")
    return [str(CLIENT), "-f", str(config), "-d", str(staging)]


def run_client(staging, config=CONFIG, runner=subprocess.run):
    trusted_file(CLIENT, 0o755, executable=True)
    read_config(config)
    result = runner(
        client_command(staging, config), stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        timeout=TIMEOUT, check=False,
    )
    require(result.returncode == 0, "GeoIP update client failed")
    return True


def staged_databases(staging, production=True):
    staging = Path(staging)
    info = staging.lstat()
    require(stat.S_ISDIR(info.st_mode)
            and (not production or info.st_uid == 0),
            "Invalid GeoIP staging directory")
    entries = list(staging.iterdir())
    names = {item.name for item in entries}
    require(names <= {COUNTRY, ASN, CLIENT_LOCK},
            "Invalid GeoIP staging inventory")
    lock = staging / CLIENT_LOCK
    if CLIENT_LOCK in names:
        directory_descriptor = os.open(
            staging, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        lock_descriptor = None
        try:
            lock_descriptor = os.open(
                CLIENT_LOCK, os.O_RDONLY | os.O_NOFOLLOW,
                dir_fd=directory_descriptor,
            )
            lock_info = os.fstat(lock_descriptor)
            require(
                stat.S_ISREG(lock_info.st_mode)
                and stat.S_IMODE(lock_info.st_mode) == 0o600
                and lock_info.st_nlink == 1
                and lock_info.st_size == 0,
                "Unsafe GeoIP client bookkeeping",
            )
            if production:
                require(lock_info.st_uid == 0 and lock_info.st_gid == 0,
                        "Unsafe GeoIP client bookkeeping ownership")
            os.unlink(CLIENT_LOCK, dir_fd=directory_descriptor)
            os.fsync(directory_descriptor)
        finally:
            if lock_descriptor is not None:
                os.close(lock_descriptor)
            os.close(directory_descriptor)
        entries = list(staging.iterdir())
    require({item.name for item in entries} == {COUNTRY, ASN},
            "Invalid GeoIP staging inventory")
    result = {}
    for item in entries:
        info = item.lstat()
        require(stat.S_ISREG(info.st_mode)
                and (not production or info.st_uid == 0)
                and info.st_nlink == 1 and not info.st_mode & 0o022,
                "Unsafe staged GeoIP database")
        result[item.name] = item
    return result


def parse_metadata(output):
    require(isinstance(output, str) and len(output) <= 16384,
            "Invalid MMDB metadata")
    types = re.findall(r"^\s*Type:\s*([^\r\n]{1,80})\s*$", output, re.MULTILINE)
    epochs = re.findall(r"^\s*Build epoch:\s*([0-9]{1,20})\s+\(", output,
                        re.MULTILINE)
    require(len(types) == 1 and len(epochs) == 1,
            "Invalid MMDB metadata")
    return {"edition": types[0], "build_epoch": int(epochs[0])}


def inspect_database(path, address, runner=subprocess.run):
    trusted_file(LOOKUP, 0o755, executable=True)
    result = runner(
        [str(LOOKUP), "--file", str(path), "--ip", address, "--verbose"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=10,
        check=False,
    )
    require(result.returncode == 0, "MMDB metadata inspection failed")
    return parse_metadata(result.stdout)


def provenance_document(country, asn, country_metadata, asn_metadata,
                        production=True):
    records = {}
    for name, path, metadata, edition, destination in (
        ("country", country, country_metadata, "GeoLite2-Country", COUNTRY),
        ("asn", asn, asn_metadata, "GeoLite2-ASN", ASN),
    ):
        require(isinstance(metadata, dict)
                and set(metadata) == {"edition", "build_epoch"}
                and metadata["edition"] == edition
                and type(metadata["build_epoch"]) is int
                and metadata["build_epoch"] >= 0,
                "Invalid staged database metadata")
        file_identity = regular_identity(path, production=production)
        require(file_identity is not None, "Missing staged database")
        records[name] = {
            "path": "/usr/share/GeoIP/" + destination,
            "edition": edition,
            "sha256": file_identity["sha256"],
            "size": file_identity["size"],
            "build_epoch": metadata["build_epoch"],
        }
    return {
        "schema": 1,
        "provider": "MaxMind",
        "license": "GeoLite2-EULA",
        "databases": records,
    }


def provenance_bytes(data):
    require(isinstance(data, dict), "Invalid provenance document")
    raw = (json.dumps(
        data, sort_keys=True, separators=(",", ":"), allow_nan=False
    ) + "\n").encode("utf-8")
    require(len(raw) <= 16384, "Provenance document is oversized")
    return raw


def write_staged_provenance(path, data, production=True):
    raw = provenance_bytes(data)
    path = Path(path)
    parent = private_directory(path.parent, production=production)
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644
    )
    try:
        os.fchmod(descriptor, 0o644)
        if production:
            os.fchown(descriptor, 0, 0)
        total = 0
        while total < len(raw):
            written = os.write(descriptor, raw[total:])
            require(written > 0, "Provenance write failed")
            total += written
        os.fsync(descriptor)
    except Exception:
        os.close(descriptor)
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        raise
    else:
        os.close(descriptor)
    sync_directory(parent)
    return regular_identity(path, production=production)


def verify_bound_paths(paths, value, previous=False, production=True):
    require(isinstance(paths, dict) and set(paths) == set(ITEMS),
            "Invalid publication paths")
    value = identity(value)
    prefix = "previous_" if previous else ""
    expected = {
        name: value[prefix + name + "_sha256"] for name in ITEMS
    }
    if all(item is None for item in expected.values()):
        require(all(
            regular_identity(path, production=production) is None
            for path in paths.values()
        ), "Unexpected prior publication")
        return True
    for name, path in paths.items():
        actual = regular_identity(path, production=production)
        require(actual is not None and actual["sha256"] == expected[name],
                "Published identity mismatch: " + name)
    return True


def filesystem_callbacks(staging, retained, active=None, production=True):
    active = dict(ACTIVE_PATHS if active is None else active)
    require(all(
        isinstance(mapping, dict) and set(mapping) == set(ITEMS)
        for mapping in (staging, retained, active)
    ), "Invalid publication mapping")

    def publish(item, value):
        require(item in ITEMS, "Invalid publication item")
        return publish_bound(
            staging[item], active[item],
            value[item + "_sha256"],
            value["previous_" + item + "_sha256"],
            production=production,
        )

    def restore(item, value):
        require(item in ITEMS, "Invalid restoration item")
        return restore_bound(
            retained[item], active[item],
            value[item + "_sha256"],
            value["previous_" + item + "_sha256"],
            production=production,
        )

    def verify_new(value):
        return verify_bound_paths(
            active, value, production=production
        )

    def verify_previous(value):
        return verify_bound_paths(
            active, value, previous=True, production=production
        )

    return publish, restore, verify_new, verify_previous


def previous_hashes(active=None, production=True):
    active = dict(ACTIVE_PATHS if active is None else active)
    require(set(active) == set(ITEMS), "Invalid active publication mapping")
    identities = {
        name: regular_identity(path, production=production)
        for name, path in active.items()
    }
    present = {name for name, value in identities.items() if value is not None}
    require(not present or present == set(ITEMS),
            "Incomplete active GeoIP publication")
    return {
        "previous_" + name + "_sha256": (
            identities[name]["sha256"] if present else None
        )
        for name in ITEMS
    }


def prepare_filesystem_transaction(
    staging_directory, country_metadata, asn_metadata,
    transaction_id, now, journal_path=JOURNAL,
    active=None, retained_root=RETAINED, production=True,
):
    active = dict(ACTIVE_PATHS if active is None else active)
    paths = transaction_paths(
        transaction_id, Path(staging_directory).parent, retained_root
    )
    require(Path(staging_directory) == paths["staging"]["country"].parent,
            "Invalid transaction staging directory")
    databases = staged_databases(staging_directory, production=production)
    previous = previous_hashes(active, production=production)
    document = provenance_document(
        databases[COUNTRY], databases[ASN],
        country_metadata, asn_metadata, production=production,
    )
    write_staged_provenance(
        paths["staging"]["provenance"], document,
        production=production,
    )
    value = {"transaction_id": transaction_id}
    for name, path in paths["staging"].items():
        value[name + "_sha256"] = regular_identity(
            path, production=production
        )["sha256"]
    value.update(previous)
    state = prepare(value, now)
    save_journal(journal_path, state, production=production)
    retained = retain_previous(
        active,
        paths["retained"]["country"].parent,
        production=production,
    )
    require(retained == {
        key: value[key] for key in retained
    }, "Retained publication identity mismatch")
    return state


def ensure_prepared_filesystem(
    state, staging_root=STAGING_ROOT, retained_root=RETAINED,
    active=None, production=True,
):
    validate_journal(state)
    require(state["phase"] == "PREPARED", "Update is not prepared")
    active = dict(ACTIVE_PATHS if active is None else active)
    value = state["identity"]
    paths = transaction_paths(
        value["transaction_id"], staging_root, retained_root
    )
    verify_bound_paths(
        paths["staging"], value, production=production
    )
    verify_bound_paths(
        active, value, previous=True, production=production
    )
    retained = retain_previous(
        active, paths["retained"]["country"].parent,
        production=production,
    )
    require(retained == {
        key: value[key] for key in retained
    }, "Retained publication identity mismatch")
    return paths


def cleanup_staging(state, staging_root=STAGING_ROOT, production=True):
    validate_journal(state)
    require(state["phase"] in {"COMPLETED", "RESTORED"},
            "Update is not terminal")
    value = state["identity"]
    directory = transaction_paths(
        value["transaction_id"], staging_root, RETAINED
    )["staging"]["country"].parent
    try:
        info = directory.lstat()
    except FileNotFoundError:
        return []
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700,
            "Unsafe staging directory")
    if production:
        require(info.st_uid == 0 and info.st_gid == 0,
                "Unsafe staging directory ownership")
    expected_names = {
        "country": COUNTRY,
        "asn": ASN,
        "provenance": PROVENANCE,
    }
    by_filename = {filename: name for name, filename in expected_names.items()}
    entries = list(directory.iterdir())
    require({item.name for item in entries} <= set(by_filename),
            "Foreign staging residue")
    for item in entries:
        name = by_filename[item.name]
        actual = regular_identity(item, production=production)
        require(actual is not None
                and actual["sha256"] == value[name + "_sha256"],
                "Staging residue identity mismatch")
    removed = []
    for item in entries:
        item.unlink()
        removed.append(item.name)
    directory.rmdir()
    sync_directory(Path(staging_root))
    return sorted(removed)


def reconcile_staging_root(
    staging_root=STAGING_ROOT, live_state=None, production=True
):
    staging_root = private_directory(
        staging_root, production=production
    )
    live_transaction = None
    if live_state is not None:
        validate_journal(live_state)
        live_transaction = live_state["identity"]["transaction_id"]
    allowed = {COUNTRY, ASN, PROVENANCE}
    removable = []
    for directory in staging_root.iterdir():
        info = directory.lstat()
        require(
            re.fullmatch(r"[a-f0-9]{32}", directory.name) is not None
            and stat.S_ISDIR(info.st_mode)
            and stat.S_IMODE(info.st_mode) == 0o700,
            "Unsafe staging transaction",
        )
        if production:
            require(info.st_uid == 0 and info.st_gid == 0,
                    "Unsafe staging transaction ownership")
        entries = list(directory.iterdir())
        require({item.name for item in entries} <= allowed,
                "Foreign pre-journal staging residue")
        for item in entries:
            item_info = item.lstat()
            require(
                stat.S_ISREG(item_info.st_mode)
                and item_info.st_nlink == 1
                and not item_info.st_mode & 0o022,
                "Unsafe pre-journal staging file",
            )
            if production:
                require(item_info.st_uid == 0 and item_info.st_gid == 0,
                        "Unsafe pre-journal staging ownership")
            regular_identity(item, production=production)
        if directory.name != live_transaction:
            removable.append((directory, entries))
    removed = []
    for directory, entries in removable:
        for item in entries:
            item.unlink()
        directory.rmdir()
        removed.append(directory.name)
    if removed:
        sync_directory(staging_root)
    return sorted(removed)


def archive_terminal_journal(
    journal_path, state, history_root=HISTORY, production=True
):
    validate_journal(state)
    require(state["phase"] in {"COMPLETED", "RESTORED"},
            "Update is not terminal")
    journal_path = Path(journal_path)
    history_root = private_directory(history_root, production=production)
    destination = history_root / (
        state["identity"]["transaction_id"] + ".json"
    )
    raw = encode_journal(state)
    try:
        descriptor = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
    except FileExistsError:
        require(
            load_journal(destination, production=production) == state,
            "Conflicting terminal update history",
        )
    else:
        try:
            os.fchmod(descriptor, 0o600)
            if production:
                os.fchown(descriptor, 0, 0)
            total = 0
            while total < len(raw):
                written = os.write(descriptor, raw[total:])
                require(written > 0, "Terminal history write failed")
                total += written
            os.fsync(descriptor)
        except Exception:
            os.close(descriptor)
            try:
                destination.unlink()
            except FileNotFoundError:
                pass
            raise
        else:
            os.close(descriptor)
        sync_directory(history_root)
        require(load_journal(destination, production=production) == state,
                "Terminal history verification failed")
    require(load_journal(journal_path, production=production) == state,
            "Live terminal journal changed")
    journal_path.unlink()
    sync_directory(journal_path.parent)
    return destination


def reconcile_terminal(
    journal_path, state, staging_root=STAGING_ROOT,
    history_root=HISTORY, production=True,
):
    cleanup_staging(
        state, staging_root=staging_root, production=production
    )
    return archive_terminal_journal(
        journal_path, state, history_root=history_root,
        production=production,
    )


def status_document(state, reason, updated_at, transaction_id=None):
    require(state in STATUS_STATES, "Invalid update status")
    require(reason in STATUS_REASONS, "Invalid update reason")
    require(type(updated_at) in (int, float)
            and not isinstance(updated_at, bool) and updated_at >= 0,
            "Invalid update status timestamp")
    require(transaction_id is None or (
        isinstance(transaction_id, str)
        and re.fullmatch(r"[a-f0-9]{32}", transaction_id) is not None
    ), "Invalid status transaction")
    require(
        (state in {"IDLE", "UPDATING", "CURRENT"} and reason == "none")
        or (state == "FAILED" and reason != "none")
        or (state == "RECOVERED" and reason == "recovery"),
        "Invalid status reason",
    )
    return {
        "schema": 1,
        "state": state,
        "reason": reason,
        "updated_at": updated_at,
        "transaction_id": transaction_id,
    }


def save_status(path, data, production=True):
    status_document(
        data.get("state"), data.get("reason"),
        data.get("updated_at"), data.get("transaction_id"),
    )
    require(set(data) == {
        "schema", "state", "reason", "updated_at", "transaction_id"
    } and data["schema"] == 1, "Invalid status fields")
    raw = (json.dumps(
        data, sort_keys=True, separators=(",", ":"), allow_nan=False
    ) + "\n").encode("utf-8")
    require(len(raw) <= 4096, "Update status is oversized")
    path = Path(path)
    parent = path.parent
    info = parent.lstat()
    require(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022,
            "Unsafe status directory")
    if production:
        require(info.st_uid == 0 and info.st_gid == 0,
                "Unsafe status ownership")
    temporary = parent / ("." + path.name + ".tmp")
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644
    )
    try:
        os.fchmod(descriptor, 0o644)
        if production:
            os.fchown(descriptor, 0, 0)
        total = 0
        while total < len(raw):
            written = os.write(descriptor, raw[total:])
            require(written > 0, "Update status write failed")
            total += written
        os.fsync(descriptor)
    except Exception:
        os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise
    else:
        os.close(descriptor)
    os.replace(temporary, path)
    sync_directory(parent)
    return data


def load_status(path=STATUS, production=True):
    path = Path(path)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == 0o644
            and info.st_size <= 4096,
            "Unsafe update status")
    if production:
        require(info.st_uid == 0 and info.st_gid == 0,
                "Unsafe update status ownership")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        raw = os.read(descriptor, 4097)
    finally:
        os.close(descriptor)
    require(len(raw) <= 4096, "Update status is oversized")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Invalid update status")
    require(isinstance(data, dict) and set(data) == {
        "schema", "state", "reason", "updated_at", "transaction_id"
    } and data.get("schema") == 1, "Invalid status fields")
    status_document(
        data["state"], data["reason"], data["updated_at"],
        data["transaction_id"],
    )
    return data


def update_layout(state_root=STATE_ROOT, geoip_root=GEOIP_ROOT,
                  production=True):
    state_root = private_directory(state_root, production=production)
    geoip_root = Path(geoip_root)
    info = geoip_root.lstat()
    require(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022,
            "Unsafe GeoIP root")
    if production:
        require(info.st_uid == 0 and info.st_gid == 0,
                "Unsafe GeoIP root ownership")
    return {
        "state": state_root,
        "retained": ensure_private_directory(
            state_root, "retained", production=production
        ),
        "history": ensure_private_directory(
            state_root, "history", production=production
        ),
        "staging": ensure_private_directory(
            geoip_root, ".keepwatch-staging", production=production
        ),
    }


def run_once(
    *, now=None, transaction_id=None, production=True,
    state_root=STATE_ROOT, geoip_root=GEOIP_ROOT,
    config=CONFIG, enabled_path=ENABLED,
    client=run_client, inspector=inspect_database,
):
    if production:
        require(os.geteuid() == 0, "GeoIP update requires root")
    now = time.time() if now is None else now
    require(type(now) in (int, float) and not isinstance(now, bool) and now >= 0,
            "Invalid update time")
    layout = update_layout(
        state_root=state_root, geoip_root=geoip_root,
        production=production,
    )
    journal_path = layout["state"] / JOURNAL.name
    status_path = layout["state"] / STATUS.name
    lock_path = layout["state"] / LOCK.name
    active = {
        "country": Path(geoip_root) / COUNTRY,
        "asn": Path(geoip_root) / ASN,
        "provenance": Path(geoip_root) / PROVENANCE,
    }

    def write_status(data):
        return save_status(status_path, data, production=production)

    with updater_lock(lock_path, production=production):
        try:
            state = load_journal(journal_path, production=production)
        except FileNotFoundError:
            state = None
        reconcile_staging_root(
            layout["staging"], state, production=production
        )
        if state is not None:
            value = state["identity"]
            paths = transaction_paths(
                value["transaction_id"], layout["staging"],
                layout["retained"],
            )
            publish, restore, verify_new, verify_previous = (
                filesystem_callbacks(
                    paths["staging"], paths["retained"], active,
                    production=production,
                )
            )
            if state["phase"] == "PREPARED":
                ensure_prepared_filesystem(
                    state, layout["staging"], layout["retained"],
                    active, production=production,
                )
                state = execute_transaction(
                    state, publish, restore,
                    lambda value: save_journal(
                        journal_path, value, production=production
                    ),
                    lambda: load_journal(
                        journal_path, production=production
                    ),
                    verify_new, verify_previous, write_status, now,
                )
            elif state["phase"] in {"PUBLISHING", "RECOVERING"}:
                state = recover_incomplete(
                    state, restore,
                    lambda value: save_journal(
                        journal_path, value, production=production
                    ),
                    verify_previous, write_status, now,
                )
            require(state["phase"] in {"COMPLETED", "RESTORED"},
                    "Unsupported live update phase")
            reconcile_terminal(
                journal_path, state, layout["staging"],
                layout["history"], production=production,
            )
            prune_retained(layout["retained"], production=production)
            return status_document(
                "CURRENT" if state["phase"] == "COMPLETED" else "RECOVERED",
                "none" if state["phase"] == "COMPLETED" else "recovery",
                now, value["transaction_id"],
            )
        if not activation_enabled(enabled_path, production=production):
            data = status_document("IDLE", "none", now)
            write_status(data)
            return data
        transaction_id = transaction_id or secrets.token_hex(16)
        paths = transaction_paths(
            transaction_id, layout["staging"], layout["retained"]
        )
        staging = ensure_private_directory(
            layout["staging"], transaction_id, production=production
        )
        try:
            client(staging, config)
        except Exception:
            write_status(status_document(
                "FAILED", "client", now, transaction_id
            ))
            raise
        try:
            databases = staged_databases(staging, production=production)
        except Exception:
            write_status(status_document(
                "FAILED", "inventory", now, transaction_id
            ))
            raise
        try:
            country_metadata = inspector(databases[COUNTRY], "8.8.8.8")
            asn_metadata = inspector(databases[ASN], "8.8.8.8")
        except Exception:
            write_status(status_document(
                "FAILED", "metadata", now, transaction_id
            ))
            raise
        try:
            state = prepare_filesystem_transaction(
                staging, country_metadata, asn_metadata,
                transaction_id, now, journal_path, active,
                layout["retained"], production,
            )
            ensure_prepared_filesystem(
                state, layout["staging"], layout["retained"],
                active, production=production,
            )
        except Exception:
            write_status(status_document(
                "FAILED", "unsafe_state", now, transaction_id
            ))
            raise
        publish, restore, verify_new, verify_previous = filesystem_callbacks(
            paths["staging"], paths["retained"], active,
            production=production,
        )
        completed = execute_transaction(
            state, publish, restore,
            lambda value: save_journal(
                journal_path, value, production=production
            ),
            lambda: load_journal(journal_path, production=production),
            verify_new, verify_previous, write_status, now,
        )
        reconcile_terminal(
            journal_path, completed, layout["staging"],
            layout["history"], production=production,
        )
        prune_retained(layout["retained"], production=production)
        return load_status(status_path, production=production)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="keepwatch-geoip-update", allow_abbrev=False
    )
    parser.add_argument("command", choices=("run", "status"))
    arguments = parser.parse_args(argv)
    if arguments.command == "status":
        try:
            data = load_status()
        except (OSError, ValueError):
            data = status_document("IDLE", "none", 0)
        print(json.dumps(data, sort_keys=True, separators=(",", ":")))
        return 0
    try:
        run_once()
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
        print("GeoIP update failed", file=sys.stderr)
        return 1
    print("GeoIP update completed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

