"""Opt-in atomic publication for sanitized schema-v3 status snapshots.

The caller supplies an already collected snapshot and a pre-authorized fixed
directory. This module starts no observer, service, or schedule.
"""
from __future__ import annotations

import json
import fcntl
import math
import os
import re
import secrets
import stat
import time

SCHEMA_VERSION = 3
SNAPSHOT_NAME = "lido-status-v3.json"
MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
MAX_PENDING_STATUS_ENTRIES = 8192
MAX_ERROR_CODES = 4096
LOCK_NAME = ".lido-status-v3.lock"
LOCK_WAIT_SECONDS = 5.0
MAX_READER_AGE_SECONDS = 3600
_CODE = re.compile(r"[a-z0-9_]{1,80}\Z")
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}\Z")
_REPOSITORY = re.compile(r"[a-z0-9.-]+(?::[0-9]{1,5})?/[a-z0-9._/-]+\Z")


class SnapshotPublicationError(ValueError):
    """Publication failed before replacement; inspect ``replacement_state``."""

    replacement_state = "not_replaced"


class SnapshotDurabilityUncertain(SnapshotPublicationError):
    """Replacement or its durability could not be confirmed.

    ``replacement_state`` is ``durability_uncertain`` when replace returned but
    directory fsync failed, or ``outcome_uncertain`` if replace raised and the
    resulting directory state could not be inspected. Do not blindly retry.
    """

    replacement_state = "durability_uncertain"


def _keys(value, expected, where):
    if not isinstance(value, dict) or set(value) != expected:
        raise SnapshotPublicationError(f"invalid {where} fields")


def _number(value, where, *, nullable=False, integer=False):
    if nullable and value is None:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SnapshotPublicationError(f"invalid {where}")
    if integer and (not isinstance(value, int) or value < 0):
        raise SnapshotPublicationError(f"invalid {where}")
    if isinstance(value, float) and not math.isfinite(value):
        raise SnapshotPublicationError(f"invalid {where}")


def validate_snapshot(snapshot):
    """Validate the collector's complete, allowlisted v3 shape and bounds."""
    _keys(snapshot, {"schema_version", "observed_at", "service", "boot", "reconciliation",
                    "database", "pending_counts", "supervisors", "event_integration", "errors"}, "snapshot")
    if type(snapshot["schema_version"]) is not int or snapshot["schema_version"] != SCHEMA_VERSION:
        raise SnapshotPublicationError("unsupported schema version")
    _number(snapshot["observed_at"], "observed_at")
    for name in ("service", "boot", "reconciliation"):
        item = snapshot[name]
        _keys(item, {"state", "observed_at", "age_seconds", "freshness"} |
              ({"boot_enabled", "restart_count"} if name == "service" else
               {"enabled"} if name == "boot" else {"last_success_at", "cycle_count", "version"}), name)
        states = {"healthy", "active", "inactive", "failed", "unknown"}
        if (not isinstance(item["state"], str) or item["state"] not in states or
                not isinstance(item["freshness"], str) or item["freshness"] not in {"fresh", "stale", "unknown"}):
            raise SnapshotPublicationError(f"invalid {name} state")
        _number(item["observed_at"], name + ".observed_at", nullable=True)
        _number(item["age_seconds"], name + ".age_seconds", nullable=True, integer=True)
        if name == "service":
            if item["boot_enabled"] is not None and type(item["boot_enabled"]) is not bool:
                raise SnapshotPublicationError("invalid service.boot_enabled")
            _number(item["restart_count"], "service.restart_count", nullable=True, integer=True)
        elif name == "boot":
            if item["enabled"] is not None and type(item["enabled"]) is not bool:
                raise SnapshotPublicationError("invalid boot.enabled")
        else:
            _number(item["last_success_at"], "reconciliation.last_success_at", nullable=True)
            _number(item["cycle_count"], "reconciliation.cycle_count", nullable=True, integer=True)
            if item["version"] is not None and (not isinstance(item["version"], str) or not _IDENTIFIER.fullmatch(item["version"])):
                raise SnapshotPublicationError("invalid reconciliation.version")

    _keys(snapshot["database"], {"last_mutation_at", "last_mutation_age_seconds"}, "database")
    _number(snapshot["database"]["last_mutation_at"], "database.last_mutation_at", nullable=True)
    _number(snapshot["database"]["last_mutation_age_seconds"], "database.last_mutation_age_seconds", nullable=True, integer=True)
    counts = snapshot["pending_counts"]
    if not isinstance(counts, dict) or len(counts) > MAX_PENDING_STATUS_ENTRIES:
        raise SnapshotPublicationError("invalid global pending_counts")
    for key, value in counts.items():
        if not isinstance(key, str) or not _IDENTIFIER.fullmatch(key):
            raise SnapshotPublicationError("invalid pending count key")
        _number(value, "pending count", integer=True)
    supervisors = snapshot["supervisors"]
    if not isinstance(supervisors, list) or len(supervisors) > 500:
        raise SnapshotPublicationError("invalid supervisor inventory")
    total_work = 0
    for s in supervisors:
        _keys(s, {"supervisor_id", "project", "generation", "lifecycle", "heartbeat_age_seconds",
                  "legacy_unmapped", "legacy_inventory", "responsibilities", "task_evidence"}, "supervisor")
        if not isinstance(s["supervisor_id"], str) or not _IDENTIFIER.fullmatch(s["supervisor_id"]):
            raise SnapshotPublicationError("invalid supervisor identifier")
        if s["project"] is not None and (not isinstance(s["project"], str) or not _IDENTIFIER.fullmatch(s["project"])):
            raise SnapshotPublicationError("invalid project identifier")
        _number(s["generation"], "generation", nullable=True, integer=True)
        _number(s["heartbeat_age_seconds"], "heartbeat age", nullable=True, integer=True)
        if not isinstance(s["lifecycle"], str) or s["lifecycle"] not in {"active", "stale", "inactive", "orphaned", "suspended", "completed", "deboarded", "unknown"}:
            raise SnapshotPublicationError("invalid lifecycle")
        if s["legacy_unmapped"] is not None and type(s["legacy_unmapped"]) is not bool:
            raise SnapshotPublicationError("invalid legacy_unmapped")
        if not isinstance(s["legacy_inventory"], str) or s["legacy_inventory"] not in {"declared", "unmapped", "reviewed", "unavailable", "unknown"}:
            raise SnapshotPublicationError("invalid legacy inventory")
        works = s["responsibilities"]
        if not isinstance(works, list) or len(works) > 2000:
            raise SnapshotPublicationError("invalid responsibilities")
        total_work += len(works)
        if total_work > 2000:
            raise SnapshotPublicationError("responsibility inventory exceeds limit")
        for work in works:
            if not isinstance(work, dict) or not isinstance(work.get("kind"), str) or work["kind"] not in {"issue", "work"}:
                raise SnapshotPublicationError("invalid responsibility")
            common = {"kind", "generation", "conflict"}
            expected = common | ({"repository", "issue"} if work["kind"] == "issue" else {"project", "work_id"})
            _keys(work, expected, "responsibility")
            if type(work["conflict"]) is not bool:
                raise SnapshotPublicationError("invalid responsibility conflict")
            _number(work["generation"], "responsibility generation", integer=True)
            fields = ("repository",) if work["kind"] == "issue" else ("project", "work_id")
            for field in fields:
                pattern = _REPOSITORY if field == "repository" else _IDENTIFIER
                if (not isinstance(work[field], str) or len(work[field]) > 512 or not pattern.fullmatch(work[field]) or
                        (field == "repository" and any(part in {".", ".."} for part in work[field].split("/")))):
                    raise SnapshotPublicationError("invalid responsibility identifier")
            if work["kind"] == "issue":
                _number(work["issue"], "issue number", integer=True)
                if work["issue"] == 0:
                    raise SnapshotPublicationError("invalid issue number")
        t = s["task_evidence"]
        _keys(t, {"running", "attempted", "dispatch_intents", "pending_counts", "process_liveness"}, "task evidence")
        for field in ("running", "attempted", "dispatch_intents"):
            _number(t[field], field, nullable=True, integer=True)
        if t["process_liveness"] != "unknown":
            raise SnapshotPublicationError("process liveness requires independent contract")
        pc = t["pending_counts"]
        if pc is not None:
            _keys(pc, {"ready", "awaiting_approval", "needs_review"}, "supervisor pending_counts")
            for value in pc.values():
                _number(value, "supervisor pending count", integer=True)
    if not isinstance(snapshot["event_integration"], str) or snapshot["event_integration"] not in {"unknown", "not_implemented"}:
        raise SnapshotPublicationError("invalid event integration state")
    if not isinstance(snapshot["errors"], list) or len(snapshot["errors"]) > MAX_ERROR_CODES:
        raise SnapshotPublicationError("invalid errors")
    if any(not isinstance(error, str) or not _CODE.fullmatch(error) for error in snapshot["errors"]):
        raise SnapshotPublicationError("invalid error code")
    return snapshot


def _open_directory(path):
    """Open an absolute directory without following symlinks in its path.

    Pin ancestors with O_PATH so path traversal needs search permission but
    does not request read permission on directories that are not published to.
    Reopen the exact final directory O_RDONLY: publication reads the previous
    snapshot and fsyncs this directory after atomic replacement.
    """
    if not isinstance(path, (str, os.PathLike)):
        raise SnapshotPublicationError("publication directory must be a fixed path")
    raw = os.fspath(path)
    if not os.path.isabs(raw) or raw == "/" or os.path.normpath(raw) != raw:
        raise SnapshotPublicationError("publication directory must be an absolute non-root path")
    parts = [part for part in raw.split(os.sep) if part]
    if not parts or any(part in {".", ".."} for part in parts):
        raise SnapshotPublicationError("publication directory path is not canonical")
    path_only = getattr(os, "O_PATH", None)
    if path_only is None:
        raise SnapshotPublicationError("secure path-only directory traversal unavailable")
    fd = os.open("/", path_only | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for index, part in enumerate(parts):
            leaf = index == len(parts) - 1
            flags = (os.O_RDONLY if leaf else path_only) | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise SnapshotPublicationError("publication directory identity or mode rejected")
        return fd
    except BaseException:
        os.close(fd)
        raise


def publish_snapshot(snapshot, directory):
    """Atomically publish one validated v3 snapshot to a fixed owned directory.

    Publication is explicit at the call site. A stable advisory lock serializes
    writers and an observation-time fence prevents an older snapshot replacing a
    newer one. Pre-replacement errors leave the prior file untouched. A failure
    syncing the directory after replacement raises SnapshotDurabilityUncertain;
    the new complete file may already be visible.
    """
    validate_snapshot(snapshot)
    try:
        encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), allow_nan=False)
        chunks = []
        size = 0
        for piece in encoder.iterencode(snapshot):
            encoded = piece.encode("utf-8")
            size += len(encoded)
            if size + 1 > MAX_SNAPSHOT_BYTES:
                raise SnapshotPublicationError("snapshot exceeds size limit")
            chunks.append(encoded)
        payload = b"".join(chunks) + b"\n"
    except (TypeError, ValueError) as exc:
        if isinstance(exc, SnapshotPublicationError):
            raise
        raise SnapshotPublicationError("snapshot serialization rejected") from exc
    try:
        dfd = _open_directory(directory)
    except SnapshotPublicationError:
        raise
    except OSError as exc:
        raise SnapshotPublicationError("publication directory unavailable") from exc
    lock_fd = -1
    temp_name = "." + SNAPSHOT_NAME + "." + secrets.token_hex(12) + ".tmp"
    created = False
    try:
        lock_fd = os.open(LOCK_NAME, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                          0o600, dir_fd=dfd)
        lock_info = os.fstat(lock_fd)
        if (not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != os.geteuid() or
                lock_info.st_nlink != 1 or lock_info.st_mode & 0o077):
            raise SnapshotPublicationError("publication lock identity rejected")
        deadline = time.monotonic() + LOCK_WAIT_SECONDS
        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise SnapshotPublicationError("another publisher did not release the lock")
                time.sleep(0.01)
        try:
            current = os.stat(SNAPSHOT_NAME, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            current = None
        if current is not None and (not stat.S_ISREG(current.st_mode) or current.st_uid != os.geteuid() or current.st_nlink != 1):
            raise SnapshotPublicationError("existing snapshot identity rejected")
        if current is not None:
            try:
                old = _read_open_snapshot(dfd, current, now=None, max_age_seconds=None, after_observed_at=None)
            except SnapshotReadError as exc:
                raise SnapshotPublicationError("existing snapshot rejected") from exc
            if snapshot["observed_at"] <= old["observed_at"]:
                raise SnapshotPublicationError("snapshot observation is not newer than published state")
        fd = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o640, dir_fd=dfd)
        created = True
        try:
            # The temporary file becomes the public snapshot after replace;
            # make its privacy independent of the invoking process umask.
            os.fchmod(fd, 0o600)
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short snapshot write")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        staged = os.stat(temp_name, dir_fd=dfd, follow_symlinks=False)
        try:
            os.replace(temp_name, SNAPSHOT_NAME, src_dir_fd=dfd, dst_dir_fd=dfd)
        except OSError as exc:
            try:
                visible = os.stat(SNAPSHOT_NAME, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                try:
                    still_staged = os.stat(temp_name, dir_fd=dfd, follow_symlinks=False)
                except OSError as check_exc:
                    error = SnapshotDurabilityUncertain("snapshot replacement outcome is uncertain")
                    error.replacement_state = "outcome_uncertain"
                    raise error from check_exc
                if (still_staged.st_dev, still_staged.st_ino) == (staged.st_dev, staged.st_ino):
                    raise SnapshotPublicationError("snapshot was not replaced") from exc
                error = SnapshotDurabilityUncertain("snapshot replacement outcome is uncertain")
                error.replacement_state = "outcome_uncertain"
                raise error from exc
            except OSError as check_exc:
                error = SnapshotDurabilityUncertain("snapshot replacement outcome is uncertain")
                error.replacement_state = "outcome_uncertain"
                raise error from check_exc
            if (visible.st_dev, visible.st_ino) == (staged.st_dev, staged.st_ino):
                created = False
                raise SnapshotDurabilityUncertain("snapshot replacement occurred; durability is uncertain") from exc
            raise SnapshotPublicationError("snapshot was not replaced") from exc
        created = False
        try:
            os.fsync(dfd)
        except OSError as exc:
            raise SnapshotDurabilityUncertain("snapshot replaced; directory durability is uncertain") from exc
    except SnapshotPublicationError:
        raise
    except OSError as exc:
        raise SnapshotPublicationError("snapshot publication failed") from exc
    finally:
        if created:
            try:
                os.unlink(temp_name, dir_fd=dfd)
            except OSError:
                pass
        if lock_fd >= 0:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        try:
            os.close(dfd)
        except OSError:
            pass
    return len(payload)


class SnapshotReadError(ValueError):
    """Snapshot is absent, invalid, stale, or not a newer observation."""


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SnapshotReadError("duplicate JSON field")
        result[key] = value
    return result


def _read_open_snapshot(dfd, info, *, now, max_age_seconds, after_observed_at):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or
            info.st_size <= 0 or info.st_size > MAX_SNAPSHOT_BYTES or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise SnapshotReadError("snapshot file identity or size rejected")
    try:
        fd = os.open(SNAPSHOT_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
    except OSError as exc:
        raise SnapshotReadError("snapshot changed or unavailable") from exc
    try:
        before = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size) != (info.st_dev, info.st_ino, info.st_size):
            raise SnapshotReadError("snapshot changed during open")
        chunks = []
        remaining = MAX_SNAPSHOT_BYTES + 1
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        payload = b"".join(chunks)
        after = os.fstat(fd)
        if len(payload) != before.st_size or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise SnapshotReadError("snapshot changed while reading")
    except OSError as exc:
        raise SnapshotReadError("snapshot read failed") from exc
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        snapshot = json.loads(payload, object_pairs_hook=_unique_object,
                              parse_constant=lambda _value: (_ for _ in ()).throw(SnapshotReadError("invalid JSON number")))
        validate_snapshot(snapshot)
    except SnapshotPublicationError as exc:
        raise SnapshotReadError("snapshot schema rejected") from exc
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        if isinstance(exc, SnapshotReadError):
            raise
        raise SnapshotReadError("snapshot JSON rejected") from exc
    if now is not None:
        observed = snapshot["observed_at"]
        if observed > now or now - observed > max_age_seconds:
            raise SnapshotReadError("snapshot is stale or future-dated")
        if after_observed_at is not None and observed <= after_observed_at:
            raise SnapshotReadError("snapshot is not a newer observation")
    return snapshot


def read_snapshot(directory, *, now=None, max_age_seconds=120, after_observed_at=None):
    """Read one complete snapshot and fail closed on stale or repeated data.

    Callers should pass the time of their last accepted observation when they
    require a new observation per poll. On any error, report unavailable; do not
    substitute a cached prior healthy result.
    """
    current_time = time.time() if now is None else now
    if (isinstance(current_time, bool) or not isinstance(current_time, (int, float)) or
            (isinstance(current_time, float) and not math.isfinite(current_time)) or isinstance(max_age_seconds, bool) or
            not isinstance(max_age_seconds, (int, float)) or
            (isinstance(max_age_seconds, float) and not math.isfinite(max_age_seconds)) or
            max_age_seconds < 0 or max_age_seconds > MAX_READER_AGE_SECONDS):
        raise SnapshotReadError("invalid reader freshness settings")
    if after_observed_at is not None and (isinstance(after_observed_at, bool) or
            not isinstance(after_observed_at, (int, float)) or
            (isinstance(after_observed_at, float) and not math.isfinite(after_observed_at))):
        raise SnapshotReadError("invalid reader observation fence")
    try:
        dfd = _open_directory(directory)
    except (SnapshotPublicationError, OSError) as exc:
        raise SnapshotReadError("snapshot directory unavailable") from exc
    try:
        try:
            info = os.stat(SNAPSHOT_NAME, dir_fd=dfd, follow_symlinks=False)
        except OSError as exc:
            raise SnapshotReadError("snapshot unavailable") from exc
        return _read_open_snapshot(dfd, info, now=current_time, max_age_seconds=max_age_seconds,
                                   after_observed_at=after_observed_at)
    finally:
        try:
            os.close(dfd)
        except OSError:
            pass
