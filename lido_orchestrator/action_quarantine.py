"""One-time administrative disposition of frozen legacy action ambiguity.

This never determines an action outcome or changes an action claim. The old
stable key remains occupied. Only an exact, unchanged row can pass cutover.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import stat
from typing import Any, Callable

from . import supervisor_memory, supervisor_pool

FIELDS = supervisor_pool.ACTION_ORIGINAL_FIELDS + ("result_json", "released")
REASON_CODE = "legacy_terminal_unknown_permanently_abandoned"
MAX_CLAIMS = 100
MAX_MANIFEST_BYTES = 96 * 1024
AUDIT_ACTION = "supervisor_pool_action_ambiguity_quarantined"


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def initialize(conn: sqlite3.Connection) -> None:
    if conn.in_transaction:
        raise ValueError("quarantine initialization requires an idle connection")
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("""CREATE TABLE IF NOT EXISTS supervisor_pool_action_quarantine(
          action_key TEXT PRIMARY KEY, work_key TEXT NOT NULL,
          owner_id TEXT NOT NULL, owner_generation INTEGER NOT NULL,
          resolver_id TEXT NOT NULL, resolver_generation INTEGER NOT NULL,
          resolver_execution_fence TEXT NOT NULL,
          original_json TEXT NOT NULL, original_sha256 TEXT NOT NULL,
          authorization_ref TEXT NOT NULL, authorization_reason TEXT NOT NULL,
          reason_code TEXT NOT NULL, quarantined_at REAL NOT NULL,
          manifest_sha256 TEXT NOT NULL)""")
        for operation in ("UPDATE", "DELETE"):
            conn.execute(f"""CREATE TRIGGER IF NOT EXISTS supervisor_pool_action_quarantine_no_{operation.lower()}
              BEFORE {operation} ON supervisor_pool_action_quarantine
              BEGIN SELECT RAISE(ABORT,'action quarantine is append-only'); END""")
        conn.execute("""CREATE TRIGGER IF NOT EXISTS supervisor_pool_action_quarantine_no_replace
          BEFORE INSERT ON supervisor_pool_action_quarantine
          WHEN EXISTS(SELECT 1 FROM supervisor_pool_action_quarantine WHERE action_key=NEW.action_key)
          BEGIN SELECT RAISE(ABORT,'action quarantine key already exists'); END""")
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def validate_manifest(manifest: Any) -> tuple[list[dict[str, Any]], str, dict[str, Any]]:
    if (type(manifest) is not dict or set(manifest) != {"schema_version", "authorization", "claims"}
            or type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1
            or type(manifest["authorization"]) is not dict
            or set(manifest["authorization"]) != {"reference", "reason", "reviewed"}):
        raise ValueError("invalid quarantine manifest")
    auth = manifest["authorization"]
    if (auth["reviewed"] is not True or type(auth["reference"]) is not str
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/#-]{7,199}", auth["reference"]) is None
            or type(auth["reason"]) is not str or not 20 <= len(auth["reason"]) <= 500
            or auth["reason"] != auth["reason"].strip()
            or any(ord(ch) < 32 for ch in auth["reason"])):
        raise ValueError("reviewed administrator authorization reference and reason required")
    claims = manifest["claims"]
    if type(claims) is not list or not 1 <= len(claims) <= MAX_CLAIMS:
        raise ValueError("quarantine claim count out of bounds")
    keys = set()
    for original in claims:
        if type(original) is not dict or set(original) != set(FIELDS):
            raise ValueError("complete original claim snapshot required")
        key, work = original["action_key"], original["work_key"]
        supervisor_pool._validate_action_key(work, key)
        if key in keys:
            raise ValueError("duplicate action key in quarantine manifest")
        keys.add(key)
        if (any(type(original[name]) is not str or not original[name]
                for name in ("owner_id", "supervisor_id", "execution_fence"))
                or any(type(original[name]) is not int or original[name] < 1
                       for name in ("owner_generation", "generation"))
                or original["state"] not in ("active", "needs_review")
                or any(type(original[name]) not in (int, float) or not math.isfinite(original[name])
                       for name in ("started", "last_activity", "expires"))
                or original["result_json"] is not None or original["released"] is not None):
            raise ValueError("claim is not an unresolved original snapshot")
    normalized = {"schema_version": 1, "authorization": auth,
                  "claims": sorted(claims, key=lambda item: item["action_key"])}
    raw = _canonical(normalized).encode("utf-8")
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError("quarantine manifest exceeds size limit")
    # Return independent objects from the exact bytes that were hashed. A
    # caller cannot mutate the original mapping during the transaction and
    # silently change what the approved digest authorizes.
    frozen = json.loads(raw)
    return frozen["claims"], hashlib.sha256(raw).hexdigest(), frozen["authorization"]


def read_manifest(path_text: str) -> dict[str, Any]:
    """Read one stable private file through no-follow directory descriptors."""
    if (not isinstance(path_text, str) or not path_text or "\x00" in path_text
            or ".." in path_text.split(os.sep)
            or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY")):
        raise ValueError("invalid quarantine manifest path")
    names = os.path.abspath(path_text).split(os.sep)[1:]
    if not names or not names[-1]:
        raise ValueError("invalid quarantine manifest path")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    directories = []
    file_fd = None

    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)

    def metadata(info):
        return identity(info) + (info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def read_once(fd):
        raw = bytearray()
        while len(raw) <= MAX_MANIFEST_BYTES:
            chunk = os.read(fd, min(8192, MAX_MANIFEST_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        if len(raw) > MAX_MANIFEST_BYTES:
            raise ValueError("quarantine manifest exceeds size limit")
        return bytes(raw)

    try:
        directories.append(os.open(os.sep, directory_flags))
        for name in names[:-1]:
            directories.append(os.open(name, directory_flags, dir_fd=directories[-1]))
        initial_directories = [os.fstat(fd) for fd in directories]
        if any(not stat.S_ISDIR(info.st_mode) for info in initial_directories):
            raise ValueError("quarantine manifest path is not a directory chain")
        parent = initial_directories[-1]
        if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
            raise ValueError("quarantine manifest directory must be owner-only")
        file_fd = os.open(names[-1], file_flags, dir_fd=directories[-1])
        initial_file = os.fstat(file_fd)
        if (not stat.S_ISREG(initial_file.st_mode) or initial_file.st_uid != os.getuid()
                or initial_file.st_mode & 0o077 or initial_file.st_nlink != 1
                or initial_file.st_size > MAX_MANIFEST_BYTES):
            raise ValueError("quarantine manifest must be a private standalone regular file")
        raw = read_once(file_fd)
        if metadata(os.fstat(file_fd)) != metadata(initial_file):
            raise ValueError("quarantine manifest changed during read")
        os.lseek(file_fd, 0, os.SEEK_SET)
        if read_once(file_fd) != raw or metadata(os.fstat(file_fd)) != metadata(initial_file):
            raise ValueError("quarantine manifest content or metadata changed")
        for index, fd in enumerate(directories):
            current = os.fstat(fd)
            if identity(current) != identity(initial_directories[index]):
                raise ValueError("quarantine manifest directory changed")
            if index == len(directories) - 1 and metadata(current) != metadata(parent):
                raise ValueError("quarantine manifest parent changed")
            if index:
                named = os.stat(names[index - 1], dir_fd=directories[index - 1], follow_symlinks=False)
                if identity(named) != identity(initial_directories[index]):
                    raise ValueError("quarantine manifest directory path changed")
        named_file = os.stat(names[-1], dir_fd=directories[-1], follow_symlinks=False)
        if metadata(named_file) != metadata(initial_file):
            raise ValueError("quarantine manifest path changed")
    except OSError as exc:
        raise ValueError("cannot read protected quarantine manifest") from exc
    finally:
        if file_fd is not None:
            os.close(file_fd)
        for fd in reversed(directories):
            os.close(fd)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate quarantine manifest field")
            result[key] = value
        return result
    try:
        manifest = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (UnicodeError, ValueError) as exc:
        raise ValueError("invalid quarantine manifest JSON") from exc
    validate_manifest(manifest)
    return manifest


def _row_matches(row: sqlite3.Row, original: dict[str, Any]) -> bool:
    return all(type(row[field]) is type(original[field]) and row[field] == original[field]
               for field in FIELDS)


def has_record(conn: sqlite3.Connection, action_key: str) -> bool:
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='supervisor_pool_action_quarantine'").fetchone() is None:
        return False
    return conn.execute("SELECT 1 FROM supervisor_pool_action_quarantine WHERE action_key=?",
                        (action_key,)).fetchone() is not None


def matching_record(conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
    """Cutover guard: accept only an intact record for this exact current row."""
    if not has_record(conn, row["action_key"]):
        return False
    record = conn.execute("SELECT * FROM supervisor_pool_action_quarantine WHERE action_key=?",
                          (row["action_key"],)).fetchone()
    if record is None:
        return False
    try:
        original = json.loads(record["original_json"])
        if (type(original) is not dict or set(original) != set(FIELDS)
                or not _row_matches(row, original)
                or original["state"] not in ("active", "needs_review")
                or original["result_json"] is not None or original["released"] is not None
                or original["expires"] > record["quarantined_at"]
                or record["original_json"] != _canonical(original)
                or record["original_sha256"] != _digest(original)
                or record["reason_code"] != REASON_CODE
                or not re.fullmatch(r"[0-9a-f]{64}", record["manifest_sha256"])
                or not record["resolver_id"] or record["resolver_generation"] < 1
                or not record["resolver_execution_fence"]
                or not record["authorization_ref"] or not record["authorization_reason"]
                or record["work_key"] != row["work_key"]
                or record["owner_id"] != row["owner_id"]
                or record["owner_generation"] != row["owner_generation"]):
            return False
        details = _audit_details(record, original)
        audits = conn.execute("SELECT at,details FROM audit WHERE action=? AND entity_id=?",
                              (AUDIT_ACTION, row["action_key"])).fetchall()
        return (len(audits) == 1 and audits[0][0] == record["quarantined_at"]
                and audits[0][1] == _canonical(details))
    except (TypeError, ValueError, KeyError):
        return False


def _audit_details(record: sqlite3.Row | dict[str, Any], original: dict[str, Any]) -> dict[str, Any]:
    return {"original": original, "original_sha256": record["original_sha256"],
            "owner_id": record["owner_id"], "owner_generation": record["owner_generation"],
            "resolver_id": record["resolver_id"], "resolver_generation": record["resolver_generation"],
            "resolver_execution_fence": record["resolver_execution_fence"],
            "authorization_ref": record["authorization_ref"],
            "authorization_reason": record["authorization_reason"],
            "reason_code": REASON_CODE, "manifest_sha256": record["manifest_sha256"],
            "old_action": "permanently_abandoned_no_replay"}


def execute(conn: sqlite3.Connection, actor_id: str, generation: int, token: str, *,
            lease, manifest: dict[str, Any], execute: bool = False,
            approved_manifest_sha256: str | None = None,
            clock: Callable[[], float] | None = None, stale_seconds: int = 10_800) -> dict[str, Any]:
    claims, manifest_sha256, authorization = validate_manifest(manifest)
    keys = [item["action_key"] for item in claims]
    result = {"quarantine_count": len(keys), "quarantine_keys": keys,
              "manifest_sha256": manifest_sha256, "reason_code": REASON_CODE,
              "old_action": "permanently_abandoned_no_replay"}
    if execute is not True:
        return {**result, "execute": False}
    if (type(approved_manifest_sha256) is not str
            or re.fullmatch(r"[0-9a-f]{64}", approved_manifest_sha256) is None
            or approved_manifest_sha256 != manifest_sha256):
        raise ValueError("exact independently approved quarantine manifest digest required")
    if conn.in_transaction:
        raise ValueError("quarantine requires an idle connection")
    conn.execute("BEGIN IMMEDIATE")
    try:
        now = supervisor_memory._transaction_time(None, clock)
        supervisor_memory._authorize(conn, actor_id, generation, token, now, stale_seconds)
        fence = supervisor_memory._fence(conn, actor_id, generation, token, lease, now, stale_seconds)
        stop = conn.execute("SELECT value FROM control WHERE key='emergency_stop'").fetchone()
        if stop is None or stop[0] != "0":
            raise ValueError("emergency stop blocks quarantine")
        existing_count = 0
        for original in claims:
            key, work = original["action_key"], original["work_key"]
            if not supervisor_pool.actor_has_scope(conn, actor_id, generation,
                    original["owner_id"], original["owner_generation"], work,
                    now=now, stale_seconds=stale_seconds):
                raise ValueError("quarantine work is not actively owned or exactly delegated")
            row = conn.execute("SELECT * FROM supervisor_pool_action_claims WHERE action_key=?", (key,)).fetchone()
            if (row is None or not _row_matches(row, original) or row["expires"] > now
                    or row["result_json"] is not None or row["released"] is not None):
                raise ValueError("original unresolved claim changed or remains live")
            prior = conn.execute("SELECT * FROM supervisor_pool_action_quarantine WHERE action_key=?", (key,)).fetchone()
            if prior is not None:
                if (not matching_record(conn, row) or prior["manifest_sha256"] != manifest_sha256
                        or prior["resolver_id"] != actor_id or prior["resolver_generation"] != generation
                        or prior["resolver_execution_fence"] != fence
                        or prior["authorization_ref"] != authorization["reference"]
                        or prior["authorization_reason"] != authorization["reason"]):
                    raise ValueError("conflicting quarantine retry")
                existing_count += 1
        if existing_count not in (0, len(claims)):
            raise ValueError("partial quarantine batch is not retryable")
        if not existing_count:
            for original in claims:
                record = {"action_key": original["action_key"], "work_key": original["work_key"],
                          "owner_id": original["owner_id"], "owner_generation": original["owner_generation"],
                          "resolver_id": actor_id, "resolver_generation": generation,
                          "resolver_execution_fence": fence, "original_json": _canonical(original),
                          "original_sha256": _digest(original),
                          "authorization_ref": authorization["reference"],
                          "authorization_reason": authorization["reason"],
                          "reason_code": REASON_CODE, "quarantined_at": now,
                          "manifest_sha256": manifest_sha256}
                conn.execute("INSERT INTO supervisor_pool_action_quarantine VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             tuple(record.values()))
                conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                             (now, AUDIT_ACTION, original["action_key"], _canonical(_audit_details(record, original))))
        commit_now = supervisor_memory._transaction_time(None, clock)
        supervisor_memory._recheck(conn, actor_id, generation, token, lease,
                                   now=commit_now, clock=lambda: commit_now, stale_seconds=stale_seconds)
        stop = conn.execute("SELECT value FROM control WHERE key='emergency_stop'").fetchone()
        if stop is None or stop[0] != "0":
            raise ValueError("emergency stop changed during quarantine")
        for original in claims:
            if not supervisor_pool.actor_has_scope(conn, actor_id, generation,
                    original["owner_id"], original["owner_generation"], original["work_key"],
                    now=commit_now, stale_seconds=stale_seconds):
                raise ValueError("quarantine scope changed before commit")
            row = conn.execute("SELECT * FROM supervisor_pool_action_claims WHERE action_key=?",
                               (original["action_key"],)).fetchone()
            if row is None or not _row_matches(row, original) or row["expires"] > commit_now:
                raise ValueError("quarantine claim changed before commit")
        conn.execute("COMMIT")
        return {**result, "execute": True, "quarantined": existing_count == 0}
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
