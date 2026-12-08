"""Protected, explicitly reviewed local terminal-record bundle reader.

The bundle is a transport for independently qualified source records, not a
source of authority by itself. No production source is enabled by default.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import stat
from pathlib import Path
from urllib.parse import quote

from . import supervisor_pool

MAX_REVIEW_BYTES = 16 * 1024
MAX_BUNDLE_BYTES = 8 * 1024 * 1024
RECORD_COLUMNS = ("action_key", "work_key", "owner_id", "owner_generation",
                  "supervisor_id", "generation", "execution_fence", "source",
                  "source_identity", "source_fence", "outcome", "record")


def _protected(path_text: str) -> tuple[Path, os.stat_result]:
    path = Path(path_text).absolute()
    if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
        raise ValueError("evidence path has a symlink")
    parent = path.parent.stat()
    if (parent.st_uid != os.getuid() or not stat.S_ISDIR(parent.st_mode)
            or parent.st_mode & 0o022):
        raise ValueError("evidence directory must be owned and protected")
    info = path.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077):
        raise ValueError("evidence file must be owner-only regular file")
    return path, info


def read_review(path_text: str) -> dict:
    path, info = _protected(path_text)
    if info.st_size > MAX_REVIEW_BYTES:
        raise ValueError("review receipt exceeds size limit")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError("review receipt changed")
        raw = os.read(fd, MAX_REVIEW_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_REVIEW_BYTES:
        raise ValueError("review receipt exceeds size limit")
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate review receipt field")
            result[key] = value
        return result
    try:
        review = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs,
                            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (UnicodeError, ValueError) as exc:
        raise ValueError("invalid review receipt") from exc
    fields = {"schema_version", "original", "source", "source_identity", "source_fence",
              "outcome", "record_sha256", "evidence_sha256"}
    if (type(review) is not dict or set(review) != fields or type(review["schema_version"]) is not int
            or review["schema_version"] != 1 or type(review["original"]) is not dict
            or set(review["original"]) != set(supervisor_pool.ACTION_ORIGINAL_FIELDS)
            or any(type(review[name]) is not str or not review[name].strip()
                   for name in ("source", "source_identity", "source_fence"))
            or review["outcome"] not in ("completed", "not_started", "failed")
            or any(type(review[name]) is not str or re.fullmatch("[0-9a-f]{64}", review[name]) is None
                   for name in ("record_sha256", "evidence_sha256"))):
        raise ValueError("incomplete or unqualified review receipt")
    original = review["original"]
    if (any(type(original[name]) is not str or not original[name] for name in
            ("action_key", "work_key", "owner_id", "supervisor_id", "execution_fence"))
            or any(type(original[name]) is not int or original[name] < 1 for name in
                   ("owner_generation", "generation"))
            or original["state"] not in ("active", "needs_review")
            or any(type(original[name]) not in (int, float) or not math.isfinite(original[name])
                   for name in ("started", "last_activity", "expires"))):
        raise ValueError("invalid original claim in review receipt")
    envelope = {name: review[name] for name in
                ("original", "source", "source_identity", "source_fence", "outcome", "record_sha256")}
    digest = hashlib.sha256(json.dumps(envelope, sort_keys=True, separators=(",", ":"),
                                       ensure_ascii=False, allow_nan=False).encode()).hexdigest()
    if digest != review["evidence_sha256"]:
        raise ValueError("review receipt digest mismatch")
    return review


def read_record(path_text: str, original: dict, review: dict) -> dict:
    path, info = _protected(path_text)
    if info.st_size > MAX_BUNDLE_BYTES:
        raise ValueError("evidence bundle exceeds size limit")
    if any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
        raise ValueError("evidence bundle has a mutable sidecar")
    uri = "file:" + quote(str(path), safe="/") + "?mode=ro&immutable=1"
    db = sqlite3.connect(uri, uri=True)
    db.row_factory = sqlite3.Row
    try:
        table = db.execute("SELECT type FROM sqlite_master WHERE name='terminal_records'").fetchall()
        if len(table) != 1 or table[0][0] != "table":
            raise ValueError("unsupported evidence bundle table")
        columns = tuple(row[1] for row in db.execute("PRAGMA table_info(terminal_records)"))
        if columns != RECORD_COLUMNS:
            raise ValueError("unsupported evidence bundle schema")
        rows = db.execute("""SELECT * FROM terminal_records
            WHERE action_key=? OR (source=? AND source_identity=? AND source_fence=?) LIMIT 2""",
            (original["action_key"], review["source"], review["source_identity"],
             review["source_fence"])).fetchall()
        if len(rows) != 1:
            raise ValueError("missing or duplicate matching terminal records")
        row = dict(rows[0])
    finally:
        db.close()
    current = path.stat()
    if (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) != (
            info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns):
        raise ValueError("evidence bundle changed during read")
    if (any(row[name] != original[name] for name in
            ("action_key", "work_key", "owner_id", "owner_generation",
             "supervisor_id", "generation", "execution_fence"))
            or any(row[name] != review[name] for name in
                   ("source", "source_identity", "source_fence", "outcome"))
            or type(row["record"]) is not bytes
            or not 1 <= len(row["record"]) <= supervisor_pool.MAX_RECONCILIATION_EVIDENCE_BYTES
            or hashlib.sha256(row["record"]).hexdigest() != review["record_sha256"]):
        raise ValueError("terminal record disagrees with original claim or review receipt")
    return {name: row[name] for name in ("action_key", "work_key", "execution_fence",
                                         "source", "source_identity", "source_fence", "outcome", "record")}
