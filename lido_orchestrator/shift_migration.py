"""Explicit, additive preservation of legacy shared checkpoint state.

This module does not authorize a stateless shift or switch checkpoint readers.
The immutable baseline is evidence for a separately reviewed cutover. Payloads
come only from the caller's local SQLite source, never from a metadata manifest.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import sqlite3
import time
from collections.abc import Mapping, Sequence
from typing import Any

from . import action_quarantine


SOURCE = "supervisor_pool_checkpoints"
BASELINE = "shift_checkpoint_baselines"
REQUIRED_SOURCE_COLUMNS = (
    "work_key", "revision", "checkpoint_json", "checkpoint_sha256", "summary",
    "writer_id", "writer_generation", "execution_fence", "updated",
)
MAX_CHECKPOINT_BYTES = 16 * 1024
MAX_SUMMARY_CHARS = 4000
EXPECTED_CHECKPOINT_COUNT = 27


def _reject_nonfinite(value: str) -> None:
    raise ValueError(f"non-finite JSON constant: {value}")


def _schema(conn: sqlite3.Connection) -> None:
    conn.execute("""CREATE TABLE IF NOT EXISTS shift_checkpoint_migration_batches(
      manifest_sha256 TEXT PRIMARY KEY, checkpoint_count INTEGER NOT NULL CHECK(checkpoint_count > 0),
      actor TEXT NOT NULL, migrated_at REAL NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS shift_checkpoint_baselines(
      work_key TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision > 0),
      checkpoint_json TEXT NOT NULL, checkpoint_sha256 TEXT NOT NULL, summary TEXT NOT NULL,
      writer_id TEXT NOT NULL, writer_generation INTEGER NOT NULL CHECK(writer_generation > 0),
      execution_fence TEXT NOT NULL, updated REAL NOT NULL,
      manifest_sha256 TEXT NOT NULL REFERENCES shift_checkpoint_migration_batches(manifest_sha256))""")
    for table in ("shift_checkpoint_migration_batches", BASELINE):
        for operation in ("UPDATE", "DELETE"):
            conn.execute(f"""CREATE TRIGGER IF NOT EXISTS {table}_no_{operation.lower()}
              BEFORE {operation} ON {table}
              BEGIN SELECT RAISE(ABORT,'shift migration history is immutable'); END""")


def initialize(conn: sqlite3.Connection) -> None:
    """Create only additive migration evidence tables; never copy on startup."""
    if conn.in_transaction:
        raise ValueError("shift migration initialization requires no active transaction")
    conn.execute("BEGIN IMMEDIATE")
    try:
        _schema(conn)
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _manifest(expected: Sequence[Mapping[str, Any]]) -> tuple[dict[str, tuple[int, str]], str]:
    if not isinstance(expected, (list, tuple)) or len(expected) != EXPECTED_CHECKPOINT_COUNT:
        raise ValueError("the exact 27-checkpoint manifest is required")
    entries: dict[str, tuple[int, str]] = {}
    for item in expected:
        if not isinstance(item, Mapping) or set(item) != {"work_key", "revision", "checkpoint_sha256"}:
            raise ValueError("manifest entries require only work_key, revision, and checkpoint_sha256")
        key, revision, digest = item["work_key"], item["revision"], item["checkpoint_sha256"]
        if (not isinstance(key, str) or not 1 <= len(key) <= 512 or not key.strip()
                or type(revision) is not int or revision < 1
                or not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                or key in entries):
            raise ValueError("invalid or duplicate checkpoint manifest entry")
        entries[key] = (revision, digest)
    canonical = [{"work_key": key, "revision": revision, "checkpoint_sha256": digest}
                 for key, (revision, digest) in sorted(entries.items())]
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return entries, hashlib.sha256(raw).hexdigest()


def _source_rows(conn: sqlite3.Connection, expected: dict[str, tuple[int, str]]) -> list[tuple[Any, ...]]:
    columns = {row[1] for row in conn.execute(f"PRAGMA table_info({SOURCE})")}
    if not set(REQUIRED_SOURCE_COLUMNS) <= columns:
        raise ValueError("legacy shared checkpoint schema is unavailable or incomplete")
    rows = conn.execute(f"SELECT {','.join(REQUIRED_SOURCE_COLUMNS)} FROM {SOURCE} ORDER BY work_key").fetchall()
    if len(rows) != len(expected) or {row[0] for row in rows} != set(expected):
        raise ValueError("checkpoint manifest does not cover the exact source key set")
    for row in rows:
        key, revision, payload, digest, summary, writer, generation, fence, updated = row
        if (type(revision) is not int or revision < 1 or not isinstance(payload, str)
                or not isinstance(digest, str) or not isinstance(summary, str)
                or not summary.strip() or len(summary) > MAX_SUMMARY_CHARS
                or not isinstance(writer, str) or not writer
                or type(generation) is not int or generation < 1
                or not isinstance(fence, str) or not fence
                or type(updated) not in (int, float) or not math.isfinite(updated)):
            raise ValueError("legacy checkpoint shape or attribution is invalid")
        try:
            raw = payload.encode("utf-8")
        except UnicodeError as exc:
            raise ValueError("legacy checkpoint payload is not UTF-8") from exc
        if len(raw) > MAX_CHECKPOINT_BYTES or not hmac.compare_digest(
                hashlib.sha256(raw).hexdigest(), digest):
            raise ValueError("legacy checkpoint payload integrity check failed")
        try:
            decoded = json.loads(payload, parse_constant=_reject_nonfinite)
        except (ValueError, TypeError) as exc:
            raise ValueError("legacy checkpoint payload is not JSON") from exc
        if not isinstance(decoded, dict):
            raise ValueError("legacy checkpoint payload must be an object")
        if expected[key] != (revision, digest):
            raise ValueError("checkpoint revision or digest differs from reviewed manifest")
    return [tuple(row) for row in rows]


def inspect(conn: sqlite3.Connection, expected: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Read-only full-set preflight; returns metadata only."""
    entries, manifest_digest = _manifest(expected)
    if conn.in_transaction:
        raise ValueError("shift migration inspection requires no active transaction")
    conn.execute("BEGIN")
    try:
        rows = _source_rows(conn, entries)
        result = {"checkpoint_count": len(rows), "manifest_sha256": manifest_digest,
                  "work_keys": [row[0] for row in rows]}
        conn.execute("COMMIT")
        return result
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def migrate(conn: sqlite3.Connection, expected: Sequence[Mapping[str, Any]], *,
            actor: str, trusted_local: bool, now: float | None = None) -> dict[str, Any]:
    """Copy the exact reviewed set atomically; source authority remains unchanged.

    ``actor`` is audit attribution, not authentication. The caller must make an
    independent trusted-local decision and explicitly set ``trusted_local``.
    """
    entries, manifest_digest = _manifest(expected)
    if trusted_local is not True or not isinstance(actor, str) or not actor.strip() or len(actor) > 128:
        raise ValueError("explicit trusted-local migration actor is required")
    timestamp = time.time() if now is None else now
    if type(timestamp) not in (int, float) or not math.isfinite(timestamp):
        raise ValueError("migration time must be finite")
    if conn.in_transaction:
        raise ValueError("shift migration requires no active transaction")
    conn.execute("BEGIN IMMEDIATE")
    try:
        rows = _source_rows(conn, entries)
        if not {"id", "at", "action", "entity_id", "details"} <= {
                row[1] for row in conn.execute("PRAGMA table_info(audit)")}:
            raise ValueError("audit table is unavailable or incomplete")
        _schema(conn)
        batches = conn.execute("SELECT manifest_sha256,checkpoint_count,actor,migrated_at "
                               "FROM shift_checkpoint_migration_batches").fetchall()
        baselines = conn.execute(f"SELECT {','.join(REQUIRED_SOURCE_COLUMNS)},manifest_sha256 "
                                 f"FROM {BASELINE} ORDER BY work_key").fetchall()
        if batches or baselines:
            if (len(batches) != 1 or tuple(batches[0][:2]) != (manifest_digest, len(rows))
                    or [tuple(row) for row in baselines] != [row + (manifest_digest,) for row in rows]):
                raise ValueError("existing migration baseline differs; preserve and review")
            audit_rows = conn.execute(
                "SELECT at,details FROM audit WHERE action=? AND entity_id=?",
                ("shift_checkpoint_baseline_migrated", manifest_digest)).fetchall()
            expected_details = {"manifest_sha256": manifest_digest,
                                "checkpoint_count": len(rows), "actor": batches[0][2]}
            if (len(audit_rows) != 1 or audit_rows[0][0] != batches[0][3]
                    or json.loads(audit_rows[0][1]) != expected_details):
                raise ValueError("migration audit attribution differs; preserve and review")
            conn.execute("COMMIT")
            return {"migrated": False, "checkpoint_count": len(rows),
                    "manifest_sha256": manifest_digest}
        conn.execute("INSERT INTO shift_checkpoint_migration_batches VALUES(?,?,?,?)",
                     (manifest_digest, len(rows), actor, float(timestamp)))
        conn.executemany(f"INSERT INTO {BASELINE} VALUES(?,?,?,?,?,?,?,?,?,?)",
                         [row + (manifest_digest,) for row in rows])
        details = json.dumps({"manifest_sha256": manifest_digest, "checkpoint_count": len(rows),
                              "actor": actor}, sort_keys=True, separators=(",", ":"))
        conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                     (float(timestamp), "shift_checkpoint_baseline_migrated", manifest_digest, details))
        conn.execute("COMMIT")
        return {"migrated": True, "checkpoint_count": len(rows),
                "manifest_sha256": manifest_digest}
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def cutover(conn: sqlite3.Connection, expected: Sequence[Mapping[str, Any]],
            project_by_key: Mapping[str, str], *, actor: str,
            trusted_local: bool, now: float | None = None) -> dict[str, Any]:
    """Atomically freeze the reviewed legacy set and continue its exact revisions.

    This is a separate trusted-local operator decision after stopped-writer
    preflight. It changes checkpoint coordination only, never task authority.
    """
    entries, manifest_digest = _manifest(expected)
    if (trusted_local is not True or not isinstance(actor, str) or not actor.strip()
            or len(actor) > 128 or not isinstance(project_by_key, Mapping)
            or set(project_by_key) != set(entries)
            or any(not isinstance(project, str) or not project for project in project_by_key.values())):
        raise ValueError("exact reviewed cutover map and trusted-local actor required")
    timestamp = time.time() if now is None else now
    if type(timestamp) not in (int, float) or not math.isfinite(timestamp) or conn.in_transaction:
        raise ValueError("cutover requires a finite time and idle connection")
    conn.execute("BEGIN IMMEDIATE")
    try:
        rows = _source_rows(conn, entries)
        batches = conn.execute("SELECT manifest_sha256,checkpoint_count FROM shift_checkpoint_migration_batches").fetchall()
        baselines = conn.execute(f"SELECT {','.join(REQUIRED_SOURCE_COLUMNS)},manifest_sha256 "
                                 f"FROM {BASELINE} ORDER BY work_key").fetchall()
        if (len(batches) != 1 or tuple(batches[0]) != (manifest_digest, len(rows))
                or [tuple(row) for row in baselines] != [row + (manifest_digest,) for row in rows]):
            raise ValueError("reviewed immutable baseline differs from frozen source")
        audit_rows = conn.execute("SELECT details FROM audit WHERE action=? AND entity_id=?",
                                  ("shift_checkpoint_baseline_migrated", manifest_digest)).fetchall()
        expected_audit = {"manifest_sha256": manifest_digest, "checkpoint_count": len(rows),
                          "actor": conn.execute("SELECT actor FROM shift_checkpoint_migration_batches").fetchone()[0]}
        if len(audit_rows) != 1 or json.loads(audit_rows[0][0]) != expected_audit:
            raise ValueError("baseline audit attribution differs; preserve and review")
        if conn.execute("SELECT 1 FROM shift_checkpoint_cutovers LIMIT 1").fetchone():
            raise ValueError("checkpoint cutover already recorded; preserve for review")
        if conn.execute("SELECT 1 FROM stateless_shift_checkpoints LIMIT 1").fetchone():
            raise ValueError("stateless checkpoints already exist; preserve for review")
        keys = tuple(sorted(entries))
        action_prefixes = tuple(key + "::action:" for key in keys)
        quarantined_keys = set()
        # Inspect the append-only records independently of current claim rows.
        # A missing or changed original must not disappear from this guard or
        # pass through the ordinary released-claim shortcut below.
        quarantine_rows = conn.execute("""SELECT q.*,
            c.work_key AS claim_work_key FROM supervisor_pool_action_quarantine q
            LEFT JOIN supervisor_pool_action_claims c ON c.action_key=q.action_key""").fetchall()
        for record in quarantine_rows:
            action_key, work_key, claim_work_key = (record["action_key"], record["work_key"],
                                                    record["claim_work_key"])
            try:
                snapshot = json.loads(record["original_json"])
            except (TypeError, ValueError) as exc:
                raise ValueError("quarantine record has invalid original snapshot") from exc
            if (type(snapshot) is not dict or type(snapshot.get("action_key")) is not str
                    or type(snapshot.get("work_key")) is not str):
                raise ValueError("quarantine record has invalid original snapshot")
            if (work_key not in entries and claim_work_key not in entries
                    and snapshot["work_key"] not in entries
                    and not action_key.startswith(action_prefixes)
                    and not snapshot["action_key"].startswith(action_prefixes)):
                continue
            if work_key not in entries or not action_key.startswith(work_key + "::action:"):
                raise ValueError("quarantine record has unexpected cutover work mapping")
            original = conn.execute("SELECT * FROM supervisor_pool_action_claims WHERE action_key=?",
                                    (action_key,)).fetchone()
            if (original is None or original["work_key"] != work_key
                    or not action_quarantine.matching_record(conn, original)):
                raise ValueError("quarantined legacy action original is missing or changed")
            quarantined_keys.add(action_key)
        for key in keys:
            project = project_by_key[key]
            if conn.execute("SELECT 1 FROM projects WHERE id=?", (project,)).fetchone() is None:
                raise ValueError("cutover project is not registered")
            if conn.execute("""SELECT 1 FROM stateless_shift_scopes s
                JOIN stateless_shift_identities i ON i.identity_id=s.identity_id
                WHERE s.project_id=? AND s.work_key=? AND i.revoked IS NULL
                  AND i.project_id=s.project_id AND i.role='supervisor'
                  AND (i.neutral=0 OR EXISTS(
                    SELECT 1 FROM shift_role_grants g WHERE g.identity=i.identity_id
                      AND g.project=s.project_id AND g.work_key=s.work_key AND g.role='supervisor'))
                LIMIT 1""", (project, key)).fetchone() is None:
                raise ValueError("cutover work scope has no active supervisor enrollment")
            for claim in conn.execute("SELECT * FROM supervisor_pool_action_claims WHERE work_key=?",
                                      (key,)).fetchall():
                if claim["action_key"] in quarantined_keys:
                    continue
                if claim["state"] == "released" and claim["result_json"] is not None and claim["released"] is not None:
                    continue
                raise ValueError("legacy action remains active, ambiguous, or incomplete")
            if conn.execute("SELECT 1 FROM stateless_shift_action_claims WHERE work_key=? LIMIT 1",
                            (key,)).fetchone():
                raise ValueError("stateless action already exists for cutover work")
        # Replace the old conflicting-row triggers within the same immediate
        # transaction. Existing legacy processes are fenced by SQLite triggers
        # after commit even when they have not loaded this Python revision.
        for name in ("shift_no_pool_checkpoint_insert", "shift_no_pool_checkpoint_update",
                     "shift_no_new_checkpoint_insert", "shift_no_new_checkpoint_update"):
            conn.execute(f"DROP TRIGGER IF EXISTS {name}")
        triggers = ("""CREATE TRIGGER shift_no_pool_checkpoint_insert BEFORE INSERT ON supervisor_pool_checkpoints
          WHEN EXISTS(SELECT 1 FROM shift_checkpoint_cutovers WHERE work_key=NEW.work_key)
            OR EXISTS(SELECT 1 FROM stateless_shift_checkpoints WHERE work_key=NEW.work_key)
          BEGIN SELECT RAISE(ABORT,'checkpoint writer contract conflict'); END""",
        """CREATE TRIGGER shift_no_pool_checkpoint_update BEFORE UPDATE ON supervisor_pool_checkpoints
          WHEN EXISTS(SELECT 1 FROM shift_checkpoint_cutovers WHERE work_key=NEW.work_key)
            OR EXISTS(SELECT 1 FROM stateless_shift_checkpoints WHERE work_key=NEW.work_key)
          BEGIN SELECT RAISE(ABORT,'checkpoint writer contract conflict'); END""",
        """CREATE TRIGGER shift_no_new_checkpoint_insert BEFORE INSERT ON stateless_shift_checkpoints
          WHEN EXISTS(SELECT 1 FROM supervisor_pool_checkpoints WHERE work_key=NEW.work_key)
            AND NOT EXISTS(SELECT 1 FROM shift_checkpoint_cutovers
                           WHERE work_key=NEW.work_key AND project_id=NEW.project_id)
          BEGIN SELECT RAISE(ABORT,'checkpoint writer contract conflict'); END""",
        """CREATE TRIGGER shift_no_new_checkpoint_update BEFORE UPDATE ON stateless_shift_checkpoints
          WHEN EXISTS(SELECT 1 FROM supervisor_pool_checkpoints WHERE work_key=NEW.work_key)
            AND NOT EXISTS(SELECT 1 FROM shift_checkpoint_cutovers
                           WHERE work_key=NEW.work_key AND project_id=NEW.project_id)
          BEGIN SELECT RAISE(ABORT,'checkpoint writer contract conflict'); END""",
        """CREATE TRIGGER IF NOT EXISTS shift_no_pool_action_after_cutover
          BEFORE INSERT ON supervisor_pool_action_claims
          WHEN EXISTS(SELECT 1 FROM shift_checkpoint_cutovers WHERE work_key=NEW.work_key)
          BEGIN SELECT RAISE(ABORT,'legacy action contract retired for work'); END""",
        """CREATE TRIGGER IF NOT EXISTS shift_no_pool_checkpoint_delete
          BEFORE DELETE ON supervisor_pool_checkpoints
          WHEN EXISTS(SELECT 1 FROM shift_checkpoint_cutovers WHERE work_key=OLD.work_key)
          BEGIN SELECT RAISE(ABORT,'checkpoint cutover baseline is immutable'); END""")
        for statement in triggers:
            conn.execute(statement)
        conn.executemany("INSERT INTO shift_checkpoint_cutovers VALUES(?,?,?,?,?,?,?)",
                         [(row[0], project_by_key[row[0]], manifest_digest, row[1], row[3], actor,
                           float(timestamp)) for row in rows])
        conn.executemany("INSERT INTO stateless_shift_checkpoints VALUES(?,?,?,?,?,?,?,?,?)",
                         [(project_by_key[row[0]], row[0], row[1], row[2], row[3], row[4],
                           row[5], row[7], row[8]) for row in rows])
        conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                     (float(timestamp), "shift_checkpoint_cutover", manifest_digest,
                      json.dumps({"manifest_sha256": manifest_digest, "checkpoint_count": len(rows),
                                  "actor": actor, "quarantined_action_count": len(quarantined_keys),
                                  "quarantined_action_keys": sorted(quarantined_keys)},
                                 sort_keys=True, separators=(",", ":"))))
        conn.execute("COMMIT")
        return {"cutover": True, "checkpoint_count": len(rows), "manifest_sha256": manifest_digest,
                "quarantined_action_count": len(quarantined_keys),
                "quarantined_action_keys": sorted(quarantined_keys)}
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
