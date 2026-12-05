"""Authenticated durable bootstrap and bounded supervisor memory.

This module stores operator-authored bootstrap data, compact checkpoints, and
append-only factual journal records. Content is data: it never grants authority
or becomes executable instructions. Callers must provide the current execution-fence
validator; generation/token checks here do not replace its per-execution lease.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import sqlite3
import time
from typing import Any, Callable
from .execution_lease import ExecutionLease, assert_current

CONTRACT_VERSION = 1
CHECKPOINT_VERSION = 1
MAX_CONTRACT_BYTES = 16_384
MAX_CHECKPOINT_BYTES = 32_768
MAX_SUMMARY_CHARS = 8_000
MAX_JOURNAL_ENTRY_BYTES = 4_096
MAX_JOURNAL_ENTRIES = 10_000

def _json_bytes(value: Any, limit: int, label: str) -> tuple[str, bytes]:
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        raw = encoded.encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ValueError(f"{label} must be finite JSON data") from exc
    if len(raw) > limit:
        raise ValueError(f"{label} exceeds size limit")
    return encoded, raw


def initialize(conn: sqlite3.Connection) -> None:
    """Add the v1 memory tables transactionally without altering existing tables."""
    if conn.in_transaction:
        raise ValueError("initialize requires a connection outside a transaction")
    conn.execute("BEGIN IMMEDIATE")
    try:
        statements = ["""
        CREATE TABLE IF NOT EXISTS supervisor_bootstrap_contracts(
          supervisor_id TEXT PRIMARY KEY REFERENCES supervisors(id),
          contract_version INTEGER NOT NULL CHECK(contract_version=1),
          contract_json TEXT NOT NULL, contract_sha256 TEXT NOT NULL,
          created REAL NOT NULL, created_generation INTEGER NOT NULL CHECK(created_generation > 0))""",
        """
        CREATE TABLE IF NOT EXISTS supervisor_checkpoints(
          supervisor_id TEXT PRIMARY KEY REFERENCES supervisors(id),
          checkpoint_version INTEGER NOT NULL CHECK(checkpoint_version=1),
          revision INTEGER NOT NULL CHECK(revision > 0), generation INTEGER NOT NULL CHECK(generation > 0),
          execution_fence TEXT NOT NULL, checkpoint_json TEXT NOT NULL,
          checkpoint_sha256 TEXT NOT NULL, summary TEXT NOT NULL,
          updated REAL NOT NULL)""",
        """
        CREATE TABLE IF NOT EXISTS supervisor_journal(
          supervisor_id TEXT NOT NULL REFERENCES supervisors(id), sequence INTEGER NOT NULL CHECK(sequence > 0),
          generation INTEGER NOT NULL CHECK(generation > 0), execution_fence TEXT NOT NULL,
          entry_json TEXT NOT NULL, entry_sha256 TEXT NOT NULL, created REAL NOT NULL,
          PRIMARY KEY(supervisor_id,sequence))""",
        """
        CREATE TRIGGER IF NOT EXISTS supervisor_bootstrap_no_update
          BEFORE UPDATE ON supervisor_bootstrap_contracts BEGIN SELECT RAISE(ABORT,'bootstrap contract is permanent'); END""",
        """
        CREATE TRIGGER IF NOT EXISTS supervisor_bootstrap_no_delete
          BEFORE DELETE ON supervisor_bootstrap_contracts BEGIN SELECT RAISE(ABORT,'bootstrap contract is permanent'); END""",
        """
        CREATE TRIGGER IF NOT EXISTS supervisor_bootstrap_no_replace
          BEFORE INSERT ON supervisor_bootstrap_contracts
          WHEN EXISTS(SELECT 1 FROM supervisor_bootstrap_contracts WHERE supervisor_id=NEW.supervisor_id)
          BEGIN SELECT RAISE(ABORT,'bootstrap contract is permanent'); END""",
        """
        CREATE TRIGGER IF NOT EXISTS supervisor_journal_no_update
          BEFORE UPDATE ON supervisor_journal BEGIN SELECT RAISE(ABORT,'journal is append-only'); END""",
        """
        CREATE TRIGGER IF NOT EXISTS supervisor_journal_no_delete
          BEFORE DELETE ON supervisor_journal BEGIN SELECT RAISE(ABORT,'journal is append-only'); END""",
        """
        CREATE TRIGGER IF NOT EXISTS supervisor_journal_no_replace
          BEFORE INSERT ON supervisor_journal
          WHEN EXISTS(SELECT 1 FROM supervisor_journal WHERE supervisor_id=NEW.supervisor_id AND sequence=NEW.sequence)
          BEGIN SELECT RAISE(ABORT,'journal is append-only'); END""",
        """
        CREATE TRIGGER IF NOT EXISTS supervisor_journal_sequential_insert
          BEFORE INSERT ON supervisor_journal
          WHEN NEW.sequence != COALESCE((SELECT MAX(sequence)+1 FROM supervisor_journal WHERE supervisor_id=NEW.supervisor_id),1)
          BEGIN SELECT RAISE(ABORT,'journal sequence must append'); END"""]
        for statement in statements:
            conn.execute(statement)
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _authorize(conn: sqlite3.Connection, supervisor_id: str, generation: int,
               token: str, now: float, stale_seconds: int) -> sqlite3.Row:
    if (not isinstance(supervisor_id, str) or not supervisor_id or len(supervisor_id) > 128
            or type(generation) is not int or generation < 1
            or not isinstance(token, str) or not 32 <= len(token) <= 1024
            or type(stale_seconds) is not int or stale_seconds < 1):
        raise ValueError("invalid supervisor memory identity")
    row = conn.execute("SELECT * FROM supervisors WHERE id=?", (supervisor_id,)).fetchone()
    if (row is None or row["revoked"] is not None or row["generation"] != generation
            or row["lifecycle"] != "active"
            or now - (row["heartbeat"] if row["heartbeat"] is not None else row["created"]) >= stale_seconds
            or not hmac.compare_digest(row["token_hash"], hashlib.sha256(token.encode()).hexdigest())):
        raise ValueError("supervisor memory authentication rejected")
    return row


def _fence(conn: sqlite3.Connection, supervisor_id: str, generation: int, token: str,
           lease: ExecutionLease, now: float, stale_seconds: int) -> str:
    if lease.supervisor_id != supervisor_id or lease.generation != generation:
        raise ValueError("execution lease identity does not match supervisor generation")
    assert_current(conn, lease, token=token, now=now, stale_seconds=stale_seconds)
    return f"{lease.execution_id}:{lease.fencing_token}"


def _transaction_time(now: float | None, clock: Callable[[], float] | None = None) -> float:
    """Numeric overrides preserve deterministic fixtures; production samples after BEGIN."""
    if clock is not None and not callable(clock):
        raise ValueError("clock must be callable")
    value = clock() if clock is not None else (time.time() if now is None else now)
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ValueError("supervisor memory clock must be a finite Unix timestamp")
    return float(value)


def _recheck(conn, supervisor_id, generation, token, lease, *, now, clock, stale_seconds):
    timestamp = _transaction_time(now, clock)
    _authorize(conn, supervisor_id, generation, token, timestamp, stale_seconds)
    _fence(conn, supervisor_id, generation, token, lease, timestamp, stale_seconds)


def put_bootstrap_contract(conn: sqlite3.Connection, supervisor_id: str, generation: int,
                           token: str, contract: dict[str, Any], *, lease: ExecutionLease,
                           now: float | None = None,
                           clock: Callable[[], float] | None = None,
                           stale_seconds: int = 10_800) -> dict[str, Any]:
    """Create a permanent write-once contract, or confirm an identical retry."""
    if not isinstance(contract, dict):
        raise ValueError("bootstrap contract must be an object")
    if (set(contract) != {"identity", "bootstrap", "authority_boundary"}
            or not isinstance(contract.get("identity"), dict)
            or set(contract["identity"]) != {"supervisor_id", "project_id"}
            or contract.get("bootstrap") is None or contract.get("authority_boundary") is None):
        raise ValueError("bootstrap contract fields are invalid")
    for name in ("bootstrap", "authority_boundary"):
        values = contract[name]
        if (not isinstance(values, list) or not 1 <= len(values) <= 16
                or any(not isinstance(item, str) or not item.strip() or len(item) > 1000 for item in values)):
            raise ValueError(f"bootstrap {name} must contain 1 to 16 bounded text items")
    encoded, raw = _json_bytes(contract, MAX_CONTRACT_BYTES, "bootstrap contract")
    digest = hashlib.sha256(raw).hexdigest()
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _transaction_time(now, clock)
        owner = _authorize(conn, supervisor_id, generation, token, timestamp, stale_seconds)
        if (contract["identity"]["supervisor_id"] != supervisor_id
                or contract["identity"]["project_id"] != owner["project_id"]):
            raise ValueError("bootstrap identity must match the registered supervisor and project")
        _fence(conn, supervisor_id, generation, token, lease, timestamp, stale_seconds)
        existing = conn.execute("SELECT * FROM supervisor_bootstrap_contracts WHERE supervisor_id=?", (supervisor_id,)).fetchone()
        if existing:
            if existing["contract_version"] != CONTRACT_VERSION or existing["contract_sha256"] != digest or existing["contract_json"] != encoded:
                raise ValueError("permanent bootstrap contract already differs")
            result = {"supervisor_id": supervisor_id, "contract_version": CONTRACT_VERSION,
                      "contract_sha256": digest, "created_generation": existing["created_generation"], "created": existing["created"]}
        else:
            created = timestamp
            conn.execute("INSERT INTO supervisor_bootstrap_contracts VALUES(?,?,?,?,?,?)",
                         (supervisor_id, CONTRACT_VERSION, encoded, digest, created, owner["generation"]))
            result = {"supervisor_id": supervisor_id, "contract_version": CONTRACT_VERSION,
                      "contract_sha256": digest, "created_generation": owner["generation"], "created": created}
        _recheck(conn, supervisor_id, generation, token, lease, now=now, clock=clock, stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return result
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def get_bootstrap_contract(conn: sqlite3.Connection, supervisor_id: str, generation: int,
                           token: str, *, lease: ExecutionLease, now: float | None = None,
                           clock: Callable[[], float] | None = None,
                           stale_seconds: int = 10_800) -> dict[str, Any] | None:
    """Return the permanent contract only to the currently authenticated owner."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _transaction_time(now, clock)
        _authorize(conn, supervisor_id, generation, token, timestamp, stale_seconds)
        _fence(conn, supervisor_id, generation, token, lease, timestamp, stale_seconds)
        row = conn.execute("SELECT * FROM supervisor_bootstrap_contracts WHERE supervisor_id=?", (supervisor_id,)).fetchone()
        result = None
        if row:
            raw = row["contract_json"].encode("utf-8")
            if (row["contract_version"] != CONTRACT_VERSION or len(raw) > MAX_CONTRACT_BYTES
                    or not hmac.compare_digest(row["contract_sha256"], hashlib.sha256(raw).hexdigest())):
                raise ValueError("stored bootstrap contract integrity check failed")
            result = {"contract_version": row["contract_version"], "contract": json.loads(row["contract_json"]),
                      "contract_sha256": row["contract_sha256"], "created_generation": row["created_generation"],
                      "created": row["created"]}
        _recheck(conn, supervisor_id, generation, token, lease, now=now, clock=clock, stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return result
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def save_checkpoint(conn: sqlite3.Connection, supervisor_id: str, generation: int,
                    token: str, checkpoint: dict[str, Any], summary: str, *, lease: ExecutionLease,
                    expected_revision: int | None,
                    now: float | None = None, clock: Callable[[], float] | None = None,
                    stale_seconds: int = 10_800) -> dict[str, Any]:
    """CAS-write a bounded checkpoint and summary for an authenticated execution."""
    if not isinstance(checkpoint, dict): raise ValueError("checkpoint must be an object")
    encoded, raw = _json_bytes(checkpoint, MAX_CHECKPOINT_BYTES, "checkpoint")
    if not isinstance(summary, str) or len(summary) > MAX_SUMMARY_CHARS:
        raise ValueError("summary exceeds size limit")
    if expected_revision is not None and (type(expected_revision) is not int or expected_revision < 1):
        raise ValueError("expected_revision must be a positive integer or None")
    digest = hashlib.sha256(raw).hexdigest()
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _transaction_time(now, clock)
        _authorize(conn, supervisor_id, generation, token, timestamp, stale_seconds)
        execution_fence = _fence(conn, supervisor_id, generation, token, lease, timestamp, stale_seconds)
        prior = conn.execute("SELECT revision FROM supervisor_checkpoints WHERE supervisor_id=?", (supervisor_id,)).fetchone()
        current = prior["revision"] if prior else None
        if current != expected_revision:
            raise ValueError("checkpoint revision conflict")
        revision = (current or 0) + 1
        updated = timestamp
        conn.execute("""INSERT INTO supervisor_checkpoints VALUES(?,?,?,?,?,?,?,?,?)
          ON CONFLICT(supervisor_id) DO UPDATE SET checkpoint_version=excluded.checkpoint_version,
          revision=excluded.revision,generation=excluded.generation,execution_fence=excluded.execution_fence,
          checkpoint_json=excluded.checkpoint_json,checkpoint_sha256=excluded.checkpoint_sha256,
          summary=excluded.summary,updated=excluded.updated""",
          (supervisor_id, CHECKPOINT_VERSION, revision, generation, execution_fence, encoded, digest, summary, updated))
        _recheck(conn, supervisor_id, generation, token, lease, now=now, clock=clock, stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return {"checkpoint_version": CHECKPOINT_VERSION, "revision": revision, "generation": generation,
                "checkpoint_sha256": digest, "updated": updated}
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def get_checkpoint(conn: sqlite3.Connection, supervisor_id: str, generation: int,
                   token: str, *, lease: ExecutionLease,
                   now: float | None = None, clock: Callable[[], float] | None = None,
                   stale_seconds: int = 10_800) -> dict[str, Any] | None:
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _transaction_time(now, clock)
        _authorize(conn, supervisor_id, generation, token, timestamp, stale_seconds)
        execution_fence = _fence(conn, supervisor_id, generation, token, lease, timestamp, stale_seconds)
        row = conn.execute("SELECT * FROM supervisor_checkpoints WHERE supervisor_id=?", (supervisor_id,)).fetchone()
        result = None
        if row:
            raw = row["checkpoint_json"].encode("utf-8")
            if (row["checkpoint_version"] != CHECKPOINT_VERSION or len(raw) > MAX_CHECKPOINT_BYTES
                    or len(row["summary"]) > MAX_SUMMARY_CHARS
                    or not hmac.compare_digest(row["checkpoint_sha256"], hashlib.sha256(raw).hexdigest())):
                raise ValueError("stored checkpoint integrity check failed")
            result = {"checkpoint_version": row["checkpoint_version"], "revision": row["revision"],
                      "generation": row["generation"], "execution_fence": row["execution_fence"],
                      "checkpoint": json.loads(row["checkpoint_json"]), "summary": row["summary"],
                      "checkpoint_sha256": row["checkpoint_sha256"], "updated": row["updated"]}
        _recheck(conn, supervisor_id, generation, token, lease, now=now, clock=clock, stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return result
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def append_journal(conn: sqlite3.Connection, supervisor_id: str, generation: int,
                   token: str, entry: dict[str, Any], *, lease: ExecutionLease,
                   now: float | None = None,
                   clock: Callable[[], float] | None = None,
                   stale_seconds: int = 10_800) -> dict[str, Any]:
    """Append one bounded journal fact. Rows cannot be changed or deleted."""
    if not isinstance(entry, dict): raise ValueError("journal entry must be an object")
    encoded, raw = _json_bytes(entry, MAX_JOURNAL_ENTRY_BYTES, "journal entry")
    digest = hashlib.sha256(raw).hexdigest()
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _transaction_time(now, clock)
        _authorize(conn, supervisor_id, generation, token, timestamp, stale_seconds)
        execution_fence = _fence(conn, supervisor_id, generation, token, lease, timestamp, stale_seconds)
        count = conn.execute("SELECT COUNT(*) FROM supervisor_journal WHERE supervisor_id=?", (supervisor_id,)).fetchone()[0]
        if count >= MAX_JOURNAL_ENTRIES: raise ValueError("journal capacity reached; preserve and review before any migration")
        sequence = conn.execute("SELECT COALESCE(MAX(sequence),0)+1 FROM supervisor_journal WHERE supervisor_id=?", (supervisor_id,)).fetchone()[0]
        created = timestamp
        conn.execute("INSERT INTO supervisor_journal VALUES(?,?,?,?,?,?,?)",
                     (supervisor_id, sequence, generation, execution_fence, encoded, digest, created))
        _recheck(conn, supervisor_id, generation, token, lease, now=now, clock=clock, stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return {"sequence": sequence, "generation": generation, "entry_sha256": digest, "created": created}
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def read_journal(conn: sqlite3.Connection, supervisor_id: str, generation: int,
                 token: str, *, lease: ExecutionLease,
                 after_sequence: int = 0, limit: int = 100, now: float | None = None,
                 clock: Callable[[], float] | None = None,
                 stale_seconds: int = 10_800) -> list[dict[str, Any]]:
    if type(after_sequence) is not int or after_sequence < 0 or type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("invalid journal page")
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _transaction_time(now, clock)
        _authorize(conn, supervisor_id, generation, token, timestamp, stale_seconds)
        execution_fence = _fence(conn, supervisor_id, generation, token, lease, timestamp, stale_seconds)
        rows = conn.execute("SELECT * FROM supervisor_journal WHERE supervisor_id=? AND sequence>? ORDER BY sequence LIMIT ?",
                            (supervisor_id, after_sequence, limit)).fetchall()
        result = []
        for row in rows:
            raw = row["entry_json"].encode("utf-8")
            if len(raw) > MAX_JOURNAL_ENTRY_BYTES or not hmac.compare_digest(row["entry_sha256"], hashlib.sha256(raw).hexdigest()):
                raise ValueError("stored journal integrity check failed")
            result.append({"sequence": row["sequence"], "generation": row["generation"],
                           "execution_fence": row["execution_fence"], "entry": json.loads(row["entry_json"]),
                           "entry_sha256": row["entry_sha256"], "created": row["created"]})
        _recheck(conn, supervisor_id, generation, token, lease, now=now, clock=clock, stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return result
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise
