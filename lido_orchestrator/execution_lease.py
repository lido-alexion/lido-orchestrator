"""Durable execution leases for one logical supervisor.

This module owns only execution coordination metadata. It deliberately does
not store checkpoints, supervisor lifecycle heartbeats, approvals, or tasks.
Callers provide the SQLite connection used by their durable checkpoint store
so a checkpoint fence check and checkpoint write can share one transaction.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import math
import sqlite3
import time
import uuid


MAX_LEASE_SECONDS = 24 * 60 * 60


class ExecutionLeaseError(RuntimeError):
    """Base class for execution lease failures."""


class ExecutionLeaseBusy(ExecutionLeaseError):
    """Another execution currently owns the logical supervisor lease."""


class ExecutionLeaseLost(ExecutionLeaseError):
    """The handle is stale, expired, or no longer the current fence."""


@dataclass(frozen=True)
class ExecutionLease:
    supervisor_id: str
    generation: int
    execution_id: str
    fencing_token: int
    lease_until: float


def initialize(conn: sqlite3.Connection) -> None:
    """Create or add lease metadata as one additive schema transaction."""
    if conn.in_transaction:
        raise ExecutionLeaseError("lease initialization requires a connection outside a transaction")
    statements = (
        """CREATE TABLE IF NOT EXISTS execution_lease_heads (
            supervisor_id TEXT PRIMARY KEY,
            supervisor_generation INTEGER NOT NULL CHECK (supervisor_generation > 0),
            fencing_token INTEGER NOT NULL CHECK (fencing_token >= 0),
            execution_id TEXT,
            lease_until REAL
        )""",
        """CREATE TABLE IF NOT EXISTS execution_lease_runs (
            execution_id TEXT PRIMARY KEY,
            supervisor_id TEXT NOT NULL,
            supervisor_generation INTEGER NOT NULL CHECK (supervisor_generation > 0),
            fencing_token INTEGER NOT NULL CHECK (fencing_token > 0),
            state TEXT NOT NULL CHECK (state IN ('active', 'released', 'expired', 'recovered')),
            acquired_at REAL NOT NULL,
            lease_until REAL NOT NULL,
            ended_at REAL
        )""",
        """CREATE INDEX IF NOT EXISTS execution_lease_runs_supervisor
            ON execution_lease_runs(supervisor_id, fencing_token)""",
    )
    conn.execute("BEGIN IMMEDIATE")
    try:
        for statement in statements:
            conn.execute(statement)
        # A lease written by the earlier unbound lease schema has no generation
        # and remains unverifiable. Keep its evidence; a live row blocks its
        # own generation until expiry, while a new registered generation gets
        # a higher fence and marks the old run recovered.
        for table in ("execution_lease_heads", "execution_lease_runs"):
            columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
            if "supervisor_generation" not in columns:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN supervisor_generation INTEGER")
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def acquire(
    conn: sqlite3.Connection,
    supervisor_id: str,
    *,
    generation: int,
    token: str,
    ttl_seconds: float = 300,
    now: float | None = None,
    clock=None,
    deadline_monotonic: float | None = None,
    monotonic=None,
    stale_seconds: int = 10_800,
) -> ExecutionLease:
    """Acquire an exclusive execution lease or raise ``ExecutionLeaseBusy``.

    SQLite's ``BEGIN IMMEDIATE`` serializes competing acquirers. Expired runs
    are marked recovered before the new execution receives the next fence.
    """
    _validate_supervisor_id(supervisor_id)
    if now is not None:
        _validate_time(now)
    _validate_clock(clock)
    _validate_deadline(deadline_monotonic, monotonic)
    ttl = _validate_ttl(ttl_seconds)
    with _write_transaction(conn):
        _check_deadline(deadline_monotonic, monotonic)
        timestamp = _transaction_time(now, clock)
        _authorize(conn, supervisor_id, generation, token, timestamp, stale_seconds)
        row = conn.execute(
            "SELECT fencing_token, execution_id, lease_until, supervisor_generation "
            "FROM execution_lease_heads WHERE supervisor_id = ?",
            (supervisor_id,),
        ).fetchone()
        if (row is not None and row[1] is not None and row[2] is not None and row[2] > timestamp
                and row[3] == generation):
            raise ExecutionLeaseBusy(f"execution lease is held for {supervisor_id!r}")

        previous_token = row[0] if row else 0
        if row is not None and row[1] is not None:
            conn.execute(
                "UPDATE execution_lease_runs SET state = 'recovered', ended_at = ? "
                "WHERE execution_id = ? AND state = 'active'",
                (timestamp, row[1]),
            )
        fencing_token = previous_token + 1
        execution_id = str(uuid.uuid4())
        lease_until = timestamp + ttl
        conn.execute(
            "INSERT INTO execution_lease_runs "
            "(execution_id, supervisor_id, supervisor_generation, fencing_token, state, acquired_at, lease_until) "
            "VALUES (?, ?, ?, ?, 'active', ?, ?)",
            (execution_id, supervisor_id, generation, fencing_token, timestamp, lease_until),
        )
        conn.execute(
            "INSERT INTO execution_lease_heads(supervisor_id, supervisor_generation, fencing_token, execution_id, lease_until) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(supervisor_id) DO UPDATE SET "
            "supervisor_generation = excluded.supervisor_generation, fencing_token = excluded.fencing_token, execution_id = excluded.execution_id, "
            "lease_until = excluded.lease_until",
            (supervisor_id, generation, fencing_token, execution_id, lease_until),
        )
        final_time = _transaction_time(now, clock)
        _authorize(conn, supervisor_id, generation, token, final_time, stale_seconds)
        lease = ExecutionLease(supervisor_id, generation, execution_id, fencing_token, lease_until)
        _assert_current(conn, lease, final_time)
        _check_deadline(deadline_monotonic, monotonic)
    return lease


def renew(
    conn: sqlite3.Connection,
    lease: ExecutionLease,
    *,
    token: str,
    ttl_seconds: float = 300,
    now: float | None = None,
    clock=None,
    stale_seconds: int = 10_800,
) -> ExecutionLease:
    """Renew only the exact, still-live execution and fencing token."""
    _validate_lease(lease)
    ttl = _validate_ttl(ttl_seconds)
    if now is not None:
        _validate_time(now)
    _validate_clock(clock)
    with _write_transaction(conn):
        timestamp = _transaction_time(now, clock)
        _authorize(conn, lease.supervisor_id, lease.generation, token, timestamp, stale_seconds)
        _assert_current(conn, lease, timestamp)
        current_until = conn.execute(
            "SELECT lease_until FROM execution_lease_heads WHERE supervisor_id = ?",
            (lease.supervisor_id,),
        ).fetchone()[0]
        # A renewal can extend or preserve the live expiry, never shorten it.
        # Early termination remains the explicit release operation.
        new_until = max(current_until, timestamp + ttl)
        conn.execute(
            "UPDATE execution_lease_heads SET lease_until = ? "
            "WHERE supervisor_id = ? AND execution_id = ? AND fencing_token = ?",
            (new_until, lease.supervisor_id, lease.execution_id, lease.fencing_token),
        )
        conn.execute(
            "UPDATE execution_lease_runs SET lease_until = ? "
            "WHERE execution_id = ? AND fencing_token = ? AND state = 'active'",
            (new_until, lease.execution_id, lease.fencing_token),
        )
        final_time = _transaction_time(now, clock)
        _authorize(conn, lease.supervisor_id, lease.generation, token, final_time, stale_seconds)
        _assert_current(conn, lease, final_time)
    return ExecutionLease(lease.supervisor_id, lease.generation, lease.execution_id, lease.fencing_token, new_until)


def release(
    conn: sqlite3.Connection,
    lease: ExecutionLease,
    *,
    token: str,
    now: float | None = None,
    clock=None,
    stale_seconds: int = 10_800,
) -> None:
    """Release the exact current execution; stale releases fail closed."""
    _validate_lease(lease)
    if now is not None:
        _validate_time(now)
    _validate_clock(clock)
    with _write_transaction(conn):
        timestamp = _transaction_time(now, clock)
        _authorize(conn, lease.supervisor_id, lease.generation, token, timestamp, stale_seconds)
        _assert_current(conn, lease, timestamp)
        conn.execute(
            "UPDATE execution_lease_heads SET lease_until = ? "
            "WHERE supervisor_id = ? AND execution_id = ? AND fencing_token = ?",
            (timestamp, lease.supervisor_id, lease.execution_id, lease.fencing_token),
        )
        conn.execute(
            "UPDATE execution_lease_runs SET state = 'released', ended_at = ?, lease_until = ? "
            "WHERE execution_id = ? AND fencing_token = ? AND state = 'active'",
            (timestamp, timestamp, lease.execution_id, lease.fencing_token),
        )
        final_time = _transaction_time(now, clock)
        _authorize(conn, lease.supervisor_id, lease.generation, token, final_time, stale_seconds)
        if final_time >= lease.lease_until:
            raise ExecutionLeaseLost("execution lease expired before release committed")
        row = conn.execute("SELECT execution_id,fencing_token,supervisor_generation,lease_until FROM execution_lease_heads WHERE supervisor_id=?",
                           (lease.supervisor_id,)).fetchone()
        run = conn.execute("SELECT state,supervisor_generation FROM execution_lease_runs WHERE execution_id=?",
                           (lease.execution_id,)).fetchone()
        if (row is None or row[0] != lease.execution_id or row[1] != lease.fencing_token
                or row[2] != lease.generation or row[3] != timestamp
                or run is None or run[0] != "released" or run[1] != lease.generation):
            raise ExecutionLeaseLost("execution lease release changed before commit")


def assert_current(
    conn: sqlite3.Connection,
    lease: ExecutionLease,
    *,
    token: str,
    now: float | None = None,
    stale_seconds: int = 10_800,
) -> None:
    """Check the fence inside the caller's checkpoint write transaction.

    Call this after ``BEGIN IMMEDIATE`` (or the durable store's equivalent),
    then perform the checkpoint mutation on the same connection before commit.
    Never split this assertion and the checkpoint write across transactions.
    """
    _validate_lease(lease)
    if not conn.in_transaction:
        raise ExecutionLeaseError("checkpoint fence checks require the caller's open write transaction")
    timestamp = _validate_time(now)
    _authorize(conn, lease.supervisor_id, lease.generation, token, timestamp, stale_seconds)
    _assert_current(conn, lease, timestamp)


def _authorize(conn: sqlite3.Connection, supervisor_id: str, generation: int,
               token: str, now: float, stale_seconds: int) -> None:
    """Authenticate the exact current supervisor identity inside the lease transaction."""
    if (type(generation) is not int or generation < 1
            or not isinstance(token, str) or not 32 <= len(token) <= 1024
            or type(stale_seconds) is not int or stale_seconds < 1):
        raise ExecutionLeaseLost("supervisor lease authentication rejected")
    row = conn.execute(
        "SELECT revoked, generation, lifecycle, heartbeat, created, token_hash "
        "FROM supervisors WHERE id = ?", (supervisor_id,),
    ).fetchone()
    if (row is None or row[0] is not None or row[1] != generation or row[2] != "active"
            or now - (row[3] if row[3] is not None else row[4]) >= stale_seconds
            or not hmac.compare_digest(row[5], hashlib.sha256(token.encode()).hexdigest())):
        raise ExecutionLeaseLost("supervisor lease authentication rejected")


def _assert_current(conn: sqlite3.Connection, lease: ExecutionLease, now: float) -> None:
    row = conn.execute(
        "SELECT h.execution_id, h.fencing_token, h.lease_until, r.state, "
        "h.supervisor_generation, r.supervisor_generation "
        "FROM execution_lease_heads AS h "
        "LEFT JOIN execution_lease_runs AS r ON r.execution_id = h.execution_id "
        "WHERE h.supervisor_id = ?",
        (lease.supervisor_id,),
    ).fetchone()
    if (row is None or row[0] != lease.execution_id or row[1] != lease.fencing_token
            or row[2] is None or row[2] <= now or row[3] != "active"
            or row[4] != lease.generation or row[5] != lease.generation):
        raise ExecutionLeaseLost("execution lease is stale, expired, or no longer current")


class _write_transaction:
    """Small transaction context that refuses to commit caller work."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def __enter__(self):
        if self.conn.in_transaction:
            raise ExecutionLeaseError("lease operations require a connection with no open transaction")
        self.conn.execute("BEGIN IMMEDIATE")
        return self.conn

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            try:
                self.conn.commit()
            except BaseException:
                self.conn.rollback()
                raise
        else:
            self.conn.rollback()
        return False


def _validate_supervisor_id(value: str) -> None:
    if type(value) is not str or not value.strip() or len(value) > 200:
        raise ValueError("supervisor_id must be a non-empty string of at most 200 characters")


def _validate_ttl(value: float) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= MAX_LEASE_SECONDS:
        raise ValueError(f"ttl_seconds must be positive and at most {MAX_LEASE_SECONDS}")
    return float(value)


def _validate_time(value: float | None) -> float:
    result = time.time() if value is None else value
    if type(result) not in (int, float) or not math.isfinite(result):
        raise ValueError("now must be a finite Unix timestamp")
    return float(result)


def _validate_clock(clock) -> None:
    if clock is not None and not callable(clock):
        raise ValueError("clock must be callable")


def _transaction_time(now: float | None, clock) -> float:
    """Sample production clocks after BEGIN IMMEDIATE; numeric overrides are for deterministic tests."""
    return _validate_time(clock() if clock is not None else now)


def _validate_deadline(deadline_monotonic, monotonic) -> None:
    if deadline_monotonic is not None:
        if (type(deadline_monotonic) not in (int, float) or not math.isfinite(deadline_monotonic)
                or not callable(monotonic)):
            raise ValueError("a finite monotonic deadline and clock are required")


def _check_deadline(deadline_monotonic, monotonic) -> None:
    if deadline_monotonic is not None and monotonic() >= deadline_monotonic:
        raise TimeoutError("invocation deadline expired during lease acquisition")


def _validate_lease(lease: ExecutionLease) -> None:
    if (not isinstance(lease, ExecutionLease) or type(lease.supervisor_id) is not str
            or type(lease.generation) is not int or lease.generation <= 0
            or type(lease.execution_id) is not str or not lease.execution_id
            or type(lease.fencing_token) is not int or lease.fencing_token <= 0):
        raise ValueError("a valid execution lease handle is required")
