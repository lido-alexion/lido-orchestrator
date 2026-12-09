"""Additive stateless scheduled-shift coordination contract.

This module stores only identity, invocation, checkpoint, and action-claim
metadata. It does not approve or dispatch work. Provisioning and revocation are
trusted-local operator operations; invocation calls authenticate a one-time
issued bearer token and an exact per-invocation handle.

Runtime callers should pass ``clock=...``. The fixed ``now=...`` argument is
retained only for deterministic tests and must not be sampled before a write
transaction waits on SQLite's lock.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import re
import secrets
import sqlite3
import time
import uuid
from typing import Any, Callable


ROLES = {"supervisor", "qa", "release"}
IDENTITY_ROLES = ROLES | {"neutral"}
MAX_SCOPES = 200
MAX_BUDGET_SECONDS = 3600
MAX_CHECKPOINT_BYTES = 16 * 1024
MAX_SUMMARY_CHARS = 4000
MAX_ACTION_CLAIMS = 2000
ACTION_TTL_SECONDS = 1800
MAX_ACTION_RESULT_BYTES = 16 * 1024


class ShiftRejected(ValueError):
    """Identity, scope, role, emergency-stop, or durable fence rejected."""


@dataclass(frozen=True)
class Invocation:
    identity_id: str
    role: str
    project_id: str
    execution_id: str
    fencing_token: int
    lease_until: float
    budget_until: float


def initialize(conn: sqlite3.Connection) -> None:
    if conn.in_transaction:
        raise ShiftRejected("stateless initialization requires an idle connection")
    conn.executescript("""
    BEGIN IMMEDIATE;
    CREATE TABLE IF NOT EXISTS stateless_shift_identities(
      identity_id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id),
      role TEXT NOT NULL CHECK(role IN ('supervisor','qa','release')),
      token_hash TEXT NOT NULL, max_budget_seconds INTEGER NOT NULL,
      created REAL NOT NULL, revoked REAL);
    CREATE TABLE IF NOT EXISTS stateless_shift_scopes(
      identity_id TEXT NOT NULL REFERENCES stateless_shift_identities(identity_id),
      project_id TEXT NOT NULL REFERENCES projects(id), work_key TEXT NOT NULL,
      PRIMARY KEY(identity_id,project_id,work_key));
    CREATE TABLE IF NOT EXISTS stateless_observation_grants(
      identity_id TEXT PRIMARY KEY REFERENCES stateless_shift_identities(identity_id),
      review_reference TEXT NOT NULL, scope_sha256 TEXT NOT NULL, actor TEXT NOT NULL,
      created REAL NOT NULL, expires REAL NOT NULL, revoked REAL);
    CREATE TABLE IF NOT EXISTS stateless_observation_keys(
      identity_id TEXT NOT NULL REFERENCES stateless_observation_grants(identity_id),
      work_key TEXT NOT NULL, project_id TEXT NOT NULL REFERENCES projects(id),
      PRIMARY KEY(identity_id,work_key));
    CREATE TRIGGER IF NOT EXISTS stateless_observation_keys_no_update
      BEFORE UPDATE ON stateless_observation_keys BEGIN
        SELECT RAISE(ABORT,'observation scope is immutable'); END;
    CREATE TRIGGER IF NOT EXISTS stateless_observation_keys_no_delete
      BEFORE DELETE ON stateless_observation_keys BEGIN
        SELECT RAISE(ABORT,'observation scope is immutable'); END;
    CREATE TRIGGER IF NOT EXISTS stateless_observation_grant_no_delete
      BEFORE DELETE ON stateless_observation_grants BEGIN
        SELECT RAISE(ABORT,'observation grant is immutable'); END;
    CREATE TRIGGER IF NOT EXISTS stateless_observation_grant_no_edit
      BEFORE UPDATE OF identity_id,review_reference,scope_sha256,actor,created,expires
      ON stateless_observation_grants BEGIN
        SELECT RAISE(ABORT,'observation grant is immutable'); END;
    CREATE TRIGGER IF NOT EXISTS stateless_observation_grant_revoke_once
      BEFORE UPDATE OF revoked ON stateless_observation_grants
      WHEN OLD.revoked IS NOT NULL OR NEW.revoked IS NULL BEGIN
        SELECT RAISE(ABORT,'observation revocation is terminal'); END;
    CREATE TABLE IF NOT EXISTS stateless_shift_heads(
      identity_id TEXT PRIMARY KEY REFERENCES stateless_shift_identities(identity_id),
      fencing_token INTEGER NOT NULL DEFAULT 0, execution_id TEXT, lease_until REAL);
    CREATE TABLE IF NOT EXISTS stateless_shift_runs(
      execution_id TEXT PRIMARY KEY, identity_id TEXT NOT NULL, fencing_token INTEGER NOT NULL,
      state TEXT NOT NULL CHECK(state IN ('active','released','expired','superseded')),
      started REAL NOT NULL, lease_until REAL NOT NULL, budget_until REAL NOT NULL, ended REAL);
    CREATE TABLE IF NOT EXISTS shift_role_grants(
      identity TEXT NOT NULL, project TEXT NOT NULL, work_key TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('supervisor','qa','release')),
      PRIMARY KEY(identity,project,work_key,role));
    CREATE TABLE IF NOT EXISTS stateless_shift_role_epochs(
      identity TEXT NOT NULL, project TEXT NOT NULL, work_key TEXT NOT NULL,
      role TEXT NOT NULL, epoch INTEGER NOT NULL,
      PRIMARY KEY(identity,project,work_key,role));
    CREATE TRIGGER IF NOT EXISTS stateless_role_grant_epoch
      AFTER INSERT ON shift_role_grants BEGIN
        INSERT INTO stateless_shift_role_epochs VALUES(NEW.identity,NEW.project,NEW.work_key,NEW.role,1)
        ON CONFLICT(identity,project,work_key,role) DO UPDATE SET epoch=epoch+1;
      END;
    CREATE TRIGGER IF NOT EXISTS stateless_role_revoke_epoch
      AFTER DELETE ON shift_role_grants BEGIN
        INSERT INTO stateless_shift_role_epochs VALUES(OLD.identity,OLD.project,OLD.work_key,OLD.role,1)
        ON CONFLICT(identity,project,work_key,role) DO UPDATE SET epoch=epoch+1;
      END;
    CREATE TABLE IF NOT EXISTS stateless_shift_checkpoints(
      project_id TEXT NOT NULL, work_key TEXT NOT NULL, revision INTEGER NOT NULL,
      checkpoint_json TEXT NOT NULL, checkpoint_sha256 TEXT NOT NULL, summary TEXT NOT NULL,
      writer_identity TEXT NOT NULL, execution_id TEXT NOT NULL, updated REAL NOT NULL,
      PRIMARY KEY(project_id,work_key));
    CREATE UNIQUE INDEX IF NOT EXISTS stateless_shift_one_checkpoint_per_work
      ON stateless_shift_checkpoints(work_key);
    CREATE TABLE IF NOT EXISTS shift_checkpoint_cutovers(
      work_key TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id),
      manifest_sha256 TEXT NOT NULL, baseline_revision INTEGER NOT NULL,
      baseline_sha256 TEXT NOT NULL, actor TEXT NOT NULL, cutover_at REAL NOT NULL);
    CREATE TRIGGER IF NOT EXISTS shift_cutover_no_update BEFORE UPDATE ON shift_checkpoint_cutovers
      BEGIN SELECT RAISE(ABORT,'checkpoint cutover is immutable'); END;
    CREATE TRIGGER IF NOT EXISTS shift_cutover_no_delete BEFORE DELETE ON shift_checkpoint_cutovers
      BEGIN SELECT RAISE(ABORT,'checkpoint cutover is immutable'); END;
    CREATE TABLE IF NOT EXISTS stateless_shift_action_claims(
      action_key TEXT PRIMARY KEY, project_id TEXT NOT NULL, work_key TEXT NOT NULL,
      required_role TEXT NOT NULL CHECK(required_role IN ('supervisor','qa','release')),
      identity_id TEXT NOT NULL, execution_id TEXT NOT NULL,
      state TEXT NOT NULL CHECK(state IN ('active','needs_review','released')),
      started REAL NOT NULL, expires REAL NOT NULL, result_json TEXT, released REAL);
    CREATE INDEX IF NOT EXISTS stateless_shift_claim_work
      ON stateless_shift_action_claims(project_id,work_key,started);
    -- Both old and new callers use these tables through the same SQLite file.
    -- Triggers also fence an older legacy process that has not loaded this module.
    CREATE TRIGGER IF NOT EXISTS shift_no_pool_checkpoint_insert
      BEFORE INSERT ON supervisor_pool_checkpoints
      WHEN EXISTS(SELECT 1 FROM shift_checkpoint_cutovers WHERE work_key=NEW.work_key)
        OR EXISTS(SELECT 1 FROM stateless_shift_checkpoints WHERE work_key=NEW.work_key)
      BEGIN SELECT RAISE(ABORT,'checkpoint writer contract conflict'); END;
    CREATE TRIGGER IF NOT EXISTS shift_no_pool_checkpoint_update
      BEFORE UPDATE ON supervisor_pool_checkpoints
      WHEN EXISTS(SELECT 1 FROM shift_checkpoint_cutovers WHERE work_key=NEW.work_key)
        OR EXISTS(SELECT 1 FROM stateless_shift_checkpoints WHERE work_key=NEW.work_key)
      BEGIN SELECT RAISE(ABORT,'checkpoint writer contract conflict'); END;
    CREATE TRIGGER IF NOT EXISTS shift_no_pool_checkpoint_delete
      BEFORE DELETE ON supervisor_pool_checkpoints
      WHEN EXISTS(SELECT 1 FROM shift_checkpoint_cutovers WHERE work_key=OLD.work_key)
      BEGIN SELECT RAISE(ABORT,'checkpoint cutover baseline is immutable'); END;
    CREATE TRIGGER IF NOT EXISTS shift_no_new_checkpoint_insert
      BEFORE INSERT ON stateless_shift_checkpoints
      WHEN EXISTS(SELECT 1 FROM supervisor_pool_checkpoints WHERE work_key=NEW.work_key)
        AND NOT EXISTS(SELECT 1 FROM shift_checkpoint_cutovers
                       WHERE work_key=NEW.work_key AND project_id=NEW.project_id)
      BEGIN SELECT RAISE(ABORT,'checkpoint writer contract conflict'); END;
    CREATE TRIGGER IF NOT EXISTS shift_no_new_checkpoint_update
      BEFORE UPDATE ON stateless_shift_checkpoints
      WHEN EXISTS(SELECT 1 FROM supervisor_pool_checkpoints WHERE work_key=NEW.work_key)
        AND NOT EXISTS(SELECT 1 FROM shift_checkpoint_cutovers
                       WHERE work_key=NEW.work_key AND project_id=NEW.project_id)
      BEGIN SELECT RAISE(ABORT,'checkpoint writer contract conflict'); END;
    -- Replace the older exact-key triggers under one writer lock. A legacy
    -- process uses the persisted triggers even without loading this module.
    DROP TRIGGER IF EXISTS shift_no_pool_action_insert;
    DROP TRIGGER IF EXISTS shift_no_pool_action_update;
    DROP TRIGGER IF EXISTS shift_no_new_action_insert;
    DROP TRIGGER IF EXISTS shift_no_new_action_update;
    CREATE TRIGGER shift_no_pool_action_insert
      BEFORE INSERT ON supervisor_pool_action_claims
      WHEN EXISTS(SELECT 1 FROM shift_checkpoint_cutovers WHERE work_key=NEW.work_key)
        OR EXISTS(SELECT 1 FROM stateless_shift_action_claims AS s
          WHERE s.action_key=NEW.action_key
             OR NEW.action_key=s.work_key || '::action:' ||
               substr(s.action_key,length(s.work_key || '::action:' || s.required_role || ':')+1))
      BEGIN SELECT RAISE(ABORT,'action already claimed by stateless shift'); END;
    CREATE TRIGGER shift_no_pool_action_update
      BEFORE UPDATE OF action_key,work_key ON supervisor_pool_action_claims
      WHEN EXISTS(SELECT 1 FROM stateless_shift_action_claims AS s
          WHERE s.action_key=NEW.action_key
             OR NEW.action_key=s.work_key || '::action:' ||
               substr(s.action_key,length(s.work_key || '::action:' || s.required_role || ':')+1))
      BEGIN SELECT RAISE(ABORT,'action already claimed by stateless shift'); END;
    CREATE TRIGGER shift_no_new_action_insert
      BEFORE INSERT ON stateless_shift_action_claims
      WHEN EXISTS(SELECT 1 FROM supervisor_pool_action_claims AS l
          WHERE l.action_key=NEW.action_key
             OR l.action_key=NEW.work_key || '::action:' ||
               substr(NEW.action_key,length(NEW.work_key || '::action:' || NEW.required_role || ':')+1))
      BEGIN SELECT RAISE(ABORT,'action already claimed by legacy pool'); END;
    CREATE TRIGGER shift_no_new_action_update
      BEFORE UPDATE OF action_key,work_key,required_role ON stateless_shift_action_claims
      WHEN EXISTS(SELECT 1 FROM supervisor_pool_action_claims AS l
          WHERE l.action_key=NEW.action_key
             OR l.action_key=NEW.work_key || '::action:' ||
               substr(NEW.action_key,length(NEW.work_key || '::action:' || NEW.required_role || ':')+1))
      BEGIN SELECT RAISE(ABORT,'action already claimed by legacy pool'); END;
    COMMIT;
    """)
    conn.execute("""INSERT OR IGNORE INTO stateless_shift_role_epochs
        SELECT identity,project,work_key,role,1 FROM shift_role_grants""")
    identity_columns = {row[1] for row in conn.execute("PRAGMA table_info(stateless_shift_identities)")}
    if "neutral" not in identity_columns:
        conn.execute("ALTER TABLE stateless_shift_identities ADD COLUMN neutral INTEGER NOT NULL DEFAULT 0 "
                     "CHECK(neutral IN (0,1))")
    run_columns = {row[1] for row in conn.execute("PRAGMA table_info(stateless_shift_runs)")}
    if "effective_role" not in run_columns:
        conn.execute("ALTER TABLE stateless_shift_runs ADD COLUMN effective_role TEXT")
    if "work_key" not in run_columns:
        conn.execute("ALTER TABLE stateless_shift_runs ADD COLUMN work_key TEXT")
    if "role_epoch" not in run_columns:
        conn.execute("ALTER TABLE stateless_shift_runs ADD COLUMN role_epoch INTEGER")
    if "purpose" not in run_columns:
        # Old unbound runs cannot be distinguished from observation runs.
        # Leave every existing run unknown so neither lane can reuse it.
        conn.execute("ALTER TABLE stateless_shift_runs ADD COLUMN purpose TEXT "
                     "CHECK(purpose IN ('execution','observation'))")
    conn.execute("""CREATE TRIGGER IF NOT EXISTS stateless_shift_run_purpose_immutable
        BEFORE UPDATE OF purpose ON stateless_shift_runs BEGIN
          SELECT RAISE(ABORT,'invocation purpose is immutable'); END""")
    # The role-epoch backfill opens an implicit transaction on ordinary SQLite
    # connections. Leave initialization idle for the next fenced operation.
    if conn.in_transaction:
        conn.commit()


def provision(conn: sqlite3.Connection, identity_id: str, project_id: str, role: str,
              work_keys: list[str], *, actor: str, max_budget_seconds: int = 900,
              now: float | None = None, clock: Callable[[], float] | None = None) -> str:
    """Trusted-local enrollment; returns a random token exactly once."""
    if (not isinstance(identity_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", identity_id)
            or not isinstance(project_id, str) or not project_id or not isinstance(role, str) or role not in IDENTITY_ROLES
            or type(max_budget_seconds) is not int
            or not isinstance(actor, str) or not actor.strip() or len(actor) > 200
            or not 1 <= max_budget_seconds <= MAX_BUDGET_SECONDS
            or not isinstance(work_keys, list) or not 1 <= len(work_keys) <= MAX_SCOPES
            or any(not isinstance(key, str) or not 1 <= len(key) <= 512 for key in work_keys)
            or len(set(work_keys)) != len(work_keys)):
        raise ShiftRejected("stateless identity contract rejected")
    _validate_clock_args(now, clock)
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _sample_time(now, clock)
        if conn.execute("SELECT 1 FROM projects WHERE id=?", (project_id,)).fetchone() is None:
            raise ShiftRejected("stateless identity project rejected")
        if conn.execute("SELECT 1 FROM stateless_shift_identities WHERE identity_id=?", (identity_id,)).fetchone():
            raise ShiftRejected("stateless identity already exists; revoke and provision a new identity")
        conn.execute("INSERT INTO stateless_shift_identities"
                     "(identity_id,project_id,role,token_hash,max_budget_seconds,created,revoked,neutral) "
                     "VALUES(?,?,?,?,?,?,NULL,?)",
                     (identity_id, project_id, "supervisor" if role == "neutral" else role,
                      token_hash, max_budget_seconds, timestamp, int(role == "neutral")))
        conn.executemany("INSERT INTO stateless_shift_scopes VALUES(?,?,?)",
                         ((identity_id, project_id, key) for key in work_keys))
        conn.execute("INSERT INTO stateless_shift_heads(identity_id) VALUES(?)", (identity_id,))
        _audit(conn, timestamp, "stateless_shift_identity_provisioned", identity_id,
               {"actor": actor, "project": project_id, "role": role, "work_keys": sorted(work_keys),
                "max_budget_seconds": max_budget_seconds})
        committed_at = _sample_time(now, clock)
        conn.execute("UPDATE stateless_shift_identities SET created=? WHERE identity_id=?", (committed_at, identity_id))
        conn.execute("UPDATE audit SET at=? WHERE id=(SELECT last_insert_rowid())", (committed_at,))
        conn.execute("COMMIT")
        return token
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def revoke(conn: sqlite3.Connection, identity_id: str, *, actor: str, now: float | None = None,
           clock: Callable[[], float] | None = None) -> bool:
    """Trusted-local revocation; invalidates both credentials and live handles."""
    if not isinstance(actor, str) or not actor.strip() or len(actor) > 200:
        raise ShiftRejected("revocation audit actor required")
    _validate_clock_args(now, clock)
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _sample_time(now, clock)
        row = conn.execute("SELECT revoked FROM stateless_shift_identities WHERE identity_id=?", (identity_id,)).fetchone()
        if row is None: raise ShiftRejected("stateless identity not found")
        if row[0] is None:
            active_runs = [item[0] for item in conn.execute(
                "SELECT execution_id FROM stateless_shift_runs WHERE identity_id=? AND state='active'",
                (identity_id,)).fetchall()]
            conn.execute("UPDATE stateless_shift_identities SET revoked=? WHERE identity_id=? AND revoked IS NULL",
                         (timestamp, identity_id))
            conn.execute("UPDATE stateless_shift_runs SET state='superseded',ended=? WHERE identity_id=? AND state='active'",
                         (timestamp, identity_id))
            conn.execute("UPDATE stateless_shift_heads SET lease_until=? WHERE identity_id=?", (timestamp, identity_id))
            conn.execute("DELETE FROM shift_role_grants WHERE identity=?", (identity_id,))
            _audit(conn, timestamp, "stateless_shift_identity_revoked", identity_id, {"actor": actor})
            committed_at = _sample_time(now, clock)
            conn.execute("UPDATE stateless_shift_identities SET revoked=? WHERE identity_id=?",
                         (committed_at, identity_id))
            for execution_id in active_runs:
                conn.execute("UPDATE stateless_shift_runs SET ended=? WHERE execution_id=? AND state='superseded'",
                             (committed_at, execution_id))
            conn.execute("UPDATE stateless_shift_heads SET lease_until=? WHERE identity_id=?", (committed_at, identity_id))
            conn.execute("UPDATE audit SET at=? WHERE id=(SELECT last_insert_rowid())", (committed_at,))
        conn.execute("COMMIT")
        return row[0] is None
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def grant_observation(conn: sqlite3.Connection, identity_id: str,
                      project_by_key: dict[str, str], *, actor: str,
                      review_reference: str, reviewed_scope_sha256: str, expires: float,
                      now: float | None = None,
                      clock: Callable[[], float] | None = None) -> None:
    """Trusted-local, separately reviewed read-only portfolio grant.

    The grant is terminal on revocation; a replacement needs a new identity.
    It never adds a stateless scope or role grant.
    """
    if (type(project_by_key) is not dict or len(project_by_key) != 27
            or any(not isinstance(key, str) or not isinstance(project, str)
                   or not key.startswith(f"work:{project}:")
                   or len(key) <= len(f"work:{project}:") or len(key) > 512
                   or not project for key, project in project_by_key.items())
            or len(set(project_by_key.values())) != 7
            or not isinstance(actor, str) or not actor.strip() or len(actor) > 200
            or not isinstance(review_reference, str) or not review_reference.strip()
            or len(review_reference) > 200
            or not isinstance(reviewed_scope_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", reviewed_scope_sha256)
            or type(expires) not in (int, float)):
        raise ShiftRejected("observation grant contract rejected")
    scope_digest = observation_scope_sha256(project_by_key)
    if not hmac.compare_digest(scope_digest, reviewed_scope_sha256):
        raise ShiftRejected("observation scope differs from independently reviewed digest")
    _validate_clock_args(now, clock)
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _sample_time(now, clock)
        if not time_is_future(expires, timestamp):
            raise ShiftRejected("observation grant expiry rejected")
        identity = conn.execute("SELECT project_id,role,neutral,revoked FROM stateless_shift_identities WHERE identity_id=?",
                                (identity_id,)).fetchone()
        if (identity is None or identity[1] != "supervisor" or identity[2] != 0
                or identity[3] is not None or identity[0] not in set(project_by_key.values())):
            raise ShiftRejected("observation identity role or project rejected")
        if conn.execute("SELECT 1 FROM stateless_observation_grants WHERE identity_id=?", (identity_id,)).fetchone():
            raise ShiftRejected("observation grant already exists")
        registered = {row[0] for row in conn.execute("SELECT id FROM projects")}
        if not set(project_by_key.values()) <= registered:
            raise ShiftRejected("observation project is not registered")
        if any([candidate for candidate in registered if key.startswith(f"work:{candidate}:")]
               != [project] for key, project in project_by_key.items()):
            raise ShiftRejected("observation work key has ambiguous project binding")
        conn.execute("INSERT INTO stateless_observation_grants VALUES(?,?,?,?,?,?,NULL)",
                     (identity_id, review_reference, scope_digest, actor, timestamp, expires))
        conn.executemany("INSERT INTO stateless_observation_keys VALUES(?,?,?)",
                         ((identity_id, key, project) for key, project in sorted(project_by_key.items())))
        _audit(conn, timestamp, "stateless_observation_granted", identity_id,
               {"actor": actor, "review_reference": review_reference, "scope_sha256": scope_digest,
                "project_by_key": dict(sorted(project_by_key.items())), "expires": expires})
        if not time_is_future(expires, _sample_time(now, clock)):
            raise ShiftRejected("observation grant expired before commit")
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def revoke_observation(conn: sqlite3.Connection, identity_id: str, *, actor: str,
                       now: float | None = None,
                       clock: Callable[[], float] | None = None) -> bool:
    """Trusted-local revocation of observation only; action scope is unchanged."""
    if not isinstance(actor, str) or not actor.strip() or len(actor) > 200:
        raise ShiftRejected("observation revocation actor required")
    _validate_clock_args(now, clock)
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _sample_time(now, clock)
        row = conn.execute("SELECT revoked FROM stateless_observation_grants WHERE identity_id=?",
                           (identity_id,)).fetchone()
        if row is None:
            raise ShiftRejected("observation grant absent")
        if row[0] is None:
            conn.execute("UPDATE stateless_observation_grants SET revoked=? WHERE identity_id=? AND revoked IS NULL",
                         (timestamp, identity_id))
            _audit(conn, timestamp, "stateless_observation_revoked", identity_id, {"actor": actor})
        conn.execute("COMMIT")
        return row[0] is None
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def time_is_future(value: float, now: float) -> bool:
    return math.isfinite(value) and value > now


def observation_scope_sha256(project_by_key: dict[str, str]) -> str:
    """Canonical digest of the exact reviewed key-to-project map."""
    return hashlib.sha256(json.dumps(project_by_key, sort_keys=True,
                                     separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def begin(conn: sqlite3.Connection, identity_id: str, token: str, *,
          lease_seconds: int = 300, budget_seconds: int = 300,
          work_key: str | None = None, role: str | None = None,
          purpose: str = "execution",
          now: float | None = None, clock: Callable[[], float] | None = None) -> Invocation:
    """Authenticate a scheduled invocation and create a fresh durable fence."""
    _validate_clock_args(now, clock)
    if type(lease_seconds) is not int or not 1 <= lease_seconds <= 3600:
        raise ShiftRejected("invocation lease bound rejected")
    if type(purpose) is not str or purpose not in ("execution", "observation"):
        raise ShiftRejected("invocation purpose rejected")
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _sample_time(now, clock)
        identity = _identity(conn, identity_id, token)
        effective_role = role if identity["neutral"] else identity["role"]
        role_epoch = None
        if identity["neutral"]:
            if role not in ROLES or work_key is None:
                raise ShiftRejected("neutral invocation requires exact role and work key")
            role_epoch = _role_grant(conn, identity_id, identity["project_id"], work_key, role)
        elif role is not None and role != identity["role"]:
            raise ShiftRejected("identity role mismatch")
        if purpose == "observation" and (work_key is not None or identity["neutral"]
                                         or effective_role != "supervisor"):
            raise ShiftRejected("observation requires an unbound supervisor invocation")
        if work_key is not None and conn.execute(
                "SELECT 1 FROM stateless_shift_scopes WHERE identity_id=? AND project_id=? AND work_key=?",
                (identity_id, identity["project_id"], work_key)).fetchone() is None:
            raise ShiftRejected("work key is outside identity scope")
        if type(budget_seconds) is not int or not 1 <= budget_seconds <= identity["max_budget_seconds"]:
            raise ShiftRejected("invocation budget exceeds identity bound")
        _stop_check(conn)
        head = conn.execute("SELECT fencing_token,execution_id,lease_until FROM stateless_shift_heads WHERE identity_id=?",
                            (identity_id,)).fetchone()
        if head[1] is not None and head[2] is not None and head[2] > timestamp:
            raise ShiftRejected("another stateless invocation holds the identity fence")
        if head[1] is not None:
            conn.execute("UPDATE stateless_shift_runs SET state='expired',ended=? WHERE execution_id=? AND state='active'",
                         (timestamp, head[1]))
        fence, execution_id = head[0] + 1, str(uuid.uuid4())
        lease_until, budget_until = timestamp + lease_seconds, timestamp + budget_seconds
        conn.execute("INSERT INTO stateless_shift_runs"
                     "(execution_id,identity_id,fencing_token,state,started,lease_until,budget_until,ended,effective_role,work_key,role_epoch,purpose) "
                     "VALUES(?,?,?,'active',?,?,?,NULL,?,?,?,?)",
                     (execution_id, identity_id, fence, timestamp, lease_until, budget_until,
                      effective_role, work_key, role_epoch, purpose))
        conn.execute("UPDATE stateless_shift_heads SET fencing_token=?,execution_id=?,lease_until=? WHERE identity_id=?",
                     (fence, execution_id, lease_until, identity_id))
        _audit(conn, timestamp, "stateless_shift_invocation_started", execution_id,
               {"identity": identity_id, "role": effective_role, "fencing_token": fence,
                "lease_until": lease_until, "budget_until": budget_until, "purpose": purpose})
        committed_at = _sample_time(now, clock)
        _identity(conn, identity_id, token)
        _stop_check(conn)
        _assert_fence(conn, Invocation(identity_id, effective_role, identity["project_id"],
                                       execution_id, fence, lease_until, budget_until), committed_at, work_key)
        if identity["neutral"]:
            if _role_grant(conn, identity_id, identity["project_id"], work_key, effective_role) != role_epoch:
                raise ShiftRejected("neutral role grant changed during invocation")
        if committed_at >= lease_until or committed_at >= budget_until:
            raise ShiftRejected("invocation expired before commit")
        conn.execute("COMMIT")
        return Invocation(identity_id, effective_role, identity["project_id"], execution_id, fence,
                          lease_until, budget_until)
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def checkpoint(conn: sqlite3.Connection, identity_id: str, token: str, invocation: Invocation,
               work_key: str, expected_revision: int | None, value: dict[str, Any], summary: str,
               *, now: float | None = None, clock: Callable[[], float] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ShiftRejected("checkpoint must be a JSON object")
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    if len(raw) > MAX_CHECKPOINT_BYTES or not isinstance(summary, str) or len(summary) > MAX_SUMMARY_CHARS:
        raise ShiftRejected("checkpoint exceeds size bound")
    _validate_clock_args(now, clock)
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _sample_time(now, clock)
        identity = _authorize(conn, identity_id, token, invocation, work_key, timestamp)
        # Only the reviewed cutover may switch this key to the stateless writer.
        legacy = conn.execute("SELECT 1 FROM supervisor_pool_checkpoints WHERE work_key=?",
                              (work_key,)).fetchone()
        cutover = conn.execute("SELECT project_id FROM shift_checkpoint_cutovers WHERE work_key=?",
                               (work_key,)).fetchone()
        if legacy is not None and (cutover is None or cutover[0] != identity["project_id"]):
            raise ShiftRejected("canonical pool checkpoint requires reviewed cutover")
        row = conn.execute("SELECT revision FROM stateless_shift_checkpoints WHERE project_id=? AND work_key=?",
                           (identity["project_id"], work_key)).fetchone()
        if cutover is not None:
            baseline = conn.execute("SELECT baseline_revision FROM shift_checkpoint_cutovers WHERE work_key=?",
                                    (work_key,)).fetchone()
            if row is None or baseline is None or row[0] < baseline[0] or legacy is None:
                raise ShiftRejected("cutover checkpoint is incomplete or ambiguous")
        revision = row[0] if row else None
        if revision != expected_revision: raise ShiftRejected("checkpoint revision conflict")
        next_revision = 1 if revision is None else revision + 1
        conn.execute("""INSERT INTO stateless_shift_checkpoints VALUES(?,?,?,?,?,?,?,?,?)
          ON CONFLICT(project_id,work_key) DO UPDATE SET revision=excluded.revision,
          checkpoint_json=excluded.checkpoint_json,checkpoint_sha256=excluded.checkpoint_sha256,
          summary=excluded.summary,writer_identity=excluded.writer_identity,
          execution_id=excluded.execution_id,updated=excluded.updated""",
          (identity["project_id"], work_key, next_revision, raw.decode(), hashlib.sha256(raw).hexdigest(),
           summary, identity_id, invocation.execution_id, timestamp))
        _audit(conn, timestamp, "stateless_shift_checkpoint_written", work_key,
               {"identity": identity_id, "role": invocation.role, "revision": next_revision,
                "execution_id": invocation.execution_id})
        committed_at = _sample_time(now, clock)
        _recheck(conn, identity_id, token, invocation, work_key, committed_at)
        conn.execute("COMMIT")
        return {"project_id": identity["project_id"], "work_key": work_key, "revision": next_revision}
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def read_checkpoint(conn: sqlite3.Connection, identity_id: str, token: str, invocation: Invocation,
                    work_key: str, *, now: float | None = None,
                    clock: Callable[[], float] | None = None) -> dict[str, Any] | None:
    """Read factual handoff state for this identity's exact project/work scope."""
    _validate_clock_args(now, clock)
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _sample_time(now, clock)
        identity = _authorize(conn, identity_id, token, invocation, work_key, timestamp)
        row = conn.execute("SELECT revision,checkpoint_json,checkpoint_sha256,summary,writer_identity,updated "
                           "FROM stateless_shift_checkpoints WHERE project_id=? AND work_key=?",
                           (identity["project_id"], work_key)).fetchone()
        legacy = conn.execute("SELECT revision,checkpoint_json,checkpoint_sha256,summary,writer_id,"
                              "writer_generation,updated FROM supervisor_pool_checkpoints WHERE work_key=?",
                              (work_key,)).fetchone()
        cutover = conn.execute("SELECT project_id,baseline_revision,baseline_sha256 FROM shift_checkpoint_cutovers "
                               "WHERE work_key=?", (work_key,)).fetchone()
        if cutover is not None:
            if (cutover["project_id"] != identity["project_id"] or row is None or legacy is None
                    or legacy["revision"] != cutover["baseline_revision"]
                    or legacy["checkpoint_sha256"] != cutover["baseline_sha256"]
                    or row["revision"] < cutover["baseline_revision"]):
                raise ShiftRejected("cutover checkpoint differs from reviewed baseline")
        elif row is not None and legacy is not None:
            raise ShiftRejected("ambiguous checkpoint writer contracts")
        selected = row if row is not None else legacy
        result = None
        if selected is not None:
            raw = selected["checkpoint_json"].encode("utf-8")
            if (len(raw) > MAX_CHECKPOINT_BYTES or
                    hashlib.sha256(raw).hexdigest() != selected["checkpoint_sha256"]):
                raise ShiftRejected("checkpoint integrity check failed")
            try:
                value = json.loads(raw, parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            except (ValueError, UnicodeError) as exc:
                raise ShiftRejected("checkpoint JSON rejected") from exc
            if not isinstance(value, dict):
                raise ShiftRejected("checkpoint shape rejected")
            result = {"project_id": identity["project_id"], "work_key": work_key,
                "source": "stateless_shift_checkpoints" if row is not None else "supervisor_pool_checkpoints",
                "revision": selected["revision"], "checkpoint": value,
                "sha256": selected["checkpoint_sha256"], "summary": selected["summary"],
                "writer_identity": selected["writer_identity"] if row is not None else selected["writer_id"],
                "updated": selected["updated"]}
            if legacy is not None and (row is None or (
                    cutover is not None and row["revision"] == cutover["baseline_revision"]
                    and row["checkpoint_sha256"] == cutover["baseline_sha256"]
                    and row["writer_identity"] == legacy["writer_id"])):
                result["writer_generation"] = legacy["writer_generation"]
        committed_at = _sample_time(now, clock)
        _recheck(conn, identity_id, token, invocation, work_key, committed_at)
        conn.execute("COMMIT")
        return result
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def claim_action(conn: sqlite3.Connection, identity_id: str, token: str, invocation: Invocation,
                 work_key: str, action_key: str, *, now: float | None = None,
                 clock: Callable[[], float] | None = None) -> dict[str, Any]:
    prefix = work_key + "::action:"
    suffix = action_key[len(prefix):] if isinstance(action_key, str) and action_key.startswith(prefix) else ""
    action_role = suffix.split(":", 1)[0]
    if (not isinstance(action_key, str) or len(action_key) > 768
            or not action_key.startswith(work_key + "::action:")
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}", suffix)
            or action_role not in ROLES or ":" not in suffix or not suffix.split(":", 1)[1]):
        raise ShiftRejected("canonical action claim rejected")
    _validate_clock_args(now, clock)
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _sample_time(now, clock)
        identity = _authorize(conn, identity_id, token, invocation, work_key, timestamp)
        if invocation.role != action_role:
            raise ShiftRejected("identity role cannot claim this action namespace")
        # Legacy stable IDs had no role component. Keep their terminal and
        # ambiguous claims fenced after the role-specific shift naming change.
        stable_id = suffix.split(":", 1)[1]
        legacy = conn.execute("SELECT state,expires FROM supervisor_pool_action_claims "
                              "WHERE action_key IN (?,?) LIMIT 1",
                              (action_key, work_key + "::action:" + stable_id)).fetchone()
        if legacy is not None:
            committed_at = _sample_time(now, clock)
            _recheck(conn, identity_id, token, invocation, work_key, committed_at)
            conn.execute("COMMIT")
            return {"action_key": action_key, "claimed": False,
                    "state": "needs_review" if legacy["state"] == "active" and legacy["expires"] <= committed_at else legacy["state"],
                    "expires": legacy["expires"], "source": "supervisor_pool_action_claims"}
        row = conn.execute("SELECT state,expires,identity_id,execution_id FROM stateless_shift_action_claims WHERE action_key=?",
                           (action_key,)).fetchone()
        inserted = False
        if row:
            expires = row[1]
            if row[0] == "active" and row[1] <= timestamp:
                conn.execute("UPDATE stateless_shift_action_claims SET state='needs_review' WHERE action_key=?", (action_key,))
                _audit(conn, timestamp, "stateless_shift_action_expired", action_key, {"identity": row[2]})
                state = "needs_review"
            else: state = row[0]
        else:
            if conn.execute("SELECT count(*) FROM stateless_shift_action_claims").fetchone()[0] >= MAX_ACTION_CLAIMS:
                raise ShiftRejected("action claim capacity reached")
            expires = min(timestamp + ACTION_TTL_SECONDS, invocation.lease_until, invocation.budget_until)
            conn.execute("INSERT INTO stateless_shift_action_claims VALUES(?,?,?,?,?,?,'active',?,?,NULL,NULL)",
                         (action_key, identity["project_id"], work_key, action_role, identity_id,
                          invocation.execution_id, timestamp, expires))
            _audit(conn, timestamp, "stateless_shift_action_claimed", action_key,
                   {"identity": identity_id, "role": invocation.role, "execution_id": invocation.execution_id,
                    "expires": expires})
            state = "active"
            inserted = True
        committed_at = _sample_time(now, clock)
        _recheck(conn, identity_id, token, invocation, work_key, committed_at)
        # A claim is not available to act on until commit. If its window expires
        # while this transaction is in flight, persist review state, never an
        # active claim that the caller could not safely use.
        if state == "active" and expires <= committed_at:
            conn.execute("UPDATE stateless_shift_action_claims SET state='needs_review' WHERE action_key=? AND state='active'",
                         (action_key,))
            _audit(conn, committed_at, "stateless_shift_action_expired", action_key,
                   {"identity": row[2] if row else identity_id,
                    "execution_id": row[3] if row else invocation.execution_id})
            state = "needs_review"
        conn.execute("COMMIT")
        return {"action_key": action_key, "claimed": inserted and state == "active", "state": state,
                "expires": expires if row is None else row[1]}
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def release_action(conn: sqlite3.Connection, identity_id: str, token: str, invocation: Invocation,
                   work_key: str, action_key: str, result: dict[str, Any], *,
                   now: float | None = None, clock: Callable[[], float] | None = None) -> dict[str, Any]:
    prefix = work_key + "::action:"
    suffix = action_key[len(prefix):] if isinstance(action_key, str) and action_key.startswith(prefix) else ""
    action_role = suffix.split(":", 1)[0]
    if (not isinstance(action_key, str) or len(action_key) > 768
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}", suffix)
            or action_role not in ROLES or ":" not in suffix or not suffix.split(":", 1)[1]):
        raise ShiftRejected("canonical action claim rejected")
    if (not isinstance(result, dict) or result.get("outcome") not in ("completed", "not_started", "failed")):
        raise ShiftRejected("action result outcome rejected")
    result_raw = json.dumps(result, ensure_ascii=False, sort_keys=True,
                            separators=(",", ":"), allow_nan=False).encode()
    if len(result_raw) > MAX_ACTION_RESULT_BYTES:
        raise ShiftRejected("action result exceeds size bound")
    _validate_clock_args(now, clock)
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _sample_time(now, clock)
        identity = _authorize(conn, identity_id, token, invocation, work_key, timestamp)
        if invocation.role != action_role:
            raise ShiftRejected("identity role cannot release this action namespace")
        row = conn.execute("SELECT * FROM stateless_shift_action_claims WHERE action_key=? AND project_id=? AND work_key=?",
                           (action_key, identity["project_id"], work_key)).fetchone()
        if row is None:
            raise ShiftRejected("action claim does not exist")
        if (row["state"] != "active" or row["identity_id"] != identity_id
                or row["execution_id"] != invocation.execution_id):
            committed_at = _sample_time(now, clock)
            _recheck(conn, identity_id, token, invocation, work_key, committed_at)
            conn.execute("COMMIT")
            return {"action_key": action_key, "released": False, "state": row["state"]}
        if row["expires"] <= timestamp:
            conn.execute("UPDATE stateless_shift_action_claims SET state='needs_review' WHERE action_key=? AND state='active'",
                         (action_key,))
            _audit(conn, timestamp, "stateless_shift_action_expired", action_key, {"identity": identity_id})
            committed_at = _sample_time(now, clock)
            _recheck(conn, identity_id, token, invocation, work_key, committed_at)
            conn.execute("COMMIT")
            return {"action_key": action_key, "released": False, "state": "needs_review"}
        conn.execute("UPDATE stateless_shift_action_claims SET state='released',result_json=?,released=? "
                     "WHERE action_key=? AND state='active' AND identity_id=? AND execution_id=?",
                     (result_raw.decode(), timestamp, action_key, identity_id, invocation.execution_id))
        committed_at = _sample_time(now, clock)
        _recheck(conn, identity_id, token, invocation, work_key, committed_at)
        if committed_at >= row["expires"]:
            conn.execute("UPDATE stateless_shift_action_claims SET state='needs_review',result_json=NULL,released=NULL "
                         "WHERE action_key=? AND state='released' AND identity_id=? AND execution_id=?",
                         (action_key, identity_id, invocation.execution_id))
            _audit(conn, committed_at, "stateless_shift_action_expired", action_key, {"identity": identity_id})
            conn.execute("COMMIT")
            return {"action_key": action_key, "released": False, "state": "needs_review"}
        conn.execute("UPDATE stateless_shift_action_claims SET released=? WHERE action_key=? "
                     "AND state='released' AND identity_id=? AND execution_id=?",
                     (committed_at, action_key, identity_id, invocation.execution_id))
        _audit(conn, committed_at, "stateless_shift_action_released", action_key,
               {"identity": identity_id, "role": invocation.role, "execution_id": invocation.execution_id,
                "result": json.loads(result_raw)})
        conn.execute("COMMIT")
        return {"action_key": action_key, "released": True, "state": "released",
                "result": json.loads(result_raw)}
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def _authorize(conn, identity_id, token, invocation, work_key, now):
    identity = _identity(conn, identity_id, token)
    _stop_check(conn)
    if (invocation.identity_id != identity_id or
            (not identity["neutral"] and invocation.role != identity["role"])
            or invocation.project_id != identity["project_id"]):
        raise ShiftRejected("invocation identity mismatch")
    _require_purpose(conn, invocation, "execution")
    if identity["neutral"]:
        role_epoch = _role_grant(conn, identity_id, identity["project_id"], work_key, invocation.role)
        epoch_row = conn.execute("SELECT role_epoch FROM stateless_shift_runs WHERE execution_id=?",
                                 (invocation.execution_id,)).fetchone()
        if epoch_row is None or epoch_row[0] != role_epoch:
            raise ShiftRejected("neutral role grant changed during invocation")
    if conn.execute("SELECT 1 FROM stateless_shift_scopes WHERE identity_id=? AND project_id=? AND work_key=?",
                    (identity_id, identity["project_id"], work_key)).fetchone() is None:
        raise ShiftRejected("work key is outside identity scope")
    _assert_fence(conn, invocation, now, work_key)
    return identity


def verify_invocation(conn: sqlite3.Connection, identity_id: str, token: str,
                      invocation: Invocation, work_key: str, *,
                      clock: Callable[[], float] | None = None) -> None:
    """Verify a handle inside the caller's existing immediate transaction.

    This is the adapter boundary for other transactional gates. It deliberately
    does not begin or commit a transaction, and it grants no Engine authority.
    """
    if not conn.in_transaction:
        raise ShiftRejected("invocation verification requires a transaction")
    if not isinstance(invocation, Invocation) or not isinstance(work_key, str):
        raise ShiftRejected("invalid stateless invocation or work key")
    _authorize(conn, identity_id, token, invocation, work_key, _sample_time(None, clock))


def verify_observation_invocation(conn: sqlite3.Connection, invocation: Invocation,
                                  token: str, *, clock: Callable[[], float]) -> None:
    """Authenticate an unbound supervisor run for read-only observation only."""
    if not conn.in_transaction or not isinstance(invocation, Invocation) or not callable(clock):
        raise ShiftRejected("observation invocation requires a transaction and handle")
    timestamp = _sample_time(None, clock)
    identity = _identity(conn, invocation.identity_id, token)
    _stop_check(conn)
    if (identity["role"] != "supervisor" or identity["neutral"]
            or invocation.role != "supervisor" or invocation.project_id != identity["project_id"]):
        raise ShiftRejected("observation requires a supervisor identity")
    _assert_fence(conn, invocation, timestamp, None)
    _require_purpose(conn, invocation, "observation")
    run = conn.execute("SELECT work_key FROM stateless_shift_runs WHERE execution_id=?",
                       (invocation.execution_id,)).fetchone()
    if run is None or run[0] is not None:
        raise ShiftRejected("observation requires an unbound invocation")
    grant = conn.execute("SELECT created,expires,revoked FROM stateless_observation_grants WHERE identity_id=?",
                         (invocation.identity_id,)).fetchone()
    if (grant is None or grant[2] is not None or not time_is_future(grant[1], timestamp)
            or grant[0] > timestamp):
        raise ShiftRejected("observation grant absent, revoked or expired")


def _recheck(conn, identity_id, token, invocation, work_key, now):
    identity = _identity(conn, identity_id, token); _stop_check(conn)
    _require_purpose(conn, invocation, "execution")
    if identity["neutral"]:
        role_epoch = _role_grant(conn, identity_id, invocation.project_id, work_key, invocation.role)
        epoch_row = conn.execute("SELECT role_epoch FROM stateless_shift_runs WHERE execution_id=?",
                                 (invocation.execution_id,)).fetchone()
        if epoch_row is None or epoch_row[0] != role_epoch:
            raise ShiftRejected("neutral role grant changed during invocation")
    if conn.execute("SELECT 1 FROM stateless_shift_scopes WHERE identity_id=? AND project_id=? AND work_key=?",
                    (identity_id, invocation.project_id, work_key)).fetchone() is None:
        raise ShiftRejected("work key is outside identity scope")
    _assert_fence(conn, invocation, now, work_key)


def _assert_fence(conn, invocation, now, work_key=None):
    head = conn.execute("SELECT fencing_token,execution_id,lease_until FROM stateless_shift_heads WHERE identity_id=?",
                        (invocation.identity_id,)).fetchone()
    run = conn.execute("SELECT state,lease_until,budget_until,effective_role,work_key FROM stateless_shift_runs WHERE execution_id=? AND identity_id=?",
                       (invocation.execution_id, invocation.identity_id)).fetchone()
    if (head is None or run is None or head[0] != invocation.fencing_token or head[1] != invocation.execution_id
            or head[2] <= now or run[0] != "active" or run[1] <= now or run[2] <= now
            or invocation.lease_until != run[1] or invocation.budget_until != run[2]
            or (run[3] is not None and invocation.role != run[3])
            or (run[4] is not None and run[4] != work_key)):
        raise ShiftRejected("stateless invocation fence expired or superseded")


def _require_purpose(conn, invocation, expected):
    row = conn.execute("SELECT purpose FROM stateless_shift_runs WHERE execution_id=? AND identity_id=?",
                       (invocation.execution_id, invocation.identity_id)).fetchone()
    if row is None or row[0] != expected:
        raise ShiftRejected("invocation purpose does not authorize this operation")


def _role_grant(conn, identity_id, project_id, work_key, role):
    if (role not in ROLES or conn.execute("SELECT 1 FROM shift_role_grants "
            "WHERE identity=? AND project=? AND work_key=? AND role=?",
            (identity_id, project_id, work_key, role)).fetchone() is None):
        raise ShiftRejected("exact role grant is absent")
    epoch = conn.execute("SELECT epoch FROM stateless_shift_role_epochs "
                         "WHERE identity=? AND project=? AND work_key=? AND role=?",
                         (identity_id, project_id, work_key, role)).fetchone()
    if epoch is None:
        raise ShiftRejected("role grant revision unavailable")
    return epoch[0]


def set_neutral_role(conn: sqlite3.Connection, identity_id: str, work_key: str,
                     role: str, *, actor: str, enabled: bool,
                     clock: Callable[[], float] | None = None) -> None:
    """Trusted-local exact role grant; an actor label is audit data only."""
    if (role not in ROLES or type(enabled) is not bool or not isinstance(actor, str)
            or not actor.strip() or len(actor) > 200):
        raise ShiftRejected("neutral role grant rejected")
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute("SELECT project_id,neutral FROM stateless_shift_identities "
                           "WHERE identity_id=? AND revoked IS NULL", (identity_id,)).fetchone()
        if row is None or row["neutral"] != 1 or conn.execute(
                "SELECT 1 FROM stateless_shift_scopes WHERE identity_id=? AND project_id=? AND work_key=?",
                (identity_id, row["project_id"], work_key)).fetchone() is None:
            raise ShiftRejected("neutral identity or work scope rejected")
        timestamp = _sample_time(None, clock)
        if enabled:
            conn.execute("INSERT OR IGNORE INTO shift_role_grants VALUES(?,?,?,?)",
                         (identity_id, row["project_id"], work_key, role))
        else:
            conn.execute("DELETE FROM shift_role_grants WHERE identity=? AND project=? AND work_key=? AND role=?",
                         (identity_id, row["project_id"], work_key, role))
            # A later regrant must never resurrect a handle that saw revocation.
            conn.execute("UPDATE stateless_shift_runs SET state='superseded',ended=? "
                         "WHERE identity_id=? AND state='active' AND effective_role=?",
                         (timestamp, identity_id, role))
            conn.execute("UPDATE stateless_shift_heads SET lease_until=? WHERE identity_id=?",
                         (timestamp, identity_id))
        _audit(conn, timestamp, "stateless_shift_role_grant" if enabled else
               "stateless_shift_role_revoked", identity_id,
               {"actor": actor, "project": row["project_id"], "work_key": work_key, "role": role})
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def _identity(conn, identity_id, token):
    if not isinstance(token, str) or not 32 <= len(token) <= 256:
        raise ShiftRejected("stateless identity authentication rejected")
    row = conn.execute("SELECT * FROM stateless_shift_identities WHERE identity_id=?", (identity_id,)).fetchone()
    digest = hashlib.sha256(token.encode()).hexdigest()
    if row is None or row["revoked"] is not None or not hmac.compare_digest(row["token_hash"], digest):
        raise ShiftRejected("stateless identity authentication rejected")
    return row


def _stop_check(conn):
    row = conn.execute("SELECT value FROM control WHERE key='emergency_stop'").fetchone()
    if row is None or row[0] != "0": raise ShiftRejected("emergency stop is enabled or unavailable")


def _time(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value or abs(value) == float("inf"):
        raise ShiftRejected("invalid invocation time")
    return float(value)


def _validate_clock_args(now, clock):
    # ``now`` remains a deterministic fixed-time override for fixtures. Runtime
    # integrations must pass a callable so each sample happens after lock wait.
    if now is not None and clock is not None:
        raise ShiftRejected("supply either a fixed test time or a clock callable")
    if clock is not None and not callable(clock):
        raise ShiftRejected("clock must be callable")


def _sample_time(now, clock):
    """Sample only when called; mutation callers invoke this after lock and precommit."""
    return _time(clock() if clock is not None else time.time() if now is None else now)


def _audit(conn, timestamp, action, entity_id, details):
    conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                 (timestamp, action, entity_id, json.dumps(details, sort_keys=True, separators=(",", ":"))))
