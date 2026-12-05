"""Bounded, read-only observation of registered worker process identities.

Only PIDs already recorded for an exact task/attempt/generation are read. The
observer never enumerates process tables, signals processes, or infers that a
missing leader means its session or descendants are absent.
"""
from __future__ import annotations

from pathlib import Path
import sqlite3
import math
import time
from typing import Callable

from . import supervisor_memory

MAX_IDENTITIES = 100
MAX_OBSERVATION_ROWS_PER_SUPERVISOR = 20_000


def initialize(conn: sqlite3.Connection) -> None:
    if conn.in_transaction:
        raise ValueError("process observation initialization requires no transaction")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS worker_process_observations(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      supervisor_id TEXT NOT NULL REFERENCES supervisors(id),
      task_id TEXT NOT NULL REFERENCES tasks(id), attempt INTEGER NOT NULL,
      generation INTEGER NOT NULL, pid INTEGER, observed_at REAL NOT NULL,
      state TEXT NOT NULL CHECK(state IN ('present','pid_reused','not_observed','historical','unknown','session_mismatch')),
      registered_boot_id TEXT, registered_start_ticks INTEGER, registered_pgid INTEGER,
      observed_boot_id TEXT, observed_start_ticks INTEGER, observed_pgid INTEGER, observed_session INTEGER,
      reason TEXT NOT NULL, execution_fence TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS worker_process_observations_exact
      ON worker_process_observations(task_id,attempt,generation,pid,id);
    CREATE TRIGGER IF NOT EXISTS worker_process_observations_no_update
      BEFORE UPDATE ON worker_process_observations BEGIN SELECT RAISE(ABORT,'process observations are append-only'); END;
    CREATE TRIGGER IF NOT EXISTS worker_process_observations_no_delete
      BEFORE DELETE ON worker_process_observations BEGIN SELECT RAISE(ABORT,'process observations are append-only'); END;
    """)


def linux_identity(pid: int) -> dict[str, object]:
    """Read one PID's Linux boot/start/group/session identity, never enumerate."""
    if type(pid) is not int or pid < 1:
        raise ValueError("invalid registered pid")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    raw = Path(f"/proc/{pid}/stat").read_text()
    close = raw.rfind(")")
    if close < 0 or raw[close + 1:close + 2] != " ":
        raise ValueError("malformed registered process stat")
    tail = raw[raw.rfind(")") + 2:].split()
    if len(tail) <= 19:
        raise ValueError("incomplete registered process stat")
    return {"boot_id": boot, "start_ticks": int(tail[19]),
            "pgid": int(tail[2]), "session": int(tail[3])}


def observe_registered(conn: sqlite3.Connection, supervisor_id: str, generation: int,
                       token: str, lease, *, now: float | None = None,
                       clock: Callable[[], float] | None = None, stale_seconds: int,
                       identity_reader: Callable[[int], dict[str, object]] | None = None,
                       deadline_monotonic: float | None = None,
                       monotonic: Callable[[], float] | None = None) -> dict:
    """Record one bounded observation pass for exact currently running attempts."""
    identity_reader = identity_reader or linux_identity
    _check_deadline(deadline_monotonic, monotonic)
    conn.execute("BEGIN IMMEDIATE")
    try:
        _check_deadline(deadline_monotonic, monotonic)
        timestamp = _transaction_time(now, clock)
        supervisor_memory._authorize(conn, supervisor_id, generation, token, timestamp, stale_seconds)
        fence = supervisor_memory._fence(conn, supervisor_id, generation, token, lease, timestamp, stale_seconds)
        active = conn.execute("""SELECT t.id,t.attempts,t.status,t.supervisor_generation
          FROM tasks t WHERE t.supervisor_id=? AND t.supervisor_generation=? AND t.status='running'
          AND t.attempts>0 ORDER BY t.id LIMIT ?""", (supervisor_id,generation,MAX_IDENTITIES+1)).fetchall()
        truncated = len(active) > MAX_IDENTITIES
        active = active[:MAX_IDENTITIES]
        observations = []
        remaining = MAX_IDENTITIES
        history_rows = conn.execute("SELECT count(*) FROM worker_process_observations WHERE supervisor_id=?",
                                    (supervisor_id,)).fetchone()[0]
        history_remaining = max(0, MAX_OBSERVATION_ROWS_PER_SUPERVISOR-history_rows)
        history_full = history_remaining == 0
        for task in active:
            if remaining <= 0:
                truncated = True
                break
            tid, attempt = task["id"], task["attempts"]
            execution = conn.execute("SELECT classification FROM worker_attempt_execution WHERE task_id=? AND attempt=? AND generation=?",
                                     (tid,attempt,generation)).fetchone()
            dispatch = conn.execute("SELECT state FROM dispatch_intents WHERE task_id=?", (tid,)).fetchone()
            registrations = conn.execute("""SELECT pid,pgid,boot_id,start_ticks FROM worker_process_attempts
              WHERE task_id=? AND attempt=? AND generation=? ORDER BY pid LIMIT ?""",
              (tid,attempt,generation,remaining+1)).fetchall()
            base_ok = bool(execution and execution[0] == "launched" and dispatch and dispatch[0] == "delivered")
            if not base_ok or not registrations:
                if history_remaining <= 0:
                    truncated = True
                    break
                state = "unknown"
                reason = "exact_launched_attempt_and_delivered_dispatch_evidence_required"
                conn.execute("""INSERT INTO worker_process_observations
                  (supervisor_id,task_id,attempt,generation,pid,observed_at,state,reason,execution_fence)
                  VALUES(?,?,?,?,?,?, 'unknown',?,?)""",
                  (supervisor_id,tid,attempt,generation,None,timestamp,reason,fence))
                history_remaining -= 1
                observations.append({"task_id":tid,"attempt":attempt,"generation":generation,
                                     "state":state,"reason":reason,"session":"unknown"})
                continue
            if len(registrations) > remaining:
                truncated = True
            registrations = registrations[:remaining]
            remaining -= len(registrations)
            for registered in registrations:
                if history_remaining <= 0:
                    truncated = True
                    break
                state, reason, observed = _compare_identity(registered, identity_reader)
                conn.execute("""INSERT INTO worker_process_observations
                  (supervisor_id,task_id,attempt,generation,pid,observed_at,state,registered_boot_id,
                   registered_start_ticks,registered_pgid,observed_boot_id,observed_start_ticks,
                   observed_pgid,observed_session,reason,execution_fence)
                  VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (supervisor_id,tid,attempt,generation,registered["pid"],timestamp,state,registered["boot_id"],
                   registered["start_ticks"],registered["pgid"],
                   observed.get("boot_id") if observed else None,
                   observed.get("start_ticks") if observed else None,
                   observed.get("pgid") if observed else None,
                   observed.get("session") if observed else None,reason,fence))
                history_remaining -= 1
                observations.append({"task_id":tid,"attempt":attempt,"generation":generation,
                    "pid":registered["pid"],"state":state,"reason":reason,
                    "observed_at":timestamp,"session":"present_for_leader" if state == "present" else "unknown"})
        current = _transaction_time(now, clock)
        supervisor_memory._authorize(conn, supervisor_id, generation, token, current, stale_seconds)
        supervisor_memory._fence(conn, supervisor_id, generation, token, lease, current, stale_seconds)
        _check_deadline(deadline_monotonic, monotonic)
        conn.execute("COMMIT")
        return {"state":"partial" if truncated or any(x["state"] != "present" for x in observations) else "known",
                "complete":not truncated,"truncated":truncated,"history_capacity_reached":history_full or history_remaining == 0,
                "observations":observations,
                "scope":"registered_exact_attempt_identities_only"}
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _transaction_time(now, clock):
    import math
    import time
    value = clock() if clock is not None else (time.time() if now is None else now)
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ValueError("process observation clock must return a finite Unix timestamp")
    return float(value)


def _check_deadline(deadline_monotonic, monotonic):
    if deadline_monotonic is None:
        return
    if (type(deadline_monotonic) not in (int, float) or not math.isfinite(deadline_monotonic)
            or not callable(monotonic)):
        raise ValueError("a finite monotonic deadline and clock are required")
    if monotonic() >= deadline_monotonic:
        raise TimeoutError("invocation deadline expired before process observation committed")


def _compare_identity(registered, identity_reader):
    try:
        observed = identity_reader(registered["pid"])
        if not isinstance(observed, dict) or not {"boot_id","start_ticks","pgid","session"} <= set(observed):
            return "unknown", "observer_returned_incomplete_identity", None
    except (OSError, ValueError, TypeError, KeyError):
        return "not_observed", "registered_pid_identity_unavailable", None
    if observed["boot_id"] != registered["boot_id"]:
        return "historical", "host_boot_identity_changed", observed
    if observed["start_ticks"] != registered["start_ticks"]:
        return "pid_reused", "pid_start_identity_changed_within_same_boot", observed
    if registered["pgid"] is None or observed["pgid"] != registered["pgid"] or observed["session"] != registered["pgid"]:
        return "session_mismatch", "registered_session_identity_not_confirmed", observed
    return "present", "registered_process_identity_matches", observed
