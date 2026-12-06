"""Bounded read-only supervisor obligation classification and durable alerts.

The classifier consumes authoritative local SQLite rows only. It neither
assigns nor dispatches work. Alert writes require the authenticated #19
execution lease and are deduplicated by obligation identity and state change.
"""
from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import time
from typing import Any, Callable

from . import supervisor_memory
from . import execution_lease
from . import process_observation
from . import supervisor_pool

MAX_OBLIGATIONS = 500
MAX_RESOURCES = 500
MAX_EVENTS_PER_TASK = 100
MAX_EVIDENCE_BYTES = 4096
MAX_ALERT_ROWS_PER_SUPERVISOR = 2000
MAX_ALERT_TRANSITIONS_PER_SUPERVISOR = 10_000
MAX_REVIEW_NOTE_BYTES = 2048
MAX_EVENT_PAYLOAD_BYTES = 65_536
PROCESS_OBSERVATION_MAX_AGE = 300
MAX_DURABLE_WORK_LINKS = 10_000


def initialize(conn: sqlite3.Connection) -> None:
    if conn.in_transaction:
        raise ValueError("initialize requires a connection outside a transaction")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS supervisor_task_work_links(
      task_id TEXT PRIMARY KEY REFERENCES tasks(id), work_key TEXT NOT NULL,
      supervisor_id TEXT NOT NULL REFERENCES supervisors(id), generation INTEGER NOT NULL,
      linked_at REAL NOT NULL, execution_fence TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS task_work_submission_attestations(
      task_id TEXT PRIMARY KEY REFERENCES tasks(id), work_key TEXT NOT NULL,
      supervisor_id TEXT NOT NULL REFERENCES supervisors(id), generation INTEGER NOT NULL,
      submitted_at REAL NOT NULL, source TEXT NOT NULL CHECK(source='trusted_local_submit'));
    CREATE TRIGGER IF NOT EXISTS task_work_submission_attestations_no_update
      BEFORE UPDATE ON task_work_submission_attestations BEGIN SELECT RAISE(ABORT,'submission attestations are append-only'); END;
    CREATE TRIGGER IF NOT EXISTS task_work_submission_attestations_no_delete
      BEFORE DELETE ON task_work_submission_attestations BEGIN SELECT RAISE(ABORT,'submission attestations are append-only'); END;
    CREATE TRIGGER IF NOT EXISTS supervisor_task_work_links_no_update
      BEFORE UPDATE ON supervisor_task_work_links BEGIN SELECT RAISE(ABORT,'work links are append-only'); END;
    CREATE TRIGGER IF NOT EXISTS supervisor_task_work_links_no_delete
      BEFORE DELETE ON supervisor_task_work_links BEGIN SELECT RAISE(ABORT,'work links are append-only'); END;
    CREATE TABLE IF NOT EXISTS supervisor_result_reviews(
      event_id TEXT PRIMARY KEY REFERENCES events(id), supervisor_id TEXT NOT NULL REFERENCES supervisors(id),
      generation INTEGER NOT NULL, task_id TEXT NOT NULL REFERENCES tasks(id), attempt INTEGER NOT NULL,
      disposition TEXT NOT NULL CHECK(disposition IN ('reviewed','needs_followup')),
      actor TEXT NOT NULL, note TEXT NOT NULL, reviewed_at REAL NOT NULL, execution_fence TEXT NOT NULL,
      event_sha256 TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'legacy_unknown'
        CHECK(source IN ('trusted_local_supervisor','legacy_unknown')));
    CREATE TRIGGER IF NOT EXISTS supervisor_result_reviews_no_update
      BEFORE UPDATE ON supervisor_result_reviews BEGIN SELECT RAISE(ABORT,'result reviews are append-only'); END;
    CREATE TRIGGER IF NOT EXISTS supervisor_result_reviews_no_delete
      BEFORE DELETE ON supervisor_result_reviews BEGIN SELECT RAISE(ABORT,'result reviews are append-only'); END;
    CREATE TABLE IF NOT EXISTS supervisor_obligation_alerts(
      supervisor_id TEXT NOT NULL REFERENCES supervisors(id), generation INTEGER NOT NULL,
      obligation_key TEXT NOT NULL, kind TEXT NOT NULL, state TEXT NOT NULL
        CHECK(state IN ('active','resolved')),
      revision INTEGER NOT NULL CHECK(revision > 0), first_seen REAL NOT NULL,
      last_seen REAL NOT NULL, resolved_at REAL, evidence_json TEXT NOT NULL,
      evidence_sha256 TEXT NOT NULL,
      PRIMARY KEY(supervisor_id,generation,obligation_key));
    CREATE TABLE IF NOT EXISTS supervisor_obligation_transitions(
      supervisor_id TEXT NOT NULL, generation INTEGER NOT NULL, obligation_key TEXT NOT NULL,
      revision INTEGER NOT NULL, from_state TEXT, to_state TEXT NOT NULL,
      evidence_sha256 TEXT NOT NULL, execution_fence TEXT NOT NULL, changed REAL NOT NULL,
      PRIMARY KEY(supervisor_id,generation,obligation_key,revision),
      FOREIGN KEY(supervisor_id,generation,obligation_key)
        REFERENCES supervisor_obligation_alerts(supervisor_id,generation,obligation_key));
    CREATE TRIGGER IF NOT EXISTS supervisor_obligation_transitions_no_update
      BEFORE UPDATE ON supervisor_obligation_transitions BEGIN SELECT RAISE(ABORT,'alert transitions are append-only'); END;
    CREATE TRIGGER IF NOT EXISTS supervisor_obligation_transitions_no_delete
      BEFORE DELETE ON supervisor_obligation_transitions BEGIN SELECT RAISE(ABORT,'alert transitions are append-only'); END;
    """)
    review_columns = _columns(conn, "supervisor_result_reviews")
    if "event_sha256" not in review_columns:
        conn.execute("ALTER TABLE supervisor_result_reviews ADD COLUMN event_sha256 TEXT NOT NULL DEFAULT ''")
    if "source" not in review_columns:
        conn.execute("ALTER TABLE supervisor_result_reviews ADD COLUMN source TEXT NOT NULL DEFAULT 'legacy_unknown'")
    process_observation.initialize(conn)


def _tables(conn: sqlite3.Connection) -> set[str]:
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in conn.execute(f'PRAGMA table_info("{table}")')}


def _obligation(kind: str, key: str, evidence: dict[str, Any]) -> dict[str, Any]:
    return {"kind": kind, "key": key, "evidence": evidence}


def _strict_json_object(encoded: str):
    if not isinstance(encoded, str) or len(encoded.encode("utf-8")) > MAX_EVENT_PAYLOAD_BYTES:
        raise ValueError("event payload exceeds its classification limit")
    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = value
        return result
    return json.loads(encoded, object_pairs_hook=reject_duplicates)


def _event_evidence_sha256(event) -> str:
    """Bind a review to the complete exact local event row, without trusting its claims."""
    encoded=json.dumps([event["id"],event["task_id"],event["kind"],event["payload"],event["received"]],
                       separators=(",",":"),ensure_ascii=False,allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _transaction_time(now: float | None, clock: Callable[[], float] | None) -> float:
    """Use injected test time or sample the production clock after lock acquisition."""
    value = clock() if clock is not None else (time.time() if now is None else now)
    if type(value) not in {int, float} or not math.isfinite(value):
        raise ValueError("transaction clock must return a finite Unix timestamp")
    return float(value)


def _check_deadline(deadline_monotonic: float | None, monotonic: Callable[[], float] | None) -> None:
    if deadline_monotonic is not None:
        if (type(deadline_monotonic) not in (int, float) or not math.isfinite(deadline_monotonic)
                or not callable(monotonic)):
            raise ValueError("a finite monotonic deadline and clock are required")
        if monotonic() >= deadline_monotonic:
            raise TimeoutError("invocation deadline expired before transaction commit")


def _recheck_write_fence(conn, supervisor_id, generation, token, lease, *, now, clock, stale_seconds):
    current = _transaction_time(now, clock)
    supervisor_memory._authorize(conn, supervisor_id, generation, token, current, stale_seconds)
    supervisor_memory._fence(conn, supervisor_id, generation, token, lease, current, stale_seconds)
    return current


def _terminal_event_matches_status(status: str, kind: str, payload: dict[str, Any]) -> bool:
    """Cross-check callback kind/decision against the engine's terminal task state."""
    decision = payload.get("decision")
    if decision not in (None, "continue", "stop", "needs_review"):
        return False
    if status == "succeeded":
        return kind == "completed" and decision != "needs_review"
    if status == "failed":
        return kind == "failed"
    if status == "needs_review":
        return kind == "failed" or (kind == "completed" and decision == "needs_review")
    return False


def classify(conn: sqlite3.Connection, supervisor_id: str, generation: int, *, now: float,
             overdue_seconds: int = 3600, limit: int = MAX_OBLIGATIONS) -> dict[str, Any]:
    """Return bounded obligations, preserving unavailable evidence as unknown."""
    if (not isinstance(supervisor_id, str) or not supervisor_id or len(supervisor_id) > 128
            or type(generation) is not int or generation < 1
            or type(now) not in {int, float} or not math.isfinite(now)
            or type(overdue_seconds) is not int or not 1 <= overdue_seconds <= 31_536_000
            or type(limit) is not int or not 1 <= limit <= MAX_OBLIGATIONS):
        raise ValueError("invalid obligation query bounds or identity")
    required_columns = {
        "supervisors": {"id", "project_id", "generation", "revoked", "lifecycle"},
        "tasks": {"id", "project_id", "status", "approval_required", "read_only", "attempts",
                  "available_at", "created", "updated", "workflow_id", "supervisor_id", "supervisor_generation"},
        "events": {"id", "task_id", "kind", "payload", "received"},
        "dispatch_intents": {"task_id", "state"},
        "workflows": {"id", "state", "deadline", "dispatch_count", "max_tasks"},
        "control": {"key", "value"},
        "supervisor_event_processing": {"event_id", "supervisor_id", "generation"},
        "project_write_authorizations": {"project_id", "expires"},
        "supervisor_result_reviews": {"event_id", "supervisor_id", "generation", "task_id", "attempt", "disposition", "event_sha256", "source"},
        "supervisor_task_work_links": {"task_id", "work_key", "supervisor_id", "generation"},
        "task_work_submission_attestations": {"task_id", "work_key", "supervisor_id", "generation", "source"},
        "worker_process_observations": {"supervisor_id", "task_id", "attempt", "generation", "pid", "state", "observed_at"},
    }
    tables = _tables(conn)
    missing = [name for name, columns in required_columns.items()
        if name not in tables or not columns <= _columns(conn, name)]
    if missing:
        return {"supervisor_id": supervisor_id, "generation": generation,
                "state": "unknown", "complete": False,
                "unknown": ["required_evidence_unavailable"], "obligations": [],
                "resource_inventory": {"state": "unknown", "items": []}}
    owner = conn.execute("SELECT id,project_id,generation,revoked,lifecycle FROM supervisors WHERE id=?",
                         (supervisor_id,)).fetchone()
    if owner is None:
        return {"supervisor_id": supervisor_id, "generation": generation,
                "state": "unknown", "complete": False, "unknown": ["supervisor_absent"],
                "obligations": [], "resource_inventory": {"state": "unknown", "items": []}}
    if owner["generation"] != generation or owner["revoked"] is not None:
        return {"supervisor_id": supervisor_id, "generation": generation,
                "state": "unknown", "complete": False, "unknown": ["generation_not_current"],
                "obligations": [], "resource_inventory": {"state": "unknown", "items": []}}

    unknown: list[str] = []
    obligations: list[dict[str, Any]] = []
    process_observations: list[dict[str, Any]] = []
    task_columns = _columns(conn, "tasks")
    if not {"supervisor_id", "supervisor_generation", "attempts", "status", "updated"} <= task_columns:
        return {"supervisor_id": supervisor_id, "generation": generation,
                "state": "unknown", "complete": False, "unknown": ["task_generation_evidence_unavailable"],
                "obligations": [], "resource_inventory": {"state": "unknown", "items": []}}

    tasks = conn.execute("""SELECT t.*,w.state AS workflow_state,w.deadline AS workflow_deadline,
          w.dispatch_count,w.max_tasks FROM tasks t LEFT JOIN workflows w ON w.id=t.workflow_id
          WHERE t.supervisor_id=? AND t.supervisor_generation=? ORDER BY t.created,t.id LIMIT ?""",
          (supervisor_id, generation, limit + 1)).fetchall()
    complete = len(tasks) <= limit
    if not complete:
        unknown.append("obligation_scan_truncated")
        tasks = tasks[:limit]
    control = conn.execute("SELECT value FROM control WHERE key='emergency_stop'").fetchone()
    if control is None:
        unknown.append("emergency_stop_evidence_unavailable")
        stop_enabled = None
    else:
        stop_enabled = control[0] == "1"

    terminal_results = {"succeeded", "failed", "needs_review"}
    for task in tasks:
        tid, attempt = task["id"], task["attempts"]
        intent = conn.execute("SELECT state,created,delivered,claimed FROM dispatch_intents WHERE task_id=?", (tid,)).fetchone()
        execution = None
        if "worker_attempt_execution" in _tables(conn):
            execution = conn.execute("SELECT classification FROM worker_attempt_execution WHERE task_id=? AND attempt=? AND generation=?",
                                     (tid, attempt, generation)).fetchone()
        if ((intent and intent["state"] == "ambiguous") or task["status"] == "needs_review") and attempt > 0:
            if execution and execution[0] in {"intent", "launched", "ambiguous"}:
                obligations.append(_obligation("ambiguous_attempt", f"ambiguous:{tid}:{generation}:{attempt}",
                    {"task_id": tid, "generation": generation, "attempt": attempt,
                     "dispatch_state": intent["state"] if intent else "unknown",
                     "execution_classification": execution[0]}))
            else:
                unknown.append(f"ambiguity_attempt_evidence_unknown:{tid}:{generation}:{attempt}")

        if task["status"] in terminal_results and attempt <= 0:
            unknown.append(f"terminal_attempt_evidence_unknown:{tid}:{generation}:{attempt}")
        if task["status"] in terminal_results and attempt > 0:
            events = conn.execute("SELECT id,task_id,kind,payload,received FROM events WHERE task_id=? ORDER BY received DESC,id DESC LIMIT ?",
                                  (tid, MAX_EVENTS_PER_TASK + 1)).fetchall()
            exact = []
            for event in events:
                try:
                    payload = _strict_json_object(event["payload"])
                except (ValueError, TypeError, RecursionError):
                    continue
                if (isinstance(payload, dict) and type(payload.get("attempt")) is int
                        and payload.get("attempt") == attempt and type(payload.get("generation")) is int
                        and payload.get("generation") == generation and event["kind"] in {"completed", "failed"}):
                    exact.append((event, payload))
            if len(events) > MAX_EVENTS_PER_TASK:
                unknown.append(f"terminal_event_scan_truncated:{tid}:{generation}:{attempt}")
            elif len(exact) == 1:
                event, payload = exact[0]
                if not _terminal_event_matches_status(task["status"], event["kind"], payload):
                    unknown.append(f"terminal_event_status_mismatch:{tid}:{generation}:{attempt}")
                else:
                    processed = False
                    if "supervisor_event_processing" in _tables(conn):
                        processed = bool(conn.execute("SELECT 1 FROM supervisor_event_processing WHERE event_id=? AND supervisor_id=? AND generation=?",
                                                      (event["id"], supervisor_id, generation)).fetchone())
                    review = conn.execute("SELECT disposition,event_sha256,source FROM supervisor_result_reviews WHERE event_id=? AND supervisor_id=? AND generation=? AND task_id=? AND attempt=?",
                        (event["id"], supervisor_id, generation, tid, attempt)).fetchone()
                    received = event["received"]
                    if (type(received) not in {int, float} or not math.isfinite(received)):
                        unknown.append(f"terminal_event_timestamp_invalid:{event['id']}:{generation}:{attempt}")
                    elif now < received:
                        unknown.append(f"terminal_event_timestamp_in_future:{event['id']}:{generation}:{attempt}")
                    elif review and (review["source"] != "trusted_local_supervisor"
                                   or review["event_sha256"] != _event_evidence_sha256(event)):
                        unknown.append(f"result_review_provenance_unknown:{event['id']}:{generation}:{attempt}")
                    elif not review and now - received >= overdue_seconds:
                        age = now - received
                        due_at=event["received"]+overdue_seconds
                        obligations.append(_obligation("overdue_unreviewed_worker_result",
                            f"unreviewed-result:{event['id']}:{generation}:{attempt}",
                            {"task_id": tid, "event_id": event["id"], "generation": generation,
                             "attempt": attempt, "event_kind": event["kind"], "age_seconds": int(age),
                             "due_at": due_at,
                             "review_state": "absent",
                             "epic18_processing_confirmation": "present" if processed else "absent"}))
            elif len(exact) == 0:
                unknown.append(f"terminal_result_evidence_unknown:{tid}:{generation}:{attempt}")
            else:
                unknown.append(f"terminal_result_evidence_ambiguous:{tid}:{generation}:{attempt}")

        if intent and intent["state"] in {"pending", "dispatching"}:
            obligations.append(_obligation("dispatch_intent", f"dispatch:{tid}:{generation}:{attempt}",
                {"task_id": tid, "generation": generation, "attempt": attempt,
                 "dispatch_state": intent["state"], "dispatch_authorized": False}))
        if task["status"] == "running" and attempt > 0:
            details, reasons, alerts = _latest_process_observations(conn, tid, attempt, generation, now)
            process_observations.extend(details)
            unknown.extend(reasons)
            obligations.extend(alerts)
        elif task["status"] in terminal_results and attempt > 0:
            details, reasons, alerts = _terminal_process_obligations(conn, tid, attempt, generation, now)
            process_observations.extend(details)
            unknown.extend(reasons)
            obligations.extend(alerts)

    # An unowned ready row is a candidate only when engine scheduling evidence
    # proves it is runnable now. This inventory is informational; assignment
    # remains a separate authorized operation.
    if stop_enabled is False:
        unassigned = conn.execute("""SELECT t.id,t.project_id,t.attempts,t.status,t.approval_required,
              t.read_only,t.available_at,w.deadline,w.state AS workflow_state,w.dispatch_count,w.max_tasks
              FROM tasks t JOIN workflows w ON w.id=t.workflow_id
              WHERE t.project_id=? AND t.supervisor_id IS NULL AND t.status='ready'
                AND t.attempts=0 AND t.approval_required=0 AND t.available_at<=?
                AND w.state='active' AND w.deadline>? AND w.dispatch_count<w.max_tasks
              ORDER BY t.created,t.id LIMIT ?""",
              (owner["project_id"], now, now, limit + 1)).fetchall()
        if len(unassigned) > limit:
            complete = False
            unknown.append("unassigned_work_scan_truncated")
            unassigned = unassigned[:limit]
        for task in unassigned:
            write_ok = bool(task["read_only"] or conn.execute(
                "SELECT 1 FROM project_write_authorizations WHERE project_id=? AND expires>?",
                (task["project_id"], now)).fetchone())
            link = conn.execute("SELECT work_key,supervisor_id,generation FROM supervisor_task_work_links WHERE task_id=?",
                                (task["id"],)).fetchone()
            if link is None:
                unknown.append(f"unassigned_work_link_unknown:{task['id']}")
                continue
            attestation = conn.execute("SELECT work_key,supervisor_id,generation FROM task_work_submission_attestations WHERE task_id=?",
                                       (task["id"],)).fetchone()
            if (attestation is None or tuple(attestation) !=
                    (link["work_key"], link["supervisor_id"], link["generation"])):
                unknown.append(f"unassigned_work_submission_attestation_unknown:{task['id']}")
                continue
            if link["supervisor_id"] != supervisor_id:
                # The normalized link proves this task belongs to another owner.
                continue
            current_link = conn.execute("""SELECT 1 FROM responsibility_owners o JOIN responsibilities r
              ON r.work_key=o.work_key AND r.supervisor_id=o.supervisor_id AND r.generation=o.generation
              JOIN supervisors s ON s.id=o.supervisor_id
              WHERE o.work_key=? AND o.supervisor_id=? AND o.generation=? AND s.generation=?
                AND s.revoked IS NULL AND s.lifecycle='active'""",
              (link["work_key"], supervisor_id, generation, generation)).fetchone()
            if not current_link or link["generation"] != generation:
                unknown.append(f"unassigned_work_link_stale:{task['id']}:{generation}")
                continue
            dispatch = conn.execute("SELECT state FROM dispatch_intents WHERE task_id=?", (task["id"],)).fetchone()
            if dispatch:
                obligations.append(_obligation("dispatch_intent", f"dispatch:{task['id']}:{generation}:0",
                    {"task_id":task["id"],"generation":generation,"attempt":0,
                     "dispatch_state":dispatch["state"],"dispatch_authorized":False,
                     "work_key":link["work_key"]}))
            elif write_ok:
                obligations.append(_obligation("actionable_unassigned_work",
                    f"unassigned:{task['id']}:{generation}:0",
                    {"task_id": task["id"], "project_id": task["project_id"],
                     "generation": generation, "attempt": 0, "status": "ready",
                     "work_key":link["work_key"],
                     "approval_required": False, "dispatch_intent": "absent",
                     "dispatch_authorized": False}))

    resource_inventory: dict[str, Any] = {"state": "available", "complete": True,
                                          "preservation_only": True, "items": []}
    if "worker_resources" not in _tables(conn):
        resource_inventory = {"state": "unknown", "complete": False, "preservation_only": True, "items": []}
    else:
        columns = _columns(conn, "worker_resources")
        if not {"task_id", "attempt", "generation", "kind", "state", "id"} <= columns:
            resource_inventory = {"state": "unknown", "complete": False, "preservation_only": True, "items": []}
        else:
            resources = conn.execute("""SELECT r.id,r.task_id,r.attempt,r.generation,r.kind,r.state
              FROM worker_resources r JOIN tasks t ON t.id=r.task_id
              WHERE t.supervisor_id=? AND t.supervisor_generation=?
              ORDER BY r.id LIMIT ?""", (supervisor_id, generation, MAX_RESOURCES + 1)).fetchall()
            if len(resources) > MAX_RESOURCES:
                resource_inventory["complete"] = False
                unknown.append("resource_inventory_truncated")
                resources = resources[:MAX_RESOURCES]
            resource_inventory["items"] = [{"resource_id": r["id"], "task_id": r["task_id"],
                "attempt": r["attempt"], "generation": r["generation"], "kind": r["kind"],
                "recorded_state": r["state"], "filesystem_presence": "unknown", "disposition": "preserve"}
                for r in resources]
    if len(obligations) > limit:
        obligations = obligations[:limit]
        complete = False
        unknown.append("obligation_output_truncated")
    return {"supervisor_id": supervisor_id, "generation": generation,
            "state": "known" if not unknown else "partial", "complete": complete and not unknown,
            "unknown": unknown, "obligations": obligations,
            "process_observations": process_observations,
            "resource_inventory": resource_inventory}


def _latest_process_observations(conn, task_id: str, attempt: int, generation: int, now: float):
    unknown: list[str] = []
    details: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    execution = conn.execute("SELECT classification FROM worker_attempt_execution WHERE task_id=? AND attempt=? AND generation=?",
                             (task_id,attempt,generation)).fetchone() if "worker_attempt_execution" in _tables(conn) else None
    dispatch = conn.execute("SELECT state FROM dispatch_intents WHERE task_id=?", (task_id,)).fetchone()
    registered = conn.execute("SELECT pid FROM worker_process_attempts WHERE task_id=? AND attempt=? AND generation=? ORDER BY pid LIMIT ?",
                              (task_id,attempt,generation,process_observation.MAX_IDENTITIES+1)).fetchall() if "worker_process_attempts" in _tables(conn) else []
    if not execution or execution[0] != "launched" or not dispatch or dispatch[0] != "delivered" or not registered:
        unknown.append(f"process_identity_evidence_unknown:{task_id}:{generation}:{attempt}")
        return details, unknown, alerts
    if len(registered) > process_observation.MAX_IDENTITIES:
        unknown.append(f"process_identity_scan_truncated:{task_id}:{generation}:{attempt}")
        registered = registered[:process_observation.MAX_IDENTITIES]
    for row in registered:
        latest = conn.execute("""SELECT state,observed_at,reason FROM worker_process_observations
          WHERE task_id=? AND attempt=? AND generation=? AND pid=? ORDER BY id DESC LIMIT 1""",
            (task_id,attempt,generation,row["pid"])).fetchone()
        if latest is None or now < latest["observed_at"] or now - latest["observed_at"] > PROCESS_OBSERVATION_MAX_AGE:
            unknown.append(f"process_observation_stale_or_absent:{task_id}:{generation}:{attempt}:{row['pid']}")
            continue
        item = {"task_id":task_id,"attempt":attempt,"generation":generation,"pid":row["pid"],
                "state":latest["state"],"observed_at":latest["observed_at"],"reason":latest["reason"],
                "session":"leader_present_members_unknown" if latest["state"] == "present" else "unknown"}
        details.append(item)
        if latest["state"] in {"pid_reused", "session_mismatch"}:
            alerts.append(_obligation("registered_process_identity_mismatch",
                f"process-identity-mismatch:{task_id}:{generation}:{attempt}:{row['pid']}", item))
        elif latest["state"] != "present":
            unknown.append(f"process_observation_unknown:{task_id}:{generation}:{attempt}:{row['pid']}:{latest['state']}")
    return details, unknown, alerts


def _terminal_process_obligations(conn, task_id: str, attempt: int, generation: int, now: float):
    """Keep exact launched-leader evidence visible until exact exit or review."""
    unknown: list[str] = []
    details: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    execution = conn.execute("SELECT classification FROM worker_attempt_execution WHERE task_id=? AND attempt=? AND generation=?",
                             (task_id,attempt,generation)).fetchone() if "worker_attempt_execution" in _tables(conn) else None
    # Only exact process_free evidence closes process observation. Missing,
    # intent, or ambiguous execution state stays unknown for terminal work.
    if not execution:
        unknown.append(f"terminal_process_classification_unknown:{task_id}:{generation}:{attempt}")
        return details, unknown, alerts
    if execution[0] in {"process_free", "dry_run"}:
        return details, unknown, alerts
    if execution[0] != "launched":
        unknown.append(f"terminal_process_classification_ambiguous:{task_id}:{generation}:{attempt}")
        return details, unknown, alerts
    dispatch = conn.execute("SELECT state FROM dispatch_intents WHERE task_id=?", (task_id,)).fetchone()
    registered = conn.execute("""SELECT pid,exited FROM worker_process_attempts
      WHERE task_id=? AND attempt=? AND generation=? ORDER BY pid LIMIT ?""",
        (task_id,attempt,generation,process_observation.MAX_IDENTITIES+1)).fetchall()
    if not dispatch or dispatch[0] != "delivered" or not registered:
        unknown.append(f"terminal_process_identity_evidence_unknown:{task_id}:{generation}:{attempt}")
        return details, unknown, alerts
    if len(registered) > process_observation.MAX_IDENTITIES:
        unknown.append(f"terminal_process_identity_scan_truncated:{task_id}:{generation}:{attempt}")
        registered = registered[:process_observation.MAX_IDENTITIES]
    for row in registered:
        if row["exited"] is not None:
            details.append({"task_id":task_id,"attempt":attempt,"generation":generation,
                            "pid":row["pid"],"state":"exact_exit_recorded","session":"unknown"})
            continue
        latest = conn.execute("""SELECT state,observed_at,reason FROM worker_process_observations
          WHERE task_id=? AND attempt=? AND generation=? AND pid=? ORDER BY id DESC LIMIT 1""",
            (task_id,attempt,generation,row["pid"])).fetchone()
        if latest is None or now < latest["observed_at"] or now-latest["observed_at"] > PROCESS_OBSERVATION_MAX_AGE:
            unknown.append(f"terminal_process_observation_stale_or_absent:{task_id}:{generation}:{attempt}:{row['pid']}")
            continue
        evidence={"task_id":task_id,"attempt":attempt,"generation":generation,"pid":row["pid"],
                  "state":latest["state"],"observed_at":latest["observed_at"],"reason":latest["reason"],
                  "session":"leader_present_members_unknown" if latest["state"]=="present" else "unknown"}
        details.append(evidence)
        if latest["state"] in {"pid_reused","session_mismatch"}:
            obligations_key=f"process-identity-mismatch:{task_id}:{generation}:{attempt}:{row['pid']}"
            alerts.append(_obligation("registered_process_identity_mismatch",obligations_key,evidence))
            unknown.append(f"terminal_process_exit_not_proven:{task_id}:{generation}:{attempt}:{row['pid']}")
        elif latest["state"] == "present":
            alerts.append(_obligation("process_observed_for_terminal_attempt",
                f"terminal-process-present:{task_id}:{generation}:{attempt}:{row['pid']}",evidence))
        else:
            unknown.append(f"terminal_process_observation_unknown:{task_id}:{generation}:{attempt}:{row['pid']}:{latest['state']}")
    return details, unknown, alerts


def link_task_to_responsibility(conn: sqlite3.Connection, supervisor_id: str, generation: int,
                                token: str, task_id: str, work_key: str, *, lease,
                                now: float | None = None, clock: Callable[[], float] | None = None,
                                stale_seconds: int) -> dict[str, Any]:
    """Bind an unassigned ready task to an already-owned normalized work key."""
    if (not isinstance(task_id, str) or not 1 <= len(task_id) <= 128
            or not isinstance(work_key, str) or not 1 <= len(work_key) <= 512):
        raise ValueError("invalid task/work identity")
    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = _transaction_time(now, clock)
        supervisor_memory._authorize(conn, supervisor_id, generation, token, timestamp, stale_seconds)
        fence = supervisor_memory._fence(conn, supervisor_id, generation, token, lease, timestamp, stale_seconds)
        owner = conn.execute("""SELECT o.work_key,o.supervisor_id,o.generation,s.project_id,s.generation AS current_generation
          FROM responsibility_owners o JOIN responsibilities r ON r.work_key=o.work_key
            AND r.supervisor_id=o.supervisor_id AND r.generation=o.generation
          JOIN supervisors s ON s.id=o.supervisor_id WHERE o.work_key=?""", (work_key,)).fetchone()
        if (owner is None or owner["current_generation"] != owner["generation"]
                or not supervisor_pool.actor_has_scope(conn, supervisor_id, generation,
                    owner["supervisor_id"], owner["generation"], work_key,
                    now=timestamp, stale_seconds=stale_seconds)):
            raise ValueError("work key is not an exact current-generation responsibility owned by or explicitly delegated to this supervisor")
        task = conn.execute("SELECT project_id,status,attempts,supervisor_id FROM tasks WHERE id=?", (task_id,)).fetchone()
        if (task is None or task["project_id"] != owner["project_id"] or task["status"] != "ready"
                or task["attempts"] != 0 or task["supervisor_id"] is not None
                or conn.execute("SELECT 1 FROM dispatch_intents WHERE task_id=?", (task_id,)).fetchone()):
            raise ValueError("task is not an unassigned, never-attempted task in the responsibility project")
        # Project/work declarations are structurally tied to the task project.
        # Issue declarations require an explicit local link; descriptions and
        # task intention text are never parsed as identity evidence.
        if work_key.startswith("work:"):
            prefix = "work:" + owner["project_id"].casefold() + ":"
            if not work_key.startswith(prefix) or not work_key[len(prefix):]:
                raise ValueError("normalized work key does not match task project")
        prior = conn.execute("SELECT work_key,supervisor_id,generation FROM supervisor_task_work_links WHERE task_id=?",
                             (task_id,)).fetchone()
        if prior is not None:
            if tuple(prior) == (work_key, owner["supervisor_id"], owner["generation"]):
                _recheck_write_fence(conn, supervisor_id, generation, token, lease,
                    now=now, clock=clock, stale_seconds=stale_seconds)
                conn.execute("COMMIT")
                return {"task_id":task_id,"work_key":work_key,"linked":False,"idempotent":True,
                        "owner":owner["supervisor_id"],"linked_by":supervisor_id}
            raise ValueError("task already has an immutable work linkage")
        attestation = conn.execute("SELECT work_key,supervisor_id,generation FROM task_work_submission_attestations WHERE task_id=?",
                                   (task_id,)).fetchone()
        if (attestation is None or tuple(attestation) !=
                (work_key, owner["supervisor_id"], owner["generation"])):
            raise ValueError("task submission lacks a matching trusted-local responsibility attestation")
        if conn.execute("SELECT count(*) FROM supervisor_task_work_links").fetchone()[0] >= MAX_DURABLE_WORK_LINKS:
            raise ValueError("durable task/work link capacity reached; preserve records and review")
        conn.execute("INSERT INTO supervisor_task_work_links VALUES(?,?,?,?,?,?)",
                     (task_id,work_key,owner["supervisor_id"],owner["generation"],timestamp,fence))
        _recheck_write_fence(conn, supervisor_id, generation, token, lease,
            now=now, clock=clock, stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return {"task_id":task_id,"work_key":work_key,"linked":True,"idempotent":False,
                "owner":owner["supervisor_id"],"owner_generation":owner["generation"],
                "linked_by":supervisor_id,"linked_by_generation":generation}
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def record_result_review(conn: sqlite3.Connection, supervisor_id: str, generation: int,
                         token: str, event_id: str, *, attempt: int, disposition: str,
                         actor: str, note: str, lease, now: float | None = None,
                         clock: Callable[[], float] | None = None,
                         deadline_monotonic: float | None = None,
                         monotonic: Callable[[], float] | None = None,
                         stale_seconds: int) -> dict[str, Any]:
    """Append a trusted-local disposition for one exact ordinary worker result."""
    if (not isinstance(event_id, str) or not 1 <= len(event_id) <= 256
            or type(attempt) is not int or attempt < 1
            or disposition not in {"reviewed", "needs_followup"}
            or not isinstance(actor, str) or not actor.strip() or len(actor) > 128
            or not isinstance(note, str) or len(note.encode("utf-8")) > MAX_REVIEW_NOTE_BYTES):
        raise ValueError("invalid result review fields")
    conn.execute("BEGIN IMMEDIATE")
    try:
        _check_deadline(deadline_monotonic, monotonic)
        timestamp = _transaction_time(now, clock)
        supervisor_memory._authorize(conn, supervisor_id, generation, token, timestamp, stale_seconds)
        fence = supervisor_memory._fence(conn, supervisor_id, generation, token, lease, timestamp, stale_seconds)
        event = conn.execute("SELECT id,task_id,kind,payload,received FROM events WHERE id=?", (event_id,)).fetchone()
        if event is None or event["kind"] not in {"completed", "failed"}:
            raise ValueError("exact terminal worker result is unavailable")
        task = conn.execute("SELECT supervisor_id,supervisor_generation,attempts,status FROM tasks WHERE id=?",
                            (event["task_id"],)).fetchone()
        try:
            payload = _strict_json_object(event["payload"])
        except (ValueError, TypeError, RecursionError):
            payload = None
        if (task is None or task["supervisor_id"] != supervisor_id
                or task["supervisor_generation"] != generation or task["attempts"] != attempt
                or task["status"] not in {"succeeded", "failed", "needs_review"}
                or not isinstance(payload, dict) or type(payload.get("generation")) is not int
                or payload.get("generation") != generation or type(payload.get("attempt")) is not int
                or payload.get("attempt") != attempt
                or not _terminal_event_matches_status(task["status"],event["kind"],payload)):
            raise ValueError("result generation, attempt, ownership, or terminal state mismatch")
        event_digest=_event_evidence_sha256(event)
        prior = conn.execute("SELECT supervisor_id,generation,task_id,attempt,disposition,actor,note,event_sha256,source FROM supervisor_result_reviews WHERE event_id=?",
                             (event_id,)).fetchone()
        proposed = (supervisor_id, generation, event["task_id"], attempt, disposition, actor.strip(), note,
                    event_digest,"trusted_local_supervisor")
        if prior is not None:
            if tuple(prior) != proposed:
                raise ValueError("result already has a different immutable review disposition")
            _recheck_write_fence(conn, supervisor_id, generation, token, lease,
                now=now, clock=clock, stale_seconds=stale_seconds)
            _check_deadline(deadline_monotonic, monotonic)
            conn.execute("COMMIT")
            return {"event_id": event_id, "disposition": disposition, "recorded": False}
        conn.execute("""INSERT INTO supervisor_result_reviews
            (event_id,supervisor_id,generation,task_id,attempt,disposition,actor,note,reviewed_at,
             execution_fence,event_sha256,source) VALUES(?,?,?,?,?,?,?,?,?,?,?,'trusted_local_supervisor')""",
            (event_id, supervisor_id, generation, event["task_id"], attempt,
             disposition, actor.strip(), note, timestamp, fence, event_digest))
        _recheck_write_fence(conn, supervisor_id, generation, token, lease,
            now=now, clock=clock, stale_seconds=stale_seconds)
        _check_deadline(deadline_monotonic, monotonic)
        conn.execute("COMMIT")
        return {"event_id": event_id, "disposition": disposition, "recorded": True}
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def invoke(conn: sqlite3.Connection, engine, supervisor_id: str, generation: int, token: str,
           *, deadline_seconds: int, lease_seconds: int, overdue_seconds: int,
           monotonic=None) -> dict[str, Any]:
    """Authenticate invocation, heartbeat once, acquire a bounded fence, scan and persist."""
    if (type(deadline_seconds) is not int or not 1 <= deadline_seconds <= 3600
            or type(lease_seconds) is not int or not 1 <= lease_seconds <= deadline_seconds):
        raise ValueError("deadline and lease bounds are invalid")
    monotonic = monotonic or time.monotonic
    started = monotonic()
    deadline = started + deadline_seconds
    report: dict[str, Any] = {"supervisor_id": supervisor_id, "generation": generation,
        "deadline_seconds": deadline_seconds, "deadline_at": engine.clock() + deadline_seconds,
        "heartbeat": None, "lease": None, "snapshot": None, "alerts": None,
        "authorization_blockers": [], "deadline_exceeded": False}
    lease = None
    try:
        if not isinstance(token, str) or not 32 <= len(token) <= 1024:
            report["authorization_blockers"].append("supervisor token length rejected before heartbeat")
            return report
        heartbeat = engine.supervisor_heartbeat(supervisor_id, token=token, generation=generation,
            deadline_monotonic=deadline, monotonic=monotonic)
        report["heartbeat"] = heartbeat
        if monotonic() >= deadline:
            report["deadline_exceeded"] = True
            report["authorization_blockers"].append("invocation_deadline_exceeded_after_heartbeat")
            return report
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("invocation deadline expired before lease acquisition")
        lease = execution_lease.acquire(conn, supervisor_id, generation=generation, token=token,
            ttl_seconds=min(float(lease_seconds), remaining),
            deadline_monotonic=deadline, monotonic=monotonic,
            clock=engine.clock, stale_seconds=engine.supervisor_stale_seconds)
        report["lease"] = {"execution_id": lease.execution_id, "fencing_token": lease.fencing_token,
                           "lease_until": lease.lease_until}
        if monotonic() >= deadline:
            report["deadline_exceeded"] = True
            report["authorization_blockers"].append("invocation_deadline_elapsed_before_process_observation")
            return report
        report["process_observation"] = process_observation.observe_registered(conn, supervisor_id,
            generation, token, lease, clock=engine.clock,
            deadline_monotonic=deadline, monotonic=monotonic,
            stale_seconds=engine.supervisor_stale_seconds)
        if monotonic() >= deadline:
            report["deadline_exceeded"] = True
            report["authorization_blockers"].append("invocation_deadline_elapsed_during_process_observation")
            return report
        if monotonic() >= deadline:
            report["deadline_exceeded"] = True
            report["authorization_blockers"].append("invocation_deadline_exceeded_before_atomic_alert_scan")
            return report
        alert_result = transition_alerts(conn, supervisor_id, generation, token,
            lease=lease, clock=engine.clock, overdue_seconds=overdue_seconds,
            deadline_monotonic=deadline, monotonic=monotonic,
            stale_seconds=engine.supervisor_stale_seconds)
        report["snapshot"] = alert_result.pop("snapshot")
        report["alerts"] = alert_result
        report["alert_readback"] = read_alerts(conn, supervisor_id, generation, limit=100)
        if monotonic() >= deadline:
            report["deadline_exceeded"] = True
            report["authorization_blockers"].append("invocation_deadline_elapsed_during_alert_persistence")
        return report
    except Exception as exc:
        if isinstance(exc, TimeoutError):
            report["deadline_exceeded"] = True
        report["authorization_blockers"].append(type(exc).__name__ + ": " + str(exc)[:256])
        return report
    finally:
        if lease is not None:
            try:
                execution_lease.release(conn, lease, token=token, clock=engine.clock,
                                        stale_seconds=engine.supervisor_stale_seconds)
            except Exception as exc:
                report["authorization_blockers"].append("lease_release_failed: " + type(exc).__name__)
        if report["authorization_blockers"] or report["snapshot"] is None:
            report["state"] = "blocked"
        else:
            report["state"] = report["snapshot"]["state"]


def transition_alerts(conn: sqlite3.Connection, supervisor_id: str, generation: int, token: str,
                      *, lease, now: float | None = None, clock: Callable[[], float] | None = None,
                      overdue_seconds: int = 3600,
                      limit: int = MAX_OBLIGATIONS,
                      deadline_monotonic: float | None = None,
                      monotonic: Callable[[], float] | None = None,
                      stale_seconds: int = 10_800) -> dict[str, Any]:
    """Recompute authoritative obligations and persist their transitions atomically."""
    _check_deadline(deadline_monotonic, monotonic)
    conn.execute("BEGIN IMMEDIATE")
    try:
        _check_deadline(deadline_monotonic, monotonic)
        timestamp = _transaction_time(now, clock)
        supervisor = supervisor_memory._authorize(conn, supervisor_id, generation, token, timestamp, stale_seconds)
        fence = supervisor_memory._fence(conn, supervisor_id, generation, token, lease, timestamp, stale_seconds)
        del supervisor
        # BEGIN IMMEDIATE fences concurrent writers before evidence is scanned.
        # The caller cannot choose obligations or claim that a scan is complete.
        snapshot = classify(conn, supervisor_id, generation, now=timestamp,
                            overdue_seconds=overdue_seconds, limit=limit)
        obligations = snapshot["obligations"]
        complete_snapshot = snapshot["complete"]
        active: dict[str, tuple[str, str, str]] = {}
        for item in obligations:
            if not isinstance(item, dict) or set(item) != {"kind", "key", "evidence"}:
                raise ValueError("malformed obligation")
            kind, key, evidence = item["kind"], item["key"], item["evidence"]
            if (not isinstance(kind, str) or not 1 <= len(kind) <= 80
                    or not isinstance(key, str) or not 1 <= len(key) <= 512
                    or not isinstance(evidence, dict)):
                raise ValueError("invalid obligation identity")
            encoded = json.dumps(evidence, sort_keys=True, separators=(",", ":"), allow_nan=False)
            if len(encoded.encode("utf-8")) > MAX_EVIDENCE_BYTES:
                raise ValueError("obligation evidence exceeds its limit")
            digest = hashlib.sha256(encoded.encode()).hexdigest()
            if key in active:
                raise ValueError("duplicate obligation identity")
            active[key] = (kind, encoded, digest)

        existing_keys = {row[0] for row in conn.execute(
            "SELECT obligation_key FROM supervisor_obligation_alerts WHERE supervisor_id=? AND generation=?",
            (supervisor_id, generation))}
        new_rows = len(set(active) - existing_keys)
        total_rows = conn.execute("SELECT count(*) FROM supervisor_obligation_alerts WHERE supervisor_id=?",
                                  (supervisor_id,)).fetchone()[0]
        if total_rows + new_rows > MAX_ALERT_ROWS_PER_SUPERVISOR:
            raise ValueError("durable alert capacity reached; preserve records and review")

        transitions = 0
        transition_rows = conn.execute(
            "SELECT count(*) FROM supervisor_obligation_transitions WHERE supervisor_id=?",
            (supervisor_id,)).fetchone()[0]
        for key, (kind, encoded, digest) in active.items():
            row = conn.execute("SELECT * FROM supervisor_obligation_alerts WHERE supervisor_id=? AND generation=? AND obligation_key=?",
                               (supervisor_id, generation, key)).fetchone()
            if row is None:
                if transition_rows >= MAX_ALERT_TRANSITIONS_PER_SUPERVISOR:
                    raise ValueError("durable alert transition capacity reached; preserve records and review")
                revision = 1
                conn.execute("INSERT INTO supervisor_obligation_alerts VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (supervisor_id,generation,key,kind,"active",revision,timestamp,timestamp,None,encoded,digest))
                conn.execute("INSERT INTO supervisor_obligation_transitions VALUES(?,?,?,?,?,?,?,?,?)",
                    (supervisor_id,generation,key,revision,None,"active",digest,fence,timestamp))
                _queue_alert_outbox(conn, supervisor_id, generation, key, kind, "active", revision, timestamp)
                transitions += 1
                transition_rows += 1
            else:
                changed = row["state"] != "active" or row["kind"] != kind
                if changed:
                    if transition_rows >= MAX_ALERT_TRANSITIONS_PER_SUPERVISOR:
                        raise ValueError("durable alert transition capacity reached; preserve records and review")
                    revision = row["revision"] + 1
                    conn.execute("UPDATE supervisor_obligation_alerts SET kind=?,state='active',revision=?,last_seen=?,resolved_at=NULL,evidence_json=?,evidence_sha256=? WHERE supervisor_id=? AND generation=? AND obligation_key=?",
                        (kind,revision,timestamp,encoded,digest,supervisor_id,generation,key))
                    conn.execute("INSERT INTO supervisor_obligation_transitions VALUES(?,?,?,?,?,?,?,?,?)",
                        (supervisor_id,generation,key,revision,row["state"],"active",digest,fence,timestamp))
                    _queue_alert_outbox(conn, supervisor_id, generation, key, kind, "active", revision, timestamp)
                    transitions += 1
                    transition_rows += 1
                else:
                    conn.execute("UPDATE supervisor_obligation_alerts SET last_seen=?,evidence_json=?,evidence_sha256=? WHERE supervisor_id=? AND generation=? AND obligation_key=?",
                                 (timestamp,encoded,digest,supervisor_id,generation,key))
        resolved = 0
        if complete_snapshot:
            rows = conn.execute("SELECT obligation_key,kind,revision,evidence_sha256 FROM supervisor_obligation_alerts WHERE supervisor_id=? AND generation=? AND state='active'",
                                (supervisor_id,generation)).fetchall()
            for row in rows:
                if row["obligation_key"] in active:
                    continue
                if transition_rows >= MAX_ALERT_TRANSITIONS_PER_SUPERVISOR:
                    raise ValueError("durable alert transition capacity reached; preserve records and review")
                revision = row["revision"] + 1
                conn.execute("UPDATE supervisor_obligation_alerts SET state='resolved',revision=?,last_seen=?,resolved_at=? WHERE supervisor_id=? AND generation=? AND obligation_key=?",
                             (revision,timestamp,timestamp,supervisor_id,generation,row["obligation_key"]))
                conn.execute("INSERT INTO supervisor_obligation_transitions VALUES(?,?,?,?,?,?,?,?,?)",
                    (supervisor_id,generation,row["obligation_key"],revision,"active","resolved",row["evidence_sha256"],fence,timestamp))
                _queue_alert_outbox(conn, supervisor_id, generation, row["obligation_key"],
                                    row["kind"], "resolved", revision, timestamp)
                resolved += 1
                transition_rows += 1
        _recheck_write_fence(conn, supervisor_id, generation, token, lease,
            now=now, clock=clock, stale_seconds=stale_seconds)
        _check_deadline(deadline_monotonic, monotonic)
        conn.execute("COMMIT")
        return {"created_or_updated": transitions, "resolved": resolved,
                "active": len(active), "snapshot_complete": complete_snapshot,
                "snapshot": snapshot}
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _queue_alert_outbox(conn: sqlite3.Connection, supervisor_id: str, generation: int,
                        key: str, kind: str, state: str, revision: int, now: float) -> None:
    """Queue a notification through the existing opt-in SMTP outbox route."""
    stop = conn.execute("SELECT value FROM control WHERE key='emergency_stop'").fetchone()
    if stop is None or stop[0] != "0":
        return
    recipients = conn.execute("SELECT recipient FROM supervisor_recipients WHERE supervisor_id=? AND enabled=1 ORDER BY recipient LIMIT 11",
                              (supervisor_id,)).fetchall()
    if len(recipients) > 10:
        raise ValueError("operational alert recipient fan-out exceeds its bound")
    for row in recipients:
        recipient = row[0]
        seed = f"{supervisor_id}\0{generation}\0{key}\0{revision}\0{state}\0{recipient}"
        event_id = "supervisor-alert:" + hashlib.sha256(seed.encode()).hexdigest()
        payload = json.dumps({"supervisor_id": supervisor_id, "generation": generation,
                              "obligation_key": key, "kind": kind, "state": state,
                              "revision": revision}, sort_keys=True, separators=(",", ":"))
        conn.execute("""INSERT OR IGNORE INTO outbox
            (id,event_type,payload,created,delivered,available_at,attempts,
             target_supervisor_id,target_generation,target_recipient)
            VALUES(?, 'supervisor.obligation_alert', ?, ?, NULL, ?, 0, ?, ?, ?)""",
            (event_id,payload,now,now,supervisor_id,generation,recipient))


def read_alerts(conn: sqlite3.Connection, supervisor_id: str, generation: int, *,
                limit: int = 100) -> dict[str, Any]:
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("alert limit must be between 1 and 500")
    if "supervisor_obligation_alerts" not in _tables(conn):
        return {"state": "unknown", "alerts": []}
    rows = conn.execute("SELECT obligation_key,kind,state,revision,first_seen,last_seen,resolved_at,evidence_json,evidence_sha256 FROM supervisor_obligation_alerts WHERE supervisor_id=? AND generation=? ORDER BY last_seen DESC,obligation_key LIMIT ?",
                        (supervisor_id,generation,limit+1)).fetchall()
    more = len(rows) > limit
    result = []
    for row in rows[:limit]:
        encoded = row["evidence_json"]
        if hashlib.sha256(encoded.encode()).hexdigest() != row["evidence_sha256"]:
            raise ValueError("stored obligation alert integrity check failed")
        result.append({"key":row["obligation_key"],"kind":row["kind"],"state":row["state"],
                       "revision":row["revision"],"first_seen":row["first_seen"],
                       "last_seen":row["last_seen"],"resolved_at":row["resolved_at"],
                       "evidence":json.loads(encoded)})
    return {"state":"known","complete":not more,"alerts":result}
