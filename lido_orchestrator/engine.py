"""SQLite-backed workflow engine with a durable dispatch intent journal."""
from __future__ import annotations

import json
import hashlib
import hmac
import math
import sqlite3
import time
import threading
import uuid
import re
from urllib.parse import unquote, urlsplit
from pathlib import Path
from typing import Any, Protocol
from . import action_quarantine, execution_lease, process_observation, resource_cleanup, supervisor_memory, supervisor_operations, supervisor_pool, stateless_shift, guarded_recovery


class WorkerAdapter(Protocol):
    """Adapter dispatch returns synchronously after its launch handoff only.

    Engine holds its cross-process launch fence during this call. Result callbacks
    should be asynchronous (or delivered after dispatch returns), never inline.
    """
    def dispatch(self, task: dict[str, Any]) -> None: ...


class DryRunWorker:
    """Safe default adapter: no external action is performed."""
    process_free = True
    def dispatch(self, task: dict[str, Any]) -> None:
        return None


class Engine:
    MAX_WORKFLOW_TASKS = 100
    MAX_WORKFLOW_DEPTH = 10
    MAX_WORKFLOW_SECONDS = 86400
    MAX_INTENTION_CHARS = 4000
    MAX_EVENT_BYTES = 1_000_000

    def __init__(self, db_path: str | Path, *, max_concurrency: int = 2,
                 lease_seconds: int = 300, dry_run: bool = True,
                 worker: WorkerAdapter | None = None, clock=time.time,
                 fault_hook=None, allow_preapproved_read_only_steps: bool = False,
                 workflow_budget: int = 8, workflow_max_depth: int = 3,
                 workflow_timeout: int = 3600, supervisor_stale_seconds: int = 10800,
                 supervisor_inactive_seconds: int = 21600, supervisor_orphan_seconds: int = 86400,
                 automatic_worker_cleanup: bool = False):
        if not 1 <= max_concurrency <= 64 or not 1 <= lease_seconds <= 3600:
            raise ValueError("concurrency must be 1–64 and lease duration 1–3600 seconds")
        if not 1 <= workflow_budget <= self.MAX_WORKFLOW_TASKS or not 0 <= workflow_max_depth <= self.MAX_WORKFLOW_DEPTH or not 1 <= workflow_timeout <= self.MAX_WORKFLOW_SECONDS:
            raise ValueError("workflow limits exceed hard caps")
        self.db_path = str(db_path)
        self.max_concurrency, self.lease_seconds = max_concurrency, lease_seconds
        self.dry_run, self.worker, self.clock = dry_run, worker or DryRunWorker(), clock
        self.allow_preapproved_read_only_steps = allow_preapproved_read_only_steps
        self.workflow_budget, self.workflow_max_depth = workflow_budget, workflow_max_depth
        self.workflow_timeout = workflow_timeout
        self.automatic_worker_cleanup = bool(automatic_worker_cleanup)
        if not 1 <= supervisor_stale_seconds <= supervisor_inactive_seconds <= supervisor_orphan_seconds <= 31_536_000:
            raise ValueError("supervisor lifecycle thresholds must be positive, ordered, and at most one year")
        self.supervisor_stale_seconds = supervisor_stale_seconds
        self.supervisor_inactive_seconds = supervisor_inactive_seconds
        self.supervisor_orphan_seconds = supervisor_orphan_seconds
        self.max_dispatches: int | None = None
        self._dispatch_count = 0
        self.fault_hook = fault_hook
        self._lock = threading.RLock()
        self.db = sqlite3.connect(self.db_path, timeout=30, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=30000")
        self._schema()
        resource_cleanup.initialize(self)
        # Epic 19 is additive and initializes only after the existing engine
        # and resource-cleanup migrations have completed.
        execution_lease.initialize(self.db)
        supervisor_memory.initialize(self.db)
        supervisor_operations.initialize(self.db)
        supervisor_pool.initialize(self.db)
        action_quarantine.initialize(self.db)
        # Stateless scheduled-shift identities are additive and do not
        # participate in legacy supervisor heartbeat or generation state.
        stateless_shift.initialize(self.db)
        guarded_recovery.initialize(self.db)

    def close(self): self.db.close()

    def guarded_release_qa_recover(self, *, credential_dir, evidence_dir, baseline, old_runtime_stopped_reviewed=False, actor, repair_approval=None, receipt_id=None,
                                    deadline_seconds=30, monotonic=time.monotonic, fault_hook=None):
        with self._lock:
            return guarded_recovery.recover(self, credential_dir=credential_dir, evidence_dir=evidence_dir,
                baseline=baseline, old_runtime_stopped_reviewed=old_runtime_stopped_reviewed,
                actor=actor, repair_approval=repair_approval,
                receipt_id=receipt_id, deadline_seconds=deadline_seconds,
                monotonic=monotonic, fault_hook=fault_hook)

    def guarded_release_qa_review(self, *, receipt_id, reviewer, reason, token, work_key, core_id, core_generation):
        with self._lock:
            return guarded_recovery.review_release(self, receipt_id=receipt_id,
                reviewer=reviewer, reason=reason, token=token, work_key=work_key,
                core_id=core_id, core_generation=core_generation)

    def guarded_release_qa_approve(self, *, receipt_id, core_token, owner_approval):
        with self._lock:
            return guarded_recovery.approve_release(self, receipt_id=receipt_id,
                                                    core_token=core_token, owner_approval=owner_approval)

    def guarded_release_qa_release(self, *, receipt_id, actor):
        with self._lock:
            return guarded_recovery.release(self, receipt_id=receipt_id, actor=actor)

    def classify_supervisor_obligations(self, supervisor_id: str, generation: int, *,
                                        overdue_seconds: int = 3600, limit: int = 500):
        """Read-only bounded view of exact-generation operational obligations."""
        with self._lock:
            return supervisor_operations.classify(self.db, supervisor_id, generation,
                now=self.clock(), overdue_seconds=overdue_seconds, limit=limit)

    def transition_supervisor_alerts(self, supervisor_id: str, generation: int, token: str, *,
                                     lease, overdue_seconds: int = 3600, limit: int = 500):
        """Reclassify and persist alert state atomically under the current #19 fence."""
        with self._lock:
            return supervisor_operations.transition_alerts(self.db, supervisor_id, generation,
                token, lease=lease, clock=self.clock, overdue_seconds=overdue_seconds,
                limit=limit, stale_seconds=self.supervisor_stale_seconds)

    def supervisor_alerts(self, supervisor_id: str, generation: int, *, limit: int = 100):
        with self._lock:
            return supervisor_operations.read_alerts(self.db, supervisor_id, generation, limit=limit)

    def invoke_supervisor_operations(self, supervisor_id: str, generation: int, token: str, *,
                                     deadline_seconds: int, lease_seconds: int = 300,
                                     overdue_seconds: int = 3600):
        """Run one authenticated, deadline bounded, read-only operations scan."""
        with self._lock:
            return supervisor_operations.invoke(self.db, self, supervisor_id, generation, token,
                deadline_seconds=deadline_seconds, lease_seconds=lease_seconds,
                overdue_seconds=overdue_seconds)

    def observe_supervisor_processes(self, supervisor_id: str, generation: int, token: str, *,
                                     lease_seconds: int = 60):
        """Independently observe only registered PIDs for exact current attempts."""
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 3600:
            raise ValueError("process observation lease bound is invalid")
        if not isinstance(token, str) or not 32 <= len(token) <= 1024:
            raise ValueError("supervisor token length rejected before heartbeat")
        with self._lock:
            self._supervisor_heartbeat(supervisor_id, token=token, generation=generation)
            lease = execution_lease.acquire(self.db, supervisor_id, generation=generation,
                token=token, ttl_seconds=lease_seconds, clock=self.clock,
                stale_seconds=self.supervisor_stale_seconds)
            try:
                return process_observation.observe_registered(self.db, supervisor_id, generation,
                    token, lease, clock=self.clock, stale_seconds=self.supervisor_stale_seconds)
            finally:
                execution_lease.release(self.db, lease, token=token, clock=self.clock,
                                        stale_seconds=self.supervisor_stale_seconds)

    def link_supervisor_task(self, supervisor_id: str, generation: int, token: str,
                             task_id: str, work_key: str, *, lease_seconds: int = 60):
        """Link one unassigned task to an existing normalized responsibility."""
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 3600:
            raise ValueError("work linkage lease bound is invalid")
        if not isinstance(token, str) or not 32 <= len(token) <= 1024:
            raise ValueError("supervisor token length rejected before heartbeat")
        with self._lock:
            self._supervisor_heartbeat(supervisor_id, token=token, generation=generation)
            lease = execution_lease.acquire(self.db, supervisor_id, generation=generation,
                token=token, ttl_seconds=lease_seconds, clock=self.clock,
                stale_seconds=self.supervisor_stale_seconds)
            try:
                return supervisor_operations.link_task_to_responsibility(self.db, supervisor_id,
                    generation, token, task_id, work_key, lease=lease, clock=self.clock,
                    stale_seconds=self.supervisor_stale_seconds)
            finally:
                execution_lease.release(self.db, lease, token=token, clock=self.clock,
                                        stale_seconds=self.supervisor_stale_seconds)

    def review_supervisor_result(self, supervisor_id: str, generation: int, token: str,
                                 event_id: str, *, attempt: int, disposition: str,
                                 actor: str, note: str, lease_seconds: int = 45,
                                 deadline_seconds: int = 60, monotonic=None):
        """Heartbeat and fence a durable ordinary worker result review."""
        import time
        if (type(deadline_seconds) is not int or not 1 <= deadline_seconds <= 3600
                or type(lease_seconds) is not int or not 1 <= lease_seconds <= deadline_seconds):
            raise ValueError("deadline and lease bounds are invalid")
        if not isinstance(token, str) or not 32 <= len(token) <= 1024:
            raise ValueError("supervisor token length rejected before heartbeat")
        monotonic = monotonic or time.monotonic
        if not callable(monotonic):
            raise ValueError("monotonic must be callable")
        deadline = monotonic() + deadline_seconds
        with self._lock:
            self._supervisor_heartbeat(supervisor_id, token=token, generation=generation,
                deadline_monotonic=deadline, monotonic=monotonic)
            if monotonic() >= deadline:
                raise TimeoutError("review invocation deadline expired after heartbeat")
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError("review invocation deadline expired before lease acquisition")
            lease = execution_lease.acquire(self.db, supervisor_id, generation=generation,
                token=token, ttl_seconds=min(float(lease_seconds), remaining), clock=self.clock,
                deadline_monotonic=deadline, monotonic=monotonic,
                stale_seconds=self.supervisor_stale_seconds)
            try:
                if monotonic() >= deadline:
                    raise TimeoutError("review invocation deadline expired before disposition")
                return supervisor_operations.record_result_review(self.db, supervisor_id,
                    generation, token, event_id, attempt=attempt, disposition=disposition,
                    actor=actor, note=note, lease=lease, clock=self.clock,
                    stale_seconds=self.supervisor_stale_seconds,
                    deadline_monotonic=deadline, monotonic=monotonic)
            finally:
                execution_lease.release(self.db, lease, token=token, clock=self.clock,
                                        stale_seconds=self.supervisor_stale_seconds)

    def own_worker_resource(self, task_id: str, kind: str, path: str | Path, managed_root: str | Path):
        """Record a worker-created resource with a filesystem identity snapshot."""
        with self._lock:
            return resource_cleanup.register(self, task_id, kind, path, managed_root)

    def record_worker_process(self, task_id, attempt, generation, pid, pgid=None):
        with self._lock:
            return resource_cleanup.record_process(self, task_id, attempt, generation, pid, pgid)

    def record_worker_process_exit(self, task_id, attempt, generation, pid, exit_code):
        with self._lock:
            return resource_cleanup.record_process_exit(self, task_id, attempt, generation, pid, exit_code)

    def cleanup_worker_resources(self, task_id: str, *, execute: bool = False, retry: bool = False):
        with self._lock:
            return resource_cleanup.cleanup_task(self, task_id, execute=execute, retry=retry)

    def verify_worker_inactive(self, task_id: str, attempt: int, evidence: str, generation: int | None = None):
        with self._lock:
            return resource_cleanup.verify_inactive(self, task_id, attempt, evidence, generation)

    def authorize_worker_cleanup(self, task_id: str, attempt: int, evidence: str, generation: int | None = None):
        with self._lock:
            return resource_cleanup.authorize_cleanup(self, task_id, attempt, evidence, generation)

    def _schema(self):
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY, root TEXT NOT NULL, policy TEXT NOT NULL, created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id),
          intention TEXT NOT NULL, status TEXT NOT NULL, approval_required INTEGER NOT NULL,
          read_only INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 3,
          available_at REAL NOT NULL, lease_owner TEXT, lease_until REAL, created REAL NOT NULL, updated REAL NOT NULL,
          last_error TEXT, parent_task_id TEXT REFERENCES tasks(id), decision TEXT,
          workflow_id TEXT, depth INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS workflows(id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id),
          max_tasks INTEGER NOT NULL, max_depth INTEGER NOT NULL, deadline REAL NOT NULL,
          state TEXT NOT NULL, termination_reason TEXT, created REAL NOT NULL, updated REAL NOT NULL,
          dispatch_count INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS project_write_authorizations(project_id TEXT PRIMARY KEY REFERENCES projects(id),
          actor TEXT NOT NULL, reason TEXT NOT NULL, expires REAL NOT NULL, created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS supervisors(id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id),
          worker_id TEXT NOT NULL, token_hash TEXT NOT NULL, created REAL NOT NULL, revoked REAL);
        CREATE TABLE IF NOT EXISTS responsibilities(id INTEGER PRIMARY KEY, supervisor_id TEXT NOT NULL REFERENCES supervisors(id),
          generation INTEGER NOT NULL, work_key TEXT NOT NULL, description TEXT NOT NULL, created REAL NOT NULL,
          updated REAL NOT NULL, UNIQUE(supervisor_id,work_key));
        CREATE TABLE IF NOT EXISTS responsibility_owners(work_key TEXT PRIMARY KEY, supervisor_id TEXT NOT NULL REFERENCES supervisors(id),
          generation INTEGER NOT NULL, assigned REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS responsibility_history(id INTEGER PRIMARY KEY AUTOINCREMENT, work_key TEXT NOT NULL,
          supervisor_id TEXT NOT NULL, generation INTEGER NOT NULL, action TEXT NOT NULL, description TEXT, actor TEXT NOT NULL, at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS responsibility_legacy(supervisor_id TEXT PRIMARY KEY REFERENCES supervisors(id),
          inventory_state TEXT NOT NULL DEFAULT 'unmapped', note TEXT NOT NULL, created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS supervisor_routes(supervisor_id TEXT NOT NULL REFERENCES supervisors(id),
          event_id TEXT NOT NULL REFERENCES events(id), routed REAL NOT NULL, PRIMARY KEY(supervisor_id,event_id));
        CREATE TABLE IF NOT EXISTS supervisor_recipients(recipient TEXT PRIMARY KEY,
          supervisor_id TEXT NOT NULL REFERENCES supervisors(id), enabled INTEGER NOT NULL DEFAULT 1,
          created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, task_id TEXT NOT NULL REFERENCES tasks(id),
          kind TEXT NOT NULL, payload TEXT NOT NULL, received REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY, event_type TEXT NOT NULL,
          payload TEXT NOT NULL, created REAL NOT NULL, delivered REAL,
          available_at REAL NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0,
          lease_token TEXT, lease_until REAL, delivered_recipient TEXT,
          target_supervisor_id TEXT, target_generation INTEGER, target_recipient TEXT);
        CREATE TABLE IF NOT EXISTS supervisor_comment_handoffs(
          issue_key TEXT NOT NULL, reference TEXT NOT NULL, issue_url TEXT NOT NULL,
          sender_id TEXT NOT NULL, sender_generation INTEGER NOT NULL,
          target_id TEXT NOT NULL, target_generation INTEGER NOT NULL, recipient TEXT NOT NULL,
          body_sha256 TEXT NOT NULL, state TEXT NOT NULL, comment_id TEXT, comment_url TEXT,
          created REAL NOT NULL, updated REAL NOT NULL,
          PRIMARY KEY(issue_key,reference));
        CREATE UNIQUE INDEX IF NOT EXISTS supervisor_comment_pointer_unique
          ON supervisor_comment_handoffs(issue_key,comment_id) WHERE comment_id IS NOT NULL;
        CREATE TABLE IF NOT EXISTS dispatch_intents(task_id TEXT PRIMARY KEY REFERENCES tasks(id),
          intent_key TEXT NOT NULL UNIQUE, state TEXT NOT NULL, created REAL NOT NULL, delivered REAL, claimed REAL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, action TEXT NOT NULL,
          entity_id TEXT, details TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS consumed_receipts(token_id TEXT PRIMARY KEY, event_id TEXT NOT NULL, consumed REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS consumed_receipt_events(event_id TEXT PRIMARY KEY, consumed REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS supervisor_event_processing(
          event_id TEXT PRIMARY KEY REFERENCES events(id), supervisor_id TEXT NOT NULL REFERENCES supervisors(id),
          generation INTEGER NOT NULL, recipient TEXT NOT NULL, successor_task_id TEXT NOT NULL REFERENCES tasks(id),
          callback_event_id TEXT NOT NULL UNIQUE REFERENCES events(id), attempt INTEGER NOT NULL,
          approver TEXT NOT NULL, approved_at REAL NOT NULL, outcome TEXT NOT NULL CHECK(outcome='completed'),
          recorded REAL NOT NULL, UNIQUE(successor_task_id,attempt));
        CREATE TABLE IF NOT EXISTS smtp_delivery_slot(id INTEGER PRIMARY KEY CHECK(id=1), token TEXT, lease_until REAL, next_allowed REAL NOT NULL DEFAULT 0);
        INSERT OR IGNORE INTO smtp_delivery_slot(id,token,lease_until,next_allowed) VALUES(1,NULL,NULL,0);
        CREATE TABLE IF NOT EXISTS control(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT OR IGNORE INTO control(key,value) VALUES('emergency_stop','0');
        CREATE INDEX IF NOT EXISTS tasks_sched ON tasks(status,available_at,created);
        CREATE INDEX IF NOT EXISTS tasks_lease ON tasks(status,lease_until);
        """)
        # Existing databases receive an explicit unmapped inventory row. No
        # project/task inference is used to backfill responsibility ownership.
        self.db.execute("INSERT OR IGNORE INTO responsibility_legacy(supervisor_id,note,created) SELECT s.id,'pre-responsibility registry; administrator review required',s.created FROM supervisors s WHERE NOT EXISTS (SELECT 1 FROM responsibility_history h WHERE h.supervisor_id=s.id)")
        supcols = {r[1] for r in self.db.execute("PRAGMA table_info(supervisors)")}
        for name, decl in (("generation", "INTEGER NOT NULL DEFAULT 1"), ("heartbeat", "REAL"),
                           ("lifecycle", "TEXT NOT NULL DEFAULT 'active'"), ("lifecycle_since", "REAL")):
            if name not in supcols: self.db.execute(f"ALTER TABLE supervisors ADD COLUMN {name} {decl}")
        self.db.execute("UPDATE supervisors SET heartbeat=created WHERE heartbeat IS NULL AND revoked IS NULL")
        columns = {r[1] for r in self.db.execute("PRAGMA table_info(dispatch_intents)")}
        if "claimed" not in columns: self.db.execute("ALTER TABLE dispatch_intents ADD COLUMN claimed REAL")
        outbox_columns = {r[1] for r in self.db.execute("PRAGMA table_info(outbox)")}
        for name, declaration in (("available_at", "REAL NOT NULL DEFAULT 0"),
                                  ("attempts", "INTEGER NOT NULL DEFAULT 0"),
                                  ("lease_token", "TEXT"), ("lease_until", "REAL"),
                                  ("delivered_recipient", "TEXT"),
                                  ("target_supervisor_id", "TEXT"), ("target_generation", "INTEGER"),
                                  ("target_recipient", "TEXT")):
            if name not in outbox_columns:
                self.db.execute(f"ALTER TABLE outbox ADD COLUMN {name} {declaration}")
        task_columns = {r[1] for r in self.db.execute("PRAGMA table_info(tasks)")}
        if "supervisor_id" not in task_columns: self.db.execute("ALTER TABLE tasks ADD COLUMN supervisor_id TEXT REFERENCES supervisors(id)")
        if "supervisor_generation" not in task_columns: self.db.execute("ALTER TABLE tasks ADD COLUMN supervisor_generation INTEGER")
        self.db.execute("UPDATE tasks SET supervisor_generation=(SELECT generation FROM supervisors WHERE supervisors.id=tasks.supervisor_id) WHERE supervisor_id IS NOT NULL AND supervisor_generation IS NULL")
        if "parent_task_id" not in task_columns: self.db.execute("ALTER TABLE tasks ADD COLUMN parent_task_id TEXT REFERENCES tasks(id)")
        if "decision" not in task_columns: self.db.execute("ALTER TABLE tasks ADD COLUMN decision TEXT")
        if "workflow_id" not in task_columns: self.db.execute("ALTER TABLE tasks ADD COLUMN workflow_id TEXT")
        if "depth" not in task_columns: self.db.execute("ALTER TABLE tasks ADD COLUMN depth INTEGER NOT NULL DEFAULT 0")
        workflow_columns = {r[1] for r in self.db.execute("PRAGMA table_info(workflows)")}
        if "dispatch_count" not in workflow_columns: self.db.execute("ALTER TABLE workflows ADD COLUMN dispatch_count INTEGER NOT NULL DEFAULT 0")
        self.db.execute("INSERT OR IGNORE INTO consumed_receipt_events(event_id,consumed) SELECT event_id,MIN(consumed) FROM consumed_receipts GROUP BY event_id")
        # Existing databases are migrated conservatively: each legacy task gets
        # an independent one-task workflow, with no descendants authorized.
        legacy = self.db.execute("SELECT id,project_id,created,status,parent_task_id FROM tasks WHERE workflow_id IS NULL").fetchall()
        if legacy:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                for row in legacy:
                    self.db.execute("INSERT OR IGNORE INTO workflows(id,project_id,max_tasks,max_depth,deadline,state,termination_reason,created,updated) VALUES(?,?,?,?,?,?,?,?,?)",
                                    (row["id"], row["project_id"], 1, 0, row["created"] + 3600,
                                     "active", None, row["created"], row["created"]))
                    self.db.execute("UPDATE tasks SET workflow_id=? WHERE id=?", (row["id"], row["id"]))
                    if row["parent_task_id"] and row["status"] == "ready":
                        self.db.execute("UPDATE tasks SET status='awaiting_approval',approval_required=1,last_error='legacy descendant held for operator review' WHERE id=?", (row["id"],))
                        self.db.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                                        (self.clock(), "legacy_descendant_held", row["id"], json.dumps({"reason": "workflow authority migration"})))
                    elif row["status"] == "running":
                        self.db.execute("UPDATE tasks SET status='needs_review',lease_owner=NULL,lease_until=NULL,last_error='legacy running dispatch requires review' WHERE id=?", (row["id"],))
                        self.db.execute("UPDATE dispatch_intents SET state='ambiguous',claimed=NULL WHERE task_id=?", (row["id"],))
                        self.db.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                                        (self.clock(), "legacy_dispatch_held", row["id"], json.dumps({"reason": "workflow authority migration"})))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK"); raise

    def _audit(self, action, entity=None, details=None):
        self.db.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                        (self.clock(), action, entity, json.dumps(details or {}, sort_keys=True)))

    def project_snapshot(self, project_id: str, *, max_entries: int = 200) -> dict[str, Any]:
        """Return bounded path metadata only; never opens or copies project files."""
        if not 1 <= max_entries <= 1000: raise ValueError("max_entries must be between 1 and 1000")
        row = self.db.execute("SELECT root FROM projects WHERE id=?", (project_id,)).fetchone()
        if not row: raise ValueError("unknown project")
        root = Path(row["root"]).resolve(strict=True)
        if not root.is_dir(): raise ValueError("project root is not a directory")
        entries = []
        for directory, dirs, files in __import__("os").walk(root, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in {".git", ".hg", ".svn", "node_modules", ".venv", "venv"})
            for name in sorted(dirs + files):
                path = Path(directory) / name
                try: info = path.lstat()
                except OSError: continue
                rel = path.relative_to(root).as_posix()
                is_link = path.is_symlink()
                entries.append({"path": rel, "kind": "symlink" if is_link else "directory" if path.is_dir() else "file",
                                "size": info.st_size if not is_link and path.is_file() else None})
                if len(entries) >= max_entries:
                    return {"project_id": project_id, "root": str(root), "entries": entries,
                            "truncated": True, "content_included": False}
        return {"project_id": project_id, "root": str(root), "entries": entries,
                "truncated": False, "content_included": False}

    def pending_outbox(self, *, limit: int = 100) -> list[dict[str, Any]]:
        if not 1 <= limit <= 1000: raise ValueError("limit must be between 1 and 1000")
        return [dict(r) for r in self.db.execute("SELECT * FROM outbox WHERE delivered IS NULL ORDER BY created LIMIT ?", (limit,))]

    def acquire_smtp_delivery_slot(self, *, lease_seconds: int, min_interval: float,
                                   wait_if_throttled: bool = True) -> dict[str, Any] | None:
        """Serialize SMTP senders; optionally refuse throttled work without reserving a future slot."""
        if not 1 <= lease_seconds <= 5000 or not 0 <= min_interval <= 3600:
            raise ValueError("invalid SMTP delivery slot bounds")
        now = self.clock()
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute("SELECT token,lease_until,next_allowed FROM smtp_delivery_slot WHERE id=1").fetchone()
                if row["token"] is not None and row["lease_until"] is not None and row["lease_until"] > now:
                    self.db.execute("COMMIT"); return None
                token = uuid.uuid4().hex
                send_at = max(now, row["next_allowed"])
                if not wait_if_throttled and send_at > now:
                    self.db.execute("COMMIT")
                    return None
                self.db.execute("UPDATE smtp_delivery_slot SET token=?,lease_until=?,next_allowed=? WHERE id=1",
                                (token, now + lease_seconds, send_at + min_interval))
                self.db.execute("COMMIT")
                return {"token": token, "wait_seconds": max(0.0, send_at - now)}
            except Exception:
                if self.db.in_transaction: self.db.execute("ROLLBACK")
                raise

    def release_smtp_delivery_slot(self, token: str) -> bool:
        if not token: raise ValueError("SMTP slot token required")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                changed = self.db.execute("UPDATE smtp_delivery_slot SET token=NULL,lease_until=NULL WHERE id=1 AND token=?", (token,)).rowcount
                self.db.execute("COMMIT"); return bool(changed)
            except Exception:
                if self.db.in_transaction: self.db.execute("ROLLBACK")
                raise

    def claim_outbox(self, *, owner: str, limit: int = 20, lease_seconds: int = 60,
                     event_types: tuple[str, ...] | None = None, recipient: str | None = None,
                     event_id: str | None = None) -> list[dict[str, Any]]:
        """Lease due events atomically. Delivery is at least once; consumers dedupe by id."""
        if not owner.strip() or not 1 <= limit <= 100 or not 1 <= lease_seconds <= 5000:
            raise ValueError("owner, limit (1–100), and lease (1–5000s) are required")
        now = self.clock()
        if event_types is not None and (not event_types or any(not isinstance(t, str) or not t or len(t) > 100 for t in event_types)):
            raise ValueError("event type filter must contain valid types")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                sql = "SELECT id FROM outbox WHERE delivered IS NULL AND available_at<=? AND (lease_until IS NULL OR lease_until<=?)"
                params: tuple[Any, ...] = (now, now)
                if event_types is not None:
                    sql += " AND event_type IN (" + ",".join("?" for _ in event_types) + ")"
                    params += tuple(event_types)
                if event_id is not None:
                    if not isinstance(event_id, str) or not event_id or len(event_id) > 200:
                        raise ValueError("invalid outbox event identifier")
                    sql += " AND id=?"
                    params += (event_id,)
                if recipient is not None:
                    sql += " AND (outbox.event_type NOT IN ('supervisor.comment_notification','supervisor.obligation_alert') OR " \
                        "COALESCE((SELECT value FROM control WHERE key='emergency_stop'),'1')='0')"
                    sql += " AND ((outbox.event_type IN ('worker.escalation','worker.supervisor_decision') " \
                        "AND EXISTS (SELECT 1 FROM events e JOIN tasks t ON t.id=e.task_id " \
                        "JOIN supervisors s ON s.id=t.supervisor_id JOIN supervisor_recipients r ON r.supervisor_id=s.id " \
                        "WHERE e.id=substr(outbox.id,8) AND r.recipient=? AND r.enabled=1 " \
                        "AND t.supervisor_generation=s.generation AND s.revoked IS NULL AND s.lifecycle='active' " \
                        "AND COALESCE(s.heartbeat,s.created)+?>?)) OR " \
                        "(outbox.event_type='supervisor.comment_notification' AND EXISTS (" \
                        "SELECT 1 FROM supervisors s JOIN supervisor_recipients r ON r.supervisor_id=s.id " \
                        "WHERE s.id=outbox.target_supervisor_id AND s.generation=outbox.target_generation " \
                        "AND outbox.target_recipient=? AND r.recipient=outbox.target_recipient " \
                        "AND r.enabled=1 AND s.revoked IS NULL AND s.lifecycle='active' " \
                        "AND COALESCE(s.heartbeat,s.created)+?>?)) OR " \
                        "(outbox.event_type='supervisor.obligation_alert' AND EXISTS (" \
                        "SELECT 1 FROM supervisors s JOIN supervisor_recipients r ON r.supervisor_id=s.id " \
                        "WHERE s.id=outbox.target_supervisor_id AND s.generation=outbox.target_generation " \
                        "AND outbox.target_recipient=? AND r.recipient=outbox.target_recipient " \
                        "AND r.enabled=1 AND s.revoked IS NULL AND s.lifecycle='active' " \
                        "AND COALESCE(s.heartbeat,s.created)+?>?)))"
                    params += (recipient, self.supervisor_stale_seconds, now,
                               recipient, self.supervisor_stale_seconds, now,
                               recipient, self.supervisor_stale_seconds, now)
                rows = self.db.execute(sql + " ORDER BY created LIMIT ?", params + (limit,)).fetchall()
                result = []
                for row in rows:
                    token = uuid.uuid4().hex
                    self.db.execute("UPDATE outbox SET lease_token=?,lease_until=?,attempts=attempts+1 WHERE id=? AND delivered IS NULL", (token, now + lease_seconds, row["id"]))
                    item = self.db.execute("SELECT * FROM outbox WHERE id=?", (row["id"],)).fetchone()
                    result.append({**dict(item), "owner": owner})
                self._audit("outbox_claimed", owner, {"event_ids": [r["id"] for r in result]})
                self.db.execute("COMMIT")
                return result
            except Exception:
                self.db.execute("ROLLBACK"); raise

    def retry_outbox(self, event_id: str, *, claim_token: str, error: str = "delivery failed") -> float:
        """Release a claimed event with capped exponential retry delay."""
        if not claim_token: raise ValueError("claim token required")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute("SELECT attempts,lease_until FROM outbox WHERE id=? AND delivered IS NULL AND lease_token=?", (event_id, claim_token)).fetchone()
                if not row or row["lease_until"] is None or row["lease_until"] <= self.clock(): raise ValueError("outbox claim is missing, expired, or no longer owned")
                now = self.clock(); delay = min(3600, 2 ** min(row["attempts"], 10))
                self.db.execute("UPDATE outbox SET available_at=?,lease_token=NULL,lease_until=NULL WHERE id=?", (now + delay, event_id))
                self._audit("outbox_retry_scheduled", event_id, {"attempt": row["attempts"], "delay_seconds": delay, "error": str(error)[:300]})
                self.db.execute("COMMIT"); return delay
            except Exception:
                self.db.execute("ROLLBACK"); raise

    def release_outbox_claim(self, event_id: str, *, claim_token: str) -> bool:
        """Release a live lease when the serialized delivery channel is busy."""
        if not claim_token: raise ValueError("outbox claim token required")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                changed = self.db.execute("UPDATE outbox SET lease_token=NULL,lease_until=NULL WHERE id=? AND delivered IS NULL AND lease_token=?",
                                          (event_id, claim_token)).rowcount
                if changed: self._audit("outbox_claim_released", event_id, {"reason":"delivery channel busy"})
                self.db.execute("COMMIT"); return bool(changed)
            except Exception:
                if self.db.in_transaction: self.db.execute("ROLLBACK")
                raise

    def supervisor_outbox_eligible(self, event_id: str, recipient: str, event_type: str | None = None) -> bool:
        """Check current lifecycle, generation, task scope, and exact delivery binding."""
        now = self.clock()
        stop = self.db.execute("SELECT value FROM control WHERE key='emergency_stop'").fetchone()
        if not stop or stop[0] != "0":
            return False
        allowed = ("worker.escalation", "worker.supervisor_decision")
        if event_type == "supervisor.obligation_alert":
            notification = self.db.execute("SELECT payload,target_supervisor_id,target_generation,target_recipient FROM outbox WHERE id=? AND event_type=?",
                                           (event_id,event_type)).fetchone()
            if not notification or notification["target_recipient"] != recipient:
                return False
            try:
                payload=json.loads(notification["payload"])
                required={"supervisor_id","generation","obligation_key","kind","state","revision"}
                if (not isinstance(payload,dict) or set(payload)!=required
                        or payload["supervisor_id"]!=notification["target_supervisor_id"]
                        or payload["generation"]!=notification["target_generation"]
                        or type(payload["generation"]) is not int
                        or not isinstance(payload["obligation_key"],str)
                        or not isinstance(payload["kind"],str)
                        or payload["state"] not in {"active","resolved"}
                        or type(payload["revision"]) is not int or payload["revision"]<1):
                    return False
                seed=f"{payload['supervisor_id']}\0{payload['generation']}\0{payload['obligation_key']}\0{payload['revision']}\0{payload['state']}\0{recipient}"
                if event_id!="supervisor-alert:"+hashlib.sha256(seed.encode()).hexdigest(): return False
            except Exception:
                return False
            transition=self.db.execute("""SELECT 1 FROM supervisor_obligation_transitions t
                WHERE t.supervisor_id=? AND t.generation=? AND t.obligation_key=? AND t.revision=?
                  AND t.to_state=?""",(payload["supervisor_id"],payload["generation"],
                  payload["obligation_key"],payload["revision"],payload["state"])).fetchone()
            if not transition: return False
            return self.db.execute("""SELECT 1 FROM supervisors s JOIN supervisor_recipients r
                ON r.supervisor_id=s.id JOIN outbox o ON o.target_supervisor_id=s.id
                WHERE o.id=? AND o.target_generation=s.generation AND o.target_recipient=?
                  AND r.recipient=o.target_recipient AND r.enabled=1 AND s.revoked IS NULL
                  AND s.lifecycle='active' AND COALESCE(s.heartbeat,s.created)+?>?""",
                (event_id,recipient,self.supervisor_stale_seconds,now)).fetchone() is not None
        if event_type == "supervisor.comment_notification":
            notification = self.db.execute(
                "SELECT payload,target_supervisor_id,target_generation,target_recipient FROM outbox "
                "WHERE id=? AND event_type=?", (event_id, event_type)).fetchone()
            if not notification:
                return False
            try:
                payload = json.loads(notification["payload"])
                _, _, _, issue_key = self._canonical_github_issue(payload["issue_url"])
                self._canonical_github_comment(payload["issue_url"], payload["comment_url"])
                reference = payload["reference"]
                digest = hashlib.sha256(f"{issue_key}\0{reference}".encode()).hexdigest()
                if event_id != "supervisor-comment:" + digest:
                    return False
            except Exception:
                return False
            handoff = self.db.execute(
                "SELECT recipient FROM supervisor_comment_handoffs "
                "WHERE issue_key=? AND reference=? AND target_id=? AND target_generation=?",
                (issue_key, reference, notification["target_supervisor_id"],
                 notification["target_generation"])).fetchone()
            if (not handoff or handoff["recipient"] != recipient
                    or notification["target_recipient"] != recipient):
                return False
            owner = self.db.execute(
                "SELECT o.supervisor_id,o.generation,r.generation AS declared_generation "
                "FROM responsibility_owners o JOIN responsibilities r ON r.work_key=o.work_key "
                "AND r.supervisor_id=o.supervisor_id AND r.generation=o.generation WHERE o.work_key=?",
                (issue_key,)).fetchone()
            if (not owner or owner["supervisor_id"] != notification["target_supervisor_id"]
                    or owner["generation"] != notification["target_generation"]
                    or owner["declared_generation"] != notification["target_generation"]):
                return False
            return self.db.execute(
                "SELECT 1 FROM outbox o JOIN supervisors s ON s.id=o.target_supervisor_id "
                "JOIN supervisor_recipients r ON r.supervisor_id=s.id "
                "WHERE o.id=? AND o.event_type=? AND o.target_generation=s.generation "
                "AND o.target_recipient=? AND r.recipient=o.target_recipient AND r.enabled=1 "
                "AND s.revoked IS NULL AND s.lifecycle='active' "
                "AND COALESCE(s.heartbeat,s.created)+?>?",
                (event_id, event_type, recipient, self.supervisor_stale_seconds, now)).fetchone() is not None
        if event_type is not None and event_type not in allowed: return False
        sql = "SELECT 1 FROM outbox o JOIN events e ON e.id=substr(o.id,8) JOIN tasks t ON t.id=e.task_id JOIN supervisors s ON s.id=t.supervisor_id JOIN supervisor_recipients r ON r.supervisor_id=s.id WHERE o.id=? AND o.event_type IN (?,?) AND r.recipient=? AND r.enabled=1 AND t.supervisor_generation=s.generation AND s.revoked IS NULL AND s.lifecycle='active' AND COALESCE(s.heartbeat,s.created)+?>?"
        params = (event_id, *allowed, recipient, self.supervisor_stale_seconds, now)
        if event_type is not None:
            sql += " AND o.event_type=?"; params += (event_type,)
        return self.db.execute(sql, params).fetchone() is not None

    def acknowledge_outbox(self, event_id: str, *, actor: str, claim_token: str | None = None,
                           recipient: str | None = None):
        if not actor.strip(): raise ValueError("actor required")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute("SELECT lease_token,lease_until FROM outbox WHERE id=? AND delivered IS NULL", (event_id,)).fetchone()
                if row and row["lease_token"] is not None and (row["lease_token"] != claim_token or row["lease_until"] is None or row["lease_until"] <= self.clock()):
                    raise ValueError("outbox event is leased by another delivery attempt")
                if claim_token is not None and (not row or row["lease_token"] != claim_token):
                    raise ValueError("outbox claim is missing, expired, or no longer owned")
                changed = self.db.execute("UPDATE outbox SET delivered=?,delivered_recipient=?,lease_token=NULL,lease_until=NULL WHERE id=? AND delivered IS NULL", (self.clock(), recipient, event_id)).rowcount
                if not changed: raise ValueError("outbox event is missing or already acknowledged")
                self._audit("outbox_acknowledged", event_id, {"actor": actor})
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK"); raise

    def register_project(self, project_id: str, root: str, *, read_only: bool = True):
        if not project_id.strip() or not root.strip(): raise ValueError("project id and root are required")
        resolved = str(Path(root).expanduser().resolve())
        policy = json.dumps({"read_only": bool(read_only)}, sort_keys=True)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            existing = self.db.execute("SELECT root,policy FROM projects WHERE id=?", (project_id,)).fetchone()
            if existing and (existing["root"] != resolved or existing["policy"] != policy):
                raise ValueError("project is already registered with different root or policy")
            self.db.execute("INSERT OR IGNORE INTO projects VALUES(?,?,?,?)", (project_id, resolved, policy, self.clock()))
            self._audit("project_registered", project_id, {"read_only": bool(read_only)})
            self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK"); raise

    def register_supervisor(self, supervisor_id: str, project_id: str, worker_id: str, *, token_hash: str, responsibilities: list[dict]):
        valid_label = lambda value: isinstance(value, str) and value == value.strip() and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}", value) is not None
        if not valid_label(supervisor_id) or not valid_label(project_id) or not valid_label(worker_id) or not isinstance(token_hash, str) or len(token_hash)!=64:
            raise ValueError("invalid supervisor registration")
        if not re.fullmatch(r"[0-9a-f]{64}", token_hash): raise ValueError("invalid supervisor registration")
        if not self.db.execute("SELECT 1 FROM projects WHERE id=?",(project_id,)).fetchone(): raise ValueError("unknown project")
        if not isinstance(responsibilities, list) or not responsibilities: raise ValueError("at least one responsibility declaration is required")
        normalized = [self.normalize_responsibility(x) for x in responsibilities]
        if len({k for k,_ in normalized}) != len(normalized): raise ValueError("duplicate normalized responsibility")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if self.db.execute("SELECT 1 FROM responsibility_legacy WHERE inventory_state='unmapped' LIMIT 1").fetchone():
                raise ValueError("legacy responsibility inventory requires complete administrator-reviewed backfill")
            now=self.clock()
            self.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since) VALUES(?,?,?,?,?,NULL,1,?,'active',?)",
                            (supervisor_id,project_id,worker_id,token_hash,now,now,now))
            conflicts=self.db.execute("SELECT work_key,supervisor_id,generation FROM responsibility_owners WHERE work_key IN (%s)" % ",".join("?" for _ in normalized),tuple(k for k,_ in normalized)).fetchall()
            if conflicts: raise ValueError("responsibility conflict: "+", ".join(f"{r['work_key']} owned by {r['supervisor_id']} generation {r['generation']}" for r in conflicts))
            for key, desc in normalized:
                self.db.execute("INSERT INTO responsibility_owners VALUES(?,?,?,?)",(key,supervisor_id,1,now))
                self.db.execute("INSERT INTO responsibilities(supervisor_id,generation,work_key,description,created,updated) VALUES(?,?,?,?,?,?)",(supervisor_id,1,key,desc,now,now))
                self.db.execute("INSERT INTO responsibility_history(work_key,supervisor_id,generation,action,description,actor,at) VALUES(?,?,?,'add',?,?,?)",(key,supervisor_id,1,desc,"local-operator",now))
            self._audit("supervisor_registered",supervisor_id,{"project_id":project_id,"worker_id":worker_id,"trusted_local":True,"responsibility_count":len(normalized)})
            self.db.execute("COMMIT")
        except Exception: self.db.execute("ROLLBACK"); raise

    def backfill_responsibilities(self, mapping: dict, *, actor: str):
        """Atomically apply a complete, explicitly reviewed legacy ownership mapping."""
        if not isinstance(actor, str) or not actor.strip() or not isinstance(mapping, dict):
            raise ValueError("backfill requires a complete mapping and administrator actor")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            expected = {r[0] for r in self.db.execute("SELECT supervisor_id FROM responsibility_legacy WHERE inventory_state='unmapped'")}
            if set(mapping) != expected:
                raise ValueError("mapping must include every and only unmapped legacy supervisor")
            claims = []
            for sid, declarations in mapping.items():
                if not isinstance(declarations, list): raise ValueError(f"mapping for {sid} must be an array")
                normalized = [self.normalize_responsibility(item) for item in declarations]
                if len({key for key, _ in normalized}) != len(normalized): raise ValueError(f"duplicate responsibility for {sid}")
                claims.extend((sid, key, desc) for key, desc in normalized)
            keys = [key for _, key, _ in claims]
            if len(keys) != len(set(keys)): raise ValueError("legacy mappings contain overlapping ownership")
            if keys:
                existing = self.db.execute("SELECT work_key,supervisor_id FROM responsibility_owners WHERE work_key IN (%s)" % ",".join("?" for _ in keys), keys).fetchall()
                if existing: raise ValueError("responsibility conflict: " + ", ".join(f"{r['work_key']} owned by {r['supervisor_id']}" for r in existing))
            now = self.clock()
            for sid, key, desc in claims:
                sup = self.db.execute("SELECT generation FROM supervisors WHERE id=?", (sid,)).fetchone()
                if not sup: raise ValueError(f"legacy supervisor disappeared: {sid}")
                self.db.execute("INSERT INTO responsibility_owners VALUES(?,?,?,?)", (key,sid,sup["generation"],now))
                self.db.execute("INSERT INTO responsibilities(supervisor_id,generation,work_key,description,created,updated) VALUES(?,?,?,?,?,?)", (sid,sup["generation"],key,desc,now,now))
                self.db.execute("INSERT INTO responsibility_history(work_key,supervisor_id,generation,action,description,actor,at) VALUES(?,?,?,'backfill',?,?,?)", (key,sid,sup["generation"],desc,actor.strip(),now))
            for sid in expected:
                self.db.execute("UPDATE responsibility_legacy SET inventory_state='reviewed',note=?,created=? WHERE supervisor_id=? AND inventory_state='unmapped'", (f"complete mapping reviewed by {actor.strip()}",now,sid))
            self._audit("responsibility_backfill", "legacy", {"actor":actor.strip(),"supervisors":sorted(expected),"claims":len(claims)})
            self.db.execute("COMMIT")
            return {"reviewed_supervisors":sorted(expected),"claims":len(claims)}
        except Exception:
            if self.db.in_transaction: self.db.execute("ROLLBACK")
            raise

    @staticmethod
    def normalize_responsibility(item: dict) -> tuple[str, str]:
        """Return stable work key and display description for a declared responsibility."""
        if not isinstance(item, dict): raise ValueError("responsibility must be an object")
        if set(item) not in ({"repository", "issue", "description"}, {"project", "work_id", "description"}):
            raise ValueError("responsibility must use exactly one supported declaration shape")
        description = item.get("description")
        if not isinstance(description, str) or not description.strip() or len(description.strip()) > 1000:
            raise ValueError("responsibility requires a description (1..1000 characters)")
        if "repository" in item or "issue" in item:
            repo, issue = item.get("repository"), item.get("issue")
            if (not isinstance(repo, str) or repo != repo.strip() or any(c.isspace() or ord(c) < 32 for c in repo)
                    or not isinstance(issue, (str, int)) or not re.fullmatch(r"[0-9]{1,18}", str(issue)) or int(issue) < 1):
                raise ValueError("repository responsibility requires repository URL and issue number")
            parts = urlsplit(repo.strip())
            if parts.scheme.lower() not in ("https", "http") or not parts.hostname or parts.query or parts.fragment or parts.username or parts.password:
                raise ValueError("repository must be an HTTP(S) URL without query or fragment")
            try: host = parts.hostname.encode("idna").decode("ascii").lower()
            except UnicodeError: raise ValueError("invalid repository hostname") from None
            try: port = parts.port
            except ValueError: raise ValueError("invalid repository port") from None
            if port and port != (80 if parts.scheme.lower() == "http" else 443): host += f":{port}"
            path = re.sub(r"/+", "/", unquote(parts.path)).strip("/").lower()
            if path.lower().endswith(".git"): path = path[:-4]
            if not path or any(part in (".", "..") for part in path.split("/")) or "\\" in path:
                raise ValueError("repository path is invalid")
            key = f"repo:{host}/{path}#issue:{int(issue)}"
        else:
            project, work = item.get("project"), item.get("work_id")
            label = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}")
            if (not isinstance(project, str) or not isinstance(work, str) or project != project.strip() or work != work.strip()
                    or not label.fullmatch(project) or not label.fullmatch(work)):
                raise ValueError("responsibility requires repository+issue or explicit project+work_id")
            key = "work:" + project.casefold() + ":" + work.casefold()
        return key, description.strip()

    def list_responsibilities(self):
        rows = self.db.execute("SELECT r.*,o.supervisor_id AS owner_id,o.generation AS owner_generation,s.lifecycle,s.revoked,s.generation AS current_generation FROM responsibilities r LEFT JOIN responsibility_owners o ON o.work_key=r.work_key LEFT JOIN supervisors s ON s.id=o.supervisor_id ORDER BY r.work_key,r.supervisor_id").fetchall()
        return [dict(r) for r in rows]

    def responsibility_inventory(self):
        responsibilities = self.list_responsibilities()
        conflicts = []
        for row in responsibilities:
            observed = row.get("lifecycle") or "orphaned"
            if row.get("revoked") is not None: observed = "deboarded"
            if row.get("current_generation") is not None and row["generation"] != row["current_generation"]: observed = "old_generation"
            elif observed == "active" and self.clock() - (self.db.execute("SELECT COALESCE(heartbeat,created) FROM supervisors WHERE id=?", (row["owner_id"],)).fetchone()[0]) >= self.supervisor_stale_seconds:
                observed = "stale"
            if observed != "active":
                conflicts.append({"work_key":row["work_key"],"owner":row["owner_id"],"generation":row["generation"],"state":observed,"action":"administrator review; do not claim or supervise overlapping work"})
        return {"responsibilities": responsibilities,
                "legacy_unmapped": [dict(r) for r in self.db.execute("SELECT supervisor_id,inventory_state,note,created FROM responsibility_legacy WHERE inventory_state='unmapped' ORDER BY supervisor_id")],
                "legacy_reviewed": [dict(r) for r in self.db.execute("SELECT supervisor_id,inventory_state,note,created FROM responsibility_legacy WHERE inventory_state='reviewed' ORDER BY supervisor_id")],
                "conflicts": conflicts}

    def _responsibility_auth(self, supervisor_id, token, generation):
        sup = self.db.execute("SELECT * FROM supervisors WHERE id=?", (supervisor_id,)).fetchone()
        if (not sup or sup["revoked"] is not None or not isinstance(token,str) or
            not hmac.compare_digest(sup["token_hash"], hashlib.sha256(token.encode()).hexdigest()) or generation != sup["generation"]):
            raise ValueError("responsibility update authentication or generation rejected")
        if not self._supervisor_is_live(sup, self.clock()):
            raise ValueError("responsibility update requires an active supervisor lease")
        return sup

    def change_responsibility(self, supervisor_id: str, *, token: str, generation: int, action: str,
                              responsibility: dict, actor: str = "supervisor"):
        return self.change_responsibilities(supervisor_id, token=token, generation=generation,
            changes=[{"action":action,"responsibility":responsibility}], actor=actor)[0]

    def change_responsibilities(self, supervisor_id: str, *, token: str, generation: int,
                                 changes: list[dict], actor: str = "supervisor"):
        if not isinstance(changes, list) or not changes or not isinstance(actor, str) or not actor.strip():
            raise ValueError("responsibility batch requires changes and actor")
        prepared = []
        for change in changes:
            if not isinstance(change, dict) or change.get("action") not in ("add", "update", "remove"):
                raise ValueError("invalid responsibility action")
            key, desc = self.normalize_responsibility(change.get("responsibility"))
            prepared.append((change["action"], key, desc))
        if len({key for _, key, _ in prepared}) != len(prepared):
            raise ValueError("duplicate responsibility key in batch")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            sup = self._responsibility_auth(supervisor_id, token, generation)
            now = self.clock()
            if any(action == "add" for action, _, _ in prepared) and self.db.execute("SELECT 1 FROM responsibility_legacy WHERE inventory_state='unmapped' LIMIT 1").fetchone():
                raise ValueError("legacy responsibility inventory requires complete administrator-reviewed backfill")
            # Validate the whole batch and report all owner conflicts before writes.
            conflicts = []
            for action, key, _ in prepared:
                owner = self.db.execute("SELECT * FROM responsibility_owners WHERE work_key=?", (key,)).fetchone()
                if action == "add" and owner:
                    conflicts.append(f"{key} owned by {owner['supervisor_id']} generation {owner['generation']}")
                elif action != "add" and (not owner or owner["supervisor_id"] != supervisor_id or owner["generation"] != generation):
                    raise ValueError(f"responsibility is not owned by this generation: {key}")
            if conflicts: raise ValueError("responsibility conflict: " + "; ".join(conflicts))
            for action, key, desc in prepared:
                if action == "add":
                    self.db.execute("INSERT INTO responsibility_owners VALUES(?,?,?,?)",(key,supervisor_id,generation,now))
                    self.db.execute("INSERT INTO responsibilities(supervisor_id,generation,work_key,description,created,updated) VALUES(?,?,?,?,?,?)",(supervisor_id,generation,key,desc,now,now))
                else:
                    if action == "update": self.db.execute("UPDATE responsibilities SET description=?,updated=? WHERE supervisor_id=? AND work_key=? AND generation=?",(desc,now,supervisor_id,key,generation))
                    else:
                        self.db.execute("DELETE FROM responsibilities WHERE supervisor_id=? AND work_key=? AND generation=?",(supervisor_id,key,generation))
                        self.db.execute("DELETE FROM responsibility_owners WHERE work_key=? AND supervisor_id=? AND generation=?",(key,supervisor_id,generation))
                self.db.execute("INSERT INTO responsibility_history(work_key,supervisor_id,generation,action,description,actor,at) VALUES(?,?,?,?,?,?,?)",(key,supervisor_id,generation,action,desc,actor.strip(),now))
                self._audit("responsibility_"+action,supervisor_id,{"work_key":key,"generation":generation,"actor":actor.strip()})
            self.db.execute("COMMIT")
            return [{"work_key":key,"action":action,"supervisor_id":supervisor_id,"generation":generation} for action,key,_ in prepared]
        except Exception:
            if self.db.in_transaction: self.db.execute("ROLLBACK")
            raise

    def transfer_responsibility(self, work_key: str, target_id: str, *, expected_owner: str, expected_generation: int, actor: str):
        """Explicit trusted-local recovery/transfer, retaining an immutable history record."""
        if not isinstance(actor, str) or not actor.strip(): raise ValueError("transfer requires an authorized actor label")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            owner = self.db.execute("SELECT * FROM responsibility_owners WHERE work_key=?",(work_key,)).fetchone()
            target = self.db.execute("SELECT * FROM supervisors WHERE id=?",(target_id,)).fetchone()
            prior = self.db.execute("SELECT * FROM supervisors WHERE id=?",(expected_owner,)).fetchone()
            if not owner or owner["supervisor_id"] != expected_owner or owner["generation"] != expected_generation: raise ValueError("stale responsibility owner fence")
            now=self.clock()
            if not prior or self._supervisor_is_live(prior, now, allow_recovery=True): raise ValueError("responsibility owner can still renew its lease")
            if not target or not self._supervisor_is_live(target, now): raise ValueError("transfer target must have an active lease")
            if prior["project_id"] != target["project_id"]: raise ValueError("responsibility transfer must stay within the registered project")
            old = self.db.execute("SELECT description FROM responsibilities WHERE supervisor_id=? AND work_key=? AND generation=?",(expected_owner,work_key,expected_generation)).fetchone()
            desc=old["description"] if old else "recovered legacy responsibility"
            self.db.execute("DELETE FROM responsibilities WHERE supervisor_id=? AND work_key=? AND generation=?",(expected_owner,work_key,expected_generation))
            self.db.execute("UPDATE responsibility_owners SET supervisor_id=?,generation=?,assigned=? WHERE work_key=? AND supervisor_id=? AND generation=?",(target_id,target["generation"],now,work_key,expected_owner,expected_generation))
            self.db.execute("INSERT INTO responsibilities(supervisor_id,generation,work_key,description,created,updated) VALUES(?,?,?,?,?,?)",(target_id,target["generation"],work_key,desc,now,now))
            self.db.execute("INSERT INTO responsibility_history(work_key,supervisor_id,generation,action,description,actor,at) VALUES(?,?,?,'transfer',?,?,?)",(work_key,target_id,target["generation"],desc,actor,now))
            self._audit("responsibility_transferred",work_key,{"from":expected_owner,"from_generation":expected_generation,"to":target_id,"to_generation":target["generation"],"actor":actor})
            self.db.execute("COMMIT"); return {"work_key":work_key,"from":expected_owner,"to":target_id,"generation":target["generation"]}
        except Exception:
            if self.db.in_transaction: self.db.execute("ROLLBACK")
            raise

    def list_supervisors(self):
        return [self._supervisor_view(r) for r in self.db.execute("SELECT * FROM supervisors ORDER BY id")]

    def _supervisor_view(self, row):
        result = dict(row)
        result["observed_lifecycle"] = result["lifecycle"]
        if result["revoked"] is not None: result["observed_lifecycle"] = "deboarded"
        elif result["lifecycle"] in ("active", "stale", "inactive"):
            age = self.clock() - (result["heartbeat"] if result["heartbeat"] is not None else result["created"])
            if age >= self.supervisor_orphan_seconds: result["observed_lifecycle"] = "orphaned"
            elif age >= self.supervisor_inactive_seconds: result["observed_lifecycle"] = "inactive"
            elif age >= self.supervisor_stale_seconds: result["observed_lifecycle"] = "stale"
        result.pop("token_hash", None)
        result["responsibilities"] = [dict(r) for r in self.db.execute(
            "SELECT work_key,description,generation FROM responsibilities WHERE supervisor_id=? ORDER BY work_key", (result["id"],))]
        legacy = self.db.execute("SELECT inventory_state FROM responsibility_legacy WHERE supervisor_id=?", (result["id"],)).fetchone()
        result["responsibility_inventory"] = legacy[0] if legacy else "declared"
        return result

    def _supervisor_is_live(self, row, now: float, *, allow_recovery: bool = False) -> bool:
        age = now - (row["heartbeat"] if row["heartbeat"] is not None else row["created"])
        allowed = ("active", "stale") if allow_recovery else ("active",)
        limit = self.supervisor_inactive_seconds if allow_recovery else self.supervisor_stale_seconds
        return row["revoked"] is None and row["lifecycle"] in allowed and age < limit

    def supervisor_status(self, supervisor_id: str):
        row=self.db.execute("SELECT * FROM supervisors WHERE id=?",(supervisor_id,)).fetchone()
        if not row: raise ValueError("unknown supervisor")
        result=self._supervisor_view(row); result["routed_events"]=self.db.execute("SELECT COUNT(*) FROM supervisor_routes WHERE supervisor_id=?",(supervisor_id,)).fetchone()[0]
        result["ownership_ledger"]=[{"task_id":r["id"],"status":r["status"],"owner_generation":r["supervisor_generation"],"pending_approval":r["status"]=="awaiting_approval",
            "in_flight":r["status"]=="running","last_updated":r["updated"],
            "next_action":"review old-generation work and explicitly reassign if authorized" if r["supervisor_generation"] != result["generation"] else "inspect ambiguous result" if r["status"]=="needs_review" else "review approval" if r["status"]=="awaiting_approval" else "verify completion" if r["status"] in ("succeeded","dry_run","failed","cancelled") else "continue authorized supervision"}
            for r in self.db.execute("SELECT id,status,updated,supervisor_generation FROM tasks WHERE supervisor_id=? ORDER BY created",(supervisor_id,))]
        return result

    def supervisor_heartbeat(self, supervisor_id: str, *, token: str, generation: int | None = None,
                             deadline_monotonic: float | None = None, monotonic=None) -> dict:
        with self._lock:
            return self._supervisor_heartbeat(supervisor_id, token=token, generation=generation,
                deadline_monotonic=deadline_monotonic, monotonic=monotonic)

    def _supervisor_heartbeat(self, supervisor_id: str, *, token: str, generation: int | None = None,
                              deadline_monotonic: float | None = None, monotonic=None) -> dict:
        import hashlib, hmac
        import time
        if deadline_monotonic is not None and (type(deadline_monotonic) not in (int, float)
                or not math.isfinite(deadline_monotonic) or not callable(monotonic)):
            raise ValueError("a finite monotonic deadline and clock are required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if deadline_monotonic is not None and monotonic() >= deadline_monotonic:
                raise TimeoutError("invocation deadline expired during heartbeat")
            row=self.db.execute("SELECT * FROM supervisors WHERE id=?",(supervisor_id,)).fetchone()
            now=self.clock()
            age = now - (row["heartbeat"] if row and row["heartbeat"] is not None else row["created"] if row else 0)
            if (not row or row["revoked"] is not None or row["lifecycle"] not in ("active", "stale") or age >= self.supervisor_inactive_seconds
                or (generation is not None and generation != row["generation"])
                or not isinstance(token,str) or not hmac.compare_digest(row["token_hash"],hashlib.sha256(token.encode()).hexdigest())):
                raise ValueError("supervisor heartbeat rejected")
            self.db.execute("UPDATE supervisors SET heartbeat=?,lifecycle='active',lifecycle_since=? WHERE id=? AND generation=?",(now,now,supervisor_id,row["generation"]))
            self._audit("supervisor_heartbeat",supervisor_id,{"generation":row["generation"]})
            finished=self.clock()
            current=self.db.execute("SELECT revoked,generation,lifecycle,heartbeat,token_hash FROM supervisors WHERE id=?",(supervisor_id,)).fetchone()
            if ((deadline_monotonic is not None and monotonic() >= deadline_monotonic)
                or finished - now >= self.supervisor_stale_seconds or current is None
                or current[0] is not None or current[1] != row["generation"]
                or current[2] != "active" or current[3] != now
                or not hmac.compare_digest(current[4],hashlib.sha256(token.encode()).hexdigest())):
                raise ValueError("supervisor heartbeat expired or changed before commit")
            self.db.execute("COMMIT")
            return {"supervisor_id":supervisor_id,"generation":row["generation"],"heartbeat":now,"lease_until":now+self.supervisor_stale_seconds}
        except Exception:
            if self.db.in_transaction: self.db.execute("ROLLBACK")
            raise

    def supervisor_lifecycle(self, supervisor_id: str, *, action: str, actor: str, token_hash: str | None = None) -> dict:
        with self._lock:
            return self._supervisor_lifecycle(supervisor_id, action=action, actor=actor, token_hash=token_hash)

    def _supervisor_lifecycle(self, supervisor_id: str, *, action: str, actor: str, token_hash: str | None = None) -> dict:
        if not actor.strip() or action not in {"suspend","resume","complete","deboard","takeover"}: raise ValueError("invalid lifecycle action")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("SELECT * FROM supervisors WHERE id=?",(supervisor_id,)).fetchone()
            if not row or row["revoked"] is not None: raise ValueError("unknown or deboarded supervisor")
            if action == "resume" and row["lifecycle"] != "suspended": raise ValueError("supervisor is not suspended")
            if action == "takeover":
                try:
                    if not isinstance(token_hash, str) or len(token_hash) != 64: raise ValueError
                    int(token_hash, 16)
                except (TypeError, ValueError): raise ValueError("takeover requires a rotated token digest") from None
            if action == "complete" and self.db.execute("SELECT 1 FROM tasks WHERE supervisor_id=? AND status NOT IN ('succeeded','dry_run','cancelled') LIMIT 1",(supervisor_id,)).fetchone():
                raise ValueError("supervisor has unfinished owned tasks or pending approvals")
            now=self.clock(); generation=row["generation"]
            if action == "takeover":
                old_generation = generation
                generation += 1
                lifecycle="active"
                self.db.execute("UPDATE supervisors SET generation=?,token_hash=?,heartbeat=?,lifecycle=?,lifecycle_since=? WHERE id=?",(generation,token_hash,now,lifecycle,now,supervisor_id))
                owned = self.db.execute("SELECT work_key,description FROM responsibilities WHERE supervisor_id=? AND generation=?", (supervisor_id,old_generation)).fetchall()
                self.db.execute("UPDATE responsibilities SET generation=?,updated=? WHERE supervisor_id=? AND generation=?", (generation,now,supervisor_id,old_generation))
                self.db.execute("UPDATE responsibility_owners SET generation=?,assigned=? WHERE supervisor_id=? AND generation=?", (generation,now,supervisor_id,old_generation))
                for item in owned:
                    self.db.execute("INSERT INTO responsibility_history(work_key,supervisor_id,generation,action,description,actor,at) VALUES(?,?,?,'generation_rollover',?,'local-operator',?)", (item["work_key"],supervisor_id,generation,item["description"],now))
                # Running work is ambiguous across ownership transfer; hold it for inspection.
                self._hold_supervisor_tasks(supervisor_id, now, "supervisor takeover requires in-flight review")
                self._hold_ready_supervisor_tasks(supervisor_id, now, "supervisor generation changed; explicit reassignment required")
            elif action == "deboard":
                lifecycle="deboarded"
                self.db.execute("UPDATE supervisors SET revoked=?,lifecycle=?,lifecycle_since=? WHERE id=?",(now,lifecycle,now,supervisor_id))
                self.db.execute("UPDATE supervisor_recipients SET enabled=0 WHERE supervisor_id=?",(supervisor_id,))
            else:
                lifecycle={"suspend":"suspended","resume":"active","complete":"completed"}[action]
                self.db.execute("UPDATE supervisors SET lifecycle=?,lifecycle_since=?,heartbeat=CASE WHEN ?='active' THEN ? ELSE heartbeat END WHERE id=?",(lifecycle,now,lifecycle,now,supervisor_id))
            if action in ("suspend","complete","deboard"):
                self._hold_supervisor_tasks(supervisor_id, now, "supervisor lifecycle changed; inspect in-flight task")
                if action == "deboard":
                    self._hold_ready_supervisor_tasks(supervisor_id, now, "supervisor deboarded; explicit reassignment required")
            self._audit("supervisor_"+action,supervisor_id,{"actor":actor,"generation":generation})
            self.db.execute("COMMIT"); return self.supervisor_status(supervisor_id)
        except Exception:
            if self.db.in_transaction: self.db.execute("ROLLBACK")
            raise

    def reap_supervisors(self, *, actor: str) -> list[dict]:
        with self._lock:
            return self._reap_supervisors(actor=actor)

    def _reap_supervisors(self, *, actor: str) -> list[dict]:
        if not actor.strip(): raise ValueError("trusted-local actor required")
        now=self.clock(); changed=[]
        self.db.execute("BEGIN IMMEDIATE")
        try:
            rows=self.db.execute("""SELECT * FROM supervisors s WHERE revoked IS NULL
                AND lifecycle IN ('active','stale','inactive')
                AND NOT EXISTS (SELECT 1 FROM guarded_recovery g
                  WHERE g.supervisor_id=s.id AND g.state='active')""").fetchall()
            for row in rows:
                age=now-(row["heartbeat"] if row["heartbeat"] is not None else row["created"])
                target="orphaned" if age>=self.supervisor_orphan_seconds else "inactive" if age>=self.supervisor_inactive_seconds else "stale" if age>=self.supervisor_stale_seconds else None
                if target and target != row["lifecycle"]:
                    self.db.execute("UPDATE supervisors SET lifecycle=?,lifecycle_since=? WHERE id=?",(target,now,row["id"]))
                    if target in ("inactive","orphaned"):
                        self.db.execute("UPDATE supervisor_recipients SET enabled=0 WHERE supervisor_id=?",(row["id"],))
                        self._hold_supervisor_tasks(row["id"], now, "supervisor lease expired; missing heartbeat is not proof of deletion")
                        self._hold_ready_supervisor_tasks(row["id"], now, "supervisor lease expired; explicit reassignment required")
                    self._audit("supervisor_lease_reaped",row["id"],{"actor":actor,"lifecycle":target,"age_seconds":age}); changed.append({"supervisor_id":row["id"],"lifecycle":target})
            self.db.execute("COMMIT"); return changed
        except Exception:
            if self.db.in_transaction: self.db.execute("ROLLBACK")
            raise

    def _hold_supervisor_tasks(self, supervisor_id: str, now: float, reason: str):
        running=self.db.execute("SELECT id FROM tasks WHERE supervisor_id=? AND status='running'",(supervisor_id,)).fetchall()
        for task in running:
            self.db.execute("UPDATE tasks SET status='needs_review',lease_owner=NULL,lease_until=NULL,last_error=?,updated=? WHERE id=?",(reason,now,task["id"]))
            self.db.execute("UPDATE dispatch_intents SET state='ambiguous',claimed=NULL WHERE task_id=?",(task["id"],))
            cancel=getattr(self.worker,"cancel",None)
            if cancel:
                try: cancel(task["id"])
                except Exception as exc: self._audit("supervisor_cancel_failed",task["id"],{"error":str(exc)[:500]})

    def _hold_ready_supervisor_tasks(self, supervisor_id: str, now: float, reason: str):
        rows=self.db.execute("SELECT id FROM tasks WHERE supervisor_id=? AND status='ready'",(supervisor_id,)).fetchall()
        for row in rows:
            self.db.execute("UPDATE tasks SET status='needs_review',last_error=?,updated=? WHERE id=? AND status='ready'",(reason,now,row["id"]))
            self._audit("supervisor_ready_task_held",row["id"],{"supervisor_id":supervisor_id,"reason":reason})

    def adopt_supervisor_task(self, task_id: str, supervisor_id: str, *, actor: str) -> dict:
        """Explicitly adopt a never-dispatched pending task into a live generation.

        This is intentionally narrower than retry/replay: any attempt, dispatch
        intent, unresolved dependency, or terminal task makes adoption ineligible.
        Previously approved work returns to the approval queue.
        """
        if not actor.strip(): raise ValueError("trusted-local actor required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            task=self.db.execute("SELECT * FROM tasks WHERE id=?",(task_id,)).fetchone()
            target=self.db.execute("SELECT * FROM supervisors WHERE id=?",(supervisor_id,)).fetchone()
            now=self.clock()
            if not task or not target or target["revoked"] is not None or target["lifecycle"]!="active" or now-(target["heartbeat"] if target["heartbeat"] is not None else target["created"])>=self.supervisor_stale_seconds:
                raise ValueError("adoption requires an existing task and active target supervisor lease")
            if task["project_id"] != target["project_id"]: raise ValueError("adoption target must own the same project")
            if self.db.execute("SELECT 1 FROM dispatch_intents WHERE task_id=?",(task_id,)).fetchone():
                raise ValueError("task has dispatch history and cannot be adopted")
            if task["status"] not in ("needs_review","awaiting_approval","ready") or task["attempts"] != 0:
                raise ValueError("only never-dispatched pending work can be adopted")
            if task["parent_task_id"] and self.db.execute("SELECT 1 FROM tasks WHERE id=? AND status='succeeded'",(task["parent_task_id"],)).fetchone() is None:
                raise ValueError("task dependency is unresolved; resolve or dispose its workflow first")
            prior_owner=task["supervisor_id"]
            prior_generation=task["supervisor_generation"]
            if prior_owner == supervisor_id and task["supervisor_generation"] == target["generation"]:
                raise ValueError("task already belongs to the target generation")
            # A live prior owner must explicitly retire, lose its lease, or be
            # taken over before another supervisor may claim its work. This
            # prevents an operator typo from silently splitting ownership.
            if prior_owner is not None:
                prior=self.db.execute("SELECT * FROM supervisors WHERE id=?",(prior_owner,)).fetchone()
                if (prior and prior["generation"] == prior_generation and prior["revoked"] is None
                        and prior["lifecycle"] == "active"
                        and now-(prior["heartbeat"] if prior["heartbeat"] is not None else prior["created"]) < self.supervisor_stale_seconds):
                    raise ValueError("prior owner is active; retire or take over its generation before adoption")
            # Always require a fresh explicit approval after ownership changes.
            changed=self.db.execute("UPDATE tasks SET supervisor_id=?,supervisor_generation=?,status='awaiting_approval',approval_required=1,lease_owner=NULL,lease_until=NULL,updated=?,last_error=NULL WHERE id=? AND supervisor_id IS ? AND supervisor_generation IS ? AND status=? AND attempts=0 AND NOT EXISTS (SELECT 1 FROM dispatch_intents WHERE task_id=?)",
                            (supervisor_id,target["generation"],now,task_id,prior_owner,prior_generation,task["status"],task_id)).rowcount
            if not changed: raise ValueError("task ownership changed concurrently; reload and explicitly reassess")
            self._audit("supervisor_task_adopted",task_id,{"actor":actor,"from_supervisor":prior_owner,"from_generation":task["supervisor_generation"],"to_supervisor":supervisor_id,"to_generation":target["generation"],"approval_required":True})
            self.db.execute("COMMIT")
            return self.get_task(task_id)
        except Exception:
            if self.db.in_transaction: self.db.execute("ROLLBACK")
            raise

    def dispose_supervisor_task(self, task_id: str, *, actor: str, reason: str) -> list[str]:
        """Audited cancellation for pending work proven never dispatched."""
        if not actor.strip() or not reason.strip(): raise ValueError("trusted-local actor and disposition reason are required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            rows=self.db.execute("""WITH RECURSIVE tree(id,parent_task_id,status,attempts) AS (
                SELECT id,parent_task_id,status,attempts FROM tasks WHERE id=?
                UNION SELECT t.id,t.parent_task_id,t.status,t.attempts FROM tasks t JOIN tree p ON t.parent_task_id=p.id)
                SELECT * FROM tree""",(task_id,)).fetchall()
            if not rows: raise ValueError("unknown task")
            for row in rows:
                if row["status"] not in ("needs_review","awaiting_approval","ready") or row["attempts"] != 0 or self.db.execute("SELECT 1 FROM dispatch_intents WHERE task_id=?",(row["id"],)).fetchone():
                    raise ValueError("task tree contains attempted or ambiguous work and cannot be disposed")
            now=self.clock()
            disposed=[]
            for row in rows:
                self.db.execute("UPDATE tasks SET status='cancelled',approval_required=0,lease_owner=NULL,lease_until=NULL,last_error=?,updated=? WHERE id=?",
                                ("trusted-local disposition: "+reason[:500],now,row["id"]))
                self._audit("supervisor_task_disposed",row["id"],{"actor":actor,"reason":reason[:500],"root_task_id":task_id})
                disposed.append(row["id"])
            self.db.execute("COMMIT")
            return disposed
        except Exception:
            if self.db.in_transaction: self.db.execute("ROLLBACK")
            raise

    def _supervisor_assignment_active(self, task_id: str, now: float) -> bool:
        row=self.db.execute("SELECT t.supervisor_id,t.supervisor_generation,s.generation,s.lifecycle,s.revoked,s.heartbeat,s.created FROM tasks t LEFT JOIN supervisors s ON s.id=t.supervisor_id WHERE t.id=?",(task_id,)).fetchone()
        return bool(row and (row["supervisor_id"] is None or (row["supervisor_generation"] == row["generation"] and row["revoked"] is None and row["lifecycle"]=="active"
            and now-(row["heartbeat"] if row["heartbeat"] is not None else row["created"]) < self.supervisor_stale_seconds)))

    def unregister_supervisor(self, supervisor_id: str, *, actor: str):
        self.supervisor_lifecycle(supervisor_id,action="deboard",actor=actor)

    def bind_supervisor_recipient(self, supervisor_id: str, recipient: str, *, actor: str):
        """Bind an exact inbound address to one active registered supervisor."""
        if not recipient or recipient != recipient.strip() or len(recipient) > 254 or "@" not in recipient:
            raise ValueError("invalid supervisor recipient")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            supervisor = self.db.execute("SELECT * FROM supervisors WHERE id=?", (supervisor_id,)).fetchone()
            if not supervisor or not self._supervisor_is_live(supervisor, self.clock()):
                raise ValueError("recipient binding requires an active supervisor lease")
            self.db.execute("INSERT INTO supervisor_recipients VALUES(?,?,1,?) ON CONFLICT(recipient) DO UPDATE SET supervisor_id=excluded.supervisor_id,enabled=1,created=excluded.created",
                            (recipient, supervisor_id, self.clock()))
            self._audit("supervisor_recipient_bound", supervisor_id, {"recipient": recipient, "actor": actor})
            self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK"); raise

    def unbind_supervisor_recipient(self, recipient: str, *, actor: str):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            changed = self.db.execute("UPDATE supervisor_recipients SET enabled=0 WHERE recipient=? AND enabled=1", (recipient,)).rowcount
            if not changed: raise ValueError("unknown or disabled recipient")
            self._audit("supervisor_recipient_unbound", recipient, {"actor": actor})
            self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK"); raise

    @staticmethod
    def _canonical_github_issue(issue_url: str) -> tuple[str, str, int, str]:
        if not isinstance(issue_url, str) or len(issue_url) > 500:
            raise ValueError("canonical GitHub issue URL required")
        parts = urlsplit(issue_url)
        match = re.fullmatch(r"/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})/issues/([1-9][0-9]{0,17})", parts.path)
        if (parts.scheme != "https" or parts.netloc.lower() != "github.com" or parts.query or parts.fragment
                or parts.username or parts.password or not match):
            raise ValueError("canonical GitHub issue URL required")
        owner, repository, number_text = match.groups()
        if owner in (".", "..") or repository in (".", "..") or repository.lower().endswith(".git"):
            raise ValueError("canonical GitHub issue URL required")
        number = int(number_text)
        canonical = f"https://github.com/{owner}/{repository}/issues/{number}"
        key, _ = Engine.normalize_responsibility({
            "repository": f"https://github.com/{owner}/{repository}",
            "issue": number, "description": "canonical GitHub issue"})
        return owner, repository, number, key

    @staticmethod
    def _canonical_github_comment(issue_url: str, comment_url: str) -> tuple[int, str]:
        owner, repository, number, issue_key = Engine._canonical_github_issue(issue_url)
        match = re.fullmatch(
            rf"https://github\.com/{re.escape(owner)}/{re.escape(repository)}/issues/{number}#issuecomment-([1-9][0-9]{{0,17}})",
            comment_url if isinstance(comment_url, str) else "")
        if not match:
            raise ValueError("canonical existing GitHub issue comment URL required")
        return int(match.group(1)), issue_key

    def raise_supervisor_comment_notification(self, sender_id: str, *, sender_generation: int,
                                             token: str, target_id: str, target_generation: int,
                                             issue_url: str, comment_url: str, reference: str,
                                             smtp_recipient: str, smtp_enabled: bool) -> dict[str, Any]:
        """Queue a pointer to an already-posted comment; never contacts GitHub."""
        if smtp_enabled is not True:
            raise ValueError("SMTP notification requires explicit enablement")
        if (not isinstance(reference, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}", reference)
                or type(sender_generation) is not int or type(target_generation) is not int
                or sender_generation < 1 or target_generation < 1):
            raise ValueError("invalid comment notification input")
        comment_id, issue_key = self._canonical_github_comment(issue_url, comment_url)
        owner, repository, issue_number, _ = self._canonical_github_issue(issue_url)
        canonical_issue = f"https://github.com/{owner}/{repository}/issues/{issue_number}"
        now = self.clock()
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                sender = self._responsibility_auth(sender_id, token, sender_generation)
                if not self._supervisor_is_live(sender, now):
                    raise ValueError("sender generation is not active")
                stop = self.db.execute("SELECT value FROM control WHERE key='emergency_stop'").fetchone()
                if not stop or stop[0] != "0":
                    raise ValueError("emergency stop blocks comment notification")
                target = self.db.execute("SELECT * FROM supervisors WHERE id=?", (target_id,)).fetchone()
                if (not target or target["generation"] != target_generation
                        or not self._supervisor_is_live(target, now)):
                    raise ValueError("target supervisor generation is not active")
                owner_row = self.db.execute(
                    "SELECT o.supervisor_id,o.generation,r.generation AS declared_generation "
                    "FROM responsibility_owners o JOIN responsibilities r ON r.work_key=o.work_key "
                    "AND r.supervisor_id=o.supervisor_id AND r.generation=o.generation WHERE o.work_key=?",
                    (issue_key,)).fetchone()
                if (not owner_row or owner_row["supervisor_id"] != target_id
                        or owner_row["generation"] != target_generation
                        or owner_row["declared_generation"] != target_generation):
                    raise ValueError("canonical issue owner does not match exact target generation")
                recipients = self.db.execute(
                    "SELECT recipient FROM supervisor_recipients WHERE supervisor_id=? AND enabled=1 ORDER BY recipient",
                    (target_id,)).fetchall()
                if len(recipients) != 1 or smtp_recipient != recipients[0]["recipient"]:
                    raise ValueError("SMTP recipient must match the target's one exact active binding")
                digest = hashlib.sha256(f"{issue_key}\0{reference}".encode()).hexdigest()
                outbox_id = "supervisor-comment:" + digest
                payload = json.dumps({"reference": reference, "issue_url": canonical_issue,
                    "comment_url": comment_url, "sender_id": sender_id,
                    "target_id": target_id, "target_generation": target_generation}, sort_keys=True)
                try:
                    self.db.execute("INSERT INTO supervisor_comment_handoffs "
                        "(issue_key,reference,issue_url,sender_id,sender_generation,target_id,target_generation,recipient,body_sha256,state,comment_id,comment_url,created,updated) "
                        "VALUES(?,?,?,?,?,?,?,?,?,'queued',?,?,?,?)",
                        (issue_key, reference, canonical_issue, sender_id, sender_generation, target_id,
                         target_generation, recipients[0]["recipient"], hashlib.sha256(comment_url.encode()).hexdigest(),
                         str(comment_id), comment_url, now, now))
                    self.db.execute("INSERT INTO outbox(id,event_type,payload,created,target_supervisor_id,target_generation,target_recipient) "
                        "VALUES(?, 'supervisor.comment_notification', ?, ?, ?, ?, ?)",
                        (outbox_id, payload, now, target_id, target_generation, recipients[0]["recipient"]))
                except sqlite3.IntegrityError:
                    raise ValueError("comment reference already notified; do not replay") from None
                self._audit("supervisor_comment_notification_queued", issue_key,
                    {"reference": reference, "sender_id": sender_id, "sender_generation": sender_generation,
                     "target_id": target_id, "target_generation": target_generation})
                self.db.execute("COMMIT")
                return {"state": "queued", "outbox_id": outbox_id, "comment_id": comment_id,
                        "comment_url": comment_url, "target_id": target_id,
                        "target_generation": target_generation, "provider_verified": False}
            except Exception:
                if self.db.in_transaction: self.db.execute("ROLLBACK")
                raise

    def supervisor_comment_handoff_status(self, sender_id: str, *, generation: int,
                                          token: str, issue_url: str, reference: str) -> dict[str, Any]:
        owner, repository, issue_number, issue_key = self._canonical_github_issue(issue_url)
        sender = self._responsibility_auth(sender_id, token, generation)
        row = self.db.execute("SELECT * FROM supervisor_comment_handoffs WHERE issue_key=? AND reference=? "
                              "AND sender_id=? AND sender_generation=?",
                              (issue_key, reference, sender_id, sender["generation"])).fetchone()
        if not row:
            raise ValueError("comment handoff not found for authenticated sender generation")
        digest = hashlib.sha256(f"{issue_key}\0{reference}".encode()).hexdigest()
        notification = self.db.execute("SELECT delivered,delivered_recipient,attempts FROM outbox WHERE id=?",
                                       ("supervisor-comment:" + digest,)).fetchone()
        return {"state": row["state"], "issue_url": row["issue_url"], "reference": row["reference"],
                "sender_id": row["sender_id"], "sender_generation": row["sender_generation"],
                "target_id": row["target_id"], "target_generation": row["target_generation"],
                "comment_id": row["comment_id"], "comment_url": row["comment_url"],
                "provider_verified": False,
                "outbox_id": "supervisor-comment:" + digest if notification else None,
                "smtp_accepted": bool(notification and notification["delivered"]),
                "smtp_recipient": notification["delivered_recipient"] if notification else None,
                "smtp_attempts": notification["attempts"] if notification else 0}

    def supervisor_notification_inbox(self, supervisor_id: str, *, generation: int,
                                      token: str, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        """Inspect durable worker and comment notifications for one authenticated generation."""
        if (type(limit) is not int or not 1 <= limit <= 1000
                or type(offset) is not int or not 0 <= offset <= 1_000_000):
            raise ValueError("inbox limit or offset is outside its bound")
        sql = """
          SELECT * FROM (
            SELECT o.id AS outbox_id,o.event_type,o.created,o.delivered,o.delivered_recipient,o.attempts,o.target_recipient,
                   e.id AS worker_event_id,e.task_id,e.kind AS callback_kind,e.received AS event_received,
                   t.status AS task_status,NULL AS comment_payload
            FROM outbox o JOIN events e ON o.id='worker:'||e.id
              JOIN tasks t ON t.id=e.task_id
            WHERE o.event_type IN ('worker.escalation','worker.supervisor_decision')
              AND t.supervisor_id=? AND t.supervisor_generation=?
            UNION ALL
            SELECT o.id AS outbox_id,o.event_type,o.created,o.delivered,o.delivered_recipient,o.attempts,o.target_recipient,
                   NULL AS worker_event_id,NULL AS task_id,NULL AS callback_kind,NULL AS event_received,
                   NULL AS task_status,o.payload AS comment_payload
            FROM outbox o
            WHERE o.event_type='supervisor.comment_notification'
              AND o.target_supervisor_id=? AND o.target_generation=?
          ) ORDER BY created,outbox_id LIMIT ? OFFSET ?
        """
        with self._lock:
            self.db.execute("BEGIN")
            try:
                self._responsibility_auth(supervisor_id, token, generation)
                rows = self.db.execute(sql, (supervisor_id,generation,supervisor_id,generation,
                    limit+1,offset)).fetchall()
                more = len(rows) > limit
                rows = rows[:limit]
                notifications=[]
                seen=set()
                for row in rows:
                    if row["outbox_id"] in seen:
                        continue
                    seen.add(row["outbox_id"])
                    item={"outbox_id":row["outbox_id"],"event_type":row["event_type"],
                        "created":row["created"],"delivery_state":"smtp_accepted" if row["delivered"] is not None else "pending",
                        "smtp_accepted_at":row["delivered"],"delivered_recipient":row["delivered_recipient"],
                        "delivery_attempts":row["attempts"],"task_authority":False,
                        "processing_confirmed":False}
                    if row["event_type"] in ("worker.escalation","worker.supervisor_decision"):
                        processing = self.db.execute(
                            "SELECT successor_task_id,callback_event_id,attempt,outcome,recorded "
                            "FROM supervisor_event_processing WHERE event_id=? AND supervisor_id=? AND generation=?",
                            (row["worker_event_id"], supervisor_id, generation)).fetchone()
                        item.update({"notification_kind":"worker","event_id":row["worker_event_id"],
                            "task_id":row["task_id"],"callback_kind":row["callback_kind"],
                            "task_status":row["task_status"],"event_received":row["event_received"],
                            "processing_confirmed":bool(processing)})
                        if processing:
                            item["processing_outcome"] = dict(processing)
                    else:
                        item["notification_kind"]="comment"
                        try:
                            payload=json.loads(row["comment_payload"])
                            _,_,_,issue_key=self._canonical_github_issue(payload["issue_url"])
                            self._canonical_github_comment(payload["issue_url"],payload["comment_url"])
                            if (not isinstance(payload.get("reference"),str)
                                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}",payload["reference"])):
                                raise ValueError
                            handoff=self.db.execute("SELECT recipient FROM supervisor_comment_handoffs "
                                "WHERE issue_key=? AND reference=? AND target_id=? AND target_generation=?",
                                (issue_key,payload["reference"],supervisor_id,generation)).fetchone()
                            if (not handoff or handoff["recipient"] != row["target_recipient"]
                                    or (row["delivered"] is not None
                                        and row["delivered_recipient"] != handoff["recipient"])):
                                raise ValueError
                            item.update({"issue_url":payload["issue_url"],"comment_url":payload["comment_url"],
                                "reference":payload["reference"],"bound_recipient":handoff["recipient"],
                                "provider_verified":False})
                        except Exception:
                            item.update({"pointer_valid_shape":False,"provider_verified":False})
                    notifications.append(item)
                self.db.execute("COMMIT")
                return {"supervisor_id":supervisor_id,"generation":generation,
                    "notifications":notifications,"offset":offset,"limit":limit,"has_more":more,
                    "inspection_only":True,"processing_confirmed":False,"task_authority":False}
            except Exception:
                if self.db.in_transaction: self.db.execute("ROLLBACK")
                raise

    def consume_supervisor_worker_event(self, supervisor_id: str, event_id: str, *,
                                        generation: int, recipient: str, token: str,
                                        max_event_age: int = 900) -> dict[str, Any]:
        """Authenticate and consume one delivered worker event for local review.

        The event ID is only a lookup hint. Identity, generation, recipient,
        delivery, and callback attempt are resolved and fenced from SQLite in
        one immediate transaction. This records local consumption only; it does
        not attest a provider/chat identity or authorize task work.
        """
        if (not isinstance(supervisor_id, str) or not supervisor_id
                or not isinstance(event_id, str) or not event_id or len(event_id) > 193
                or not isinstance(recipient, str) or not recipient or len(recipient) > 254
                or type(generation) is not int or generation < 1
                or not isinstance(token, str) or not 32 <= len(token) <= 1024
                or type(max_event_age) is not int or not 1 <= max_event_age <= 3600):
            raise ValueError("invalid worker event consumption binding")
        import hashlib, hmac
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                now = self.clock()
                sup = self.db.execute("SELECT * FROM supervisors WHERE id=?", (supervisor_id,)).fetchone()
                if (not sup or sup["revoked"] is not None or sup["generation"] != generation
                        or not hmac.compare_digest(sup["token_hash"], hashlib.sha256(token.encode()).hexdigest())
                        or not self._supervisor_is_live(sup, now)):
                    raise ValueError("authenticated supervisor generation is not active")
                binding = self.db.execute(
                    "SELECT supervisor_id FROM supervisor_recipients WHERE recipient=? AND enabled=1",
                    (recipient,)).fetchone()
                if not binding or binding["supervisor_id"] != supervisor_id:
                    raise ValueError("recipient is not the exact active supervisor binding")
                row = self.db.execute("""
                    SELECT e.id,e.task_id,e.kind,e.payload,e.received,
                           o.id AS outbox_id,o.event_type,o.delivered,o.delivered_recipient,
                           o.target_recipient,o.attempts AS delivery_attempts,
                           t.project_id,t.status AS task_status,t.attempts AS task_attempts,
                           t.supervisor_id,t.supervisor_generation
                    FROM events e
                    JOIN outbox o ON o.id='worker:'||e.id
                    JOIN tasks t ON t.id=e.task_id
                    WHERE e.id=?
                """, (event_id,)).fetchone()
                if (not row or row["project_id"] != sup["project_id"]
                        or row["supervisor_id"] != supervisor_id
                        or row["supervisor_generation"] != generation
                        or row["outbox_id"] != "worker:" + event_id):
                    raise ValueError("worker event does not belong to this supervisor generation")
                if (row["kind"] not in ("completed", "failed")
                        or row["event_type"] not in ("worker.escalation", "worker.supervisor_decision")
                        or row["delivered"] is None
                        or row["delivered_recipient"] != recipient
                        or row["target_recipient"] not in (None, recipient)
                        or row["delivery_attempts"] < 1):
                    raise ValueError("worker outbox delivery is not bound to this recipient")
                try:
                    payload = json.loads(row["payload"])
                except Exception:
                    raise ValueError("worker event payload is invalid") from None
                attempt = payload.get("attempt") if isinstance(payload, dict) else None
                if (type(attempt) is not int or attempt < 1
                        or attempt != row["task_attempts"]):
                    raise ValueError("worker callback attempt is not current")
                decision = payload.get("decision")
                if decision not in (None, "continue", "stop", "needs_review"):
                    raise ValueError("worker callback decision is invalid")
                expected_type = ("worker.escalation" if row["kind"] == "failed"
                                 or decision == "needs_review"
                                 else "worker.supervisor_decision")
                expected_status = ("needs_review" if row["kind"] == "failed"
                                   or decision == "needs_review"
                                   else "succeeded")
                if row["event_type"] != expected_type or row["task_status"] != expected_status:
                    raise ValueError("worker event and terminal task state do not match")
                if row["received"] > now + 60 or now - row["received"] > max_event_age:
                    raise ValueError("worker event is outside the freshness bound")

                # Share the existing durable one-use event fence with signed
                # supervisor receipts; BEGIN IMMEDIATE makes concurrent callers
                # serialize before this insert.
                self.db.execute("INSERT INTO consumed_receipt_events(event_id,consumed) VALUES(?,?)",
                                (event_id, now))
                self.db.execute("UPDATE supervisors SET heartbeat=? WHERE id=? AND generation=?",
                                (now, supervisor_id, generation))
                self.db.execute("INSERT INTO supervisor_routes VALUES(?,?,?)",
                                (supervisor_id, event_id, now))
                self._audit("receipt_consumed", event_id,
                            {"actor": "trusted-local-worker-event-consume",
                             "event_type": row["event_type"], "generation": generation,
                             "recipient": recipient, "attempt": attempt})
                self._audit("supervisor_event_routed", supervisor_id,
                            {"event_id": event_id, "event_type": row["event_type"]})
                self.db.execute("COMMIT")
                return {"state": "consumed", "supervisor_id": supervisor_id,
                        "generation": generation, "event_id": event_id,
                        "event_type": row["event_type"], "task_id": row["task_id"],
                        "callback_kind": row["kind"], "attempt": attempt,
                        "task_status": row["task_status"], "recipient": recipient,
                        "provider_authenticated": False, "task_authority": False,
                        "task_approved": False}
            except sqlite3.IntegrityError as exc:
                if self.db.in_transaction: self.db.execute("ROLLBACK")
                raise ValueError("worker event consumption replay rejected") from exc
            except Exception:
                if self.db.in_transaction: self.db.execute("ROLLBACK")
                raise

    def confirm_supervisor_event_processing(self, supervisor_id: str, event_id: str, successor_task_id: str, *,
                                           generation: int, recipient: str, token: str) -> dict[str, Any]:
        """Record that an independently approved successor completed for a consumed event.

        This records evidence only. It never approves, schedules, or dispatches a
        task. The local audit actor is an operator-supplied label, not proof of
        human or provider identity.
        """
        if (not isinstance(supervisor_id, str) or not supervisor_id
                or not isinstance(event_id, str) or not event_id or len(event_id) > 193
                or not isinstance(successor_task_id, str) or not successor_task_id or len(successor_task_id) > 193
                or not isinstance(recipient, str) or not recipient or len(recipient) > 254
                or type(generation) is not int or generation < 1
                or not isinstance(token, str) or not 32 <= len(token) <= 1024):
            raise ValueError("invalid processing evidence binding")
        import hashlib, hmac
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                now = self.clock()
                sup = self.db.execute("SELECT * FROM supervisors WHERE id=?", (supervisor_id,)).fetchone()
                if (not sup or sup["revoked"] is not None or sup["generation"] != generation
                        or not hmac.compare_digest(sup["token_hash"], hashlib.sha256(token.encode()).hexdigest())
                        or not self._supervisor_is_live(sup, now)):
                    raise ValueError("authenticated supervisor generation is not active")
                binding = self.db.execute(
                    "SELECT 1 FROM supervisor_recipients WHERE recipient=? AND supervisor_id=? AND enabled=1",
                    (recipient, supervisor_id)).fetchone()
                if not binding:
                    raise ValueError("recipient is not the exact active supervisor binding")
                source = self.db.execute("""
                    SELECT e.id,e.task_id,e.kind,o.delivered,o.delivered_recipient,o.target_recipient,
                           t.project_id,t.supervisor_id,t.supervisor_generation
                    FROM events e JOIN outbox o ON o.id='worker:'||e.id
                    JOIN tasks t ON t.id=e.task_id WHERE e.id=?
                """, (event_id,)).fetchone()
                if (not source or source["supervisor_id"] != supervisor_id
                        or source["supervisor_generation"] != generation
                        or source["project_id"] != sup["project_id"]
                        or source["kind"] not in ("completed", "failed")
                        or source["delivered"] is None or source["delivered_recipient"] != recipient
                        or source["target_recipient"] not in (None, recipient)
                        or not self.db.execute("SELECT 1 FROM consumed_receipt_events WHERE event_id=?", (event_id,)).fetchone()
                        or not self.db.execute("SELECT 1 FROM supervisor_routes WHERE supervisor_id=? AND event_id=?", (supervisor_id, event_id)).fetchone()):
                    raise ValueError("original event is not consumed and delivered for this supervisor generation")

                successor = self.db.execute("""
                    SELECT id,parent_task_id,project_id,status,approval_required,attempts,max_attempts,
                           supervisor_id,supervisor_generation
                    FROM tasks WHERE id=?
                """, (successor_task_id,)).fetchone()
                if (not successor or successor["parent_task_id"] != source["task_id"]
                        or successor["project_id"] != source["project_id"]
                        or successor["supervisor_id"] != supervisor_id
                        or successor["supervisor_generation"] != generation
                        or successor["status"] != "succeeded" or successor["approval_required"]
                        or successor["attempts"] < 1):
                    raise ValueError("successor is not a completed child owned by this supervisor generation")

                approvals = self.db.execute(
                    "SELECT at,details FROM audit WHERE action='task_approved' AND entity_id=? ORDER BY id",
                    (successor_task_id,)).fetchall()
                approval = None
                for record in approvals:
                    try:
                        details = json.loads(record["details"])
                    except (TypeError, ValueError):
                        continue
                    approver = details.get("actor") if isinstance(details, dict) else None
                    if isinstance(approver, str) and approver.strip() and approver != supervisor_id:
                        approval = (approver, record["at"])
                        break
                if not approval:
                    raise ValueError("successor lacks separate audited approval")

                stale_rows = self.db.execute(
                    "SELECT details FROM audit WHERE action='worker_event_stale' AND entity_id=?",
                    (successor_task_id,)).fetchall()
                stale_ids = set()
                for record in stale_rows:
                    try:
                        details = json.loads(record["details"])
                        if isinstance(details, dict) and isinstance(details.get("event_id"), str):
                            stale_ids.add(details["event_id"])
                    except (TypeError, ValueError):
                        pass
                callbacks = []
                for callback in self.db.execute(
                        "SELECT id,kind,payload,received FROM events WHERE task_id=? AND kind='completed' ORDER BY received,id",
                        (successor_task_id,)).fetchall():
                    try:
                        payload = json.loads(callback["payload"])
                    except (TypeError, ValueError):
                        continue
                    if (callback["id"] not in stale_ids and isinstance(payload, dict)
                            and type(payload.get("attempt")) is int
                            and payload["attempt"] == successor["attempts"]):
                        callbacks.append(callback)
                if len(callbacks) != 1:
                    raise ValueError("successor has no unique accepted terminal completion callback")
                callback = callbacks[0]
                if approval[1] > callback["received"]:
                    raise ValueError("separate approval does not precede the terminal callback")
                previous = self.db.execute(
                    "SELECT * FROM supervisor_event_processing WHERE event_id=?", (event_id,)).fetchone()
                expected = (supervisor_id, generation, recipient, successor_task_id, callback["id"],
                            successor["attempts"], approval[0], approval[1], "completed")
                if previous:
                    actual = (previous["supervisor_id"], previous["generation"], previous["recipient"],
                              previous["successor_task_id"], previous["callback_event_id"], previous["attempt"],
                              previous["approver"], previous["approved_at"], previous["outcome"])
                    if actual != expected:
                        raise ValueError("original event already has different processing evidence")
                    self.db.execute("COMMIT")
                    result = dict(previous)
                    result.pop("approver", None)
                    result["approval_audit_present"] = True
                    result.update({"state": "already_confirmed", "provider_authenticated": False,
                                   "task_authority": False})
                    return result
                self.db.execute("""
                    INSERT INTO supervisor_event_processing
                      (event_id,supervisor_id,generation,recipient,successor_task_id,callback_event_id,
                       attempt,approver,approved_at,outcome,recorded)
                    VALUES(?,?,?,?,?,?,?,?,?,'completed',?)
                """, (event_id, supervisor_id, generation, recipient, successor_task_id,
                      callback["id"], successor["attempts"], approval[0], approval[1], now))
                self._audit("supervisor_event_processing_confirmed", event_id,
                            {"actor": supervisor_id, "generation": generation,
                             "successor_task_id": successor_task_id, "attempt": successor["attempts"],
                             "callback_event_id": callback["id"], "outcome": "completed"})
                self.db.execute("COMMIT")
                return {"state": "confirmed", "event_id": event_id,
                        "supervisor_id": supervisor_id, "generation": generation,
                        "successor_task_id": successor_task_id, "callback_event_id": callback["id"],
                        "attempt": successor["attempts"], "approval_audit_present": True,
                        "outcome": "completed", "recorded": now,
                        "provider_authenticated": False, "task_authority": False}
            except sqlite3.IntegrityError as exc:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise ValueError("processing evidence conflicts with an existing event or attempt") from exc
            except Exception:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def route_supervisor_event(self, supervisor_id: str, event_id: str, *, issued: int, signature: str, token: str):
        """Authenticate a supervisor, then resolve only matching authoritative event data."""
        import hashlib, hmac
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                sup=self.db.execute("SELECT * FROM supervisors WHERE id=? AND revoked IS NULL",(supervisor_id,)).fetchone()
                if not sup or not isinstance(token,str) or not 32 <= len(token) <= 1024 or not hmac.compare_digest(sup["token_hash"],hashlib.sha256(token.encode()).hexdigest()): raise ValueError("unknown or revoked supervisor")
                if not self._supervisor_is_live(sup, self.clock()): raise ValueError("supervisor lease expired or inactive")
                if not isinstance(issued,int) or abs(self.clock()-issued)>300: raise ValueError("stale supervisor receipt")
                row=self.db.execute("SELECT e.id,e.task_id,e.kind,e.payload,e.received,o.event_type,t.project_id,t.supervisor_id,t.supervisor_generation FROM events e JOIN outbox o ON o.id='worker:'||e.id JOIN tasks t ON t.id=e.task_id WHERE e.id=?",(event_id,)).fetchone()
                if not row or row["project_id"]!=sup["project_id"] or row["supervisor_id"] != supervisor_id or row["supervisor_generation"] != sup["generation"]: raise ValueError("event is not authoritative for this supervisor generation")
                body=f"{supervisor_id}\n{event_id}\n{row['event_type']}\n{issued}".encode()
                expected=hmac.new(token.encode(),body,hashlib.sha256).hexdigest()
                if not isinstance(signature,str) or not hmac.compare_digest(expected,signature): raise ValueError("supervisor receipt authentication failed")
                self.db.execute("UPDATE supervisors SET heartbeat=? WHERE id=? AND generation=?",(self.clock(),supervisor_id,sup["generation"]))
                self.db.execute("INSERT INTO supervisor_routes VALUES(?,?,?)",(supervisor_id,event_id,self.clock()))
                self._audit("supervisor_event_routed",supervisor_id,{"event_id":event_id,"event_type":row["event_type"]})
                self.db.execute("COMMIT")
                result=dict(row); result["payload"]=json.loads(result["payload"]); result.pop("project_id",None); return result
            except sqlite3.IntegrityError as exc:
                self.db.execute("ROLLBACK"); raise ValueError("supervisor receipt replay rejected") from exc
            except Exception:
                if self.db.in_transaction: self.db.execute("ROLLBACK")
                raise

    def route_verified_supervisor_receipt(self, supervisor_id: str, event_id: str, *, recipient: str, receipt_token: str,
                                          receipt_key: bytes, issued: int, signature: str, token: str):
        """Atomically consume an authenticated SMTP receipt and route its event."""
        import hashlib, hmac
        from .smtp_delivery import verify_receipt
        receipt = verify_receipt(receipt_token, receipt_key)
        if receipt.get("event_id") != event_id or receipt.get("recipient") != recipient:
            raise ValueError("receipt target or event mismatch")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                sup = self.db.execute("SELECT * FROM supervisors WHERE id=? AND revoked IS NULL", (supervisor_id,)).fetchone()
                if not sup or not isinstance(token, str) or not 32 <= len(token) <= 1024 or not hmac.compare_digest(sup["token_hash"], hashlib.sha256(token.encode()).hexdigest()):
                    raise ValueError("unknown or revoked supervisor")
                if not self._supervisor_is_live(sup, self.clock()):
                    raise ValueError("supervisor lease expired or inactive")
                binding = self.db.execute("SELECT 1 FROM supervisor_recipients WHERE recipient=? AND supervisor_id=? AND enabled=1", (recipient, supervisor_id)).fetchone()
                if not binding:
                    raise ValueError("recipient is not bound to this supervisor")
                if not isinstance(issued, int) or abs(self.clock() - issued) > 300:
                    raise ValueError("stale supervisor receipt")
                row = self.db.execute("SELECT e.id,e.task_id,e.kind,e.payload,e.received,o.event_type,t.project_id,t.supervisor_id,t.supervisor_generation FROM events e JOIN outbox o ON o.id='worker:'||e.id JOIN tasks t ON t.id=e.task_id WHERE e.id=?", (event_id,)).fetchone()
                if not row or row["project_id"] != sup["project_id"] or row["supervisor_id"] != supervisor_id or row["supervisor_generation"] != sup["generation"]:
                    raise ValueError("event is not authoritative for this supervisor")
                if receipt.get("event_type") != row["event_type"]:
                    raise ValueError("receipt type mismatch")
                body = f"{supervisor_id}\n{event_id}\n{row['event_type']}\n{issued}".encode()
                expected = hmac.new(token.encode(), body, hashlib.sha256).hexdigest()
                if not isinstance(signature, str) or not hmac.compare_digest(expected, signature):
                    raise ValueError("supervisor receipt authentication failed")
                # Both replay fences commit together, so a wrong-project wake
                # cannot consume a valid mail receipt and races have one winner.
                self.db.execute("INSERT INTO consumed_receipt_events(event_id,consumed) VALUES(?,?)", (event_id, self.clock()))
                self.db.execute("INSERT INTO consumed_receipts(token_id,event_id,consumed) VALUES(?,?,?)", (receipt["token_id"], event_id, self.clock()))
                self.db.execute("UPDATE supervisors SET heartbeat=? WHERE id=? AND generation=?", (self.clock(), supervisor_id, sup["generation"]))
                self.db.execute("INSERT INTO supervisor_routes VALUES(?,?,?)", (supervisor_id, event_id, self.clock()))
                self._audit("receipt_consumed", event_id, {"actor": "trusted-local-receipt", "event_type": row["event_type"]})
                self._audit("supervisor_event_routed", supervisor_id, {"event_id": event_id, "event_type": row["event_type"]})
                self.db.execute("COMMIT")
                result = dict(row); result["payload"] = json.loads(result["payload"]); result.pop("project_id", None)
                return result
            except sqlite3.IntegrityError as exc:
                self.db.execute("ROLLBACK")
                raise ValueError("supervisor receipt replay rejected") from exc
            except Exception:
                if self.db.in_transaction: self.db.execute("ROLLBACK")
                raise

    def authorize_project_write(self, project_id: str, *, actor: str, reason: str, expires_in: int = 86400):
        """Grant time-limited write intent; this is not an isolation guarantee."""
        if not actor.strip() or not reason.strip() or not 1 <= expires_in <= 86400:
            raise ValueError("write authorization requires actor, reason, and expiry within 24 hours")
        project = self.db.execute("SELECT policy FROM projects WHERE id=?", (project_id,)).fetchone()
        if not project: raise ValueError("unknown project")
        if json.loads(project["policy"])["read_only"]:
            raise ValueError("project must be registered writable before authorizing writes")
        now = self.clock()
        self.db.execute("INSERT INTO project_write_authorizations VALUES(?,?,?,?,?) ON CONFLICT(project_id) DO UPDATE SET actor=excluded.actor,reason=excluded.reason,expires=excluded.expires,created=excluded.created",
                        (project_id, actor, reason, now + expires_in, now))
        self._audit("project_write_authorized", project_id, {"actor": actor, "reason": reason, "expires": now + expires_in})

    def revoke_project_write(self, project_id: str, *, actor: str):
        self.db.execute("DELETE FROM project_write_authorizations WHERE project_id=?", (project_id,))
        now = self.clock()
        self.db.execute("UPDATE tasks SET status='cancelled',updated=?,last_error='project write authorization revoked' WHERE project_id=? AND read_only=0 AND status IN ('ready','awaiting_approval')",
                        (now, project_id))
        running = self.db.execute("SELECT id,workflow_id FROM tasks WHERE project_id=? AND read_only=0 AND status='running'", (project_id,)).fetchall()
        for task in running:
            self.db.execute("UPDATE tasks SET status='needs_review',lease_owner=NULL,lease_until=NULL,last_error='project write authorization revoked during dispatch',updated=? WHERE id=?",
                            (now, task["id"]))
            self.db.execute("UPDATE dispatch_intents SET state='ambiguous',claimed=NULL WHERE task_id=?", (task["id"],))
            cancel = getattr(self.worker, "cancel", None)
            if cancel:
                try: cancel(task["id"])
                except Exception as exc: self._audit("workflow_cancel_failed", task["id"], {"error": str(exc)[:500]})
            self._terminate_workflow(task["workflow_id"], "write_authorization_revoked", now)
        self._audit("project_write_revoked", project_id, {"actor": actor})

    def submit(self, project_id: str, intention: str, *, approval_required: bool = True,
               read_only: bool | None = None, max_attempts: int = 3,
               parent_task_id: str | None = None,
               supervisor_id: str | None = None,
               responsibility_work_key: str | None = None,
               workflow_budget: int | None = None, workflow_max_depth: int | None = None,
               workflow_timeout: int | None = None) -> str:
        if not intention.strip() or len(intention) > self.MAX_INTENTION_CHARS: raise ValueError("intention must contain 1–4000 characters")
        if not 1 <= max_attempts <= 10: raise ValueError("max_attempts must be between 1 and 10")
        own_tx = not self.db.in_transaction
        if own_tx: self.db.execute("BEGIN IMMEDIATE")
        try:
            p = self.db.execute("SELECT policy FROM projects WHERE id=?", (project_id,)).fetchone()
            if p is None: raise ValueError(f"unknown project: {project_id}")
            if supervisor_id is not None:
                supervisor = self.db.execute("SELECT * FROM supervisors WHERE id=? AND project_id=?", (supervisor_id, project_id)).fetchone()
                if (not supervisor or supervisor["revoked"] is not None or supervisor["lifecycle"] != "active"
                        or self.clock()-(supervisor["heartbeat"] if supervisor["heartbeat"] is not None else supervisor["created"]) >= self.supervisor_stale_seconds):
                    raise ValueError("new assignment requires an active supervisor for this project")
            responsibility_owner = None
            if responsibility_work_key is not None:
                if supervisor_id is not None:
                    raise ValueError("responsibility work-key attestation requires an unassigned task submission")
                responsibility_owner = self.db.execute("""SELECT o.work_key,o.supervisor_id,o.generation,s.project_id AS owner_project_id
                    FROM responsibility_owners o JOIN responsibilities r ON r.work_key=o.work_key
                      AND r.supervisor_id=o.supervisor_id AND r.generation=o.generation
                    JOIN supervisors s ON s.id=o.supervisor_id
                    WHERE o.work_key=?""", (responsibility_work_key,)).fetchone()
                if not responsibility_owner or responsibility_owner["owner_project_id"] != project_id:
                    raise ValueError("responsibility work key is not owned by the exact active supervisor generation")
                attesting_supervisor = self.db.execute("SELECT * FROM supervisors WHERE id=?",
                    (responsibility_owner["supervisor_id"],)).fetchone()
                if (not attesting_supervisor or attesting_supervisor["generation"] != responsibility_owner["generation"]
                        or attesting_supervisor["revoked"] is not None or attesting_supervisor["lifecycle"] != "active"
                        or self.clock()-(attesting_supervisor["heartbeat"] if attesting_supervisor["heartbeat"] is not None else attesting_supervisor["created"]) >= self.supervisor_stale_seconds):
                    raise ValueError("responsibility submission attestation requires an active current owner generation")
                if responsibility_work_key.startswith("work:") and not responsibility_work_key.startswith(
                        "work:" + project_id.casefold() + ":"):
                    raise ValueError("normalized responsibility work key does not match project")
            depth, workflow_id = 0, None
            if parent_task_id:
                parent = self.db.execute("SELECT project_id,status,workflow_id,depth,supervisor_id,supervisor_generation FROM tasks WHERE id=?", (parent_task_id,)).fetchone()
                if not parent or parent["project_id"] != project_id or parent["status"] != "succeeded":
                    raise ValueError("dependent task requires a succeeded parent in the same project")
                if supervisor_id is not None and supervisor_id != parent["supervisor_id"]:
                    raise ValueError("dependent task must retain its parent's supervisor ownership")
                if parent["supervisor_id"] is not None:
                    owner=self.db.execute("SELECT * FROM supervisors WHERE id=?",(parent["supervisor_id"],)).fetchone()
                    if (not owner or parent["supervisor_generation"] != owner["generation"] or owner["revoked"] is not None or owner["lifecycle"] != "active"
                        or self.clock()-(owner["heartbeat"] if owner["heartbeat"] is not None else owner["created"]) >= self.supervisor_stale_seconds):
                        raise ValueError("dependent assignment requires an active supervisor lease")
                workflow_id, depth = parent["workflow_id"], parent["depth"] + 1
                workflow = self.db.execute("SELECT * FROM workflows WHERE id=?", (workflow_id,)).fetchone()
                count = self.db.execute("SELECT count(*) FROM tasks WHERE workflow_id=?", (workflow_id,)).fetchone()[0]
                if not workflow or workflow["project_id"] != project_id or workflow["state"] != "active":
                    raise ValueError("parent workflow is missing or terminated")
                if depth > workflow["max_depth"]: raise ValueError("workflow depth limit reached")
                if self.clock() >= workflow["deadline"]: raise ValueError("workflow deadline passed")
                if count >= workflow["max_tasks"]: raise ValueError("workflow task budget exhausted")
            project_ro = json.loads(p["policy"])["read_only"]
            task_ro = project_ro if read_only is None else bool(read_only)
            if project_ro and not task_ro: raise ValueError("read-only project cannot accept a writable task")
            if not task_ro:
                grant = self.db.execute("SELECT expires FROM project_write_authorizations WHERE project_id=?", (project_id,)).fetchone()
                if not grant or grant["expires"] <= self.clock():
                    raise ValueError("writable task requires current explicit project authorization")
            tid, now = str(uuid.uuid4()), self.clock()
            if workflow_id is None:
                workflow_id = tid
                budget = self.workflow_budget if workflow_budget is None else workflow_budget
                depth_limit = self.workflow_max_depth if workflow_max_depth is None else workflow_max_depth
                timeout = self.workflow_timeout if workflow_timeout is None else workflow_timeout
                if not 1 <= budget <= self.MAX_WORKFLOW_TASKS or not 0 <= depth_limit <= self.MAX_WORKFLOW_DEPTH or not 1 <= timeout <= self.MAX_WORKFLOW_SECONDS:
                    raise ValueError("workflow limits exceed hard caps")
                self.db.execute("INSERT INTO workflows(id,project_id,max_tasks,max_depth,deadline,state,termination_reason,created,updated) VALUES(?,?,?,?,?,?,?,?,?)",
                                (workflow_id, project_id, budget, depth_limit, now + timeout, "active", None, now, now))
            status = "awaiting_approval" if approval_required else "ready"
            if parent_task_id:
                owner_id, owner_generation = parent["supervisor_id"], parent["supervisor_generation"]
            elif supervisor_id is not None:
                owner_id, owner_generation = supervisor_id, supervisor["generation"]
            else:
                owner_id, owner_generation = None, None
            self.db.execute("INSERT INTO tasks(id,project_id,intention,status,approval_required,read_only,max_attempts,available_at,created,updated,parent_task_id,workflow_id,depth,supervisor_id,supervisor_generation) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (tid, project_id, intention, status, int(approval_required), int(task_ro), max_attempts, now, now, now, parent_task_id, workflow_id, depth, owner_id, owner_generation))
            if responsibility_owner is not None:
                self.db.execute("INSERT INTO task_work_submission_attestations(task_id,work_key,supervisor_id,generation,submitted_at,source) VALUES(?,?,?,?,?,'trusted_local_submit')",
                    (tid, responsibility_owner["work_key"], responsibility_owner["supervisor_id"], responsibility_owner["generation"], now))
            self._audit("task_submitted", tid, {"project_id": project_id, "approval_required": approval_required,
                        "read_only": task_ro, "parent_task_id": parent_task_id,
                        "responsibility_work_key": responsibility_work_key,
                        "responsibility_attestation": "trusted_local_submit" if responsibility_owner is not None else "absent"})
            if own_tx: self.db.execute("COMMIT")
            return tid
        except Exception:
            if own_tx and self.db.in_transaction: self.db.execute("ROLLBACK")
            raise

    def _terminate_workflow(self, workflow_id: str, reason: str, now: float):
        self.db.execute("UPDATE workflows SET state='terminated',termination_reason=?,updated=? WHERE id=? AND state='active'",
                        (reason, now, workflow_id))
        self.db.execute("UPDATE tasks SET status='cancelled',updated=?,last_error=? WHERE workflow_id=? AND status IN ('ready','awaiting_approval')",
                        (now, "workflow terminated: " + reason, workflow_id))
        running = self.db.execute("SELECT id FROM tasks WHERE workflow_id=? AND status='running'", (workflow_id,)).fetchall()
        for task in running:
            self.db.execute("UPDATE tasks SET status='needs_review',lease_owner=NULL,lease_until=NULL,last_error=?,updated=? WHERE id=?",
                            ("workflow terminated during dispatch: " + reason, now, task["id"]))
            self.db.execute("UPDATE dispatch_intents SET state='ambiguous',claimed=NULL WHERE task_id=?", (task["id"],))
            cancel = getattr(self.worker, "cancel", None)
            if cancel:
                try: cancel(task["id"])
                except Exception as exc:
                    self._audit("workflow_cancel_failed", task["id"], {"error": str(exc)[:500]})
        self._audit("workflow_terminated", workflow_id, {"reason": reason})

    def approve(self, task_id: str, *, actor: str = "local-operator"):
        now=self.clock()
        cur = self.db.execute("UPDATE tasks SET status='ready',approval_required=0,updated=? WHERE id=? AND status='awaiting_approval' AND (supervisor_id IS NULL OR EXISTS (SELECT 1 FROM supervisors s WHERE s.id=tasks.supervisor_id AND s.generation=tasks.supervisor_generation AND s.revoked IS NULL AND s.lifecycle='active' AND COALESCE(s.heartbeat,s.created)+?>?))",
                              (now, task_id, self.supervisor_stale_seconds, now))
        if not cur.rowcount: raise ValueError("task is not awaiting approval")
        self._audit("task_approved", task_id, {"actor": actor})

    def stop(self, enabled: bool = True):
        self.db.execute("UPDATE control SET value=? WHERE key='emergency_stop'", ("1" if enabled else "0",))
        self._audit("emergency_stop_" + ("enabled" if enabled else "disabled"))

    def terminate_workflow(self, workflow_id: str, *, actor: str, reason: str):
        if not actor.strip() or not reason.strip(): raise ValueError("actor and termination reason are required")
        own_tx = not self.db.in_transaction
        if own_tx: self.db.execute("BEGIN IMMEDIATE")
        try:
            workflow = self.db.execute("SELECT state FROM workflows WHERE id=?", (workflow_id,)).fetchone()
            if not workflow: raise ValueError("unknown workflow")
            if workflow["state"] == "active": self._terminate_workflow(workflow_id, "operator: " + reason[:200], self.clock())
            self._audit("workflow_terminated_by_operator", workflow_id, {"actor": actor, "reason": reason[:200]})
            if own_tx: self.db.execute("COMMIT")
        except Exception:
            if own_tx and self.db.in_transaction: self.db.execute("ROLLBACK")
            raise

    def ingest_event(self, event_id: str, task_id: str, kind: str, payload: dict[str, Any] | None = None,
                     *, reconcile: bool = True) -> bool:
        with self._lock:
            return self._ingest_event(event_id, task_id, kind, payload, reconcile=reconcile)

    def _ingest_event(self, event_id: str, task_id: str, kind: str, payload: dict[str, Any] | None = None,
                      *, reconcile: bool = True) -> bool:
        if kind not in ("completed", "failed"): raise ValueError("event kind must be completed or failed")
        if not isinstance(event_id, str) or not event_id or len(event_id) > 193: raise ValueError("event id must be 1..193 characters")
        payload = payload or {}
        if not isinstance(payload, dict): raise ValueError("event payload must be an object")
        if len(json.dumps(payload, sort_keys=True).encode("utf-8")) > self.MAX_EVENT_BYTES:
            raise ValueError("event payload exceeds the 1 MB limit")
        now = self.clock()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            accepted = False
            task = self.db.execute("SELECT status,attempts,max_attempts,lease_until,workflow_id,supervisor_id,supervisor_generation FROM tasks WHERE id=?", (task_id,)).fetchone()
            if not task: raise ValueError("unknown task")
            try:
                self.db.execute("INSERT INTO events VALUES(?,?,?,?,?)", (event_id, task_id, kind, json.dumps(payload, sort_keys=True), now))
            except sqlite3.IntegrityError:
                self._audit("duplicate_event_ignored", task_id, {"event_id": event_id})
                self.db.execute("COMMIT"); return False
            # Adapter callbacks are fenced to the attempt that produced them. A
            # late result from an earlier retry must never finish the new lease.
            event_attempt = payload.get("attempt")
            owner_current = True
            if task["supervisor_id"] is not None:
                owner = self.db.execute("SELECT * FROM supervisors WHERE id=?", (task["supervisor_id"],)).fetchone()
                owner_current = bool(owner and task["supervisor_generation"] == owner["generation"]
                                     and self._supervisor_is_live(owner, now, allow_recovery=True))
            if (task["status"] == "running" and task["lease_until"] is not None and task["lease_until"] > now and owner_current
                    and (event_attempt is None or event_attempt == task["attempts"])):
                accepted = True
                if kind == "completed":
                    decision = payload.get("decision")
                    if decision not in (None, "continue", "stop", "needs_review"):
                        raise ValueError("invalid completion decision")
                    resolved_decision = decision or "continue"
                    resolved_status = "needs_review" if resolved_decision == "needs_review" else "succeeded"
                    self.db.execute("UPDATE tasks SET status=?,decision=?,lease_owner=NULL,lease_until=NULL,updated=? WHERE id=?",
                                    (resolved_status, resolved_decision, now, task_id))
                    # A structured decision may define bounded dependent work.
                    steps = payload.get("next_steps", []) if resolved_decision == "continue" else []
                    if not isinstance(steps, list) or len(steps) > 10:
                        raise ValueError("next_steps must be a list of at most 10 items")
                    workflow = self.db.execute("SELECT * FROM workflows WHERE id=?", (task["workflow_id"],)).fetchone()
                    task_count = self.db.execute("SELECT count(*) FROM tasks WHERE workflow_id=?", (task["workflow_id"],)).fetchone()[0]
                    if self.clock() >= workflow["deadline"]:
                        self._terminate_workflow(task["workflow_id"], "deadline_exceeded", now)
                    elif resolved_decision == "stop":
                        self._terminate_workflow(task["workflow_id"], "worker_stop", now)
                    elif resolved_decision == "needs_review":
                        self._terminate_workflow(task["workflow_id"], "needs_review", now)
                    elif workflow["state"] != "active":
                        self._audit("workflow_descendants_rejected", task["workflow_id"], {"reason": workflow["termination_reason"]})
                    elif self.db.execute("SELECT depth FROM tasks WHERE id=?", (task_id,)).fetchone()[0] >= workflow["max_depth"] and steps:
                        self._terminate_workflow(task["workflow_id"], "depth_limit", now)
                    elif task_count + len(steps) > workflow["max_tasks"]:
                        self._terminate_workflow(task["workflow_id"], "task_budget_exhausted", now)
                    owner_id=self.db.execute("SELECT supervisor_id FROM tasks WHERE id=?",(task_id,)).fetchone()[0]
                    owner_live=True
                    if owner_id:
                        owner=self.db.execute("SELECT * FROM supervisors WHERE id=?",(owner_id,)).fetchone()
                        owner_live=bool(owner and self.db.execute("SELECT supervisor_generation FROM tasks WHERE id=?",(task_id,)).fetchone()[0] == owner["generation"] and owner["revoked"] is None and owner["lifecycle"]=="active"
                            and self.clock()-(owner["heartbeat"] if owner["heartbeat"] is not None else owner["created"]) < self.supervisor_stale_seconds)
                        if not owner_live and steps:
                            self._audit("supervisor_descendants_held",owner_id,{"parent_task_id":task_id,"reason":"supervisor lease inactive"})
                    active_workflow=self.db.execute("SELECT state FROM workflows WHERE id=?", (task["workflow_id"],)).fetchone()[0] == "active"
                    for step in steps if active_workflow and owner_live else []:
                        if not isinstance(step, dict) or set(step) - {"intention", "approval_required", "read_only"} or not isinstance(step.get("intention"), str) or not step["intention"].strip() or len(step["intention"]) > 2000:
                            raise ValueError("each next step needs an intention and supported options")
                        preapproved = (self.allow_preapproved_read_only_steps and
                                       step.get("approval_required") is False and
                                       step.get("read_only", True) is True)
                        self.submit(self.db.execute("SELECT project_id FROM tasks WHERE id=?", (task_id,)).fetchone()[0],
                                    step["intention"], approval_required=not preapproved,
                                    read_only=True, parent_task_id=task_id)
                    self._audit("task_decided", task_id, {"decision": resolved_decision, "status": resolved_status, "scheduled_steps": len(steps)})
                else:
                    # A launched adapter may have made partial or unobservable
                    # progress. Retrying a failure callback is unsafe without a
                    # proof that dispatch never started.
                    self.db.execute("UPDATE tasks SET status='needs_review',lease_owner=NULL,lease_until=NULL,last_error=?,updated=? WHERE id=?",
                                    (str(payload.get("error", "worker reported failure"))[:1000], now, task_id))
                    self.db.execute("UPDATE dispatch_intents SET state='ambiguous',claimed=NULL WHERE task_id=?", (task_id,))
                    self._audit("dispatch_ambiguous", task_id, {"reason": "worker_failure_event"})
                    self._terminate_workflow(task["workflow_id"], "worker_failure", now)
            else:
                self._audit("worker_event_stale", task_id, {"event_id": event_id, "kind": kind,
                            "attempt": event_attempt, "current_attempt": task["attempts"]})
            if accepted:
                decision = payload.get("decision")
                # Routine worker progress stays internal. Only escalations,
                # explicit stop decisions, or explicitly supervisor-required
                # completions are eligible for external notification.
                notify = (task["supervisor_id"] is not None or kind == "failed" or decision in ("stop", "needs_review")
                          or payload.get("supervisor_required") is True)
                if notify:
                    event_type = "worker.escalation" if kind == "failed" or decision == "needs_review" else "worker.supervisor_decision"
                    self.db.execute("INSERT OR IGNORE INTO outbox(id,event_type,payload,created) VALUES(?,?,?,?)",
                                    ("worker:" + event_id, event_type,
                                     json.dumps({"event_id": event_id, "task_id": task_id, "payload": payload}, sort_keys=True), now))
            self._audit("worker_event_ingested", task_id, {"event_id": event_id, "kind": kind})
            self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK"); raise
        # Stale callbacks are recorded for audit but must not wake reconciliation
        # (which could launch unrelated eligible work). Only an exact current
        # callback can trigger the normal handoff path.
        if accepted and reconcile:
            self.reconcile()
        # Terminal callbacks never authorize deletion. The operator must record
        # exact-attempt inactivity evidence, then request cleanup explicitly.
        return accepted

    def consume_receipt(self, event_id: str, token_id: str, *, expected_type: str, actor: str = "local-receipt") -> dict[str, Any]:
        """Resolve an authenticated receipt against authoritative local event data, once."""
        if not isinstance(event_id, str) or not event_id or len(event_id) > 200 or not isinstance(token_id, str) or not token_id or len(token_id) > 128:
            raise ValueError("invalid receipt identity")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute("SELECT e.id,e.task_id,e.kind,e.payload,e.received,o.event_type FROM events e JOIN outbox o ON o.id='worker:'||e.id WHERE e.id=?", (event_id,)).fetchone()
                if not row: raise ValueError("receipt event is missing or not supervisor-notifiable")
                if row["event_type"] != expected_type: raise ValueError("receipt event type mismatch")
                # Deduplicate by authoritative event identity, not just token.
                # Reissuing a valid receipt for the same event cannot reset ack state.
                self.db.execute("INSERT INTO consumed_receipt_events(event_id,consumed) VALUES(?,?)", (event_id, self.clock()))
                self.db.execute("INSERT INTO consumed_receipts(token_id,event_id,consumed) VALUES(?,?,?)", (token_id, event_id, self.clock()))
                self._audit("receipt_consumed", event_id, {"actor": actor, "event_type": row["event_type"]})
                self.db.execute("COMMIT")
                result = dict(row); result["payload"] = json.loads(result["payload"])
                return result
            except sqlite3.IntegrityError as exc:
                self.db.execute("ROLLBACK")
                raise ValueError("receipt event already acknowledged or token replay rejected") from exc
            except Exception:
                if self.db.in_transaction: self.db.execute("ROLLBACK")
                raise

    def _retry(self, task_id, attempts, maximum, message):
        now = self.clock()
        status, available = ("failed", now) if attempts >= maximum else ("ready", now + min(3600, 2 ** max(0, attempts - 1)))
        self.db.execute("UPDATE tasks SET status=?,available_at=?,lease_owner=NULL,lease_until=NULL,last_error=?,updated=? WHERE id=?",
                        (status, available, message[:1000], now, task_id))
        self.db.execute("UPDATE dispatch_intents SET state='retry',delivered=NULL WHERE task_id=?", (task_id,))
        self.db.execute("UPDATE dispatch_intents SET claimed=NULL WHERE task_id=?", (task_id,))

    def reconcile(self, *, owner: str | None = None) -> list[str]:
        """Create durable intents transactionally, then deliver pending intents."""
        with self._lock:
            return self._reconcile(owner=owner)

    def _reconcile(self, *, owner: str | None = None) -> list[str]:
        owner = owner or f"local-{uuid.uuid4()}"
        # Reaping runs on the existing local reconciliation cadence. It does
        # not renew leases; only the authenticated supervisor path can do so.
        self._reap_supervisors(actor="local-reconciliation-cadence")
        now = self.clock()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if self.db.execute("SELECT value FROM control WHERE key='emergency_stop'").fetchone()[0] == "1":
                self.db.execute("COMMIT"); return []
            unauthorized = self.db.execute("SELECT DISTINCT t.workflow_id FROM tasks t LEFT JOIN project_write_authorizations a ON a.project_id=t.project_id WHERE t.read_only=0 AND t.status IN ('ready','awaiting_approval','running') AND (a.expires IS NULL OR a.expires<=?)", (now,)).fetchall()
            for workflow in unauthorized:
                self._terminate_workflow(workflow["workflow_id"], "write_authorization_expired", now)
            expired_workflows = self.db.execute("SELECT id FROM workflows WHERE state='active' AND deadline<=?", (now,)).fetchall()
            for workflow in expired_workflows:
                self._terminate_workflow(workflow["id"], "deadline_exceeded", now)
            expired = self.db.execute("SELECT id,attempts,max_attempts,workflow_id FROM tasks WHERE status='running' AND lease_until<=?", (now,)).fetchall()
            for r in expired:
                if not self.dry_run:
                    # Once real dispatch may have started, replay cannot be proven safe.
                    self.db.execute("UPDATE tasks SET status='needs_review',lease_owner=NULL,lease_until=NULL,last_error='real dispatch outcome is ambiguous',updated=? WHERE id=?", (now,r["id"]))
                    self.db.execute("UPDATE dispatch_intents SET state='ambiguous',claimed=NULL WHERE task_id=?", (r["id"],))
                    self._audit("dispatch_ambiguous",r["id"],{})
                    self._terminate_workflow(r["workflow_id"], "task_lease_expired", now)
                else: self._retry(r["id"], r["attempts"], r["max_attempts"], "worker lease expired")
            if self.dry_run:
                self.db.execute("UPDATE dispatch_intents SET state='pending',claimed=NULL WHERE state='dispatching' AND claimed<=?", (now-self.lease_seconds,))
            # Recover dispatch intents left pending by a process crash, preserving their stable idempotency key.
            active = self.db.execute("SELECT count(*) FROM tasks WHERE status='running'").fetchone()[0]
            remaining = (self.max_dispatches - self._dispatch_count) if self.max_dispatches is not None else self.max_concurrency
            slots = max(0, min(self.max_concurrency-active, remaining))
            rows = self.db.execute("SELECT t.*,p.root,CASE WHEN a.expires>? THEN 1 ELSE 0 END AS write_authorized FROM tasks t JOIN projects p ON p.id=t.project_id JOIN workflows w ON w.id=t.workflow_id LEFT JOIN project_write_authorizations a ON a.project_id=p.id LEFT JOIN supervisors s ON s.id=t.supervisor_id WHERE t.status='ready' AND t.available_at<=? AND w.state='active' AND w.deadline>? AND (t.supervisor_id IS NULL OR (t.supervisor_generation=s.generation AND s.revoked IS NULL AND s.lifecycle='active' AND COALESCE(s.heartbeat,s.created)+?>?)) ORDER BY t.created LIMIT ?", (now, now, now, self.supervisor_stale_seconds, now, slots)).fetchall()
            for r in rows:
                claimed_task = self.db.execute("UPDATE tasks SET status='running',attempts=attempts+1,lease_owner=?,lease_until=?,updated=? WHERE id=? AND status='ready' AND EXISTS (SELECT 1 FROM workflows w WHERE w.id=tasks.workflow_id AND w.state='active' AND w.deadline>?)",
                                (owner, now+self.lease_seconds, now, r["id"], now)).rowcount
                if not claimed_task: continue
                self.db.execute("INSERT INTO dispatch_intents(task_id,intent_key,state,created) VALUES(?,?,?,?) ON CONFLICT(task_id) DO UPDATE SET state='pending',created=excluded.created",
                                (r["id"], r["id"], "pending", now))
            self.db.execute("COMMIT")
        except Exception:
            self.db.execute("ROLLBACK"); raise
        if self.fault_hook: self.fault_hook("after_intent_commit")
        out = self.db.execute("SELECT t.*,p.root,d.intent_key,CASE WHEN a.expires>? THEN 1 ELSE 0 END AS write_authorized FROM dispatch_intents d JOIN tasks t ON t.id=d.task_id JOIN projects p ON p.id=t.project_id LEFT JOIN project_write_authorizations a ON a.project_id=p.id WHERE d.state='pending' AND t.status='running' ORDER BY d.created", (self.clock(),)).fetchall()
        dispatched=[]
        for r in out:
            # Keep this transaction open through the adapter's synchronous launch
            # handoff. Termination either commits first (and suppresses launch), or
            # waits until launch is recorded and then fences it as ambiguous.
            self.db.execute("BEGIN IMMEDIATE")
            claimed = self.db.execute("UPDATE dispatch_intents SET state='dispatching',claimed=? WHERE task_id=? AND state='pending'", (self.clock(),r["id"])).rowcount
            if not claimed:
                self.db.execute("COMMIT")
                continue
            try:
                now = self.clock()
                workflow = self.db.execute("SELECT w.* FROM workflows w JOIN tasks t ON t.workflow_id=w.id WHERE t.id=?", (r["id"],)).fetchone()
                task_state = self.db.execute("SELECT status,approval_required,read_only FROM tasks WHERE id=?", (r["id"],)).fetchone()
                stopped = self.db.execute("SELECT value FROM control WHERE key='emergency_stop'").fetchone()[0] == "1"
                auth = self.db.execute("SELECT expires FROM project_write_authorizations WHERE project_id=?", (r["project_id"],)).fetchone() if not r["read_only"] else True
                supervisor_live=self._supervisor_assignment_active(r["id"],now)
                permitted = (workflow and workflow["state"] == "active" and workflow["deadline"] > now
                             and workflow["dispatch_count"] < workflow["max_tasks"] and task_state
                             and task_state["status"] == "running" and not task_state["approval_required"]
                             and not stopped and supervisor_live and (r["read_only"] or (auth and auth["expires"] > now)))
                if not permitted:
                    self.db.execute("UPDATE dispatch_intents SET state='suppressed',claimed=NULL WHERE task_id=?", (r["id"],))
                    self.db.execute("UPDATE tasks SET status='cancelled',lease_owner=NULL,lease_until=NULL,last_error='dispatch suppressed by final safety fence',updated=? WHERE id=? AND status='running'", (now, r["id"]))
                    if workflow and workflow["state"] == "active":
                        reason = "emergency_stop" if stopped else "write_authorization_expired" if not r["read_only"] and not (auth and auth["expires"] > now) else "dispatch_fence_rejected"
                        self._terminate_workflow(workflow["id"], reason, now)
                    self.db.execute("COMMIT")
                    continue
                self.db.execute("UPDATE workflows SET dispatch_count=dispatch_count+1,updated=? WHERE id=?", (now, workflow["id"]))
                self._dispatch_count += 1
                # Commit attempt classification with the durable dispatch
                # ambiguity marker before opening the final launch fence.
                classification = "dry_run" if self.dry_run else ("process_free" if getattr(self.worker, "process_free", False) is True else "intent")
                self.db.execute("INSERT INTO worker_attempt_execution(task_id,attempt,generation,classification,updated,detail) VALUES(?,?,?,?,?,?) ON CONFLICT(task_id,attempt,generation) DO UPDATE SET classification=excluded.classification,updated=excluded.updated,detail=excluded.detail",
                                (r["id"], r["attempts"], r["supervisor_generation"] or 1, classification, now, "explicit adapter process_free declaration" if classification == "process_free" else "durable pre-dispatch intent"))
                # Persist ambiguity before crossing the process boundary. A hard
                # supervisor crash after this point must never make the intent
                # replayable, even if the launch-fence transaction rolls back.
                self.db.execute("COMMIT")
                self.db.execute("BEGIN IMMEDIATE")
                workflow = self.db.execute("SELECT * FROM workflows WHERE id=?", (workflow["id"],)).fetchone()
                task_state = self.db.execute("SELECT status,approval_required FROM tasks WHERE id=?", (r["id"],)).fetchone()
                now = self.clock()
                stopped = self.db.execute("SELECT value FROM control WHERE key='emergency_stop'").fetchone()[0] == "1"
                auth = self.db.execute("SELECT expires FROM project_write_authorizations WHERE project_id=?", (r["project_id"],)).fetchone() if not r["read_only"] else True
                supervisor_live=self._supervisor_assignment_active(r["id"],now)
                if (not workflow or workflow["state"] != "active" or workflow["deadline"] <= now
                        or not task_state or task_state["status"] != "running" or task_state["approval_required"]
                        or stopped or not supervisor_live or (not r["read_only"] and not (auth and auth["expires"] > now))):
                    if workflow and workflow["state"] == "active" and task_state and task_state["status"] == "running":
                        self.db.execute("UPDATE dispatch_intents SET state='suppressed',claimed=NULL WHERE task_id=? AND state='dispatching'", (r["id"],))
                        self.db.execute("UPDATE tasks SET status='cancelled',lease_owner=NULL,lease_until=NULL,last_error='launch fence rejected dispatch',updated=? WHERE id=? AND status='running'", (now, r["id"]))
                        if stopped or (not r["read_only"] and not (auth and auth["expires"] > now)):
                            reason = "emergency_stop" if stopped else "write_authorization_expired"
                            self._terminate_workflow(workflow["id"], reason, now)
                    self.db.execute("COMMIT")
                    continue
                task = {"id":r["id"], "attempt":r["attempts"], "generation":r["supervisor_generation"] or 1, "idempotency_key":r["intent_key"], "project_id":r["project_id"], "project_root":r["root"],
                        "intention":r["intention"], "read_only":bool(r["read_only"]), "write_authorized":bool(r["write_authorized"]), "dry_run":self.dry_run,
                        "project_snapshot":self.project_snapshot(r["project_id"]) }
                # The classification above committed before opening this
                # final launch fence; no missing PID row is treated as proof.
                if not self.dry_run: self.worker.dispatch(task)
                if self.fault_hook: self.fault_hook("after_external_dispatch")
                self.db.execute("UPDATE dispatch_intents SET state='delivered',delivered=?,claimed=NULL WHERE task_id=? AND state='dispatching'", (self.clock(),r["id"]))
                if self.dry_run:
                    self.db.execute("UPDATE tasks SET status='dry_run',lease_owner=NULL,lease_until=NULL,updated=? WHERE id=?", (self.clock(),r["id"]))
                self._audit("task_dispatched" if not self.dry_run else "task_dry_run", r["id"], {"owner":owner,"dry_run":self.dry_run})
                self.db.execute("COMMIT")
                dispatched.append(r["id"])
            except Exception as e:
                # Once claimed for delivery, even a thrown exception may follow
                # a partial external side effect. Do not automatically replay.
                self.db.execute("UPDATE tasks SET status='needs_review',lease_owner=NULL,lease_until=NULL,last_error=?,updated=? WHERE id=?",
                                (str(e)[:1000], self.clock(), r["id"]))
                self.db.execute("UPDATE dispatch_intents SET state='ambiguous',claimed=NULL WHERE task_id=?", (r["id"],))
                self._audit("dispatch_ambiguous",r["id"],{"error":str(e)[:1000]})
                self._terminate_workflow(r["workflow_id"], "dispatch_exception", self.clock())
                self.db.execute("COMMIT")
            except BaseException:
                # Test hooks and orderly interpreter exits model a hard stop; keep
                # the already committed dispatching marker and release the lock.
                if self.db.in_transaction: self.db.execute("ROLLBACK")
                raise
        # Periodically retry only terminal attempts with durable explicit
        # inactivity evidence. Ambiguous/orphaned tasks remain untouched.
        with self._lock:
            resource_cleanup.recover_verified(self, automatic=self.automatic_worker_cleanup)
        return dispatched

    def get_task(self, task_id):
        row=self.db.execute("SELECT * FROM tasks WHERE id=?",(task_id,)).fetchone()
        return dict(row) if row else None

    def snapshot(self):
        return {"emergency_stop":self.db.execute("SELECT value FROM control WHERE key='emergency_stop'").fetchone()[0]=="1",
                "projects":[dict(r) for r in self.db.execute("SELECT * FROM projects ORDER BY id")],
                "tasks":[dict(r) for r in self.db.execute("SELECT * FROM tasks ORDER BY created")],
                "events":[dict(r) for r in self.db.execute("SELECT * FROM events ORDER BY received")],
                "dispatch_intents":[dict(r) for r in self.db.execute("SELECT * FROM dispatch_intents ORDER BY created")],
                "outbox":[dict(r) for r in self.db.execute("SELECT * FROM outbox ORDER BY created")],
                "workflows":[dict(r) for r in self.db.execute("SELECT * FROM workflows ORDER BY created")],
                "write_authorizations":[dict(r) for r in self.db.execute("SELECT * FROM project_write_authorizations ORDER BY created")],
                "audit":[dict(r) for r in self.db.execute("SELECT * FROM audit ORDER BY id")], "dry_run":self.dry_run}
