"""Synthetic bounded supervisor obligation and alert transition coverage."""
import hashlib
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stdout
from io import StringIO

from lido_orchestrator import execution_lease
from lido_orchestrator import process_observation
from lido_orchestrator import supervisor_operations
from lido_orchestrator.engine import Engine
from lido_orchestrator.smtp_delivery import SMTPOutboxAdapter, parse_config


class SyntheticSMTP:
    messages=[]
    def __init__(self,*args,**kwargs): pass
    def __enter__(self): return self
    def __exit__(self,*args): return False
    def ehlo(self): pass
    def login(self,*args): pass
    def send_message(self,message,**kwargs): type(self).messages.append(message); return None


class SupervisorOperationsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.now = [20_000.0]
        self.engine = Engine(Path(self.temp.name) / "synthetic.sqlite3", clock=lambda: self.now[0])
        self.token = "synthetic-supervisor-token-0123456789"
        self.supervisor = "sup-fixture"
        self.generation = 2
        digest = hashlib.sha256(self.token.encode()).hexdigest()
        self.engine.db.execute("INSERT INTO projects VALUES(?,?,?,?)",
            ("fixture", self.temp.name, json.dumps({"read_only": True}), self.now[0]))
        self.engine.db.execute("""INSERT INTO supervisors
            (id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since)
            VALUES(?,?,?,?,?,NULL,?,?,'active',?)""",
            (self.supervisor, "fixture", "label-is-not-authority", digest,
             self.now[0], self.generation, self.now[0], self.now[0]))

    def tearDown(self):
        self.engine.close()
        self.temp.cleanup()

    def task(self, *, status="needs_review", attempt=1):
        task_id = self.engine.submit("fixture", "synthetic task", approval_required=False,
            read_only=True, supervisor_id=self.supervisor)
        self.engine.db.execute("UPDATE tasks SET status=?,attempts=?,updated=? WHERE id=?",
                               (status, attempt, self.now[0], task_id))
        return task_id

    def register_work(self, work_id="work-1"):
        key = "work:fixture:" + work_id
        self.engine.db.execute("INSERT INTO responsibility_owners VALUES(?,?,?,?)",
            (key,self.supervisor,self.generation,self.now[0]))
        self.engine.db.execute("INSERT INTO responsibilities(supervisor_id,generation,work_key,description,created,updated) VALUES(?,?,?,?,?,?)",
            (self.supervisor,self.generation,key,"synthetic normalized work",self.now[0],self.now[0]))
        return key

    def actionable_work_task(self, work_id="actionable"):
        key = self.register_work(work_id)
        task_id = self.engine.submit("fixture", "synthetic declared work", approval_required=False,
            read_only=True, responsibility_work_key=key)
        self.engine.link_supervisor_task(self.supervisor, self.generation, self.token, task_id, key)
        return task_id

    def test_exact_generation_ambiguity_and_overdue_result_alert_transitions_dedupe(self):
        task_id = self.task()
        self.engine.db.execute("INSERT INTO dispatch_intents(task_id,intent_key,state,created) VALUES(?,?,?,?)",
                               (task_id, task_id, "ambiguous", self.now[0] - 5000))
        self.engine.db.execute("INSERT INTO worker_attempt_execution VALUES(?,?,?,?,?,?)",
            (task_id, 1, self.generation, "ambiguous", self.now[0] - 5000, "synthetic"))
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("event-exact", task_id, "failed", json.dumps({"attempt": 1, "generation": 2}), self.now[0] - 5000))

        snapshot = self.engine.classify_supervisor_obligations(self.supervisor, self.generation,
            overdue_seconds=1000)
        kinds = [item["kind"] for item in snapshot["obligations"]]
        self.assertIn("ambiguous_attempt", kinds)
        self.assertIn("overdue_unreviewed_worker_result", kinds)
        lease = execution_lease.acquire(self.engine.db, self.supervisor, generation=self.generation,
            token=self.token, ttl_seconds=120, now=self.now[0])
        first = self.engine.transition_supervisor_alerts(self.supervisor, self.generation, self.token,
            lease=lease, overdue_seconds=1000)
        self.now[0] += 1
        second = self.engine.transition_supervisor_alerts(self.supervisor, self.generation, self.token,
            lease=lease, overdue_seconds=1000)
        self.assertEqual(2, first["created_or_updated"])
        self.assertEqual(0, second["created_or_updated"])
        self.assertEqual(2, self.engine.db.execute("SELECT count(*) FROM supervisor_obligation_transitions").fetchone()[0])
        self.assertFalse(first["snapshot_complete"])
        self.assertEqual(0, second["resolved"], "incomplete evidence cannot resolve alerts")
        self.assertEqual(2, self.engine.db.execute("SELECT count(*) FROM supervisor_obligation_alerts WHERE state='active'").fetchone()[0])
        execution_lease.release(self.engine.db, lease, token=self.token, now=self.now[0])

    def test_terminal_callback_kind_must_match_current_engine_terminal_state(self):
        task_id=self.task(status="succeeded")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("mismatched-terminal",task_id,"failed",json.dumps({"attempt":1,"generation":self.generation}),self.now[0]-5000))
        snapshot=self.engine.classify_supervisor_obligations(self.supervisor,self.generation,overdue_seconds=100)
        self.assertIn(f"terminal_event_status_mismatch:{task_id}:{self.generation}:1",snapshot["unknown"])
        self.assertNotIn("overdue_unreviewed_worker_result",[item["kind"] for item in snapshot["obligations"]])

    def test_missing_generation_is_unknown_and_not_treated_as_absent_or_reviewed(self):
        task_id = self.task(status="succeeded")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("legacy-event", task_id, "completed", json.dumps({"attempt": 1}), self.now[0] - 9000))
        result = self.engine.classify_supervisor_obligations(self.supervisor, self.generation,
            overdue_seconds=1)
        self.assertEqual("partial", result["state"])
        self.assertIn(f"terminal_result_evidence_unknown:{task_id}:2:1", result["unknown"])
        self.assertFalse(any(item["kind"] == "overdue_result_review_confirmation_missing" for item in result["obligations"]))
        alerts = self.engine.supervisor_alerts(self.supervisor, self.generation)
        self.assertEqual([], alerts["alerts"])
        duplicate_id = self.task(status="succeeded")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("duplicate-json", duplicate_id, "completed",
             '{"attempt":1,"generation":2,"generation":2}', self.now[0]-9000))
        duplicate = self.engine.classify_supervisor_obligations(self.supervisor, self.generation, overdue_seconds=1)
        self.assertIn(f"terminal_result_evidence_unknown:{duplicate_id}:2:1", duplicate["unknown"])
        self.assertFalse(any(item["evidence"].get("event_id") == "duplicate-json" for item in duplicate["obligations"]))

    def test_due_result_uses_fixed_deadline_and_future_or_invalid_times_stay_unknown(self):
        due_task = self.task(status="succeeded")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("evt-due-boundary", due_task, "completed",
             json.dumps({"attempt": 1, "generation": 2}), self.now[0]-10))
        early_task = self.task(status="failed")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("evt-before-boundary", early_task, "failed",
             json.dumps({"attempt": 1, "generation": 2}), self.now[0]-9.999))
        future_task = self.task(status="succeeded")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("evt-future", future_task, "completed",
             json.dumps({"attempt": 1, "generation": 2}), self.now[0]+1))
        invalid_task = self.task(status="succeeded")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("evt-invalid-time", invalid_task, "completed",
             json.dumps({"attempt": 1, "generation": 2}), float("inf")))
        result = self.engine.classify_supervisor_obligations(self.supervisor, self.generation, overdue_seconds=10)
        due = next(item for item in result["obligations"] if item["key"] == "unreviewed-result:evt-due-boundary:2:1")
        self.assertEqual(self.now[0], due["evidence"]["due_at"])
        self.assertEqual(10, due["evidence"]["age_seconds"])
        self.assertFalse(any(item["evidence"].get("event_id") == "evt-before-boundary" for item in result["obligations"]))
        self.assertIn("terminal_event_timestamp_in_future:evt-future:2:1", result["unknown"])
        self.assertIn("terminal_event_timestamp_invalid:evt-invalid-time:2:1", result["unknown"])

    def test_invocation_heartbeat_does_not_create_or_renew_an_absent_supervisor(self):
        before = self.engine.db.execute("SELECT count(*) FROM supervisors").fetchone()[0]
        with self.assertRaisesRegex(ValueError, "heartbeat rejected"):
            self.engine.supervisor_heartbeat("missing-supervisor", token=self.token, generation=1)
        self.assertEqual(before, self.engine.db.execute("SELECT count(*) FROM supervisors").fetchone()[0])
        rejected = self.engine.invoke_supervisor_operations(self.supervisor, self.generation, "short",
            deadline_seconds=20, lease_seconds=10)
        self.assertIsNone(rejected["heartbeat"])
        self.assertIn("token length", rejected["authorization_blockers"][0])
        stored = self.engine.db.execute("SELECT heartbeat FROM supervisors WHERE id=?", (self.supervisor,)).fetchone()[0]
        self.assertEqual(self.now[0], stored)

    def test_bad_token_and_revoked_generation_do_not_renew_heartbeat(self):
        old_heartbeat = self.now[0] - 10
        self.engine.db.execute("UPDATE supervisors SET heartbeat=? WHERE id=?", (old_heartbeat, self.supervisor))
        bad = self.engine.invoke_supervisor_operations(self.supervisor, self.generation,
            "synthetic-supervisor-token-wrong-123456", deadline_seconds=20, lease_seconds=10)
        self.assertIsNone(bad["heartbeat"])
        self.assertIsNone(bad["lease"])
        self.assertEqual(old_heartbeat, self.engine.db.execute(
            "SELECT heartbeat FROM supervisors WHERE id=?", (self.supervisor,)).fetchone()[0])
        self.engine.db.execute("UPDATE supervisors SET revoked=? WHERE id=?", (self.now[0], self.supervisor))
        revoked = self.engine.invoke_supervisor_operations(self.supervisor, self.generation, self.token,
            deadline_seconds=20, lease_seconds=10)
        self.assertIsNone(revoked["heartbeat"])
        self.assertIsNone(revoked["lease"])
        self.assertEqual(old_heartbeat, self.engine.db.execute(
            "SELECT heartbeat FROM supervisors WHERE id=?", (self.supervisor,)).fetchone()[0])

    def test_heartbeat_lock_wait_uses_post_lock_time_and_rolls_back_expired_identity(self):
        prior = self.engine.db.execute("SELECT heartbeat FROM supervisors WHERE id=?",
            (self.supervisor,)).fetchone()[0]
        blocker = sqlite3.connect(self.engine.db_path, timeout=1, isolation_level=None)
        blocker.execute("BEGIN IMMEDIATE")
        attempted = threading.Event()
        self.engine.db.set_trace_callback(
            lambda sql: attempted.set() if sql.upper().startswith("BEGIN IMMEDIATE") else None)
        outcome = []
        def run():
            try:
                outcome.append(self.engine.supervisor_heartbeat(self.supervisor,
                    token=self.token, generation=self.generation))
            except Exception as exc:
                outcome.append(exc)
        thread = threading.Thread(target=run)
        thread.start()
        self.assertTrue(attempted.wait(5))
        self.now[0] += self.engine.supervisor_inactive_seconds + 1
        blocker.commit()
        thread.join(10)
        self.engine.db.set_trace_callback(None)
        blocker.close()
        self.assertFalse(thread.is_alive())
        self.assertEqual(1, len(outcome))
        self.assertIsInstance(outcome[0], ValueError)
        self.assertIn("heartbeat rejected", str(outcome[0]))
        stored = self.engine.db.execute("SELECT heartbeat FROM supervisors WHERE id=?",
            (self.supervisor,)).fetchone()[0]
        self.assertEqual(prior, stored)
        self.assertFalse(self.engine.db.in_transaction)

    def test_heartbeat_rolls_back_when_freshness_window_expires_before_commit(self):
        prior = self.engine.db.execute("SELECT heartbeat FROM supervisors WHERE id=?",
            (self.supervisor,)).fetchone()[0]
        samples = iter((self.now[0], self.now[0],
                        self.now[0] + self.engine.supervisor_stale_seconds))
        self.engine.clock = lambda: next(samples)
        with self.assertRaisesRegex(ValueError, "heartbeat expired"):
            self.engine.supervisor_heartbeat(self.supervisor, token=self.token,
                generation=self.generation)
        self.assertFalse(self.engine.db.in_transaction)
        stored = self.engine.db.execute("SELECT heartbeat FROM supervisors WHERE id=?",
            (self.supervisor,)).fetchone()[0]
        self.assertEqual(prior, stored)

    def test_all_leased_writers_reject_after_lock_wait_and_rollback_on_commit_recheck(self):
        link_key = self.register_work("lease-lock")
        link_task = self.engine.submit("fixture", "declared lock fixture", approval_required=False,
            read_only=True, responsibility_work_key=link_key)

        review_task = self.task(status="succeeded")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("evt-lock-review", review_task, "completed",
             json.dumps({"attempt": 1, "generation": self.generation}), self.now[0]))

        process_task = self.task(status="running")
        self.engine.db.execute("INSERT INTO dispatch_intents(task_id,intent_key,state,created,delivered) VALUES(?,?,?,?,?)",
            (process_task, "lock-process", "delivered", self.now[0], self.now[0]))
        self.engine.db.execute("INSERT INTO worker_attempt_execution VALUES(?,?,?,?,?,?)",
            (process_task, 1, self.generation, "launched", self.now[0], "synthetic"))
        self.engine.db.execute("INSERT INTO worker_process_attempts(task_id,attempt,generation,pid,pgid,boot_id,start_ticks,recorded) VALUES(?,?,?,?,?,?,?,?)",
            (process_task, 1, self.generation, 8123, 8123, "boot-fixture", 77, self.now[0]))

        ambiguous_task = self.task(status="needs_review")
        self.engine.db.execute("INSERT INTO dispatch_intents(task_id,intent_key,state,created) VALUES(?,?,?,?)",
            (ambiguous_task, "lock-alert", "ambiguous", self.now[0]))
        self.engine.db.execute("INSERT INTO worker_attempt_execution VALUES(?,?,?,?,?,?)",
            (ambiguous_task, 1, self.generation, "ambiguous", self.now[0], "synthetic"))

        identity = {"boot_id": "boot-fixture", "start_ticks": 77, "pgid": 8123, "session": 8123}
        def cases(lease, clock):
            common = {"now": None, "clock": clock, "stale_seconds": self.engine.supervisor_stale_seconds}
            return {
                "link": lambda: supervisor_operations.link_task_to_responsibility(
                    self.engine.db, self.supervisor, self.generation, self.token, link_task, link_key,
                    lease=lease, **common),
                "review": lambda: supervisor_operations.record_result_review(
                    self.engine.db, self.supervisor, self.generation, self.token, "evt-lock-review",
                    attempt=1, disposition="reviewed", actor="fixture", note="", lease=lease, **common),
                "process_observation": lambda: process_observation.observe_registered(
                    self.engine.db, self.supervisor, self.generation, self.token, lease,
                    identity_reader=lambda _pid: identity, **common),
                "alert_transition": lambda: supervisor_operations.transition_alerts(
                    self.engine.db, self.supervisor, self.generation, self.token,
                    lease=lease, **common),
            }

        def assert_no_persisted_write(name):
            if name == "link":
                self.assertEqual(0, self.engine.db.execute(
                    "SELECT count(*) FROM supervisor_task_work_links WHERE task_id=?", (link_task,)).fetchone()[0])
            elif name == "review":
                self.assertEqual(0, self.engine.db.execute(
                    "SELECT count(*) FROM supervisor_result_reviews WHERE event_id='evt-lock-review'").fetchone()[0])
            elif name == "process_observation":
                self.assertEqual(0, self.engine.db.execute(
                    "SELECT count(*) FROM worker_process_observations WHERE task_id=?", (process_task,)).fetchone()[0])
            else:
                self.assertEqual(0, self.engine.db.execute(
                    "SELECT count(*) FROM supervisor_obligation_alerts WHERE supervisor_id=?", (self.supervisor,)).fetchone()[0])

        for name in ("link", "review", "process_observation", "alert_transition"):
            with self.subTest(path=name):
                lease = execution_lease.acquire(self.engine.db, self.supervisor,
                    generation=self.generation, token=self.token, ttl_seconds=5, now=self.now[0])
                blocker = sqlite3.connect(self.engine.db_path, timeout=1, isolation_level=None)
                blocker.execute("BEGIN IMMEDIATE")
                attempted = threading.Event()
                outcome = []
                self.engine.db.set_trace_callback(
                    lambda sql: attempted.set() if sql.upper().startswith("BEGIN IMMEDIATE") else None)
                def run():
                    try:
                        cases(lease, lambda: self.now[0])[name]()
                        outcome.append(None)
                    except Exception as exc:
                        outcome.append(exc)
                thread = threading.Thread(target=run)
                thread.start()
                self.assertTrue(attempted.wait(5), f"{name} did not reach BEGIN IMMEDIATE")
                self.now[0] += 6
                blocker.commit()
                thread.join(10)
                self.engine.db.set_trace_callback(None)
                blocker.close()
                self.assertFalse(thread.is_alive(), f"{name} remained blocked")
                self.assertEqual(1, len(outcome))
                self.assertIsInstance(outcome[0], execution_lease.ExecutionLeaseLost)
                self.assertFalse(self.engine.db.in_transaction)
                assert_no_persisted_write(name)

        # Also let each operation begin under a valid lease, then expire the
        # lease before its final fence check. Every tentative write must roll back.
        for name in ("link", "review", "process_observation", "alert_transition"):
            with self.subTest(commit_recheck=name):
                lease = execution_lease.acquire(self.engine.db, self.supervisor,
                    generation=self.generation, token=self.token, ttl_seconds=5, now=self.now[0])
                times = iter((self.now[0], self.now[0] + 6))
                with self.assertRaises(execution_lease.ExecutionLeaseLost):
                    cases(lease, lambda: next(times))[name]()
                self.assertFalse(self.engine.db.in_transaction)
                assert_no_persisted_write(name)
                self.now[0] += 6

    def test_operations_deadline_lock_wait_rolls_back_process_and_alert_writes(self):
        process_task = self.task(status="running")
        self.engine.db.execute("INSERT INTO dispatch_intents(task_id,intent_key,state,created,delivered) VALUES(?,?,?,?,?)",
            (process_task, "deadline-process", "delivered", self.now[0], self.now[0]))
        self.engine.db.execute("INSERT INTO worker_attempt_execution VALUES(?,?,?,?,?,?)",
            (process_task, 1, self.generation, "launched", self.now[0], "synthetic"))
        self.engine.db.execute("INSERT INTO worker_process_attempts(task_id,attempt,generation,pid,pgid,boot_id,start_ticks,recorded) VALUES(?,?,?,?,?,?,?,?)",
            (process_task, 1, self.generation, 8124, 8124, "boot-fixture", 78, self.now[0]))
        ambiguous_task = self.task(status="needs_review")
        self.engine.db.execute("INSERT INTO dispatch_intents(task_id,intent_key,state,created) VALUES(?,?,?,?)",
            (ambiguous_task, "deadline-alert", "ambiguous", self.now[0]))
        self.engine.db.execute("INSERT INTO worker_attempt_execution VALUES(?,?,?,?,?,?)",
            (ambiguous_task, 1, self.generation, "ambiguous", self.now[0], "synthetic"))
        lease = execution_lease.acquire(self.engine.db, self.supervisor,
            generation=self.generation, token=self.token, ttl_seconds=60, now=self.now[0])
        identity = {"boot_id": "boot-fixture", "start_ticks": 78, "pgid": 8124, "session": 8124}

        cases = {
            "process": lambda deadline, clock: process_observation.observe_registered(
                self.engine.db, self.supervisor, self.generation, self.token, lease,
                clock=self.engine.clock, stale_seconds=self.engine.supervisor_stale_seconds,
                identity_reader=lambda _pid: identity, deadline_monotonic=deadline, monotonic=clock),
            "alerts": lambda deadline, clock: supervisor_operations.transition_alerts(
                self.engine.db, self.supervisor, self.generation, self.token, lease=lease,
                clock=self.engine.clock, stale_seconds=self.engine.supervisor_stale_seconds,
                deadline_monotonic=deadline, monotonic=clock),
        }
        for name, operation in cases.items():
            with self.subTest(path=name):
                blocker = sqlite3.connect(self.engine.db_path, timeout=1, isolation_level=None)
                blocker.execute("BEGIN IMMEDIATE")
                attempted = threading.Event()
                self.engine.db.set_trace_callback(
                    lambda sql: attempted.set() if sql.upper().startswith("BEGIN IMMEDIATE") else None)
                elapsed = [1.0]
                outcome = []

                def run():
                    try:
                        operation(5.0, lambda: elapsed[0])
                        outcome.append(None)
                    except Exception as exc:
                        outcome.append(exc)

                thread = threading.Thread(target=run)
                thread.start()
                self.assertTrue(attempted.wait(5))
                elapsed[0] = 6.0
                blocker.commit()
                thread.join(10)
                self.engine.db.set_trace_callback(None)
                blocker.close()
                self.assertFalse(thread.is_alive())
                self.assertEqual(1, len(outcome))
                self.assertIsInstance(outcome[0], TimeoutError)
                self.assertFalse(self.engine.db.in_transaction)
                self.assertEqual(0, self.engine.db.execute(
                    "SELECT count(*) FROM worker_process_observations WHERE task_id=?", (process_task,)
                ).fetchone()[0])
                self.assertEqual(0, self.engine.db.execute(
                    "SELECT count(*) FROM supervisor_obligation_alerts WHERE supervisor_id=?",
                    (self.supervisor,)).fetchone()[0])

    def test_expired_execution_fence_recovers_after_restart_and_stale_generation_is_rejected(self):
        first = execution_lease.acquire(self.engine.db, self.supervisor, generation=self.generation,
            token=self.token, ttl_seconds=5, now=self.now[0])
        self.engine.close()
        self.engine = Engine(Path(self.temp.name) / "synthetic.sqlite3", clock=lambda: self.now[0])
        with self.assertRaises(execution_lease.ExecutionLeaseBusy):
            execution_lease.acquire(self.engine.db, self.supervisor, generation=self.generation,
                token=self.token, ttl_seconds=5, now=self.now[0])
        self.now[0] += 6
        second = execution_lease.acquire(self.engine.db, self.supervisor, generation=self.generation,
            token=self.token, ttl_seconds=5, now=self.now[0])
        self.assertGreater(second.fencing_token, first.fencing_token)
        with self.assertRaises(execution_lease.ExecutionLeaseLost):
            execution_lease.release(self.engine.db, first, token=self.token, now=self.now[0])
        new_token = "synthetic-supervisor-token-rotated-987654321"
        self.engine.db.execute("UPDATE supervisors SET generation=?,token_hash=?,heartbeat=? WHERE id=?",
            (3, hashlib.sha256(new_token.encode()).hexdigest(), self.now[0], self.supervisor))
        rotated = execution_lease.acquire(self.engine.db, self.supervisor, generation=3,
            token=new_token, ttl_seconds=5, now=self.now[0])
        self.assertGreater(rotated.fencing_token, second.fencing_token)
        with self.assertRaises(execution_lease.ExecutionLeaseLost):
            execution_lease.release(self.engine.db, second, token=self.token, now=self.now[0])

    def test_invocation_authenticates_once_fences_scan_and_reports_expired_generation(self):
        task_id = self.task(status="succeeded")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("evt-invoke", task_id, "completed", json.dumps({"attempt": 1, "generation": 2}), self.now[0]-5000))
        report = self.engine.invoke_supervisor_operations(self.supervisor, self.generation, self.token,
            deadline_seconds=20, lease_seconds=10, overdue_seconds=1)
        self.assertEqual([], report["authorization_blockers"])
        self.assertEqual(self.generation, report["heartbeat"]["generation"])
        self.assertEqual(1, report["alerts"]["active"])
        head = self.engine.db.execute("SELECT fencing_token,execution_id,lease_until FROM execution_lease_heads WHERE supervisor_id=?",
                                      (self.supervisor,)).fetchone()
        self.assertIsNotNone(head[1])
        self.assertLessEqual(head[2], self.now[0]+10)
        self.engine.close()
        self.engine = Engine(Path(self.temp.name) / "synthetic.sqlite3", clock=lambda: self.now[0])
        report = self.engine.invoke_supervisor_operations(self.supervisor, self.generation, self.token,
            deadline_seconds=20, lease_seconds=10, overdue_seconds=1)
        self.assertEqual([], report["authorization_blockers"])
        self.assertEqual(0, report["alerts"]["created_or_updated"])
        self.assertEqual(1, self.engine.db.execute("SELECT count(*) FROM supervisor_obligation_transitions").fetchone()[0])
        rejected = self.engine.invoke_supervisor_operations(self.supervisor, self.generation-1, self.token,
            deadline_seconds=20, lease_seconds=10)
        self.assertIsNone(rejected["lease"])
        self.assertTrue(rejected["authorization_blockers"])
        with patch("lido_orchestrator.supervisor_operations.time.monotonic", side_effect=[100.0, 121.0]):
            expired = self.engine.invoke_supervisor_operations(self.supervisor, self.generation, self.token,
                deadline_seconds=20, lease_seconds=10)
        self.assertTrue(expired["deadline_exceeded"])
        self.assertTrue(expired["authorization_blockers"])

    def test_review_disposition_is_exact_append_only_deduplicated_and_resolves_obligation(self):
        task_id = self.task(status="succeeded")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("evt-review", task_id, "completed", json.dumps({"attempt": 1, "generation": 2}), self.now[0]-5000))
        before = self.engine.classify_supervisor_obligations(self.supervisor, self.generation, overdue_seconds=1)
        self.assertIn("overdue_unreviewed_worker_result", [x["kind"] for x in before["obligations"]])
        first = self.engine.review_supervisor_result(self.supervisor, self.generation, self.token,
            "evt-review", attempt=1, disposition="reviewed", actor="synthetic-reviewer", note="checked fixture")
        repeated = self.engine.review_supervisor_result(self.supervisor, self.generation, self.token,
            "evt-review", attempt=1, disposition="reviewed", actor="synthetic-reviewer", note="checked fixture")
        self.assertTrue(first["recorded"])
        self.assertFalse(repeated["recorded"])
        after = self.engine.classify_supervisor_obligations(self.supervisor, self.generation, overdue_seconds=1)
        self.assertFalse(any(x["key"] == "unreviewed-result:evt-review:2:1" for x in after["obligations"]))
        review_row = self.engine.db.execute(
            "SELECT event_sha256,source,actor FROM supervisor_result_reviews WHERE event_id='evt-review'").fetchone()
        self.assertEqual("trusted_local_supervisor", review_row[1])
        self.assertEqual("synthetic-reviewer", review_row[2])  # label is audit text, not identity proof
        self.assertEqual(64, len(review_row[0]))
        self.engine.db.execute("UPDATE events SET payload=? WHERE id='evt-review'",
            (json.dumps({"attempt": 1, "generation": 2, "extra": "changed after review"}),))
        changed = self.engine.classify_supervisor_obligations(self.supervisor, self.generation, overdue_seconds=1)
        self.assertIn("result_review_provenance_unknown:evt-review:2:1", changed["unknown"])
        self.assertFalse(any(x["key"] == "unreviewed-result:evt-review:2:1" for x in changed["obligations"]))
        with self.assertRaisesRegex(ValueError, "different immutable"):
            self.engine.review_supervisor_result(self.supervisor, self.generation, self.token,
                "evt-review", attempt=1, disposition="needs_followup", actor="synthetic-reviewer", note="changed")
        with self.assertRaisesRegex(ValueError, "heartbeat rejected"):
            self.engine.review_supervisor_result(self.supervisor, self.generation-1, self.token,
                "evt-review", attempt=1, disposition="reviewed", actor="synthetic-reviewer", note="stale")
        self.assertEqual(1, self.engine.db.execute("SELECT count(*) FROM supervisor_result_reviews").fetchone()[0])
        with self.assertRaisesRegex(Exception, "append-only"):
            self.engine.db.execute("DELETE FROM supervisor_result_reviews WHERE event_id='evt-review'")

    def test_review_deadline_lock_wait_and_precommit_expiry_roll_back(self):
        task_id = self.task(status="succeeded")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("evt-review-deadline", task_id, "completed",
             json.dumps({"attempt": 1, "generation": self.generation}), self.now[0]))
        lease = execution_lease.acquire(self.engine.db, self.supervisor,
            generation=self.generation, token=self.token, ttl_seconds=60, now=self.now[0])

        blocker = sqlite3.connect(self.engine.db_path, timeout=1, isolation_level=None)
        blocker.execute("BEGIN IMMEDIATE")
        attempted = threading.Event()
        self.engine.db.set_trace_callback(
            lambda sql: attempted.set() if sql.upper().startswith("BEGIN IMMEDIATE") else None)
        elapsed = [1.0]
        outcome = []

        def review():
            try:
                supervisor_operations.record_result_review(self.engine.db, self.supervisor,
                    self.generation, self.token, "evt-review-deadline", attempt=1,
                    disposition="reviewed", actor="fixture", note="", lease=lease,
                    clock=self.engine.clock, deadline_monotonic=5.0,
                    monotonic=lambda: elapsed[0], stale_seconds=self.engine.supervisor_stale_seconds)
                outcome.append(None)
            except Exception as exc:
                outcome.append(exc)

        thread = threading.Thread(target=review)
        thread.start()
        self.assertTrue(attempted.wait(5))
        elapsed[0] = 6.0
        blocker.commit()
        thread.join(10)
        self.engine.db.set_trace_callback(None)
        blocker.close()
        self.assertFalse(thread.is_alive())
        self.assertEqual(1, len(outcome))
        self.assertIsInstance(outcome[0], TimeoutError)
        self.assertFalse(self.engine.db.in_transaction)
        self.assertIsNone(self.engine.db.execute(
            "SELECT 1 FROM supervisor_result_reviews WHERE event_id='evt-review-deadline'"
        ).fetchone())

        times = iter((1.0, 6.0))
        with self.assertRaises(TimeoutError):
            supervisor_operations.record_result_review(self.engine.db, self.supervisor,
                self.generation, self.token, "evt-review-deadline", attempt=1,
                disposition="reviewed", actor="fixture", note="", lease=lease,
                clock=self.engine.clock, deadline_monotonic=5.0,
                monotonic=lambda: next(times), stale_seconds=self.engine.supervisor_stale_seconds)
        self.assertFalse(self.engine.db.in_transaction)
        self.assertIsNone(self.engine.db.execute(
            "SELECT 1 FROM supervisor_result_reviews WHERE event_id='evt-review-deadline'"
        ).fetchone())

    def test_engine_review_lease_acquisition_must_fit_remaining_monotonic_budget(self):
        calls = [0]
        def monotonic():
            calls[0] += 1
            return 11.0 if calls[0] >= 7 else 0.0

        with self.assertRaises(TimeoutError):
            self.engine.review_supervisor_result(self.supervisor, self.generation, self.token,
                "absent-event", attempt=1, disposition="reviewed", actor="fixture", note="",
                lease_seconds=5, deadline_seconds=10, monotonic=monotonic)
        self.assertEqual(0, self.engine.db.execute(
            "SELECT count(*) FROM execution_lease_heads WHERE supervisor_id=? AND execution_id IS NOT NULL",
            (self.supervisor,)).fetchone()[0])
        self.assertEqual(0, self.engine.db.execute(
            "SELECT count(*) FROM execution_lease_runs WHERE supervisor_id=?", (self.supervisor,)
        ).fetchone()[0])
        self.assertEqual(0, self.engine.db.execute(
            "SELECT count(*) FROM supervisor_result_reviews"
        ).fetchone()[0])

    def test_missing_or_mismatched_review_evidence_cannot_be_dispositioned(self):
        task_id = self.task(status="succeeded")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("evt-no-generation", task_id, "completed", json.dumps({"attempt": 1}), self.now[0]))
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.engine.review_supervisor_result(self.supervisor, self.generation, self.token,
                "evt-no-generation", attempt=1, disposition="reviewed", actor="fixture", note="")
        with self.assertRaisesRegex(ValueError, "unavailable"):
            self.engine.review_supervisor_result(self.supervisor, self.generation, self.token,
                "evt-absent", attempt=1, disposition="reviewed", actor="fixture", note="")

    def test_legacy_review_schema_migrates_additively_and_stays_unknown(self):
        task_id = self.task(status="succeeded")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("evt-legacy-review", task_id, "completed",
             json.dumps({"attempt": 1, "generation": 2}), self.now[0]-5000))
        self.engine.db.execute("DROP TABLE supervisor_result_reviews")
        self.engine.db.execute("""CREATE TABLE supervisor_result_reviews(
            event_id TEXT PRIMARY KEY REFERENCES events(id), supervisor_id TEXT NOT NULL REFERENCES supervisors(id),
            generation INTEGER NOT NULL, task_id TEXT NOT NULL REFERENCES tasks(id), attempt INTEGER NOT NULL,
            disposition TEXT NOT NULL, actor TEXT NOT NULL, note TEXT NOT NULL, reviewed_at REAL NOT NULL,
            execution_fence TEXT NOT NULL)""")
        self.engine.db.execute("INSERT INTO supervisor_result_reviews VALUES(?,?,?,?,?,?,?,?,?,?)",
            ("evt-legacy-review", self.supervisor, self.generation, task_id, 1,
             "reviewed", "legacy-label", "old review", self.now[0]-4000, "old-fence"))
        supervisor_operations.initialize(self.engine.db)
        columns = {row[1] for row in self.engine.db.execute("PRAGMA table_info(supervisor_result_reviews)")}
        self.assertTrue({"event_sha256", "source"} <= columns)
        migrated = self.engine.db.execute(
            "SELECT event_sha256,source FROM supervisor_result_reviews WHERE event_id='evt-legacy-review'").fetchone()
        self.assertEqual("", migrated[0])
        self.assertEqual("legacy_unknown", migrated[1])
        result = self.engine.classify_supervisor_obligations(self.supervisor, self.generation, overdue_seconds=1)
        self.assertIn("result_review_provenance_unknown:evt-legacy-review:2:1", result["unknown"])
        self.assertFalse(any(x["kind"] == "overdue_unreviewed_worker_result" for x in result["obligations"]))

    def test_authorization_failure_does_not_fabricate_heartbeat_or_liveness(self):
        old_heartbeat = self.now[0]
        self.now[0] += self.engine.supervisor_inactive_seconds + 1
        report = self.engine.invoke_supervisor_operations(self.supervisor, self.generation, self.token,
            deadline_seconds=30, lease_seconds=10)
        stored = self.engine.db.execute("SELECT heartbeat FROM supervisors WHERE id=?", (self.supervisor,)).fetchone()[0]
        self.assertEqual(old_heartbeat, stored)
        self.assertIsNone(report["heartbeat"])
        self.assertTrue(report["authorization_blockers"])

    def test_cli_operations_and_review_emit_bounded_json_reports(self):
        from lido_orchestrator.cli import main
        live_synthetic_time = __import__("time").time()
        self.engine.db.execute("UPDATE supervisors SET heartbeat=?,lifecycle='active' WHERE id=?",
                               (live_synthetic_time, self.supervisor))
        output = StringIO()
        args = ["--db", str(Path(self.temp.name) / "synthetic.sqlite3"), "supervisor", "operations",
                self.supervisor, "--generation", str(self.generation), "--deadline-seconds", "30",
                "--lease-seconds", "20", "--overdue-seconds", "10"]
        with patch("sys.stdin", StringIO(self.token + "\n")), redirect_stdout(output):
            main(args)
        report = json.loads(output.getvalue())
        self.assertEqual([], report["authorization_blockers"])
        self.assertEqual(30, report["deadline_seconds"])
        work_key=self.register_work("cli-work")
        task_id=self.engine.submit("fixture","synthetic linked task",approval_required=False,read_only=True,
                                   responsibility_work_key=work_key)
        output=StringIO()
        args=["--db",str(Path(self.temp.name)/"synthetic.sqlite3"),"supervisor","link-task",
              self.supervisor,task_id,work_key,"--generation",str(self.generation)]
        with patch("sys.stdin",StringIO(self.token+"\n")),redirect_stdout(output):
            main(args)
        linked=json.loads(output.getvalue())
        self.assertTrue(linked["linked"])
        output = StringIO()
        args = ["--db", str(Path(self.temp.name) / "synthetic.sqlite3"), "supervisor", "review-result",
                self.supervisor, "missing-event", "--generation", str(self.generation), "--attempt", "1",
                "--disposition", "reviewed", "--actor", "fixture", "--deadline-seconds", "15",
                "--lease-seconds", "10"]
        with patch("sys.stdin", StringIO(self.token + "\n")), redirect_stdout(output):
            main(args)
        blocked = json.loads(output.getvalue())
        self.assertEqual("blocked", blocked["state"])
        self.assertIn("authorization_blockers", blocked)

        task_id = self.task(status="succeeded")
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("evt-cli-deadline", task_id, "completed",
             json.dumps({"attempt": 1, "generation": self.generation}), self.now[0]))
        output = StringIO()
        args = ["--db", str(Path(self.temp.name) / "synthetic.sqlite3"), "supervisor", "review-result",
                self.supervisor, "evt-cli-deadline", "--generation", str(self.generation), "--attempt", "1",
                "--disposition", "reviewed", "--actor", "fixture", "--deadline-seconds", "15",
                "--lease-seconds", "10"]
        ticks = [0]
        def expire_at_commit():
            ticks[0] += 1
            return 15.0 if ticks[0] >= 10 else 0.0
        with patch("lido_orchestrator.engine.time.monotonic", side_effect=expire_at_commit), \
             patch("sys.stdin", StringIO(self.token + "\n")), redirect_stdout(output):
            main(args)
        expired = json.loads(output.getvalue())
        self.assertEqual("blocked", expired["state"])
        self.assertTrue(expired["deadline_exceeded"])
        self.assertEqual(0, self.engine.db.execute(
            "SELECT count(*) FROM supervisor_result_reviews WHERE event_id='evt-cli-deadline'"
        ).fetchone()[0])

    def test_actionable_unassigned_inventory_and_resources_are_read_only_preservation_only(self):
        work_key = self.register_work()
        unassigned = self.engine.submit("fixture", "synthetic unassigned", approval_required=False,
                                       read_only=True,responsibility_work_key=work_key)
        no_link=self.engine.classify_supervisor_obligations(self.supervisor,self.generation)
        self.assertIn(f"unassigned_work_link_unknown:{unassigned}",no_link["unknown"])
        linked = self.engine.link_supervisor_task(self.supervisor,self.generation,self.token,unassigned,work_key)
        self.assertTrue(linked["linked"])
        owned = self.task(status="ready", attempt=0)
        self.engine.db.execute("""INSERT INTO worker_resources
            (task_id,attempt,generation,kind,path,managed_root,root_device,root_inode,device,inode,file_type,state,created,updated)
            VALUES(?,0,2,'workspace','/synthetic/path','/synthetic/root',0,0,0,0,16384,'owned',?,?)""",
            (owned, self.now[0], self.now[0]))
        result = self.engine.classify_supervisor_obligations(self.supervisor, self.generation)
        candidate = next(item for item in result["obligations"] if item["kind"] == "actionable_unassigned_work")
        self.assertEqual(unassigned, candidate["evidence"]["task_id"])
        self.assertFalse(candidate["evidence"]["dispatch_authorized"])
        self.assertEqual(work_key,candidate["evidence"]["work_key"])
        pending=self.engine.submit("fixture","synthetic linked with ambiguous dispatch",approval_required=False,read_only=True,
                                   responsibility_work_key=work_key)
        self.engine.link_supervisor_task(self.supervisor,self.generation,self.token,pending,work_key)
        self.engine.db.execute("INSERT INTO dispatch_intents(task_id,intent_key,state,created) VALUES(?,?,?,?)",
                               (pending,"intent-pending","ambiguous",self.now[0]))
        pending_result=self.engine.classify_supervisor_obligations(self.supervisor,self.generation)
        dispatch=next(item for item in pending_result["obligations"]
                      if item["kind"]=="dispatch_intent" and item["evidence"]["task_id"]==pending)
        self.assertEqual("ambiguous",dispatch["evidence"]["dispatch_state"])
        self.assertFalse(any(item["kind"]=="actionable_unassigned_work" and item["evidence"]["task_id"]==pending
                             for item in pending_result["obligations"]))
        inventory = result["resource_inventory"]
        self.assertTrue(inventory["preservation_only"])
        self.assertEqual("unknown", inventory["items"][0]["filesystem_presence"])
        self.assertEqual("preserve", inventory["items"][0]["disposition"])

    def test_responsibility_link_rejects_forged_and_historical_keys_and_is_append_only(self):
        key=self.register_work("work-1")
        unattested=self.engine.submit("fixture","work key in prose is not provenance",approval_required=False,read_only=True)
        with self.assertRaisesRegex(ValueError,"submission lacks"):
            self.engine.link_supervisor_task(self.supervisor,self.generation,self.token,unattested,key)
        task_id=self.engine.submit("fixture","text mentioning work-1 is not linkage",approval_required=False,
                                   read_only=True,responsibility_work_key=key)
        with self.assertRaisesRegex(ValueError,"exact current-generation responsibility"):
            self.engine.link_supervisor_task(self.supervisor,self.generation,self.token,task_id,"work:fixture:forged")
        accepted=self.engine.link_supervisor_task(self.supervisor,self.generation,self.token,task_id,key)
        repeated=self.engine.link_supervisor_task(self.supervisor,self.generation,self.token,task_id,key)
        self.assertTrue(accepted["linked"])
        self.assertTrue(repeated["idempotent"])
        other_key=self.register_work("work-2")
        with self.assertRaisesRegex(ValueError,"immutable work linkage"):
            self.engine.link_supervisor_task(self.supervisor,self.generation,self.token,task_id,other_key)
        with self.assertRaisesRegex(Exception,"append-only"):
            self.engine.db.execute("DELETE FROM supervisor_task_work_links WHERE task_id=?",(task_id,))
        self.engine.db.execute("UPDATE responsibility_owners SET generation=? WHERE work_key=?",(3,key))
        self.engine.db.execute("UPDATE responsibilities SET generation=? WHERE work_key=?",(3,key))
        snapshot=self.engine.classify_supervisor_obligations(self.supervisor,self.generation)
        self.assertIn(f"unassigned_work_link_stale:{task_id}:{self.generation}",snapshot["unknown"])

    def test_alert_transition_uses_bounded_generation_fenced_existing_outbox(self):
        self.engine.db.execute("INSERT INTO supervisor_recipients(recipient,supervisor_id,enabled,created) VALUES(?,?,1,?)",
                               ("fixture@example.invalid",self.supervisor,self.now[0]))
        self.actionable_work_task("outbox")
        lease=execution_lease.acquire(self.engine.db,self.supervisor,generation=self.generation,
            token=self.token,ttl_seconds=60,now=self.now[0])
        first = self.engine.transition_supervisor_alerts(self.supervisor,self.generation,self.token,lease=lease)
        second = self.engine.transition_supervisor_alerts(self.supervisor,self.generation,self.token,lease=lease)
        self.assertEqual(1, first["created_or_updated"])
        self.assertEqual(0, second["created_or_updated"])
        row=self.engine.db.execute("SELECT * FROM outbox WHERE event_type='supervisor.obligation_alert'").fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(1,self.engine.db.execute("SELECT count(*) FROM outbox WHERE event_type='supervisor.obligation_alert'").fetchone()[0])
        self.assertTrue(self.engine.supervisor_outbox_eligible(row["id"],"fixture@example.invalid","supervisor.obligation_alert"))
        claimed=self.engine.claim_outbox(owner="synthetic-adapter",limit=1,lease_seconds=60,
            event_types=("supervisor.obligation_alert",),recipient="fixture@example.invalid",event_id=row["id"])
        self.assertEqual(1,len(claimed))
        self.engine.release_outbox_claim(row["id"],claim_token=claimed[0]["lease_token"])
        config=parse_config("\n".join(("enabled=true","host=mail.synthetic.invalid","port=465",
            "security=smtps","sender=lido@example.invalid","recipients=fixture@example.invalid",
            "username=synthetic-user","password=synthetic-password","timeout=5","min_interval=0")))
        SyntheticSMTP.messages.clear()
        self.assertEqual(1,SMTPOutboxAdapter(self.engine,config,smtp_ssl_factory=SyntheticSMTP).deliver_once(event_id=row["id"]))
        self.assertIn("does not approve",SyntheticSMTP.messages[0].get_content())
        self.engine.db.execute("UPDATE supervisors SET generation=? WHERE id=?",(self.generation+1,self.supervisor))
        self.assertFalse(self.engine.supervisor_outbox_eligible(row["id"],"fixture@example.invalid","supervisor.obligation_alert"))

    def test_fabricated_snapshot_is_rejected_and_concurrent_change_is_serialized(self):
        task_id = self.actionable_work_task("atomic")
        lease = execution_lease.acquire(self.engine.db, self.supervisor, generation=self.generation,
            token=self.token, ttl_seconds=60, now=self.now[0])
        before = self.engine.classify_supervisor_obligations(self.supervisor, self.generation)
        self.assertTrue(before["complete"])
        self.assertEqual("actionable_unassigned_work", before["obligations"][0]["kind"])
        with self.assertRaises(TypeError):
            self.engine.transition_supervisor_alerts(self.supervisor, self.generation, self.token,
                [], lease=lease, complete_snapshot=True)
        self.assertEqual(0, self.engine.db.execute("SELECT count(*) FROM supervisor_obligation_alerts").fetchone()[0])
        self.engine.db.execute("UPDATE tasks SET status='blocked' WHERE id=?", (task_id,))
        stale_snapshot_result = self.engine.transition_supervisor_alerts(self.supervisor,
            self.generation, self.token, lease=lease)
        self.assertTrue(stale_snapshot_result["snapshot_complete"])
        self.assertEqual(0, stale_snapshot_result["created_or_updated"])
        self.assertEqual(0, stale_snapshot_result["active"])
        self.engine.db.execute("UPDATE tasks SET status='ready' WHERE id=?", (task_id,))

        competitor = sqlite3.connect(self.engine.db_path, timeout=0.01)
        try:
            classifier = supervisor_operations.classify
            concurrent_write = []
            def attempt_concurrent_source_change(*args, **kwargs):
                self.assertTrue(args[0].in_transaction)
                try:
                    competitor.execute("UPDATE tasks SET status='blocked' WHERE id=?", (task_id,))
                    competitor.commit()
                    concurrent_write.append("unexpectedly_committed")
                except sqlite3.OperationalError as exc:
                    concurrent_write.append(str(exc).lower())
                    competitor.rollback()
                return classifier(*args, **kwargs)
            with patch("lido_orchestrator.supervisor_operations.classify", side_effect=attempt_concurrent_source_change):
                created = self.engine.transition_supervisor_alerts(self.supervisor, self.generation,
                    self.token, lease=lease)
        finally:
            competitor.close()
        self.assertTrue(concurrent_write)
        self.assertNotEqual("unexpectedly_committed", concurrent_write[0])
        self.assertEqual(1, created["created_or_updated"])
        self.assertEqual(task_id, created["snapshot"]["obligations"][0]["evidence"]["task_id"])
        self.assertTrue(created["snapshot_complete"])
        self.assertEqual(1, self.engine.db.execute(
            "SELECT count(*) FROM supervisor_obligation_alerts WHERE state='active'").fetchone()[0])

        # A real source change committed after the atomic scan is picked up by
        # the next atomic recomputation and permits a valid resolution.
        self.engine.db.execute("UPDATE tasks SET status='blocked' WHERE id=?", (task_id,))
        resolved = self.engine.transition_supervisor_alerts(self.supervisor, self.generation,
            self.token, lease=lease)
        self.assertTrue(resolved["snapshot_complete"])
        self.assertEqual(1, resolved["resolved"])
        self.assertEqual(0, resolved["active"])
        self.assertEqual("resolved", self.engine.db.execute(
            "SELECT state FROM supervisor_obligation_alerts WHERE obligation_key=?",
            (f"unassigned:{task_id}:{self.generation}:0",)).fetchone()[0])


if __name__ == "__main__":
    unittest.main()
