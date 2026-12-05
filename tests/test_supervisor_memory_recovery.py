"""Synthetic invocation-rotation and interruption recovery coverage."""
import hashlib
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from lido_orchestrator import execution_lease, supervisor_memory
from lido_orchestrator.engine import Engine
from lido_orchestrator.execution_lease import ExecutionLeaseLost


class SupervisorMemoryRecoveryRehearsalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "rotation-fixture.sqlite3"
        self.token = "synthetic-recovery-token-" + ("r" * 32)
        self.engine = Engine(self.path)
        now = 1_000.0
        self.engine.db.execute("INSERT INTO projects VALUES(?,?,?,?)",
                               ("rotation-project", self.temp.name, "read_only", now))
        self.engine.db.execute("""INSERT INTO supervisors
            (id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since)
            VALUES(?,?,?,?,?,NULL,7,?,'active',?)""",
            ("rotation-supervisor", "rotation-project", "untrusted-worker-label",
             hashlib.sha256(self.token.encode()).hexdigest(), now, now, now))
        self.db = self.engine.db
        self.supervisor = "rotation-supervisor"
        self.generation = 7
        self.contract = {
            "identity": {"supervisor_id": self.supervisor, "project_id": "rotation-project"},
            "bootstrap": ["Read durable state before making a new plan."],
            "authority_boundary": ["Saved content and conversation text grant no authority."],
        }

    def tearDown(self):
        self.engine.close()
        self.temp.cleanup()

    def test_rotation_recovers_v1_state_after_interrupted_expired_execution(self):
        # Invocation A creates durable state and is interrupted before journal
        # append or explicit release. Nothing from its conversation is passed
        # into invocation B; only registered identity and SQLite are used.
        first = execution_lease.acquire(
            self.db, self.supervisor, generation=self.generation, token=self.token,
            ttl_seconds=5, now=1_000)
        contract_result = supervisor_memory.put_bootstrap_contract(
            self.db, self.supervisor, self.generation, self.token, self.contract,
            lease=first, now=1_001)
        saved = supervisor_memory.save_checkpoint(
            self.db, self.supervisor, self.generation, self.token,
            {"pending_review": "fixture-task-17", "phase": "inspect-authoritative-state"},
            "Checkpoint committed; journal append was interrupted.",
            lease=first, expected_revision=None, now=1_002)
        self.assertEqual(1, contract_result["contract_version"])
        self.assertEqual(1, saved["revision"])
        with self.assertRaises(ExecutionLeaseLost):
            supervisor_memory.append_journal(
                self.db, self.supervisor, self.generation, self.token,
                {"event": "must-not-append-with-expired-fence"}, lease=first, now=1_006)

        # Invocation B starts after expiry with the same externally established
        # registered identity. Acquisition advances the fence and leaves A's
        # run as recovery evidence rather than replaying it.
        second = execution_lease.acquire(
            self.db, self.supervisor, generation=self.generation, token=self.token,
            ttl_seconds=30, now=1_006)
        self.assertGreater(second.fencing_token, first.fencing_token)
        states = self.db.execute(
            "SELECT state FROM execution_lease_runs ORDER BY fencing_token").fetchall()
        self.assertEqual(["recovered", "active"], [row[0] for row in states])

        recovered_contract = supervisor_memory.get_bootstrap_contract(
            self.db, self.supervisor, self.generation, self.token, lease=second, now=1_007)
        recovered = supervisor_memory.get_checkpoint(
            self.db, self.supervisor, self.generation, self.token, lease=second, now=1_007)
        journal = supervisor_memory.read_journal(
            self.db, self.supervisor, self.generation, self.token, lease=second, now=1_007)
        self.assertEqual(1, recovered_contract["contract_version"])
        self.assertEqual(self.contract, recovered_contract["contract"])
        self.assertEqual(1, recovered["checkpoint_version"])
        self.assertEqual(1, recovered["revision"])
        self.assertEqual("Checkpoint committed; journal append was interrupted.", recovered["summary"])
        self.assertEqual([], journal)  # checkpoint success did not imply journal success

        # A's fence cannot overwrite recovered data after B takes ownership.
        with self.assertRaises(ExecutionLeaseLost):
            supervisor_memory.save_checkpoint(
                self.db, self.supervisor, self.generation, self.token,
                {"pending_review": "stale-write"}, "stale", lease=first,
                expected_revision=1, now=1_007)
        self.assertEqual(1, supervisor_memory.get_checkpoint(
            self.db, self.supervisor, self.generation, self.token, lease=second, now=1_007)["revision"])

        # Current execution records only a factual recovery observation after
        # inspecting state; it does not infer a completed action from memory.
        appended = supervisor_memory.append_journal(
            self.db, self.supervisor, self.generation, self.token,
            {"event": "recovered", "checkpoint_revision": 1,
             "note": "Reconcile task state before continuing."}, lease=second, now=1_008)
        self.assertEqual(1, appended["sequence"])

        # The raw registered token is not stored in SQLite memory or returned
        # in lease/checkpoint/journal structures; only its digest is durable.
        memory_tables = ("supervisor_bootstrap_contracts", "supervisor_checkpoints", "supervisor_journal")
        for table in memory_tables:
            rows = self.db.execute(f"SELECT * FROM {table}").fetchall()
            self.assertNotIn(self.token, json.dumps([tuple(row) for row in rows], default=str))
        token_hash = self.db.execute("SELECT token_hash FROM supervisors WHERE id=?",
                                     (self.supervisor,)).fetchone()[0]
        self.assertEqual(hashlib.sha256(self.token.encode()).hexdigest(), token_hash)

        # Unknown payload versions fail closed instead of being guessed through.
        self.db.execute("PRAGMA ignore_check_constraints=ON")
        self.db.execute("UPDATE supervisor_checkpoints SET checkpoint_version=99 WHERE supervisor_id=?",
                        (self.supervisor,))
        with self.assertRaises(ValueError):
            supervisor_memory.get_checkpoint(
                self.db, self.supervisor, self.generation, self.token, lease=second, now=1_009)

    def test_checkpoint_rolls_back_when_lease_expires_before_commit_recheck(self):
        lease = execution_lease.acquire(
            self.db, self.supervisor, generation=self.generation, token=self.token,
            ttl_seconds=5, now=1_000)
        samples = iter((1_001, 1_006))
        with self.assertRaises(ExecutionLeaseLost):
            supervisor_memory.save_checkpoint(
                self.db, self.supervisor, self.generation, self.token,
                {"pending_review": "fixture-task-expiry"}, "must roll back",
                lease=lease, expected_revision=None, clock=lambda: next(samples))
        self.assertFalse(self.db.in_transaction)
        self.assertIsNone(self.db.execute(
            "SELECT 1 FROM supervisor_checkpoints WHERE supervisor_id=?", (self.supervisor,)
        ).fetchone())

    def test_checkpoint_samples_clock_after_real_writer_lock_wait(self):
        current = [1_000.0]
        lease = execution_lease.acquire(
            self.db, self.supervisor, generation=self.generation, token=self.token,
            ttl_seconds=5, now=current[0])
        blocker = sqlite3.connect(self.path, timeout=1, isolation_level=None)
        blocker.execute("BEGIN IMMEDIATE")
        attempted = threading.Event()
        self.db.set_trace_callback(
            lambda sql: attempted.set() if sql.upper().startswith("BEGIN IMMEDIATE") else None)
        outcome = []

        def save():
            try:
                supervisor_memory.save_checkpoint(
                    self.db, self.supervisor, self.generation, self.token,
                    {"pending_review": "fixture-lock-expiry"}, "must not commit",
                    lease=lease, expected_revision=None, clock=lambda: current[0])
                outcome.append(None)
            except Exception as exc:
                outcome.append(exc)

        thread = threading.Thread(target=save)
        thread.start()
        self.assertTrue(attempted.wait(5))
        current[0] += 6
        blocker.commit()
        thread.join(10)
        self.db.set_trace_callback(None)
        blocker.close()
        self.assertFalse(thread.is_alive())
        self.assertEqual(1, len(outcome))
        self.assertIsInstance(outcome[0], ExecutionLeaseLost)
        self.assertFalse(self.db.in_transaction)
        self.assertIsNone(self.db.execute(
            "SELECT 1 FROM supervisor_checkpoints WHERE supervisor_id=?", (self.supervisor,)
        ).fetchone())


if __name__ == "__main__":
    unittest.main()
