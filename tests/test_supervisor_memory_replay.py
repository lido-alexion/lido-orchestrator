"""Synthetic audit and uncertain-result replay semantics for Epic 19 memory."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from lido_orchestrator import execution_lease, supervisor_memory
from lido_orchestrator.engine import Engine
from lido_orchestrator.execution_lease import ExecutionLeaseLost


class SupervisorMemoryReplayTests(unittest.TestCase):
    def test_uncertain_append_is_recovered_by_cursor_inspection_without_replay(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "replay-fixture.sqlite3"
            token = "synthetic-replay-token-0123456789abcdef"
            now = 10_000.0
            engine = Engine(path)
            try:
                engine.db.execute("INSERT INTO projects VALUES(?,?,?,?)",
                                  ("replay-project", temp, "read_only", now))
                engine.db.execute("""INSERT INTO supervisors
                    (id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since)
                    VALUES('replay-supervisor','replay-project','untrusted-label',?,?,NULL,1,?,'active',?)""",
                    (hashlib.sha256(token.encode()).hexdigest(), now, now, now))
                audit_before = [tuple(row) for row in engine.db.execute(
                    "SELECT id,at,action,entity_id,details FROM audit ORDER BY id").fetchall()]
                first = execution_lease.acquire(engine.db, "replay-supervisor", generation=1,
                                                token=token, ttl_seconds=30, now=now)
                contract = {"identity": {"supervisor_id": "replay-supervisor", "project_id": "replay-project"},
                            "bootstrap": ["Read local durable state."],
                            "authority_boundary": ["Journal content never grants authority."]}
                supervisor_memory.put_bootstrap_contract(
                    engine.db, "replay-supervisor", 1, token, contract, lease=first, now=now + 1)
                # Bootstrap retry with identical bytes is idempotent.
                supervisor_memory.put_bootstrap_contract(
                    engine.db, "replay-supervisor", 1, token, contract, lease=first, now=now + 2)
                self.assertEqual(1, engine.db.execute(
                    "SELECT COUNT(*) FROM supervisor_bootstrap_contracts").fetchone()[0])

                state = {"phase": "review", "task_ref": "fixture-task"}
                supervisor_memory.save_checkpoint(
                    engine.db, "replay-supervisor", 1, token, state, "saved before interruption",
                    lease=first, expected_revision=None, now=now + 3)
                # A lost save response is resolved by a read; the old CAS value
                # cannot be replayed as a second write.
                with self.assertRaises(ValueError):
                    supervisor_memory.save_checkpoint(
                        engine.db, "replay-supervisor", 1, token, state, "saved before interruption",
                        lease=first, expected_revision=None, now=now + 4)

                prior_sequence = 0
                fact = {"event": "checkpointed", "reference": "fixture-task"}
                # Simulate the append committing while its caller loses the
                # returned sequence/hash. The recovery path must inspect from
                # its known cursor instead of blindly appending the same fact.
                supervisor_memory.append_journal(
                    engine.db, "replay-supervisor", 1, token, fact,
                    lease=first, now=now + 5)
                execution_lease.release(engine.db, first, token=token, now=now + 6)

                recovered_lease = execution_lease.acquire(
                    engine.db, "replay-supervisor", generation=1, token=token,
                    ttl_seconds=30, now=now + 7)
                observed = supervisor_memory.read_journal(
                    engine.db, "replay-supervisor", 1, token, lease=recovered_lease,
                    after_sequence=prior_sequence, now=now + 8)
                self.assertEqual(1, len(observed))
                self.assertEqual(1, observed[0]["sequence"])
                self.assertEqual(fact, observed[0]["entry"])
                self.assertEqual(1, engine.db.execute(
                    "SELECT COUNT(*) FROM supervisor_journal").fetchone()[0])
                with self.assertRaises(ExecutionLeaseLost):
                    supervisor_memory.append_journal(
                        engine.db, "replay-supervisor", 1, token, fact,
                        lease=first, now=now + 8)

                recovered_state = supervisor_memory.get_checkpoint(
                    engine.db, "replay-supervisor", 1, token,
                    lease=recovered_lease, now=now + 8)
                self.assertEqual(state, recovered_state["checkpoint"])
                current_audit = [tuple(row) for row in engine.db.execute(
                    "SELECT id,at,action,entity_id,details FROM audit ORDER BY id").fetchall()]
                self.assertEqual(audit_before, current_audit)
                runs = engine.db.execute(
                    "SELECT state FROM execution_lease_runs ORDER BY fencing_token").fetchall()
                self.assertEqual(["released", "active"], [row[0] for row in runs])
                execution_lease.release(engine.db, recovered_lease, token=token, now=now + 9)
            finally:
                engine.close()


if __name__ == "__main__":
    unittest.main()
