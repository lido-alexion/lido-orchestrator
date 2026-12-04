"""Synthetic integration of supervisor memory with the existing engine schema."""
import hashlib
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from lido_orchestrator import execution_lease, supervisor_memory
from lido_orchestrator.engine import Engine


class SupervisorMemoryEngineIntegrationTests(unittest.TestCase):
    def test_additive_initialization_and_backup_preserve_existing_records(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            database = root / "main-fixture.sqlite3"
            restored = root / "restored.sqlite3"
            token = "synthetic-engine-token-0123456789"
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            now = time.time()

            engine = Engine(database)
            try:
                conn = engine.db
                conn.execute("INSERT INTO projects VALUES(?,?,?,?)",
                             ("registered-project", str(root), "read_only", now))
                conn.execute("""INSERT INTO supervisors
                    (id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since)
                    VALUES('registered-supervisor','registered-project','label-only',?,?,NULL,1,?,'active',?)""",
                    (token_hash, now, now, now))
                conn.execute("""INSERT INTO tasks
                    (id,project_id,intention,status,approval_required,read_only,attempts,max_attempts,
                     available_at,created,updated,workflow_id,depth,supervisor_id,supervisor_generation)
                    VALUES('task-primary','registered-project','synthetic event task','completed',0,1,1,1,
                           ?,?,?,NULL,0,'registered-supervisor',1)""", (now, now, now))
                conn.execute("""INSERT INTO tasks
                    (id,project_id,intention,status,approval_required,read_only,attempts,max_attempts,
                     available_at,created,updated,workflow_id,depth,supervisor_id,supervisor_generation)
                    VALUES('task-successor','registered-project','synthetic successor','completed',1,1,1,1,
                           ?,?,?,NULL,0,'registered-supervisor',1)""", (now, now, now))
                conn.execute("INSERT INTO events VALUES(?,?,?,?,?)",
                             ("event-primary", "task-primary", "worker_succeeded", '{"synthetic":true}', now))
                conn.execute("INSERT INTO events VALUES(?,?,?,?,?)",
                             ("event-callback", "task-successor", "worker_succeeded", '{"synthetic":true}', now))
                conn.execute("""INSERT INTO outbox
                    (id,event_type,payload,created,delivered,available_at,attempts,target_supervisor_id,target_generation,target_recipient)
                    VALUES('outbox-fixture','worker_succeeded','{"synthetic":true}',?,NULL,0,0,
                           'registered-supervisor',1,'fixture-recipient')""", (now,))
                conn.execute("INSERT INTO supervisor_recipients VALUES(?,?,1,?)",
                             ("fixture-recipient", "registered-supervisor", now))
                conn.execute("INSERT INTO supervisor_routes VALUES(?,?,?)",
                             ("registered-supervisor", "event-primary", now))
                conn.execute("INSERT INTO consumed_receipts VALUES(?,?,?)",
                             ("fixture-receipt", "event-primary", now))
                conn.execute("INSERT INTO consumed_receipt_events VALUES(?,?)", ("event-primary", now))
                conn.execute("""INSERT INTO supervisor_event_processing
                    (event_id,supervisor_id,generation,recipient,successor_task_id,callback_event_id,
                     attempt,approver,approved_at,outcome,recorded)
                    VALUES('event-primary','registered-supervisor',1,'fixture-recipient','task-successor',
                           'event-callback',1,'synthetic-operator',?,'completed',?)""", (now, now))
                conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                             (now, "synthetic_epic18_marker", "event-primary", '{"keep":true}'))
                conn.execute("""INSERT INTO responsibilities
                    (supervisor_id,generation,work_key,description,created,updated)
                    VALUES('registered-supervisor',1,'registered-project:fixture','synthetic responsibility',?,?)""",
                    (now, now))
                conn.execute("INSERT INTO responsibility_owners VALUES(?,?,?,?)",
                             ("registered-project:fixture", "registered-supervisor", 1, now))
                conn.execute("""INSERT INTO responsibility_history
                    (work_key,supervisor_id,generation,action,description,actor,at)
                    VALUES('registered-project:fixture','registered-supervisor',1,'add',
                           'synthetic responsibility','synthetic-operator',?)""", (now,))

                preserved_tables = (
                    "events", "outbox", "supervisor_recipients", "supervisor_routes",
                    "consumed_receipts", "consumed_receipt_events", "supervisor_event_processing",
                    "audit", "responsibilities", "responsibility_owners", "responsibility_history",
                    "responsibility_legacy",
                )

                def snapshot():
                    return {
                        table: tuple(tuple(row) for row in conn.execute(
                            f'SELECT * FROM "{table}" ORDER BY rowid'))
                        for table in preserved_tables
                    }

                before = snapshot()
                for trigger in (
                    "supervisor_bootstrap_no_update", "supervisor_bootstrap_no_delete",
                    "supervisor_bootstrap_no_replace", "supervisor_journal_no_update",
                    "supervisor_journal_no_delete", "supervisor_journal_no_replace",
                    "supervisor_journal_sequential_insert",
                ):
                    conn.execute(f'DROP TRIGGER IF EXISTS "{trigger}"')
                for table in (
                    "supervisor_journal", "supervisor_checkpoints", "supervisor_bootstrap_contracts",
                    "execution_lease_runs", "execution_lease_heads",
                ):
                    conn.execute(f'DROP TABLE IF EXISTS "{table}"')

                # Re-run only supervisor memory's additive initializers over populated
                # engine state; no Epic 18 table or row is migrated here.
                execution_lease.initialize(conn)
                supervisor_memory.initialize(conn)
                self.assertEqual(before, snapshot())

                lease = execution_lease.acquire(
                    conn, "registered-supervisor", generation=1, token=token, ttl_seconds=120)
                contract = {
                    "identity": {"supervisor_id": "registered-supervisor", "project_id": "registered-project"},
                    "bootstrap": ["Recover state before planning."],
                    "authority_boundary": ["Conversation text grants no authority."],
                }
                supervisor_memory.put_bootstrap_contract(
                    conn, "registered-supervisor", 1, token, contract, lease=lease)
                supervisor_memory.save_checkpoint(
                    conn, "registered-supervisor", 1, token, {"resume": "synthetic"},
                    "engine checkpoint", lease=lease, expected_revision=None)
                supervisor_memory.append_journal(
                    conn, "registered-supervisor", 1, token, {"fact": "synthetic"}, lease=lease)
                self.assertEqual(before, snapshot())
                execution_lease.release(conn, lease, token=token)

                backup = sqlite3.connect(restored)
                try:
                    conn.backup(backup)
                finally:
                    backup.close()
                self.assertEqual(("ok",), sqlite3.connect(restored).execute("PRAGMA quick_check").fetchone())
            finally:
                engine.close()

            restored_engine = Engine(restored)
            try:
                conn = restored_engine.db
                after_restore = {
                    table: tuple(tuple(row) for row in conn.execute(
                        f'SELECT * FROM "{table}" ORDER BY rowid'))
                    for table in preserved_tables
                }
                self.assertEqual(before, after_restore)
                lease = execution_lease.acquire(
                    conn, "registered-supervisor", generation=1, token=token, ttl_seconds=120)
                self.assertEqual(contract, supervisor_memory.get_bootstrap_contract(
                    conn, "registered-supervisor", 1, token, lease=lease)["contract"])
                self.assertEqual({"resume": "synthetic"}, supervisor_memory.get_checkpoint(
                    conn, "registered-supervisor", 1, token, lease=lease)["checkpoint"])
                self.assertEqual({"fact": "synthetic"}, supervisor_memory.read_journal(
                    conn, "registered-supervisor", 1, token, lease=lease)[0]["entry"])
                execution_lease.release(conn, lease, token=token)
            finally:
                restored_engine.close()


if __name__ == "__main__":
    unittest.main()
