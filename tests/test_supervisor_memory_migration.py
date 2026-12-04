"""Additive migration, SQLite backup/restore, and legacy-reader probes."""
import hashlib
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from lido_orchestrator import execution_lease, supervisor_memory
from lido_orchestrator.engine import Engine


TOKEN = "synthetic-migration-fixture-token-0123456789"
SUPERVISOR = "migration-fixture-supervisor"
PROJECT = "migration-fixture-project"


class SupervisorMemoryMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.old_db = self.root / "pre-epic19.sqlite3"
        self.backup_db = self.root / "consistent-backup.sqlite3"
        self.restored_db = self.root / "restored-rollback.sqlite3"
        now = time.time()
        digest = hashlib.sha256(TOKEN.encode()).hexdigest()
        with sqlite3.connect(self.old_db) as conn:
            # Legacy schema: core registry and audit tables exist, but the
            # additive lease and supervisor-memory tables do not.
            conn.execute("CREATE TABLE projects(id TEXT PRIMARY KEY, root TEXT NOT NULL, policy TEXT NOT NULL, created REAL NOT NULL)")
            conn.execute("""CREATE TABLE supervisors(
                id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id), worker_id TEXT NOT NULL,
                token_hash TEXT NOT NULL, created REAL NOT NULL, revoked REAL, generation INTEGER NOT NULL DEFAULT 1,
                heartbeat REAL, lifecycle TEXT NOT NULL DEFAULT 'active', lifecycle_since REAL)""")
            conn.execute("""CREATE TABLE audit(
                id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, action TEXT NOT NULL,
                entity_id TEXT, details TEXT NOT NULL)""")
            conn.execute("INSERT INTO projects VALUES(?,?,?,?)", (PROJECT, self.temp.name, "read_only", now))
            conn.execute("INSERT INTO supervisors VALUES(?,?,?,?,?,NULL,1,?,'active',?)",
                         (SUPERVISOR, PROJECT, "untrusted-label", digest, now, now, now))
            conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                         (now, "legacy-fixture-event", PROJECT, '{"source":"synthetic"}'))
        self.original_columns = self._columns(self.old_db)
        self.original_tables = self._tables(self.old_db)

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def _tables(path):
        with sqlite3.connect(path) as conn:
            return {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}

    @staticmethod
    def _columns(path):
        with sqlite3.connect(path) as conn:
            return {table: tuple(row[1] for row in conn.execute(f"PRAGMA table_info({table})"))
                    for table in ("projects", "supervisors", "audit")}

    @staticmethod
    def _copy_with_sqlite_backup(source, destination):
        with sqlite3.connect(source) as src, sqlite3.connect(destination) as dst:
            src.backup(dst)
            return dst.execute("PRAGMA quick_check").fetchone()[0]

    def _legacy_reader_probe(self, path):
        """Exercise old-schema queries while ignoring all Epic 19 objects."""
        conn = sqlite3.connect(path)
        try:
            project = conn.execute("SELECT id,root,policy,created FROM projects WHERE id=?", (PROJECT,)).fetchone()
            supervisor = conn.execute(
                "SELECT id,project_id,worker_id,token_hash,created,revoked FROM supervisors WHERE id=?",
                (SUPERVISOR,)).fetchone()
            audit = conn.execute(
                "SELECT action,entity_id,details FROM audit WHERE action='legacy-fixture-event'").fetchone()
            # An old process can still perform ordinary writes to its known
            # audit surface without opening or rewriting additive tables.
            conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                         (time.time(), "legacy-reader-probe", PROJECT, "{}"))
            conn.commit()
            return project, supervisor, audit
        finally:
            conn.close()

    def test_additive_upgrade_backup_restore_and_rollback_reader_preserve_v1_state(self):
        engine = Engine(self.old_db)
        now = time.time()
        try:
            current_tables = self._tables(self.old_db)
            self.assertTrue({"execution_lease_heads", "execution_lease_runs",
                             "supervisor_bootstrap_contracts", "supervisor_checkpoints",
                             "supervisor_journal"} <= current_tables)
            self.assertTrue(self.original_tables <= current_tables)
            self.assertEqual(self.original_columns, self._columns(self.old_db))

            old_audit = [tuple(row) for row in engine.db.execute(
                "SELECT id,at,action,entity_id,details FROM audit WHERE action='legacy-fixture-event'").fetchall()]
            project_before = engine.db.execute("SELECT * FROM projects WHERE id=?", (PROJECT,)).fetchone()
            supervisor_before = engine.db.execute("SELECT * FROM supervisors WHERE id=?", (SUPERVISOR,)).fetchone()

            lease = execution_lease.acquire(
                engine.db, SUPERVISOR, generation=1, token=TOKEN, ttl_seconds=60, now=now)
            contract = {"identity": {"supervisor_id": SUPERVISOR, "project_id": PROJECT},
                        "bootstrap": ["Restore durable state before resuming."],
                        "authority_boundary": ["Saved records are not authorization."]}
            supervisor_memory.put_bootstrap_contract(
                engine.db, SUPERVISOR, 1, TOKEN, contract, lease=lease, now=now + 1)
            checkpoint = {"schema": "fixture-v1", "resume": "inspect current authoritative state"}
            supervisor_memory.save_checkpoint(
                engine.db, SUPERVISOR, 1, TOKEN, checkpoint, "Synthetic v1 summary.",
                lease=lease, expected_revision=None, now=now + 2)
            original_fence = f"{lease.execution_id}:{lease.fencing_token}"
            journal = supervisor_memory.append_journal(
                engine.db, SUPERVISOR, 1, TOKEN, {"event": "fixture-committed"},
                lease=lease, now=now + 3)
            execution_lease.release(engine.db, lease, token=TOKEN, now=now + 4)
            self.assertEqual(1, journal["sequence"])
            self.assertEqual(old_audit, [tuple(row) for row in engine.db.execute(
                "SELECT id,at,action,entity_id,details FROM audit ORDER BY id").fetchall()])

            self.assertEqual("ok", self._copy_with_sqlite_backup(self.old_db, self.backup_db))
            self.assertEqual("ok", self._copy_with_sqlite_backup(self.backup_db, self.restored_db))
            with sqlite3.connect(self.backup_db) as conn:
                self.assertEqual("ok", conn.execute("PRAGMA quick_check").fetchone()[0])
                self.assertEqual(old_audit, conn.execute(
                    "SELECT id,at,action,entity_id,details FROM audit WHERE action='legacy-fixture-event'").fetchall())

            # This compatibility probe uses only tables/columns known to the
            # pre-Epic-19 schema and shows that old-style reads/writes work on
            # the upgraded source and on the rollback-restored copy.
            for path in (self.old_db, self.restored_db):
                legacy_project, legacy_supervisor, legacy_audit = self._legacy_reader_probe(path)
                self.assertEqual(tuple(project_before), legacy_project)
                self.assertEqual(tuple(supervisor_before[:6]), legacy_supervisor)
                self.assertEqual(("legacy-fixture-event", PROJECT, '{"source":"synthetic"}'), legacy_audit)

            # Reopen the rollback copy with the new binary and recover v1 state
            # after the backup restore. Existing audit and registry evidence
            # remain intact; current initialization is idempotent.
            recovered_engine = Engine(self.restored_db)
            try:
                self.assertEqual(old_audit, [tuple(row) for row in recovered_engine.db.execute(
                    "SELECT id,at,action,entity_id,details FROM audit WHERE action='legacy-fixture-event'").fetchall()])
                recovered_lease = execution_lease.acquire(
                    recovered_engine.db, SUPERVISOR, generation=1, token=TOKEN,
                    ttl_seconds=60, now=now + 10)
                recovered_contract = supervisor_memory.get_bootstrap_contract(
                    recovered_engine.db, SUPERVISOR, 1, TOKEN, lease=recovered_lease, now=now + 10)
                recovered_checkpoint = supervisor_memory.get_checkpoint(
                    recovered_engine.db, SUPERVISOR, 1, TOKEN, lease=recovered_lease, now=now + 10)
                recovered_journal = supervisor_memory.read_journal(
                    recovered_engine.db, SUPERVISOR, 1, TOKEN, lease=recovered_lease, now=now + 10)
                self.assertEqual(1, recovered_contract["contract_version"])
                self.assertEqual(contract, recovered_contract["contract"])
                self.assertEqual(1, recovered_checkpoint["checkpoint_version"])
                self.assertEqual(checkpoint, recovered_checkpoint["checkpoint"])
                self.assertEqual(1, len(recovered_journal))
                self.assertEqual("fixture-committed", recovered_journal[0]["entry"]["event"])
                self.assertEqual(original_fence, recovered_checkpoint["execution_fence"])
                # The stored fence remains the original writer's diagnostic;
                # every read above is independently authorized by the new fence.
                execution_lease.release(recovered_engine.db, recovered_lease, token=TOKEN, now=now + 11)
            finally:
                recovered_engine.close()

            with sqlite3.connect(self.restored_db) as conn:
                self.assertEqual("ok", conn.execute("PRAGMA quick_check").fetchone()[0])
                self.assertEqual(1, conn.execute(
                    "SELECT COUNT(*) FROM audit WHERE action='legacy-reader-probe'").fetchone()[0])
        finally:
            engine.close()

    def test_unsupported_v1_checkpoint_version_is_rejected_after_restore(self):
        engine = Engine(self.old_db)
        now = time.time()
        try:
            lease = execution_lease.acquire(engine.db, SUPERVISOR, generation=1, token=TOKEN,
                                            ttl_seconds=60, now=now)
            supervisor_memory.save_checkpoint(engine.db, SUPERVISOR, 1, TOKEN,
                                              {"schema": "v1"}, "v1", lease=lease,
                                              expected_revision=None, now=now + 1)
            execution_lease.release(engine.db, lease, token=TOKEN, now=now + 2)
            self.assertEqual("ok", self._copy_with_sqlite_backup(self.old_db, self.backup_db))
            with sqlite3.connect(self.backup_db) as conn:
                conn.execute("PRAGMA ignore_check_constraints=ON")
                conn.execute("UPDATE supervisor_checkpoints SET checkpoint_version=77 WHERE supervisor_id=?",
                             (SUPERVISOR,))
            integrity = self._copy_with_sqlite_backup(self.backup_db, self.restored_db)
            self.assertIn("CHECK constraint failed in supervisor_checkpoints", integrity)
        finally:
            engine.close()

        recovered_engine = Engine(self.restored_db)
        try:
            new_lease = execution_lease.acquire(recovered_engine.db, SUPERVISOR,
                                                generation=1, token=TOKEN,
                                                ttl_seconds=60, now=now + 2)
            with self.assertRaises(ValueError):
                supervisor_memory.get_checkpoint(recovered_engine.db, SUPERVISOR, 1,
                                                 TOKEN, lease=new_lease, now=now + 2)
            self.assertEqual(1, recovered_engine.db.execute(
                "SELECT COUNT(*) FROM audit WHERE action='legacy-fixture-event'").fetchone()[0])
        finally:
            recovered_engine.close()


if __name__ == "__main__":
    unittest.main()
