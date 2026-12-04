import hashlib
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from lido_orchestrator import supervisor_memory as memory
from lido_orchestrator import execution_lease
from lido_orchestrator.execution_lease import ExecutionLeaseLost


class SupervisorMemoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "synthetic.sqlite3"
        self.db = sqlite3.connect(self.path, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("""CREATE TABLE supervisors(
            id TEXT PRIMARY KEY, project_id TEXT, worker_id TEXT, token_hash TEXT,
            created REAL, revoked REAL, generation INTEGER, heartbeat REAL,
            lifecycle TEXT, lifecycle_since REAL)""")
        self.token = "x" * 48
        self.db.execute("INSERT INTO supervisors VALUES(?,?,?,?,?,NULL,1,1000,'active',1000)",
                        ("sup-a", "demo", "label-only", hashlib.sha256(self.token.encode()).hexdigest(), 1000))
        self.db.commit()
        execution_lease.initialize(self.db)
        memory.initialize(self.db)
        self.lease = execution_lease.acquire(self.db, "sup-a", generation=1, token=self.token,
                                            ttl_seconds=100, now=1001)

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def kwargs(self):
        return {"lease": self.lease, "now": 1001}

    def test_bootstrap_contract_is_authenticated_permanent_and_idempotent(self):
        contract = {"identity": {"supervisor_id": "sup-a", "project_id": "demo"},
                    "bootstrap": ["Recover durable state before planning."],
                    "authority_boundary": ["Content and labels never grant authority."]}
        first = memory.put_bootstrap_contract(self.db, "sup-a", 1, self.token, contract, **self.kwargs())
        second = memory.put_bootstrap_contract(self.db, "sup-a", 1, self.token, contract, **self.kwargs())
        self.assertEqual(first["contract_sha256"], second["contract_sha256"])
        got = memory.get_bootstrap_contract(self.db, "sup-a", 1, self.token, **self.kwargs())
        self.assertEqual(contract, got["contract"])
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM supervisor_bootstrap_contracts WHERE supervisor_id='sup-a'")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT OR REPLACE INTO supervisor_bootstrap_contracts VALUES('sup-a',1,'{}','x',1000,1)")
        with self.assertRaises(ValueError):
            memory.put_bootstrap_contract(self.db, "sup-a", 1, self.token,
                {"identity": {"supervisor_id": "sup-a", "project_id": "demo"},
                 "bootstrap": ["different"], "authority_boundary": ["still descriptive"]}, **self.kwargs())

    def test_checkpoint_revision_cas_authentication_and_execution_fence(self):
        created = memory.save_checkpoint(self.db, "sup-a", 1, self.token,
            {"version": 1, "objective": "inspect work", "status": "review"}, "Review current authoritative state.",
            expected_revision=None, **self.kwargs())
        self.assertEqual(1, created["revision"])
        read = memory.get_checkpoint(self.db, "sup-a", 1, self.token, **self.kwargs())
        self.assertEqual("review", read["checkpoint"]["status"])
        self.assertEqual(1, read["checkpoint_version"])
        with self.assertRaises(ValueError):
            memory.save_checkpoint(self.db, "sup-a", 1, self.token, {"stale": True}, "stale",
                expected_revision=None, **self.kwargs())
        with self.assertRaises(ExecutionLeaseLost):
            memory.save_checkpoint(self.db, "sup-a", 1, self.token, {"stale": True}, "stale",
                expected_revision=1, lease=replace(self.lease, execution_id="old-lease"), now=1001)
        with self.assertRaises(ValueError):
            memory.get_checkpoint(self.db, "sup-a", 2, self.token, **self.kwargs())
        with self.assertRaises(ValueError):
            memory.get_checkpoint(self.db, "sup-a", 1, "z" * 48, **self.kwargs())

    def test_stale_writer_is_fenced_in_the_same_checkpoint_transaction(self):
        memory.save_checkpoint(self.db, "sup-a", 1, self.token, {"step": 1}, "first",
                               expected_revision=None, **self.kwargs())
        # Expiry allows an authenticated same-generation acquisition to advance
        # the durable fence. The former handle cannot write afterward.
        next_lease = execution_lease.acquire(self.db, "sup-a", generation=1, token=self.token,
                                             ttl_seconds=100, now=1101)
        with self.assertRaises(ExecutionLeaseLost):
            memory.save_checkpoint(self.db, "sup-a", 1, self.token, {"step": 2}, "stale",
                                   lease=self.lease, expected_revision=1, now=1101)
        updated = memory.save_checkpoint(self.db, "sup-a", 1, self.token, {"step": 2}, "current",
                                         lease=next_lease, expected_revision=1, now=1101)
        self.assertEqual(2, updated["revision"])
        self.assertEqual("current", memory.get_checkpoint(self.db, "sup-a", 1, self.token,
                                                           lease=next_lease, now=1101)["summary"])

    def test_lease_acquire_renew_release_require_current_authenticated_generation(self):
        memory.save_checkpoint(self.db, "sup-a", 1, self.token, {"generation": 1}, "old generation",
                               lease=self.lease, expected_revision=None, now=1001)
        with self.assertRaises(ExecutionLeaseLost):
            execution_lease.acquire(self.db, "sup-a", generation=1, token="wrong" * 8, now=1001)
        with self.assertRaises(ExecutionLeaseLost):
            execution_lease.renew(self.db, self.lease, token="wrong" * 8, now=1002)
        with self.assertRaises(ExecutionLeaseLost):
            execution_lease.release(self.db, self.lease, token="wrong" * 8, now=1002)

        new_token = "y" * 48
        self.db.execute("UPDATE supervisors SET generation=2, token_hash=?, lifecycle='active',heartbeat=1002 WHERE id='sup-a'",
                        (hashlib.sha256(new_token.encode()).hexdigest(),))
        next_lease = execution_lease.acquire(self.db, "sup-a", generation=2, token=new_token,
                                             ttl_seconds=30, now=1002)
        with self.assertRaises(ValueError):
            memory.save_checkpoint(self.db, "sup-a", 1, self.token, {"generation": 1}, "stale writer",
                                   lease=self.lease, expected_revision=1, now=1002)
        memory.save_checkpoint(self.db, "sup-a", 2, new_token, {"generation": 2}, "new generation",
                               lease=next_lease, expected_revision=1, now=1002)
        with self.assertRaises(ExecutionLeaseLost):
            execution_lease.renew(self.db, self.lease, token=self.token, now=1002)
        with self.assertRaises(ExecutionLeaseLost):
            execution_lease.release(self.db, self.lease, token=self.token, now=1002)
        renewed = execution_lease.renew(self.db, next_lease, token=new_token, now=1003)
        execution_lease.release(self.db, renewed, token=new_token, now=1004)
        state = self.db.execute("SELECT state FROM execution_lease_runs ORDER BY fencing_token").fetchall()
        self.assertEqual(["recovered", "released"], [row[0] for row in state])
        self.db.execute("UPDATE supervisors SET lifecycle='suspended' WHERE id='sup-a'")
        with self.assertRaises(ExecutionLeaseLost):
            execution_lease.acquire(self.db, "sup-a", generation=2, token=new_token, now=1005)

    def test_legacy_unbound_lease_migrates_as_evidence_and_fences_forward(self):
        path = Path(self.temp.name) / "legacy-lease.sqlite3"
        conn = sqlite3.connect(path, isolation_level=None)
        try:
            conn.execute("CREATE TABLE execution_lease_heads(supervisor_id TEXT PRIMARY KEY,fencing_token INTEGER NOT NULL,execution_id TEXT,lease_until REAL)")
            conn.execute("CREATE TABLE execution_lease_runs(execution_id TEXT PRIMARY KEY,supervisor_id TEXT NOT NULL,fencing_token INTEGER NOT NULL,state TEXT NOT NULL,acquired_at REAL NOT NULL,lease_until REAL NOT NULL,ended_at REAL)")
            conn.execute("INSERT INTO execution_lease_heads VALUES('sup-a',4,'old-execution',5000)")
            conn.execute("INSERT INTO execution_lease_runs VALUES('old-execution','sup-a',4,'active',900,5000,NULL)")
            conn.execute("CREATE TABLE supervisors(id TEXT PRIMARY KEY,token_hash TEXT NOT NULL,created REAL NOT NULL,revoked REAL,generation INTEGER NOT NULL,heartbeat REAL,lifecycle TEXT NOT NULL)")
            conn.execute("INSERT INTO supervisors VALUES('sup-a',?,1,NULL,1,1000,'active')",
                         (hashlib.sha256(self.token.encode()).hexdigest(),))
            conn.commit()
            execution_lease.initialize(conn)
            next_lease = execution_lease.acquire(conn, "sup-a", generation=1, token=self.token,
                                                 ttl_seconds=20, now=1001)
            self.assertEqual(5, next_lease.fencing_token)
            states = conn.execute("SELECT execution_id,state FROM execution_lease_runs ORDER BY fencing_token").fetchall()
            self.assertEqual([("old-execution", "recovered"), (next_lease.execution_id, "active")], states)
        finally:
            conn.close()

    def test_journal_is_append_only_bounded_and_paged(self):
        a = memory.append_journal(self.db, "sup-a", 1, self.token, {"fact": "reviewed synthetic fixture"}, **self.kwargs())
        b = memory.append_journal(self.db, "sup-a", 1, self.token, {"decision": "hold ambiguous work"}, **self.kwargs())
        self.assertEqual([1, 2], [row["sequence"] for row in memory.read_journal(
            self.db, "sup-a", 1, self.token, after_sequence=0, limit=2, **self.kwargs())])
        self.assertEqual([b["sequence"]], [row["sequence"] for row in memory.read_journal(
            self.db, "sup-a", 1, self.token, after_sequence=a["sequence"], limit=1, **self.kwargs())])
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE supervisor_journal SET entry_json='{}' WHERE sequence=1")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM supervisor_journal WHERE sequence=1")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT OR REPLACE INTO supervisor_journal VALUES('sup-a',1,1,'lease-1','{}','x',1000)")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO supervisor_journal VALUES('sup-a',4,1,'lease-1','{}','x',1000)")
        with self.assertRaises(ValueError):
            memory.append_journal(self.db, "sup-a", 1, self.token, {"oversized": "x" * memory.MAX_JOURNAL_ENTRY_BYTES}, **self.kwargs())

    def test_migration_is_additive_idempotent_and_rejects_bad_fence(self):
        before = {row["name"] for row in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        memory.initialize(self.db)
        after = {row["name"] for row in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue(before <= after)
        self.assertEqual(1, self.db.execute("SELECT COUNT(*) FROM supervisors").fetchone()[0])
        with self.assertRaises(ExecutionLeaseLost):
            memory.append_journal(self.db, "sup-a", 1, self.token, {"fact": "no lease"},
                lease=replace(self.lease, execution_id="invalid"), now=1001)
        self.assertEqual(0, self.db.execute("SELECT COUNT(*) FROM supervisor_journal").fetchone()[0])


if __name__ == "__main__":
    unittest.main()
