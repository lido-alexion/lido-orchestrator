"""Disposable proof of the reviewed checkpoint writer switch."""
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from lido_orchestrator.engine import Engine
from lido_orchestrator import execution_lease, shift_migration, stateless_shift, supervisor_pool


class ShiftCutoverTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.engine = Engine(Path(self.temp.name) / "fixture.sqlite3")
        self.db = self.engine.db
        self.project = "synthetic"
        self.db.execute("INSERT INTO projects VALUES(?,?,?,?)",
                        (self.project, self.temp.name, '{"read_only":true}', 1))
        self.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created) "
                        "VALUES('legacy','synthetic','label','fixture',1)")
        self.manifest = []
        for index in range(27):
            key = f"work:synthetic:{index:02d}"
            raw = json.dumps({"synthetic": index}, sort_keys=True, separators=(",", ":"))
            digest = hashlib.sha256(raw.encode()).hexdigest()
            self.db.execute("INSERT INTO supervisor_pool_checkpoints VALUES(?,?,?,?,?,?,?,?,?)",
                            (key, index + 2, raw, digest, "fixture", "legacy", 1, "old:1", 10))
            self.manifest.append({"work_key": key, "revision": index + 2,
                                  "checkpoint_sha256": digest})
        self.keys = [entry["work_key"] for entry in self.manifest]
        self.token = stateless_shift.provision(self.db, "new", self.project, "supervisor",
                                               self.keys, actor="fixture", now=20)

    def tearDown(self):
        self.engine.close()
        self.temp.cleanup()

    def migrate(self):
        shift_migration.migrate(self.db, self.manifest, actor="fixture", trusted_local=True, now=30)

    def test_exact_revision_continuation_and_legacy_writer_barrier(self):
        self.migrate()
        before = self.db.execute("SELECT * FROM supervisor_pool_checkpoints ORDER BY work_key").fetchall()
        result = shift_migration.cutover(self.db, self.manifest,
            {key: self.project for key in self.keys}, actor="fixture", trusted_local=True, now=40)
        self.assertEqual(result["checkpoint_count"], 27)
        self.assertEqual(before, self.db.execute(
            "SELECT * FROM supervisor_pool_checkpoints ORDER BY work_key").fetchall())
        run = stateless_shift.begin(self.db, "new", self.token, work_key=self.keys[0], now=50)
        seen = stateless_shift.read_checkpoint(self.db, "new", self.token, run, self.keys[0], now=51)
        self.assertEqual((seen["revision"], seen["source"]),
                         (2, "stateless_shift_checkpoints"))
        with self.assertRaises(stateless_shift.ShiftRejected):
            stateless_shift.checkpoint(self.db, "new", self.token, run, self.keys[0],
                                       1, {"next": True}, "wrong revision", now=52)
        stateless_shift.checkpoint(self.db, "new", self.token, run, self.keys[0],
                                   2, {"next": True}, "continued", now=53)
        self.assertEqual(stateless_shift.read_checkpoint(
            self.db, "new", self.token, run, self.keys[0], now=54)["revision"], 3)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE supervisor_pool_checkpoints SET revision=3 WHERE work_key=?",
                            (self.keys[0],))
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM supervisor_pool_checkpoints WHERE work_key=?",
                            (self.keys[0],))
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO supervisor_pool_action_claims"
                            "(action_key,work_key,owner_id,owner_generation,supervisor_id,generation,"
                            "state,started,last_activity,expires,execution_fence) "
                            "VALUES(?,?, 'legacy',1,'legacy',1,'active',1,1,100,'old:1')",
                            (self.keys[0] + "::action:old", self.keys[0]))

    def test_cutover_rolls_back_on_changed_source(self):
        self.migrate()
        self.db.execute("UPDATE supervisor_pool_checkpoints SET revision=99 WHERE work_key=?",
                        (self.keys[0],))
        with self.assertRaises(ValueError):
            shift_migration.cutover(self.db, self.manifest,
                {key: self.project for key in self.keys}, actor="fixture", trusted_local=True)
        self.assertEqual(0, self.db.execute("SELECT COUNT(*) FROM shift_checkpoint_cutovers").fetchone()[0])

    def test_ambiguous_legacy_action_blocks_cutover(self):
        self.migrate()
        key = self.keys[0]
        self.db.execute("INSERT INTO supervisor_pool_action_claims"
                        "(action_key,work_key,owner_id,owner_generation,supervisor_id,generation,"
                        "state,started,last_activity,expires,execution_fence) "
                        "VALUES(?,?, 'legacy',1,'legacy',1,'needs_review',1,1,100,'old:1')",
                        (key + "::action:ambiguous", key))
        with self.assertRaises(ValueError):
            shift_migration.cutover(self.db, self.manifest,
                {item: self.project for item in self.keys}, actor="fixture", trusted_local=True)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM shift_checkpoint_cutovers").fetchone()[0], 0)

    def test_released_legacy_action_cannot_be_replayed_with_role_prefix(self):
        self.migrate()
        key = self.keys[0]
        self.db.execute("INSERT INTO supervisor_pool_action_claims"
                        "(action_key,work_key,owner_id,owner_generation,supervisor_id,generation,"
                        "state,started,last_activity,expires,execution_fence,result_json,released) "
                        "VALUES(?,?, 'legacy',1,'legacy',1,'released',1,1,100,'old:1','{}',2)",
                        (key + "::action:stable", key))
        shift_migration.cutover(self.db, self.manifest,
            {item: self.project for item in self.keys}, actor="fixture", trusted_local=True, now=40)
        run = stateless_shift.begin(self.db, "new", self.token, work_key=key, now=50)
        claim = stateless_shift.claim_action(self.db, "new", self.token, run, key,
                                            key + "::action:supervisor:stable", now=51)
        self.assertFalse(claim["claimed"])
        self.assertEqual(claim["source"], "supervisor_pool_action_claims")

    def test_verified_expired_legacy_resolution_satisfies_cutover_guard(self):
        self.migrate()
        key = self.keys[0]
        action = key + "::action:reviewed"
        token = "synthetic-legacy-token-" + "x" * 32
        self.db.execute("UPDATE supervisors SET token_hash=?,heartbeat=35,lifecycle='active' WHERE id='legacy'",
                        (hashlib.sha256(token.encode()).hexdigest(),))
        self.db.execute("INSERT INTO responsibilities(supervisor_id,generation,work_key,description,created,updated) "
                        "VALUES('legacy',1,?,'synthetic',1,1)", (key,))
        self.db.execute("INSERT INTO responsibility_owners VALUES(?,'legacy',1,1)", (key,))
        lease = execution_lease.acquire(self.db, "legacy", generation=1, token=token,
                                        ttl_seconds=100, now=35)
        self.db.execute("INSERT INTO supervisor_pool_action_claims"
                        "(action_key,work_key,owner_id,owner_generation,supervisor_id,generation,"
                        "state,started,last_activity,expires,execution_fence) "
                        "VALUES(?,?,'legacy',1,'legacy',1,'needs_review',1,1,20,'old:1')",
                        (action, key))
        row = self.db.execute("SELECT * FROM supervisor_pool_action_claims WHERE action_key=?", (action,)).fetchone()
        expected = {field: row[field] for field in supervisor_pool.ACTION_ORIGINAL_FIELDS}
        evidence = b"synthetic terminal action fence"
        result = supervisor_pool.reconcile_expired_action(
            self.db, "legacy", 1, token, key, action, lease=lease, expected=expected,
            outcome="completed", evidence_sha256=hashlib.sha256(evidence).hexdigest(),
            verify_terminal=lambda _: ("completed", evidence), clock=lambda: 35)
        self.assertTrue(result["reconciled"])
        shift_migration.cutover(self.db, self.manifest,
            {item: self.project for item in self.keys}, actor="fixture", trusted_local=True, now=40)
        self.assertEqual("released", self.db.execute(
            "SELECT state FROM supervisor_pool_action_claims WHERE action_key=?", (action,)).fetchone()[0])
        run = stateless_shift.begin(self.db, "new", self.token, work_key=key, now=50)
        self.assertFalse(stateless_shift.claim_action(self.db, "new", self.token, run,
            key, key + "::action:supervisor:reviewed", now=51)["claimed"])

    def test_failed_cutover_audit_rolls_back_writer_switch(self):
        self.migrate()
        self.db.execute("""CREATE TRIGGER fixture_reject_cutover BEFORE INSERT ON audit
            WHEN NEW.action='shift_checkpoint_cutover'
            BEGIN SELECT RAISE(ABORT,'synthetic audit failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            shift_migration.cutover(self.db, self.manifest,
                {key: self.project for key in self.keys}, actor="fixture", trusted_local=True)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM shift_checkpoint_cutovers").fetchone()[0], 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM stateless_shift_checkpoints").fetchone()[0], 0)
        self.db.execute("UPDATE supervisor_pool_checkpoints SET summary='fixture' WHERE work_key=?",
                        (self.keys[0],))


if __name__ == "__main__":
    unittest.main()
