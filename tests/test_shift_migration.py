"""Disposable synthetic proof for the explicit Epic 26 checkpoint baseline."""
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from lido_orchestrator import shift_migration


class ShiftMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "synthetic.sqlite3"
        self.conn = sqlite3.connect(self.path, isolation_level=None)
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("""CREATE TABLE supervisor_pool_checkpoints(
          work_key TEXT PRIMARY KEY, revision INTEGER NOT NULL, checkpoint_json TEXT NOT NULL,
          checkpoint_sha256 TEXT NOT NULL, summary TEXT NOT NULL, writer_id TEXT NOT NULL,
          writer_generation INTEGER NOT NULL, execution_fence TEXT NOT NULL, updated REAL NOT NULL)""")
        self.conn.execute("""CREATE TABLE audit(
          id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, action TEXT NOT NULL,
          entity_id TEXT, details TEXT NOT NULL)""")
        self.conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(1,'prior-action','fixture','{}')")
        self.expected = []
        for index in range(27):
            key = f"work:synthetic-project:case-{index:02d}"
            revision = index + 1
            # Payloads, histories and identifiers are invented for this test.
            payload = json.dumps({"case": index, "note": "untrusted fixture text"},
                                 sort_keys=True, separators=(",", ":"))
            digest = hashlib.sha256(payload.encode()).hexdigest()
            self.conn.execute("INSERT INTO supervisor_pool_checkpoints VALUES(?,?,?,?,?,?,?,?,?)",
                              (key, revision, payload, digest, f"fixture summary {index}",
                               f"fixture-supervisor-{index % 3}", 1 + index % 2,
                               f"fixture-execution-{index}:1", float(index + 10)))
            self.expected.append({"work_key": key, "revision": revision,
                                  "checkpoint_sha256": digest})

    def tearDown(self):
        self.conn.close()
        self.temp.cleanup()

    def source(self):
        return self.conn.execute("SELECT * FROM supervisor_pool_checkpoints ORDER BY work_key").fetchall()

    def audit(self):
        return self.conn.execute("SELECT * FROM audit ORDER BY id").fetchall()

    def test_exact_27_migration_preserves_bytes_revisions_attribution_history_and_rollback_reader(self):
        before, history = self.source(), self.audit()
        preflight_backup = Path(self.temp.name) / "preflight.sqlite3"
        with sqlite3.connect(preflight_backup) as target:
            self.conn.backup(target)
            self.assertEqual("ok", target.execute("PRAGMA quick_check").fetchone()[0])
        preview = shift_migration.inspect(self.conn, self.expected)
        self.assertEqual(27, preview["checkpoint_count"])
        self.assertNotIn("checkpoint_json", json.dumps(preview))
        self.assertEqual(before, self.source())
        self.assertEqual(history, self.audit())

        result = shift_migration.migrate(self.conn, self.expected, actor="fixture-operator",
                                         trusted_local=True, now=100.0)
        self.assertTrue(result["migrated"])
        self.assertEqual(27, result["checkpoint_count"])
        self.assertEqual(before, self.source())
        baseline = self.conn.execute("SELECT * FROM shift_checkpoint_baselines ORDER BY work_key").fetchall()
        self.assertEqual([row + (result["manifest_sha256"],) for row in before], baseline)
        self.assertEqual(history, self.audit()[:len(history)])
        self.assertEqual(1, self.conn.execute("SELECT COUNT(*) FROM audit WHERE action=?",
                             ("shift_checkpoint_baseline_migrated",)).fetchone()[0])
        self.assertEqual("fixture-operator", self.conn.execute(
            "SELECT actor FROM shift_checkpoint_migration_batches").fetchone()[0])
        self.assertFalse(shift_migration.migrate(self.conn, self.expected,
                         actor="fixture-operator", trusted_local=True)["migrated"])
        self.assertEqual(2, len(self.audit()))

        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("DELETE FROM shift_checkpoint_baselines")
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("UPDATE shift_checkpoint_migration_batches SET actor='other'")

        # The prior reader still uses and writes only its own known tables.
        self.conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(2,'legacy-reader','fixture','{}')")
        self.assertEqual(before, self.source())
        # Rehearse a pre-migration restore into a separate, previously absent path.
        # The current migrated database and its audit are left untouched.
        restored = Path(self.temp.name) / "restored.sqlite3"
        self.assertFalse(restored.exists())
        with sqlite3.connect(preflight_backup) as source, sqlite3.connect(restored) as target:
            source.backup(target)
        with sqlite3.connect(restored) as prior_reader:
            self.assertEqual("ok", prior_reader.execute("PRAGMA quick_check").fetchone()[0])
            self.assertEqual(before, prior_reader.execute(
                "SELECT * FROM supervisor_pool_checkpoints ORDER BY work_key").fetchall())
            self.assertEqual(history, prior_reader.execute("SELECT * FROM audit ORDER BY id").fetchall())
            self.assertFalse(prior_reader.execute("SELECT 1 FROM sqlite_master WHERE name=?",
                             ("shift_checkpoint_baselines",)).fetchone())
        self.assertEqual(baseline, self.conn.execute(
            "SELECT * FROM shift_checkpoint_baselines ORDER BY work_key").fetchall())

    def test_incomplete_or_changed_manifest_and_payload_fail_without_writes(self):
        before, history = self.source(), self.audit()
        cases = [self.expected[:-1],
                 [{**item, "revision": item["revision"] + (1 if i == 3 else 0)}
                  for i, item in enumerate(self.expected)],
                 self.expected + [self.expected[0]],
                 [{**item, "checkpoint_sha256": "0" * 64} if i == 4 else item
                  for i, item in enumerate(self.expected)]]
        for manifest in cases:
            with self.subTest(kind=len(manifest), digest=manifest[0]["checkpoint_sha256"]):
                with self.assertRaises(ValueError):
                    shift_migration.migrate(self.conn, manifest, actor="fixture-operator",
                                            trusted_local=True)
                self.assertEqual(before, self.source())
                self.assertEqual(history, self.audit())
                self.assertFalse(self.conn.execute("SELECT 1 FROM sqlite_master WHERE name=?",
                                 ("shift_checkpoint_baselines",)).fetchone())
        self.conn.execute("UPDATE supervisor_pool_checkpoints SET checkpoint_json='{}' WHERE work_key=?",
                          (self.expected[0]["work_key"],))
        with self.assertRaisesRegex(ValueError, "integrity"):
            shift_migration.migrate(self.conn, self.expected, actor="fixture-operator", trusted_local=True)
        self.assertEqual(history, self.audit())

    def test_authority_gate_and_partial_baseline_fail_closed(self):
        with self.assertRaises(ValueError):
            shift_migration.migrate(self.conn, self.expected, actor="label", trusted_local=False)
        self.assertFalse(self.conn.execute("SELECT 1 FROM sqlite_master WHERE name=?",
                         ("shift_checkpoint_baselines",)).fetchone())
        shift_migration.initialize(self.conn)
        shift_migration.initialize(self.conn)
        self.conn.execute("INSERT INTO shift_checkpoint_migration_batches VALUES(?,?,?,?)",
                          ("a" * 64, 1, "partial", 1.0))
        with self.assertRaisesRegex(ValueError, "baseline differs"):
            shift_migration.migrate(self.conn, self.expected, actor="label", trusted_local=True)
        self.assertEqual(0, self.conn.execute("SELECT COUNT(*) FROM shift_checkpoint_baselines").fetchone()[0])

    def test_source_drift_after_migration_fails_closed(self):
        shift_migration.migrate(self.conn, self.expected, actor="label", trusted_local=True)
        audit_count = len(self.audit())
        self.conn.execute("UPDATE supervisor_pool_checkpoints SET revision=revision+1 WHERE work_key=?",
                          (self.expected[0]["work_key"],))
        with self.assertRaisesRegex(ValueError, "revision or digest"):
            shift_migration.migrate(self.conn, self.expected, actor="label", trusted_local=True)
        self.assertEqual(audit_count, len(self.audit()))

    def test_missing_migration_audit_rejects_idempotent_retry(self):
        shift_migration.migrate(self.conn, self.expected, actor="label", trusted_local=True)
        self.conn.execute("DELETE FROM audit WHERE action='shift_checkpoint_baseline_migrated'")
        with self.assertRaisesRegex(ValueError, "audit attribution differs"):
            shift_migration.migrate(self.conn, self.expected, actor="label", trusted_local=True)
        self.assertEqual(27, self.conn.execute(
            "SELECT COUNT(*) FROM shift_checkpoint_baselines").fetchone()[0])

    def test_27_row_gate_and_failed_audit_insert_roll_back_every_migration_write(self):
        extra = {"work_key": "work:synthetic-project:extra", "revision": 1,
                 "checkpoint_sha256": "0" * 64}
        with self.assertRaisesRegex(ValueError, "27-checkpoint"):
            shift_migration.inspect(self.conn, self.expected + [extra])
        self.conn.execute("""CREATE TRIGGER reject_shift_audit BEFORE INSERT ON audit
          WHEN NEW.action='shift_checkpoint_baseline_migrated'
          BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END""")
        before, history = self.source(), self.audit()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "fixture audit failure"):
            shift_migration.migrate(self.conn, self.expected, actor="fixture-operator",
                                    trusted_local=True)
        self.assertEqual(before, self.source())
        self.assertEqual(history, self.audit())
        self.assertFalse(self.conn.execute("SELECT 1 FROM sqlite_master WHERE name=?",
                         ("shift_checkpoint_baselines",)).fetchone())

    def test_unreviewed_source_key_rejects_exact_manifest_without_writes(self):
        payload = '{}'
        digest = hashlib.sha256(payload.encode()).hexdigest()
        self.conn.execute("INSERT INTO supervisor_pool_checkpoints VALUES(?,?,?,?,?,?,?,?,?)",
                          ("work:synthetic-project:unreviewed", 1, payload, digest,
                           "unexpected synthetic row", "fixture-supervisor", 1,
                           "fixture-execution:1", 99.0))
        history = self.audit()
        with self.assertRaisesRegex(ValueError, "exact source key set"):
            shift_migration.migrate(self.conn, self.expected, actor="fixture-operator",
                                    trusted_local=True)
        self.assertEqual(history, self.audit())
        self.assertFalse(self.conn.execute("SELECT 1 FROM sqlite_master WHERE name=?",
                         ("shift_checkpoint_baselines",)).fetchone())


if __name__ == "__main__":
    unittest.main()
