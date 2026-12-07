"""Synthetic assembled shift acceptance and explicit cutover gates.

No external adapter, worker, service, or provider is contacted.
"""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from lido_orchestrator import shift_migration, stateless_shift
from lido_orchestrator.engine import Engine
from lido_orchestrator.shift_role_policy import CandidateProvenance, GateDenied
from lido_orchestrator.shift_workflow import ShiftWorkflow


class IntegratedShiftAcceptance(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = Engine(self.root / "synthetic.sqlite3")
        self.db = self.engine.db
        self.db.execute("INSERT INTO projects VALUES(?,?,?,?)",
                        ("fixture", str(self.root), json.dumps({"read_only": True}), 1))
        self.work = "work:fixture:case-00"
        self.now = 100.0
        self.source = set()
        self.outcomes = set()
        self.flow = ShiftWorkflow(
            self.db, clock=lambda: self.now,
            verify_source=lambda db, candidate: tuple(candidate.__dict__.values()) in self.source,
            verify_outcome=lambda db, activation, candidate, outcome:
                (activation, candidate.candidate_id, outcome) in self.outcomes,
        )

    def tearDown(self):
        self.engine.close()
        self.temp.cleanup()

    def identity(self, name, role):
        token = stateless_shift.provision(self.db, name, "fixture", role, [self.work],
                                           actor="synthetic-operator", now=1)
        self.flow.gate.grant(identity=name, project="fixture", work_key=self.work,
                             role=role, trusted_local=True)
        return self.flow.begin(name, token, self.work)

    def completed_candidate(self, origin, writer):
        self.db.execute("""INSERT INTO tasks(id,project_id,intention,status,approval_required,
          read_only,attempts,available_at,created,updated,supervisor_generation)
          VALUES('task-1','fixture','synthetic completed task','succeeded',0,1,1,1,1,1,1)""")
        self.db.execute("INSERT INTO dispatch_intents(task_id,intent_key,state,created) "
                        "VALUES('task-1','synthetic-intent','delivered',1)")
        candidate = CandidateProvenance(
            "candidate-1", "fixture", self.work, "a" * 64, "task-1", 1, 1,
            origin.invocation.identity_id, origin.invocation.execution_id,
            writer.invocation.identity_id, writer.invocation.execution_id)
        self.source.add(tuple(candidate.__dict__.values()))
        return candidate

    def test_two_neutral_runs_and_separate_review_roles_follow_exact_engine_task(self):
        origin = self.identity("neutral-00", "supervisor")
        writer = self.identity("neutral-06", "supervisor")
        qa = self.identity("qa", "qa")
        release = self.identity("release", "release")
        self.flow.gate.set_project_policy(project="fixture", version="v1",
                                          qa_to_release=True, trusted_local=True)
        self.flow.checkpoint(origin, None, {"observation": "synthetic"}, "handoff")
        self.assertEqual(self.flow.read_checkpoint(writer)["revision"], 1)
        self.flow.checkpoint(writer, 1, {"observation": "continued"}, "continued")
        self.assertEqual(self.flow.read_checkpoint(origin)["writer_identity"], "neutral-06")
        self.assertTrue(self.flow.claim_action(origin, "task-1-attempt-1")["claimed"])
        self.assertFalse(self.flow.claim_action(writer, "task-1-attempt-1")["claimed"])

        candidate = self.completed_candidate(origin, writer)
        self.flow.register_candidate(origin, candidate)
        with self.assertRaises(GateDenied):
            self.flow.record_qa(origin, candidate, outcome="passed")
        with self.assertRaises(GateDenied):
            self.flow.record_qa(qa, replace(candidate, generation=2), outcome="passed")
        self.flow.record_qa(qa, candidate, outcome="passed")
        with self.assertRaises(GateDenied):
            self.flow.record_release_approval(qa, candidate)
        self.flow.record_release_approval(release, candidate)
        self.flow.claim_activation(release, candidate, activation_id="activation-1")
        with self.assertRaises(GateDenied):
            self.flow.complete_activation(release, candidate, activation_id="activation-1",
                                          outcome="succeeded")
        self.outcomes.add(("activation-1", candidate.candidate_id, "succeeded"))
        self.flow.complete_activation(release, candidate, activation_id="activation-1",
                                      outcome="succeeded")
        self.assertEqual(self.db.execute("SELECT state FROM shift_gate_activations").fetchone()[0],
                         "completed")

    def test_migration_preserves_legacy_canonical_state_without_active_cutover(self):
        handle = self.identity("neutral-00", "supervisor")
        self.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created) "
                        "VALUES('legacy-owner','fixture','fixture-worker','digest',1)")
        manifest = []
        for index in range(27):
            key = f"work:fixture:case-{index:02d}"
            raw = json.dumps({"case": index, "untrusted": "data"}, separators=(",", ":"))
            digest = hashlib.sha256(raw.encode()).hexdigest()
            self.db.execute("""INSERT INTO supervisor_pool_checkpoints
              (work_key,revision,checkpoint_json,checkpoint_sha256,summary,writer_id,
               writer_generation,execution_fence,updated) VALUES(?,?,?,?,?,?,?,?,?)""",
                (key, index + 7, raw, digest, "legacy fact", "legacy-owner", 1, "fence", 1))
            manifest.append({"work_key": key, "revision": index + 7,
                             "checkpoint_sha256": digest})
        backup = self.root / "pre-migration.sqlite3"
        with sqlite3.connect(backup) as target:
            self.db.backup(target)
            self.assertEqual(target.execute("PRAGMA quick_check").fetchone()[0], "ok")
        before = self.db.execute("SELECT * FROM supervisor_pool_checkpoints ORDER BY work_key").fetchall()
        self.assertEqual(27, shift_migration.inspect(self.db, manifest)["checkpoint_count"])
        self.assertTrue(shift_migration.migrate(self.db, manifest, actor="synthetic-operator",
                                                trusted_local=True, now=self.now)["migrated"])
        self.assertEqual(before, self.db.execute(
            "SELECT * FROM supervisor_pool_checkpoints ORDER BY work_key").fetchall())
        canonical = self.flow.read_canonical_checkpoint(handle)
        self.assertEqual(canonical, {
            "project_id": "fixture", "work_key": self.work,
            "source": "supervisor_pool_checkpoints", "revision": 7,
            "checkpoint": {"case": 0, "untrusted": "data"},
            "sha256": manifest[0]["checkpoint_sha256"], "summary": "legacy fact",
            "writer_identity": "legacy-owner", "writer_generation": 1, "updated": 1,
        })
        self.assertEqual(self.flow.read_checkpoint(handle), canonical)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.checkpoint(handle, None, {"case": 0}, "unreviewed fork")
        with sqlite3.connect(backup) as prior:
            self.assertEqual(prior.execute("SELECT count(*) FROM supervisor_pool_checkpoints").fetchone()[0], 27)
            self.assertIsNone(prior.execute("SELECT 1 FROM sqlite_master WHERE name='shift_checkpoint_baselines'").fetchone())
            restored_path = self.root / "rollback-rehearsal.sqlite3"
            self.assertFalse(restored_path.exists())
            with sqlite3.connect(restored_path) as restored:
                prior.backup(restored)
                self.assertEqual(restored.execute("PRAGMA quick_check").fetchone()[0], "ok")
                self.assertEqual(restored.execute("SELECT count(*) FROM supervisor_pool_checkpoints").fetchone()[0], 27)
        self.assertEqual(self.db.execute("SELECT count(*) FROM shift_checkpoint_baselines").fetchone()[0], 27)

    def test_cross_contract_claim_dedupe_blocks_same_stable_action(self):
        """A legacy claim excludes a stateless claimant for the exact key."""
        handle = self.identity("neutral-00", "supervisor")
        self.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created) "
                        "VALUES('legacy-owner','fixture','fixture-worker','digest',1)")
        legacy_claims = (
            ("supervisor:task-1-attempt-1", "active", 200, "active"),
            ("task-2-attempt-1", "active", 200, "active"),
            ("task-3-attempt-1", "active", 50, "needs_review"),
            ("task-4-attempt-1", "needs_review", 50, "needs_review"),
            ("task-5-attempt-1", "released", 50, "released"),
        )
        for suffix, state, expires, _ in legacy_claims:
            key = self.work + "::action:" + suffix
            self.db.execute("""INSERT INTO supervisor_pool_action_claims
              (action_key,work_key,owner_id,owner_generation,supervisor_id,generation,state,
               started,last_activity,expires,execution_fence)
              VALUES(?,?,'legacy-owner',1,'legacy-owner',1,?,1,1,?,'legacy-fence')""",
                            (key, self.work, state, expires))
        for index, (_, _, _, expected_state) in enumerate(legacy_claims, 1):
            stable_id = f"task-{index}-attempt-1"
            result = self.flow.claim_action(handle, stable_id)
            self.assertFalse(result["claimed"])
            self.assertEqual(result["state"], expected_state)
            self.assertEqual(result["source"], "supervisor_pool_action_claims")
        self.assertEqual(self.db.execute("SELECT count(*) FROM stateless_shift_action_claims").fetchone()[0], 0)

    def test_stateless_claim_fences_legacy_writer_on_same_stable_action(self):
        """The database fence also blocks an older legacy writer."""
        handle = self.identity("neutral-00", "supervisor")
        self.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created) "
                        "VALUES('legacy-owner','fixture','fixture-worker','digest',1)")
        self.assertTrue(self.flow.claim_action(handle, "task-1-attempt-1")["claimed"])
        key = self.work + "::action:supervisor:task-1-attempt-1"
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("""INSERT INTO supervisor_pool_action_claims
              (action_key,work_key,owner_id,owner_generation,supervisor_id,generation,state,
               started,last_activity,expires,execution_fence)
              VALUES(?,?,'legacy-owner',1,'legacy-owner',1,'active',1,1,200,'legacy-fence')""",
                            (key, self.work))
        self.assertEqual(self.db.execute("SELECT count(*) FROM supervisor_pool_action_claims").fetchone()[0], 0)

    def test_stateless_claim_fences_unprefixed_legacy_writer_on_same_stable_action(self):
        """An older legacy process must not bypass a role-prefixed stateless claim."""
        handle = self.identity("neutral-00", "supervisor")
        self.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created) "
                        "VALUES('legacy-owner','fixture','fixture-worker','digest',1)")
        self.assertTrue(self.flow.claim_action(handle, "task-1-attempt-1")["claimed"])
        key = self.work + "::action:task-1-attempt-1"
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("""INSERT INTO supervisor_pool_action_claims
              (action_key,work_key,owner_id,owner_generation,supervisor_id,generation,state,
               started,last_activity,expires,execution_fence)
              VALUES(?,?,'legacy-owner',1,'legacy-owner',1,'active',1,1,200,'legacy-fence')""",
                            (key, self.work))
        self.assertEqual(self.db.execute("SELECT count(*) FROM supervisor_pool_action_claims").fetchone()[0], 0)

    def test_unprefixed_legacy_writer_stays_fenced_after_ambiguity_and_under_contention(self):
        handle = self.identity("neutral-00", "supervisor")
        self.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created) "
                        "VALUES('legacy-owner','fixture','fixture-worker','digest',1)")
        self.assertTrue(self.flow.claim_action(handle, "task-1-attempt-1")["claimed"])
        key = self.work + "::action:task-1-attempt-1"
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("UPDATE stateless_shift_action_claims SET state='needs_review',expires=50 "
                        "WHERE work_key=?", (self.work,))
        attempted = threading.Event()
        outcome = []

        def legacy_writer():
            with sqlite3.connect(self.root / "synthetic.sqlite3", timeout=3) as other:
                other.set_trace_callback(lambda sql: attempted.set() if sql.startswith(
                    "INSERT INTO supervisor_pool_action_claims") else None)
                try:
                    other.execute("""INSERT INTO supervisor_pool_action_claims
                      (action_key,work_key,owner_id,owner_generation,supervisor_id,generation,state,
                       started,last_activity,expires,execution_fence)
                      VALUES(?,?,'legacy-owner',1,'legacy-owner',1,'active',1,1,200,'legacy-fence')""",
                                  (key, self.work))
                except sqlite3.IntegrityError:
                    outcome.append("fenced")
                else:
                    outcome.append("inserted")

        writer = threading.Thread(target=legacy_writer)
        writer.start()
        try:
            self.assertTrue(attempted.wait(2))
            self.assertTrue(writer.is_alive())
        finally:
            self.db.commit()
            writer.join(3)
        self.assertFalse(writer.is_alive())
        self.assertEqual(outcome, ["fenced"])
        self.assertEqual(self.db.execute("SELECT count(*) FROM supervisor_pool_action_claims").fetchone()[0], 0)

    def test_existing_exact_key_trigger_is_upgraded_on_reopen(self):
        handle = self.identity("neutral-00", "supervisor")
        self.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created) "
                        "VALUES('legacy-owner','fixture','fixture-worker','digest',1)")
        self.assertTrue(self.flow.claim_action(handle, "task-1-attempt-1")["claimed"])
        self.db.execute("DROP TRIGGER shift_no_pool_action_insert")
        self.db.execute("""CREATE TRIGGER shift_no_pool_action_insert
          BEFORE INSERT ON supervisor_pool_action_claims
          WHEN EXISTS(SELECT 1 FROM stateless_shift_action_claims WHERE action_key=NEW.action_key)
          BEGIN SELECT RAISE(ABORT,'old exact-key fence'); END""")
        self.db.commit()
        self.engine.close()
        self.engine = Engine(self.root / "synthetic.sqlite3")
        self.db = self.engine.db
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("""INSERT INTO supervisor_pool_action_claims
              (action_key,work_key,owner_id,owner_generation,supervisor_id,generation,state,
               started,last_activity,expires,execution_fence)
              VALUES(?,?,'legacy-owner',1,'legacy-owner',1,'active',1,1,200,'legacy-fence')""",
                            (self.work + "::action:task-1-attempt-1", self.work))

    def test_explicit_cutover_continues_exact_legacy_revision_and_hash(self):
        """A reviewed 27-key switch preserves the old record and advances its revision."""
        handle = self.identity("neutral-00", "supervisor")
        self.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created) "
                        "VALUES('legacy-owner','fixture','fixture-worker','digest',1)")
        manifest = []
        for index in range(27):
            key = f"work:fixture:case-{index:02d}"
            raw = json.dumps({"case": index}, separators=(",", ":"))
            digest = hashlib.sha256(raw.encode()).hexdigest()
            self.db.execute("""INSERT INTO supervisor_pool_checkpoints
              (work_key,revision,checkpoint_json,checkpoint_sha256,summary,writer_id,
               writer_generation,execution_fence,updated) VALUES(?,?,?,?,?,?,?,?,?)""",
                (key, index + 7, raw, digest, "legacy fact", "legacy-owner", 1,
                 "legacy-fence", 1))
            manifest.append({"work_key": key, "revision": index + 7,
                             "checkpoint_sha256": digest})
        stateless_shift.provision(self.db, "coverage", "fixture", "supervisor",
                                  [item["work_key"] for item in manifest[1:]],
                                  actor="synthetic-operator", now=1)
        legacy_rows_before = self.db.execute("SELECT * FROM supervisor_pool_checkpoints "
                                             "ORDER BY work_key").fetchall()
        legacy_before = legacy_rows_before[0]
        old_read = self.flow.read_checkpoint(handle)
        self.assertEqual((old_read["source"], old_read["revision"], old_read["sha256"]),
                         ("supervisor_pool_checkpoints", 7, manifest[0]["checkpoint_sha256"]))
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.checkpoint(handle, 7, {"case": 1}, "unreviewed continuation")
        self.assertEqual(0, self.db.execute("SELECT COUNT(*) FROM stateless_shift_checkpoints").fetchone()[0])

        shift_migration.migrate(self.db, manifest, actor="synthetic-operator",
                                trusted_local=True, now=self.now)
        result = shift_migration.cutover(self.db, manifest,
            {item["work_key"]: "fixture" for item in manifest},
            actor="synthetic-operator", trusted_local=True, now=self.now)
        self.assertEqual(result["checkpoint_count"], 27)
        copied_all = self.db.execute("""SELECT work_key,revision,checkpoint_json,
            checkpoint_sha256,summary,writer_identity,execution_id,updated
            FROM stateless_shift_checkpoints ORDER BY work_key""").fetchall()
        self.assertEqual([tuple(row) for row in copied_all],
                         [tuple(row[index] for index in (0, 1, 2, 3, 4, 5, 7, 8))
                          for row in legacy_rows_before])
        self.assertEqual(self.db.execute("SELECT * FROM supervisor_pool_checkpoints "
                                         "ORDER BY work_key").fetchall(), legacy_rows_before)
        copied = self.db.execute("SELECT revision,checkpoint_json,checkpoint_sha256 "
                                 "FROM stateless_shift_checkpoints WHERE work_key=?",
                                 (self.work,)).fetchone()
        self.assertEqual(tuple(copied), (7, legacy_before[2], legacy_before[3]))
        self.assertEqual(self.db.execute("SELECT * FROM supervisor_pool_checkpoints "
                                         "WHERE work_key=?", (self.work,)).fetchone(), legacy_before)
        cutover_read = self.flow.read_checkpoint(handle)
        self.assertEqual((cutover_read["source"], cutover_read["revision"],
                          cutover_read["sha256"], cutover_read["checkpoint"],
                          cutover_read["writer_identity"], cutover_read["writer_generation"]),
                         ("stateless_shift_checkpoints", 7, old_read["sha256"],
                          old_read["checkpoint"], "legacy-owner", 1))
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.checkpoint(handle, 1, {"case": 1}, "wrong revision")
        self.assertEqual(self.flow.checkpoint(handle, 7, {"case": 1},
                                              "reviewed continuation")["revision"], 8)
        continued = self.flow.read_checkpoint(handle)
        self.assertEqual((continued["revision"], continued["checkpoint"],
                          continued["sha256"], continued["writer_identity"]),
                         (8, {"case": 1}, hashlib.sha256(b'{"case":1}').hexdigest(),
                          "neutral-00"))
        self.assertEqual(self.db.execute("SELECT * FROM supervisor_pool_checkpoints "
                                         "WHERE work_key=?", (self.work,)).fetchone(), legacy_before)


if __name__ == "__main__":
    unittest.main()
