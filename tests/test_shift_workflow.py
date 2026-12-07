"""Disposable SQLite proof of the wired stateless shift candidate gate."""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from lido_orchestrator.engine import Engine
from lido_orchestrator import stateless_shift
from lido_orchestrator.shift_role_policy import CandidateProvenance, GateDenied
from lido_orchestrator.shift_workflow import ShiftWorkflow


class ShiftWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.engine = Engine(Path(self.tmp.name) / "fixture.sqlite3")
        self.db = self.engine.db
        self.now = 100.0
        self.work = "work:fixture:26"
        self.db.execute("INSERT INTO projects VALUES(?,?,?,?)",
                        ("fixture", self.tmp.name, json.dumps({"read_only": True}), 1))
        self.source = set()
        self.outcomes = set()
        self.flow = ShiftWorkflow(self.db, clock=lambda: self.now,
            verify_source=lambda db, c: (c.candidate_id, c.artifact_sha256,
                                          c.origin_identity, c.origin_invocation,
                                          c.writer_identity, c.writer_invocation) in self.source,
            verify_outcome=lambda db, a, c, o: (a, c.candidate_id, o) in self.outcomes)

    def tearDown(self):
        self.engine.close()
        self.tmp.cleanup()

    def identity(self, name, role):
        token = stateless_shift.provision(self.db, name, "fixture", role, [self.work],
                                           actor="fixture-operator", now=1)
        self.flow.gate.grant(identity=name, project="fixture", work_key=self.work,
                             role=role, trusted_local=True)
        return self.flow.begin(name, token, self.work, lease_seconds=30, budget_seconds=30)

    def task(self, *, status="succeeded", dispatch="delivered"):
        self.db.execute("""INSERT INTO tasks(id,project_id,intention,status,approval_required,
            read_only,attempts,available_at,created,updated,supervisor_generation)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            ("task-1", "fixture", "synthetic fixture", status, 0, 1, 1, 1, 1, 1, 1))
        self.db.execute("INSERT INTO dispatch_intents(task_id,intent_key,state,created) VALUES(?,?,?,?)",
                        ("task-1", "fixture-intent", dispatch, 1))

    def candidate(self, origin):
        return CandidateProvenance("candidate-1", "fixture", self.work, "a" * 64,
                                   "task-1", 1, 1, origin.invocation.identity_id,
                                   origin.invocation.execution_id, "fixture-writer", "writer-run")

    def test_wired_handoff_review_and_fenced_action(self):
        origin = self.identity("origin", "supervisor")
        qa = self.identity("qa", "qa")
        release = self.identity("release", "release")
        self.flow.gate.set_project_policy(project="fixture", version="v1",
                                          qa_to_release=True, trusted_local=True)
        self.task()
        candidate = self.candidate(origin)
        self.source.add((candidate.candidate_id, candidate.artifact_sha256,
                         candidate.origin_identity, candidate.origin_invocation,
                         candidate.writer_identity, candidate.writer_invocation))
        self.flow.checkpoint(origin, None, {"observed": "fixture"}, "fixture handoff")
        self.assertEqual(self.flow.read_checkpoint(qa)["revision"], 1)
        self.assertTrue(self.flow.claim_action(qa, "review-candidate-1")["claimed"])
        self.flow.register_candidate(origin, candidate)
        self.flow.record_qa(qa, candidate, outcome="passed")
        self.flow.record_release_approval(release, candidate)
        self.flow.claim_activation(release, candidate, activation_id="activation-1")
        with self.assertRaises(GateDenied):
            self.flow.complete_activation(release, candidate, activation_id="activation-1", outcome="succeeded")
        self.outcomes.add(("activation-1", candidate.candidate_id, "succeeded"))
        self.flow.complete_activation(release, candidate, activation_id="activation-1", outcome="succeeded")
        self.now = 131
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.read_checkpoint(qa)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.record_release_approval(release, candidate)

    def test_observational_candidate_review_stops_before_activation(self):
        origin = self.identity("origin", "supervisor")
        writer = self.identity("writer", "supervisor")
        qa = self.identity("qa", "qa")
        release = self.identity("release", "release")
        self.task()
        candidate = replace(self.candidate(origin),
                            writer_identity=writer.invocation.identity_id,
                            writer_invocation=writer.invocation.execution_id)
        artifact = dict(candidate.__dict__, immutable=True)
        observational = ShiftWorkflow.observational(self.db, clock=lambda: self.now,
            read_immutable_artifact=lambda task, attempt, generation:
                artifact if (task, attempt, generation) == (candidate.task_id, 1, 1) else None)
        observational.gate.set_project_policy(project="fixture", version="v1",
            qa_to_release=True, trusted_local=True)
        observational.register_candidate(origin, candidate)
        observational.record_qa(qa, candidate, outcome="passed")
        observational.record_release_approval(release, candidate)
        with self.assertRaises(GateDenied):
            observational.claim_activation(release, candidate, activation_id="never-launched")
        self.assertEqual(self.db.execute("SELECT count(*) FROM shift_gate_activations").fetchone()[0], 0)

    def test_missing_authoritative_evidence_and_engine_ambiguity_fail_closed(self):
        origin = self.identity("origin", "supervisor")
        self.task(dispatch="ambiguous")
        candidate = self.candidate(origin)
        with self.assertRaises(GateDenied):
            self.flow.register_candidate(origin, candidate)
        self.db.execute("UPDATE dispatch_intents SET state='delivered' WHERE task_id='task-1'")
        with self.assertRaises(GateDenied):
            self.flow.register_candidate(origin, candidate)
        self.source.add((candidate.candidate_id, candidate.artifact_sha256,
                         candidate.origin_identity, candidate.origin_invocation,
                         candidate.writer_identity, candidate.writer_invocation))
        with self.assertRaises(GateDenied):
            self.flow.register_candidate(origin, replace(candidate, artifact_sha256="b" * 64))
        self.flow.register_candidate(origin, candidate)
        self.db.execute("UPDATE tasks SET status='needs_review' WHERE id='task-1'")
        qa = self.identity("qa", "qa")
        with self.assertRaises(GateDenied):
            self.flow.record_qa(qa, candidate, outcome="passed")
        self.db.execute("UPDATE control SET value='1' WHERE key='emergency_stop'")
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.read_checkpoint(qa)

    def test_no_verifier_and_expired_claim_never_replay(self):
        with self.assertRaises(ValueError):
            ShiftWorkflow(self.db, clock=lambda: self.now, verify_source=None,
                          verify_outcome=lambda *args: True)
        qa = self.identity("qa", "qa")
        self.assertTrue(self.flow.claim_action(qa, "once")["claimed"])
        self.now = 131
        later = self.flow.begin(qa.invocation.identity_id, qa.token, self.work,
                                lease_seconds=30, budget_seconds=30)
        result = self.flow.claim_action(later, "once")
        self.assertFalse(result["claimed"])
        self.assertEqual(result["state"], "needs_review")

    def test_neutral_invocation_uses_current_exact_role_grant_at_policy_gate(self):
        origin = self.identity("origin", "supervisor")
        token = stateless_shift.provision(self.db, "neutral-reviewer", "fixture", "neutral",
                                           [self.work], actor="fixture-operator", now=1)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.begin("neutral-reviewer", token, self.work, role="qa")
        stateless_shift.set_neutral_role(self.db, "neutral-reviewer", self.work, "qa",
                                         actor="fixture-operator", enabled=True, clock=lambda: self.now)
        qa = self.flow.begin("neutral-reviewer", token, self.work, role="qa",
                             lease_seconds=30, budget_seconds=30)
        self.assertEqual(qa.invocation.role, "qa")
        forged = self.flow.attach(replace(qa.invocation, role="release"), token, self.work)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.read_checkpoint(forged)
        self.task()
        candidate = self.candidate(origin)
        self.source.add((candidate.candidate_id, candidate.artifact_sha256,
                         candidate.origin_identity, candidate.origin_invocation,
                         candidate.writer_identity, candidate.writer_invocation))
        self.flow.gate.set_project_policy(project="fixture", version="v1",
                                          qa_to_release=True, trusted_local=True)
        self.flow.register_candidate(origin, candidate)
        self.flow.record_qa(qa, candidate, outcome="passed")
        stateless_shift.set_neutral_role(self.db, "neutral-reviewer", self.work, "qa",
                                         actor="fixture-operator", enabled=False, clock=lambda: self.now)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.read_checkpoint(qa)
        release = self.identity("release", "release")
        with self.assertRaises(GateDenied):
            self.flow.record_release_approval(release, candidate)

    def test_policy_role_revoke_and_regrant_cannot_restore_old_neutral_handle(self):
        token = stateless_shift.provision(self.db, "neutral", "fixture", "neutral",
                                           [self.work], actor="fixture-operator", now=1)
        self.flow.gate.grant(identity="neutral", project="fixture", work_key=self.work,
                             role="qa", trusted_local=True)
        qa = self.flow.begin("neutral", token, self.work, role="qa",
                             lease_seconds=30, budget_seconds=30)
        self.flow.gate.revoke(identity="neutral", project="fixture", work_key=self.work,
                              role="qa", trusted_local=True)
        self.flow.gate.grant(identity="neutral", project="fixture", work_key=self.work,
                             role="qa", trusted_local=True)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.read_checkpoint(qa)

    def test_neutral_run_cannot_move_to_another_granted_work_key(self):
        second = "work:fixture:other"
        token = stateless_shift.provision(self.db, "neutral", "fixture", "neutral",
                                           [self.work, second], actor="fixture-operator", now=1)
        for key in (self.work, second):
            stateless_shift.set_neutral_role(self.db, "neutral", key, "qa",
                                             actor="fixture-operator", enabled=True,
                                             clock=lambda: self.now)
        qa = self.flow.begin("neutral", token, self.work, role="qa",
                             lease_seconds=30, budget_seconds=30)
        moved = self.flow.attach(qa.invocation, token, second)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.read_checkpoint(moved)

    def test_bad_scope_does_not_consume_fence_and_corrupt_checkpoint_is_rejected(self):
        token = stateless_shift.provision(self.db, "qa", "fixture", "qa", [self.work],
                                           actor="fixture-operator", now=1)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.begin("qa", token, "work:fixture:other")
        self.assertEqual(self.db.execute(
            "SELECT fencing_token FROM stateless_shift_heads WHERE identity_id='qa'").fetchone()[0], 0)
        qa = self.flow.begin("qa", token, self.work)
        self.flow.checkpoint(qa, None, {"fact": "synthetic"}, "fixture fact")
        self.db.execute("UPDATE stateless_shift_checkpoints SET checkpoint_json='{}' WHERE work_key=?",
                        (self.work,))
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.read_checkpoint(qa)

    def test_canonical_pool_checkpoint_is_authenticated_factual_read(self):
        qa = self.identity("qa", "qa")
        self.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created) "
                        "VALUES(?,?,?,?,?)", ("legacy-owner", "fixture", "fixture-worker", "digest", 1))
        raw = '{"fact":"legacy fixture"}'
        digest = hashlib.sha256(raw.encode()).hexdigest()
        self.db.execute("""INSERT INTO supervisor_pool_checkpoints
            (work_key,revision,checkpoint_json,checkpoint_sha256,summary,writer_id,
             writer_generation,execution_fence,updated) VALUES(?,?,?,?,?,?,?,?,?)""",
            (self.work, 4, raw, digest, "legacy handoff", "legacy-owner", 1, "fixture-fence", 1))
        item = self.flow.read_canonical_checkpoint(qa)
        self.assertEqual(item["revision"], 4)
        self.assertEqual(item["checkpoint"], {"fact": "legacy fixture"})
        self.assertEqual(self.flow.read_checkpoint(qa), item)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.checkpoint(qa, None, {"fact": "unsafe fork"}, "unsafe fork")
        self.db.execute("UPDATE supervisor_pool_checkpoints SET checkpoint_json='{}' WHERE work_key=?",
                        (self.work,))
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.flow.read_canonical_checkpoint(qa)


if __name__ == "__main__":
    unittest.main()
