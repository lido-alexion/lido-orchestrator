"""Synthetic assembly acceptance for the shift ledger and opt-in role gate.

This uses disposable SQLite records and a fixture adapter. It is not a
scheduled invocation, real worker dispatch, or provider acceptance test.
"""
from dataclasses import replace
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from lido_orchestrator.engine import Engine
from lido_orchestrator import stateless_shift
from lido_orchestrator.shift_role_policy import (
    CandidateProvenance, GateDenied, ShiftRolePolicy, VerifiedInvocation,
)


class OperationalShiftAcceptance(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = Engine(self.root / "synthetic.sqlite3")
        self.db = self.engine.db
        self.project, self.work = "acceptance", "work:acceptance:26"
        self.db.execute("INSERT INTO projects VALUES(?,?,?,?)",
                        (self.project, str(self.root), json.dumps({"read_only": True}), 100))
        self.db.executescript("""
        CREATE TABLE fixture_candidate_source(
          candidate_id TEXT PRIMARY KEY, project TEXT, work_key TEXT,
          artifact_sha256 TEXT, task_id TEXT, attempt INTEGER, generation INTEGER,
          origin_identity TEXT, origin_invocation TEXT, writer_identity TEXT,
          writer_invocation TEXT, worker_id TEXT, state TEXT);
        CREATE TABLE fixture_worker_assignment(
          task_id TEXT PRIMARY KEY, worker_id TEXT NOT NULL, attempt INTEGER NOT NULL,
          generation INTEGER NOT NULL, state TEXT NOT NULL);
        CREATE TABLE fixture_release_operation(
          activation_id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL,
          state TEXT NOT NULL);
        CREATE TABLE fixture_release_activity(
          activation_id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL,
          worker_state TEXT NOT NULL, dispatch_state TEXT NOT NULL);
        """)
        self.credentials = {}
        for identity, role in (("neutral-a", "supervisor"), ("neutral-b", "supervisor"),
                               ("qa", "qa"), ("release", "release")):
            token = stateless_shift.provision(self.db, identity, self.project, role,
                                              [self.work], actor="synthetic-operator", now=100)
            invocation = stateless_shift.begin(self.db, identity, token, now=101,
                                                lease_seconds=300, budget_seconds=300)
            self.credentials[identity] = (token, invocation)

        def authenticate(handle):
            identity, token, invocation = handle
            stateless_shift.verify_invocation(self.db, identity, token, invocation,
                                              self.work, clock=lambda: 110)
            return VerifiedInvocation(identity, invocation.execution_id,
                                      invocation.project_id, invocation.role, self.work)

        def verify_candidate(candidate):
            row = self.db.execute("SELECT * FROM fixture_candidate_source WHERE candidate_id=?",
                                  (candidate.candidate_id,)).fetchone()
            if row is None or row["state"] != "completed":
                return False
            fields = tuple(candidate.__dict__)
            if any(row[field] != getattr(candidate, field) for field in fields):
                return False
            worker = self.db.execute("SELECT * FROM fixture_worker_assignment WHERE task_id=?",
                                     (candidate.task_id,)).fetchone()
            return (worker is not None and worker["worker_id"] == row["worker_id"]
                    and worker["attempt"] == candidate.attempt
                    and worker["generation"] == candidate.generation
                    and worker["state"] == "completed")

        def release_absent(activation_id, candidate):
            operation = self.db.execute("SELECT state,candidate_id FROM fixture_release_operation WHERE activation_id=?",
                                        (activation_id,)).fetchone()
            activity = self.db.execute("SELECT * FROM fixture_release_activity WHERE activation_id=?",
                                       (activation_id,)).fetchone()
            return (operation is not None and operation["candidate_id"] == candidate.candidate_id
                    and operation["state"] == "absent" and activity is not None
                    and activity["candidate_id"] == candidate.candidate_id
                    and activity["worker_state"] == "absent"
                    and activity["dispatch_state"] == "absent")

        def outcome(activation_id, candidate, result):
            row = self.db.execute("SELECT state,candidate_id FROM fixture_release_operation WHERE activation_id=?",
                                  (activation_id,)).fetchone()
            return row is not None and row["candidate_id"] == candidate.candidate_id and row["state"] == result

        self.gate = ShiftRolePolicy(self.db, authenticate=authenticate,
                                    verify_candidate=verify_candidate,
                                    verify_activation_outcome=outcome,
                                    verify_release_absence=release_absent)
        for identity, (_, invocation) in self.credentials.items():
            self.gate.grant(identity=identity, project=self.project, work_key=self.work,
                            role=invocation.role, trusted_local=True)
        self.gate.set_project_policy(project=self.project, version="acceptance-v1",
                                     qa_to_release=True, trusted_local=True)

    def tearDown(self):
        self.engine.close()
        self.temp.cleanup()

    def handle(self, identity):
        return (identity, *self.credentials[identity])

    def candidate(self, candidate_id="candidate-1", digest="a" * 64):
        return CandidateProvenance(candidate_id, self.project, self.work, digest,
                                   "task-1" if candidate_id == "candidate-1" else "task-2", 1, 1,
                                   "neutral-b", self.credentials["neutral-b"][1].execution_id,
                                   "neutral-a", self.credentials["neutral-a"][1].execution_id)

    def seed_source(self, candidate):
        self.db.execute("INSERT INTO fixture_worker_assignment VALUES(?,?,?,?,?)",
                        (candidate.task_id, "worker-stable", candidate.attempt, candidate.generation, "completed"))
        self.db.execute("INSERT INTO fixture_candidate_source VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (*candidate.__dict__.values(), "worker-stable", "completed"))

    def test_two_neutral_invocations_candidate_review_and_duplicate_fences(self):
        a_token, a_run = self.credentials["neutral-a"]
        b_token, b_run = self.credentials["neutral-b"]
        self.assertNotEqual(a_run.execution_id, b_run.execution_id)
        self.assertEqual(self.db.execute("SELECT count(*) FROM supervisors").fetchone()[0], 0)
        stateless_shift.checkpoint(self.db, "neutral-a", a_token, a_run, self.work,
                                   None, {"worker": "worker-stable"}, "synthetic handoff", now=102)
        seen = stateless_shift.read_checkpoint(self.db, "neutral-b", b_token, b_run, self.work, now=103)
        self.assertEqual((seen["revision"], seen["writer_identity"]), (1, "neutral-a"))
        stateless_shift.checkpoint(self.db, "neutral-b", b_token, b_run, self.work,
                                   1, {"worker": "worker-stable"}, "continued", now=104)
        key = self.work + "::action:supervisor:task-1-attempt-1"
        self.assertTrue(stateless_shift.claim_action(self.db, "neutral-a", a_token, a_run,
                                                     self.work, key, now=105)["claimed"])
        self.assertFalse(stateless_shift.claim_action(self.db, "neutral-b", b_token, b_run,
                                                      self.work, key, now=106)["claimed"])
        candidate = self.candidate()
        self.seed_source(candidate)
        self.gate.register_candidate(self.handle("neutral-b"), candidate)
        with self.assertRaises(GateDenied):
            self.gate.record_release_approval(self.handle("release"), candidate)
        with self.assertRaises(GateDenied):
            self.gate.record_qa(self.handle("neutral-a"), candidate, outcome="passed")
        # Exact artifact and exact worker attempt/generation are source facts.
        for altered in (replace(candidate, artifact_sha256="b" * 64),
                        replace(candidate, attempt=2), replace(candidate, generation=2)):
            with self.assertRaises(GateDenied):
                self.gate.record_qa(self.handle("qa"), altered, outcome="passed")
        self.gate.record_qa(self.handle("qa"), candidate, outcome="passed")
        with self.assertRaises(GateDenied):
            self.gate.record_release_approval(self.handle("qa"), candidate)
        self.gate.record_release_approval(self.handle("release"), candidate)
        self.gate.claim_activation(self.handle("release"), candidate, activation_id="activation-1")
        with self.assertRaises(GateDenied):
            self.gate.claim_activation(self.handle("release"), candidate, activation_id="activation-duplicate")
        self.db.execute("INSERT INTO fixture_release_operation VALUES(?,?,?)",
                        ("activation-1", candidate.candidate_id, "ambiguous"))
        with self.assertRaises(GateDenied):
            self.gate.withdraw_activation(self.handle("release"), candidate,
                                          activation_id="activation-1", trusted_local=True)
        self.gate.hold_activation_for_review(activation_id="activation-1", trusted_local=True)
        self.assertEqual(self.db.execute("SELECT worker_id FROM fixture_worker_assignment WHERE task_id='task-1'").fetchone()[0],
                         "worker-stable")

    def test_failed_qa_cannot_be_overridden_or_released(self):
        candidate = self.candidate()
        self.seed_source(candidate)
        self.gate.register_candidate(self.handle("neutral-b"), candidate)
        self.gate.record_qa(self.handle("qa"), candidate, outcome="failed")
        with self.assertRaises(GateDenied):
            self.gate.record_qa(self.handle("qa"), candidate, outcome="passed")
        with self.assertRaises(GateDenied):
            self.gate.record_release_approval(self.handle("release"), candidate)

    def test_authoritative_writer_is_excluded_even_with_qa_role(self):
        candidate = replace(self.candidate(), candidate_id="candidate-writer-qa",
                            task_id="task-2", artifact_sha256="b" * 64,
                            writer_identity="qa",
                            writer_invocation=self.credentials["qa"][1].execution_id)
        self.seed_source(candidate)
        self.gate.register_candidate(self.handle("neutral-b"), candidate)
        with self.assertRaises(GateDenied):
            self.gate.record_qa(self.handle("qa"), candidate, outcome="passed")
        self.assertEqual(self.db.execute("SELECT count(*) FROM shift_gate_qa WHERE candidate_id=?",
                                         (candidate.candidate_id,)).fetchone()[0], 0)

    def test_withdrawal_requires_separate_exact_absence_evidence(self):
        candidate = self.candidate()
        self.seed_source(candidate)
        self.gate.register_candidate(self.handle("neutral-b"), candidate)
        self.gate.record_qa(self.handle("qa"), candidate, outcome="passed")
        self.gate.record_release_approval(self.handle("release"), candidate)
        self.gate.claim_activation(self.handle("release"), candidate, activation_id="activation-1")
        self.db.execute("INSERT INTO fixture_release_operation VALUES(?,?,?)",
                        ("activation-1", candidate.candidate_id, "absent"))
        with self.assertRaises(GateDenied):
            self.gate.withdraw_activation(self.handle("release"), candidate,
                                          activation_id="activation-1", trusted_local=True)
        self.db.execute("INSERT INTO fixture_release_activity VALUES(?,?,?,?)",
                        ("activation-1", candidate.candidate_id, "running", "intent"))
        with self.assertRaises(GateDenied):
            self.gate.withdraw_activation(self.handle("release"), candidate,
                                          activation_id="activation-1", trusted_local=True)
        self.db.execute("UPDATE fixture_release_activity SET worker_state='absent',dispatch_state='ambiguous'")
        with self.assertRaises(GateDenied):
            self.gate.withdraw_activation(self.handle("release"), candidate,
                                          activation_id="activation-1", trusted_local=True)
        self.db.execute("UPDATE fixture_release_activity SET dispatch_state='absent'")
        self.gate.withdraw_activation(self.handle("release"), candidate,
                                      activation_id="activation-1", trusted_local=True)
        self.assertEqual(self.db.execute("SELECT state FROM shift_gate_activations WHERE activation_id='activation-1'").fetchone()[0],
                         "withdrawn")
        with self.assertRaises(GateDenied):
            self.gate.claim_activation(self.handle("release"), candidate, activation_id="new-id")


if __name__ == "__main__":
    unittest.main()
