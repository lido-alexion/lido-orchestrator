"""Synthetic, fixture-only proof of the opt-in stateless shift gate."""
from dataclasses import replace
import os
import sqlite3
import tempfile
import unittest

from lido_orchestrator.shift_role_policy import (
    CandidateProvenance, GateDenied, ShiftRolePolicy, VerifiedInvocation,
)


class ShiftRolePolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = sqlite3.connect(os.path.join(self.tmp.name, "fixture.sqlite3"))
        self.handles = {
            "origin": VerifiedInvocation("origin", "origin-run", "p", "supervisor", "work:p:1"),
            "writer": VerifiedInvocation("writer", "writer-run", "p", "qa", "work:p:1"),
            "qa": VerifiedInvocation("qa", "qa-run", "p", "qa", "work:p:1"),
            "release": VerifiedInvocation("release", "release-run", "p", "release", "work:p:1"),
            "release2": VerifiedInvocation("release2", "release2-run", "p", "release", "work:p:1"),
        }
        self.source = {}
        self.outcomes = set()
        self.release_states = {}
        self.gate = ShiftRolePolicy(
            self.db,
            authenticate=lambda handle: self.handles[handle] if handle in self.handles else None,
            verify_candidate=lambda candidate: self.source.get(candidate.candidate_id) == candidate,
            verify_activation_outcome=lambda activation_id, candidate, outcome: (activation_id, candidate.candidate_id, outcome) in self.outcomes,
            verify_release_absence=lambda activation_id, candidate: self.release_states.get(activation_id) == "absent",
        )
        for handle in self.handles:
            actor = self.handles[handle]
            self.gate.grant(identity=actor.identity, project=actor.project,
                            work_key=actor.work_key, role=actor.role, trusted_local=True)
        self.gate.set_project_policy(project="p", version="v1", qa_to_release=True, trusted_local=True)
        self.candidate = CandidateProvenance(
            "candidate-1", "p", "work:p:1", "a" * 64, "task-1", 1, 1,
            "origin", "origin-run", "writer", "writer-run")
        self.source[self.candidate.candidate_id] = self.candidate

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def register(self, candidate=None):
        self.gate.register_candidate("origin", candidate or self.candidate)

    def approve(self, candidate=None):
        candidate = candidate or self.candidate
        self.gate.record_qa("qa", candidate, outcome="passed")
        self.gate.record_release_approval("release", candidate)

    def test_exact_provenance_and_dynamic_role_project_work(self):
        with self.assertRaises(GateDenied):
            self.gate.grant(identity="x", project="p", work_key="work:p:1", role="qa")
        with self.assertRaises(GateDenied):
            self.gate.register_candidate("qa", self.candidate)
        self.register()
        with self.assertRaises(GateDenied):
            self.register()
        relabeled = replace(self.candidate, candidate_id="same-source-new-label")
        self.source[relabeled.candidate_id] = relabeled
        with self.assertRaises(GateDenied):
            self.register(relabeled)
        for change in (
            {"artifact_sha256": "b" * 64}, {"task_id": "task-2"},
            {"attempt": 2}, {"generation": 2}, {"writer_invocation": "other"},
            {"project": "other"}, {"work_key": "work:p:2"},
        ):
            with self.subTest(change=change), self.assertRaises(GateDenied):
                self.gate.record_qa("qa", replace(self.candidate, **change), outcome="passed")
        self.source[self.candidate.candidate_id] = replace(self.candidate, attempt=2)
        with self.assertRaises(GateDenied):
            self.gate.record_qa("qa", self.candidate, outcome="passed")
        self.source[self.candidate.candidate_id] = self.candidate
        self.handles["qa"] = replace(self.handles["qa"], project="other")
        with self.assertRaises(GateDenied):
            self.gate.record_qa("qa", self.candidate, outcome="passed")
        self.handles["qa"] = replace(self.handles["qa"], project="p", work_key="work:p:2")
        with self.assertRaises(GateDenied):
            self.gate.record_qa("qa", self.candidate, outcome="passed")
        self.handles["qa"] = replace(self.handles["qa"], work_key="work:p:1")
        self.gate.revoke(identity="qa", project="p", work_key="work:p:1", role="qa", trusted_local=True)
        with self.assertRaises(GateDenied):
            self.gate.record_qa("qa", self.candidate, outcome="passed")

    def test_writer_origin_and_shared_invocation_are_excluded(self):
        self.register()
        with self.assertRaises(GateDenied):
            self.gate.record_qa("writer", self.candidate, outcome="passed")
        self.handles["qa"] = replace(self.handles["qa"], invocation="origin-run")
        with self.assertRaises(GateDenied):
            self.gate.record_qa("qa", self.candidate, outcome="passed")
        self.handles["qa"] = replace(self.handles["qa"], invocation="writer-run")
        with self.assertRaises(GateDenied):
            self.gate.record_qa("qa", self.candidate, outcome="passed")
        self.handles["qa"] = replace(self.handles["qa"], invocation="qa-run")
        self.gate.record_qa("qa", self.candidate, outcome="passed")
        with self.assertRaises(GateDenied):
            self.gate.record_release_approval("qa", self.candidate)
        self.handles["release"] = replace(self.handles["release"], identity="qa")
        with self.assertRaises(GateDenied):
            self.gate.record_release_approval("release", self.candidate)
        self.handles["release"] = replace(self.handles["release"], identity="release", invocation="qa-run")
        with self.assertRaises(GateDenied):
            self.gate.record_release_approval("release", self.candidate)
        self.handles["release"] = replace(self.handles["release"], invocation="release-run")
        self.gate.record_release_approval("release", self.candidate)

    def test_revoking_qa_grant_invalidates_prior_pass(self):
        self.register()
        self.gate.record_qa("qa", self.candidate, outcome="passed")
        self.gate.revoke(identity="qa", project="p", work_key="work:p:1", role="qa", trusted_local=True)
        with self.assertRaises(GateDenied):
            self.gate.record_release_approval("release", self.candidate)

    def test_failed_qa_is_terminal_and_policy_controls_transition(self):
        self.register()
        self.gate.record_qa("qa", self.candidate, outcome="failed")
        with self.assertRaises(GateDenied):
            self.gate.record_qa("qa", self.candidate, outcome="passed")
        with self.assertRaises(GateDenied):
            self.gate.record_release_approval("release", self.candidate)
        with self.assertRaises(GateDenied):
            self.gate.claim_activation("release", self.candidate, activation_id="activate-1")

        second = replace(self.candidate, candidate_id="candidate-2", artifact_sha256="b" * 64)
        self.source[second.candidate_id] = second
        self.register(second)
        self.gate.set_project_policy(project="p", version="v2", qa_to_release=False, trusted_local=True)
        self.gate.record_qa("qa", second, outcome="passed")
        with self.assertRaises(GateDenied):
            self.gate.record_release_approval("release", second)
        self.gate.set_project_policy(project="p", version="v3", qa_to_release=True, trusted_local=True)
        with self.assertRaises(GateDenied):
            self.gate.record_release_approval("release", second)
        self.gate.set_project_policy(project="p", version="v2", qa_to_release=False, trusted_local=True)
        self.gate.set_project_policy(project="p", version="v3", qa_to_release=True, trusted_local=True)
        with self.assertRaises(GateDenied):
            self.gate.record_release_approval("release", second)

    def test_exclusive_production_activation_and_ambiguous_hold(self):
        self.register()
        self.approve()
        second = replace(self.candidate, candidate_id="candidate-2", artifact_sha256="b" * 64)
        self.source[second.candidate_id] = second
        self.register(second)
        self.approve(second)
        with self.assertRaises(GateDenied):
            self.gate.claim_activation("release2", second, activation_id="activate-2")
        self.gate.claim_activation("release", self.candidate, activation_id="activate-1")
        with self.assertRaises(GateDenied):
            self.gate.claim_activation("release", second, activation_id="activate-2")
        other = replace(self.candidate, candidate_id="other-project", project="p2", work_key="work:p2:1",
                        origin_identity="origin-p2", origin_invocation="origin-p2-run",
                        writer_identity="writer-p2", writer_invocation="writer-p2-run")
        self.source[other.candidate_id] = other
        for handle, role in (("origin-p2", "supervisor"), ("qa-p2", "qa"), ("release-p2", "release")):
            self.handles[handle] = VerifiedInvocation(handle, handle + "-run", "p2", role, "work:p2:1")
            self.gate.grant(identity=handle, project="p2", work_key="work:p2:1", role=role, trusted_local=True)
        self.gate.set_project_policy(project="p2", version="p2-v1", qa_to_release=True, trusted_local=True)
        self.gate.register_candidate("origin-p2", other)
        self.gate.record_qa("qa-p2", other, outcome="passed")
        self.gate.record_release_approval("release-p2", other)
        with self.assertRaises(GateDenied):
            self.gate.claim_activation("release-p2", other, activation_id="activate-p2")
        with self.assertRaises(GateDenied):
            self.gate.complete_activation("release2", self.candidate, activation_id="activate-1", outcome="succeeded")
        self.gate.hold_activation_for_review(activation_id="activate-1", trusted_local=True)
        self.release_states["activate-1"] = "absent"
        with self.assertRaises(GateDenied):
            self.gate.withdraw_activation("release", self.candidate, activation_id="activate-1", trusted_local=True)
        with self.assertRaises(GateDenied):
            self.gate.complete_activation("release", self.candidate, activation_id="activate-1", outcome="succeeded")
        with self.assertRaises(GateDenied):
            self.gate.claim_activation("release", second, activation_id="activate-2")

    def test_completed_reservation_allows_next_candidate_without_replay(self):
        self.register()
        self.approve()
        second = replace(self.candidate, candidate_id="candidate-2", artifact_sha256="b" * 64)
        self.source[second.candidate_id] = second
        self.register(second)
        self.approve(second)
        self.gate.claim_activation("release", self.candidate, activation_id="activate-1")
        with self.assertRaises(GateDenied):
            self.gate.complete_activation("release", self.candidate, activation_id="activate-1", outcome="succeeded")
        self.outcomes.add(("activate-1", self.candidate.candidate_id, "succeeded"))
        self.gate.complete_activation("release", self.candidate, activation_id="activate-1", outcome="succeeded")
        with self.assertRaises(GateDenied):
            self.gate.claim_activation("release", self.candidate, activation_id="activate-1-new")
        self.gate.claim_activation("release", second, activation_id="activate-2")

    def test_fresh_release_invocation_and_second_connection_observe_exclusive_lock(self):
        self.register()
        self.approve()
        second = replace(self.candidate, candidate_id="candidate-2", artifact_sha256="b" * 64)
        self.source[second.candidate_id] = second
        self.register(second)
        self.approve(second)
        self.handles["release"] = replace(self.handles["release"], invocation="next-release-run")
        self.gate.claim_activation("release", self.candidate, activation_id="activate-1")
        other_db = sqlite3.connect(os.path.join(self.tmp.name, "fixture.sqlite3"))
        try:
            other_gate = ShiftRolePolicy(other_db, authenticate=lambda h: self.handles[h],
                                         verify_candidate=lambda c: self.source.get(c.candidate_id) == c,
                                         verify_activation_outcome=lambda a, c, o: (a, c.candidate_id, o) in self.outcomes)
            with self.assertRaises(GateDenied):
                other_gate.claim_activation("release", second, activation_id="activate-2")
        finally:
            other_db.close()

    def test_same_invocation_transition_requires_separate_identity_and_explicit_policy(self):
        self.register()
        self.gate.record_qa("qa", self.candidate, outcome="passed")
        self.handles["release"] = replace(self.handles["release"], invocation="qa-run")
        with self.assertRaises(GateDenied):
            self.gate.record_release_approval("release", self.candidate)
        self.gate.set_project_policy(project="p", version="v2", qa_to_release=True,
                                     same_invocation_qa_to_release=True, trusted_local=True)
        # A policy revision requires fresh QA, so use a new exact candidate.
        second = replace(self.candidate, candidate_id="candidate-2", artifact_sha256="b" * 64)
        self.source[second.candidate_id] = second
        self.register(second)
        self.gate.record_qa("qa", second, outcome="passed")
        self.gate.grant(identity="qa", project="p", work_key="work:p:1", role="release", trusted_local=True)
        self.handles["self"] = VerifiedInvocation("qa", "qa-run", "p", "release", "work:p:1")
        with self.assertRaises(GateDenied):
            self.gate.record_release_approval("self", second)
        self.gate.record_release_approval("release", second)
        self.gate.claim_activation("release", second, activation_id="activate-2")

    def test_withdrawal_requires_scope_and_verified_absence_and_preserves_terminal_candidate(self):
        self.register()
        self.approve()
        self.gate.claim_activation("release", self.candidate, activation_id="activate-1")
        for state in (None, "active", "ambiguous"):
            self.release_states["activate-1"] = state
            with self.assertRaises(GateDenied):
                self.gate.withdraw_activation("release", self.candidate, activation_id="activate-1", trusted_local=True)
        self.release_states["activate-1"] = "absent"
        with self.assertRaises(GateDenied):
            self.gate.withdraw_activation("release", self.candidate, activation_id="activate-1")
        with self.assertRaises(GateDenied):
            self.gate.withdraw_activation("qa", self.candidate, activation_id="activate-1", trusted_local=True)
        with self.assertRaises(GateDenied):
            self.gate.withdraw_activation("release", self.candidate, activation_id="wrong", trusted_local=True)
        self.gate.withdraw_activation("release", self.candidate, activation_id="activate-1", trusted_local=True)
        self.assertEqual(self.db.execute("SELECT state FROM shift_gate_activations WHERE activation_id='activate-1'").fetchone()[0], "withdrawn")
        with self.assertRaises(GateDenied):
            self.gate.claim_activation("release", self.candidate, activation_id="activate-again")

    def test_withdrawal_requires_exact_reserving_identity_and_invocation(self):
        self.register()
        self.approve()
        self.gate.claim_activation("release", self.candidate, activation_id="activate-1")
        self.release_states["activate-1"] = "absent"
        with self.assertRaises(GateDenied):
            self.gate.withdraw_activation("release2", self.candidate,
                                          activation_id="activate-1", trusted_local=True)
        self.handles["release"] = replace(self.handles["release"], invocation="later-run")
        with self.assertRaises(GateDenied):
            self.gate.withdraw_activation("release", self.candidate,
                                          activation_id="activate-1", trusted_local=True)
        self.assertEqual(self.db.execute("SELECT state FROM shift_gate_activations "
                                         "WHERE activation_id='activate-1'").fetchone()[0], "active")
        self.handles["release"] = replace(self.handles["release"], invocation="release-run")
        self.gate.withdraw_activation("release", self.candidate,
                                      activation_id="activate-1", trusted_local=True)

    def test_earlier_role_gate_schema_upgrades_without_losing_reservation(self):
        self.register()
        self.approve()
        self.gate.claim_activation("release", self.candidate, activation_id="activate-1")
        self.db.executescript("""
        ALTER TABLE shift_gate_activations RENAME TO fixture_new_activations;
        CREATE TABLE shift_gate_activations(
          activation_id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL REFERENCES shift_gate_candidates(candidate_id),
          project TEXT NOT NULL, identity TEXT NOT NULL, invocation TEXT NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('active','completed','needs_review')),
          outcome TEXT CHECK(outcome IN ('succeeded','failed')));
        INSERT INTO shift_gate_activations SELECT * FROM fixture_new_activations;
        DROP TABLE fixture_new_activations;
        ALTER TABLE shift_project_gate_policy RENAME TO fixture_new_policy;
        CREATE TABLE shift_project_gate_policy(
          project TEXT PRIMARY KEY, version TEXT NOT NULL,
          qa_to_release INTEGER NOT NULL CHECK(qa_to_release IN (0,1)),
          revision INTEGER NOT NULL CHECK(revision > 0));
        INSERT INTO shift_project_gate_policy(project,version,qa_to_release,revision)
          SELECT project,version,qa_to_release,revision FROM fixture_new_policy;
        DROP TABLE fixture_new_policy;
        """)
        upgraded = ShiftRolePolicy(self.db, authenticate=lambda h: self.handles[h],
                                   verify_candidate=lambda c: self.source.get(c.candidate_id) == c,
                                   verify_activation_outcome=lambda a, c, o: (a, c.candidate_id, o) in self.outcomes,
                                   verify_release_absence=lambda a, c: self.release_states.get(a) == "absent")
        self.assertEqual(self.db.execute("SELECT state FROM shift_gate_activations WHERE activation_id='activate-1'").fetchone()[0], "active")
        self.assertEqual(self.db.execute("SELECT same_invocation_qa_to_release FROM shift_project_gate_policy WHERE project='p'").fetchone()[0], 0)
        self.release_states["activate-1"] = "absent"
        upgraded.withdraw_activation("release", self.candidate, activation_id="activate-1", trusted_local=True)
        self.assertEqual(self.db.execute("SELECT state FROM shift_gate_activations WHERE activation_id='activate-1'").fetchone()[0], "withdrawn")


if __name__ == "__main__":
    unittest.main()
