"""Synthetic stateless inventory and evidence boundary checks."""
import copy
import json
import sqlite3
import unittest

from lido_orchestrator import stateless_shift
from lido_orchestrator.neutral_inventory_bridge import bridge_stateless_portfolio
from lido_orchestrator.shift_role_policy import CandidateProvenance
from lido_orchestrator.shift_workflow import ShiftHandle, ShiftWorkflow
from lido_orchestrator.shift_trusted_adapters import (
    release_capture_advisory, verify_activation_outcome, verify_candidate_source,
)
import test_neutral_inventory_bridge as fixture_module


class StatelessBridgeTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture_module.NeutralInventoryBridgeTests(
            methodName="test_two_neutral_identities_receive_same_27_key_report_and_metrics")
        self.fixture.setUp()
        with sqlite3.connect(self.fixture.db_path) as writable:
            writable.row_factory = sqlite3.Row
            stateless_shift.initialize(writable)
            self.token = stateless_shift.provision(
                writable, "stateless-neutral", "fixture-project", "supervisor",
                self.fixture.keys, actor="fixture-operator", now=900.0)
            self.invocation = stateless_shift.begin(
                writable, "stateless-neutral", self.token, now=1000.0)
            # Legacy ownership is absent: stateless discovery depends only on
            # the independently provisioned scope and current invocation.
            writable.execute("DELETE FROM supervisor_pool_grants")
            writable.execute("DELETE FROM responsibility_owners")
            writable.execute("DELETE FROM responsibilities")

    def tearDown(self):
        self.fixture.tearDown()

    def report_stateless(self, **changes):
        arguments = dict(
            invocation=self.invocation, token=self.token,
            work_policies=self.fixture.work_policies,
            project_policy=self.fixture.project_policies["fixture-project"],
            verify_project_policy=self.fixture.verify_project,
            verify_work_policy=self.fixture.verify_work,
            clock=lambda: 1000.0,
        )
        arguments.update(changes)
        return bridge_stateless_portfolio(self.fixture.conn, **arguments)

    def test_complete_scope_without_legacy_owner_or_heartbeat(self):
        result = self.report_stateless()
        self.assertEqual(27, result["report"]["coverage"]["accounted_keys"])
        self.assertEqual(27, result["metrics"]["ranked_keys"])
        self.assertEqual("stateless_shift_scopes", result["provenance"]["registry"])
        self.assertEqual(self.invocation.execution_id, result["provenance"]["execution_id"])

    def test_observational_workflow_uses_exact_stateless_discovery(self):
        with sqlite3.connect(self.fixture.db_path) as writable:
            flow = ShiftWorkflow.observational(writable, clock=lambda: 1000.0,
                                               read_immutable_artifact=lambda *_: None)
            result = flow.discover(self.fixture.conn,
                ShiftHandle(self.invocation, self.token, self.fixture.keys[0]),
                work_policies=self.fixture.work_policies,
                project_policy=self.fixture.project_policies["fixture-project"],
                verify_project_policy=self.fixture.verify_project,
                verify_work_policy=self.fixture.verify_work)
        self.assertEqual(result["report"]["coverage"]["accounted_keys"], 27)

    def test_scope_policy_token_expiry_and_stop_fail_closed(self):
        partial = {key: value for key, value in self.fixture.work_policies.items() if key != self.fixture.keys[0]}
        with self.assertRaises(ValueError):
            self.report_stateless(work_policies=partial)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.report_stateless(token="x" * 40)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.report_stateless(clock=lambda: 1300.0)
        changed = copy.deepcopy(self.fixture.work_policies)
        changed[self.fixture.keys[0]]["priority"] = 99
        with self.assertRaises(ValueError):
            self.report_stateless(work_policies=changed)
        with sqlite3.connect(self.fixture.db_path) as db:
            db.execute("UPDATE control SET value='1' WHERE key='emergency_stop'")
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.report_stateless()

    def test_wal_policy_change_during_stateless_read_rejects_report(self):
        with sqlite3.connect(self.fixture.db_path) as writer:
            self.assertEqual("wal", writer.execute("PRAGMA journal_mode=WAL").fetchone()[0])
        called = False
        def verify(record):
            nonlocal called
            if not called:
                called = True
                with sqlite3.connect(self.fixture.db_path, timeout=1) as writer:
                    writer.execute("UPDATE projects SET policy=? WHERE id='fixture-project'",
                                   (json.dumps({"read_only": False}),))
            return self.fixture.verify_work(record)
        with self.assertRaisesRegex(ValueError, "project policy changed"):
            self.report_stateless(verify_work_policy=verify)
        self.assertTrue(called)
        self.assertFalse(self.fixture.conn.in_transaction)

    def test_candidate_source_requires_exact_immutable_artifact_record(self):
        task_id = self.fixture.task_ids[0]
        candidate = CandidateProvenance(
            "candidate-synthetic", "fixture-project", self.fixture.keys[0],
            "a" * 64, task_id, 1, 1, "stateless-neutral",
            self.invocation.execution_id, "stateless-neutral", self.invocation.execution_id)
        with sqlite3.connect(self.fixture.db_path) as db:
            db.row_factory = sqlite3.Row
            db.execute("UPDATE tasks SET status='succeeded',attempts=1,supervisor_generation=1 WHERE id=?",
                       (task_id,))
            db.execute("INSERT INTO dispatch_intents(task_id,intent_key,state,created,delivered) VALUES(?,?,'delivered',1000,1000)",
                       (task_id, "synthetic-intent"))
            db.execute("CREATE TABLE synthetic_immutable_artifacts(task_id TEXT PRIMARY KEY, body TEXT NOT NULL)")
            db.execute("CREATE TRIGGER synthetic_artifact_no_update BEFORE UPDATE ON synthetic_immutable_artifacts BEGIN SELECT RAISE(ABORT,'immutable'); END")
            db.execute("CREATE TRIGGER synthetic_artifact_no_delete BEFORE DELETE ON synthetic_immutable_artifacts BEGIN SELECT RAISE(ABORT,'immutable'); END")
            import json
            db.execute("INSERT INTO synthetic_immutable_artifacts VALUES(?,?)",
                       (task_id, json.dumps(dict(candidate.__dict__, immutable=True))))
        db = sqlite3.connect(self.fixture.db_path)
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        try:
            def artifact_reader(task, attempt, generation):
                row = db.execute("SELECT body FROM synthetic_immutable_artifacts WHERE task_id=?", (task,)).fetchone()
                return json.loads(row["body"]) if row else None
            self.assertTrue(verify_candidate_source(
                db, candidate, read_immutable_artifact=artifact_reader))
            self.assertFalse(verify_candidate_source(
                db, candidate, read_immutable_artifact=lambda *_: dict(candidate.__dict__, immutable=False)))
        finally:
            db.rollback()
            db.close()

    def test_release_capture_requires_handle_and_remains_advisory(self):
        import json
        with sqlite3.connect(self.fixture.db_path) as db:
            db.row_factory = sqlite3.Row
            token = stateless_shift.provision(
                db, "stateless-release", "fixture-project", "release",
                [self.fixture.keys[0]], actor="fixture-operator", now=900.0)
            invocation = stateless_shift.begin(db, "stateless-release", token,
                                               work_key=self.fixture.keys[0], now=1000.0)
            db.execute("""CREATE TABLE release_observation_captures(
                capture_id TEXT PRIMARY KEY, source TEXT, authentication TEXT,
                input_sha256 TEXT, classification TEXT, pagination_complete INTEGER,
                result TEXT)""")
            db.execute("INSERT INTO release_observation_captures VALUES(?,?,?,?,?,?,?)",
                       ("b" * 64, "fixture", "fixture", "c" * 64, "candidate_merge_observed", 1,
                        json.dumps({"authority": "advisory_shadow_only", "advisory_only": True,
                                    "authoritative_acceptance": False,
                                    "provider_write_authorized": False,
                                    "classification": "candidate_merge_observed",
                                    "pagination_complete": True})))
        db = sqlite3.connect(self.fixture.db_path)
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        try:
            handle = ShiftHandle(invocation, token, self.fixture.keys[0])
            advisory = release_capture_advisory(db, handle, "b" * 64, clock=lambda: 1000.0)
            self.assertTrue(advisory["available"])
            self.assertFalse(advisory["authoritative_acceptance"])
            with self.assertRaises(stateless_shift.ShiftRejected):
                release_capture_advisory(
                    db, ShiftHandle(invocation, "x" * 40, self.fixture.keys[0]),
                    "b" * 64, clock=lambda: 1000.0)
        finally:
            db.rollback()
            db.close()


class TrustedEvidenceTests(unittest.TestCase):
    def test_missing_artifact_and_advisory_capture_never_verify(self):
        db = sqlite3.connect(":memory:")
        db.row_factory = sqlite3.Row
        candidate = CandidateProvenance(
            "candidate", "project", "work:project:one", "a" * 64, "task", 1, 1,
            "origin", "origin-run", "writer", "writer-run")
        db.execute("BEGIN")
        try:
            self.assertFalse(verify_candidate_source(
                db, candidate, read_immutable_artifact=lambda *_: candidate.__dict__))
            self.assertFalse(release_capture_advisory(db, None, "b" * 64,
                                                     clock=lambda: 1.0)["available"])
            self.assertFalse(verify_activation_outcome(db, "activation", candidate, "accepted"))
        finally:
            db.rollback()
            db.close()


if __name__ == "__main__":
    unittest.main()
