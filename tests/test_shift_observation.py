"""Disposable seven-project observation grant and bridge regressions."""
import copy
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from lido_orchestrator.engine import Engine
from lido_orchestrator import stateless_shift
from lido_orchestrator.neutral_inventory import policy_content_digest
from lido_orchestrator.neutral_ranking import PHASE_ORDER
from lido_orchestrator.shift_workflow import ShiftWorkflow
from lido_orchestrator.shift_role_policy import CandidateProvenance


class ObservationPilotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "synthetic.sqlite3"
        self.projects = [f"pilot-{i}" for i in range(7)]
        self.scope = {}
        self.policies = {}
        self.work = {}
        engine = Engine(self.path, clock=lambda: 1000.0)
        try:
            for project in self.projects:
                engine.register_project(project, self.temp.name, read_only=True)
                engine.db.execute("""INSERT INTO supervisors
                  (id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since)
                  VALUES(?,?,?, ?,1000,NULL,1,1000,'active',1000)""",
                  (f"owner-{project}", project, "fixture-label", "0" * 64))
                raw = engine.db.execute("SELECT policy FROM projects WHERE id=?", (project,)).fetchone()[0]
                policy = {"project_id": project, "policy_id": f"reviewed-{project}",
                          "version": "1", "neutral_inventory_allowed": True,
                          "allowed_classifications": ["internal"],
                          "engine_policy_sha256": hashlib.sha256(raw.encode()).hexdigest()}
                policy["sha256"] = policy_content_digest(policy)
                policy["signature"] = f"synthetic:{project}:{policy['sha256']}"
                self.policies[project] = policy
            for i in range(27):
                project = self.projects[i % 7]
                key = f"work:{project}:item-{i:02d}"
                self.scope[key] = project
                engine.db.execute("""INSERT INTO responsibilities
                  (supervisor_id,generation,work_key,description,created,updated)
                  VALUES(?,1,?,'synthetic work',1000,1000)""", (f"owner-{project}", key))
                engine.db.execute("""INSERT INTO responsibility_owners
                  (work_key,supervisor_id,generation,assigned)
                  VALUES(?,?,1,1000)""", (key, f"owner-{project}"))
                row = {"work_key": key, "project_id": project,
                       "policy_id": self.policies[project]["policy_id"],
                       "policy_sha256": self.policies[project]["sha256"],
                       "classification": "internal", "eligible": True,
                       "phase": PHASE_ORDER[i % len(PHASE_ORDER)], "priority": i,
                       "readiness": 50, "impact": 50, "wait_seconds": i * 60,
                       "blockers": []}
                row["source_attestation"] = self.attestation(row)
                self.work[key] = row
        finally:
            engine.close()
        self.scope_digest = stateless_shift.observation_scope_sha256(self.scope)
        self.handles = []
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            stateless_shift.initialize(db)
            for index in range(2):
                identity = f"pilot-observer-{index}"
                token = stateless_shift.provision(db, identity, self.projects[0], "supervisor",
                                                  [next(iter(self.scope))], actor="fixture", now=900.0)
                stateless_shift.grant_observation(db, identity, self.scope,
                    actor="fixture", review_reference=f"review-{index}",
                    reviewed_scope_sha256=self.scope_digest, expires=1200.0, now=900.0)
                flow = ShiftWorkflow.observational(db, clock=lambda: 1000.0,
                                                   read_immutable_artifact=lambda *_: None)
                self.handles.append(flow.begin_observation(identity, token, lease_seconds=1))
        self.read = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True)
        self.read.execute("PRAGMA query_only=ON")

    def tearDown(self):
        self.read.close()
        self.temp.cleanup()

    @staticmethod
    def attestation(row):
        fields = ("work_key", "project_id", "policy_id", "policy_sha256", "classification",
                  "eligible", "phase", "priority", "readiness", "impact", "wait_seconds", "blockers")
        return hashlib.sha256(json.dumps({key: row[key] for key in fields},
                                         sort_keys=True).encode()).hexdigest()

    def discover(self, handle, *, work=None, policies=None, read=None, at=1000.0,
                 expected_scope_sha256=None, verify_project=None, verify_work=None):
        with sqlite3.connect(self.path) as db:
            flow = ShiftWorkflow.observational(db, clock=lambda: at,
                                               read_immutable_artifact=lambda *_: None)
            return flow.discover_observation(read or self.read, handle,
                work_policies=self.work if work is None else work,
                project_policies=self.policies if policies is None else policies,
                expected_scope_sha256=self.scope_digest if expected_scope_sha256 is None else expected_scope_sha256,
                verify_project_policy=verify_project or (lambda policy: policy.get("signature") ==
                    f"synthetic:{policy.get('project_id')}:{policy.get('sha256')}"),
                verify_work_policy=verify_work or (lambda row: row.get("source_attestation") == self.attestation(row)))

    def cli(self, *args):
        result = subprocess.run([sys.executable, "-m", "lido_orchestrator.supervisor_memory_cli",
            "--db", str(self.path), *map(str, args)], input="", text=True,
            capture_output=True, cwd=Path(__file__).resolve().parents[1], timeout=15)
        return result.returncode, json.loads(result.stdout if result.returncode == 0 else result.stderr)

    def test_two_independent_identities_rank_same_exact_portfolio(self):
        reports = [self.discover(handle) for handle in self.handles]
        self.assertEqual(reports[0]["report"], reports[1]["report"])
        self.assertEqual(27, reports[0]["report"]["coverage"]["ranked_keys"])
        self.assertEqual(7, reports[0]["metrics"]["project_policies_bound"])
        self.assertEqual("stateless_observation_keys", reports[0]["provenance"]["registry"])
        self.assertEqual(self.scope_digest, reports[0]["provenance"]["scope_sha256"])
        with sqlite3.connect(self.path) as db:
            self.assertEqual(2, db.execute("SELECT count(*) FROM stateless_observation_grants").fetchone()[0])
            self.assertEqual(0, db.execute("SELECT count(*) FROM stateless_shift_action_claims").fetchone()[0])

    def test_observation_ranks_without_task_attestations_and_retains_holds(self):
        with sqlite3.connect(self.path) as db:
            self.assertEqual(0, db.execute("SELECT count(*) FROM task_work_submission_attestations").fetchone()[0])
        work = copy.deepcopy(self.work)
        key = next(iter(work))
        work[key]["blockers"] = ["approval_required"]
        work[key]["source_attestation"] = self.attestation(work[key])
        result = self.discover(self.handles[0], work=work)
        report = result["report"]
        self.assertEqual((27, 0, 27),
                         (report["coverage"]["ranked_keys"], report["coverage"]["skipped_keys"],
                          report["coverage"]["accounted_keys"]))
        self.assertEqual(0, result["metrics"]["ready_candidates"])
        self.assertEqual(27, result["metrics"]["blocked_or_skipped_keys"])
        self.assertEqual(7, result["metrics"]["project_policies_bound"])
        self.assertEqual(set(self.scope), {row["work_key"] for row in report["ranked"]})
        self.assertTrue(all(row["execution_authorized"] is False for row in report["ranked"]))
        self.assertTrue(all(row["execution_unknowns"] == ["missing_evidence"] for row in report["ranked"]))
        by_key = {row["work_key"]: row for row in report["ranked"]}
        self.assertEqual(["approval_required", "missing_evidence"], by_key[key]["execution_blockers"])
        self.assertTrue(all("missing_evidence" in row["execution_blockers"] for row in report["ranked"]))
        with sqlite3.connect(self.path) as db:
            self.assertEqual(0, db.execute("SELECT count(*) FROM stateless_shift_action_claims").fetchone()[0])

    def test_observation_rejects_unverified_or_denied_policy_without_tasks(self):
        with self.assertRaises(ValueError):
            self.discover(self.handles[0], verify_work=lambda _row: False)
        with self.assertRaises(ValueError):
            self.discover(self.handles[0], verify_project=lambda _policy: False)
        denied = copy.deepcopy(self.policies)
        project = self.projects[0]
        denied[project]["neutral_inventory_allowed"] = False
        denied[project]["sha256"] = policy_content_digest(denied[project])
        denied[project]["signature"] = f"synthetic:{project}:{denied[project]['sha256']}"
        work = copy.deepcopy(self.work)
        for row in work.values():
            if row["project_id"] == project:
                row["policy_sha256"] = denied[project]["sha256"]
                row["source_attestation"] = self.attestation(row)
        with self.assertRaisesRegex(ValueError, "observation portfolio ranking is incomplete"):
            self.discover(self.handles[0], policies=denied, work=work)
        invalid = copy.deepcopy(self.work)
        key = next(iter(invalid))
        invalid[key]["readiness"] = None
        invalid[key]["source_attestation"] = self.attestation(invalid[key])
        with self.assertRaisesRegex(ValueError, "observation portfolio ranking is incomplete"):
            self.discover(self.handles[0], work=invalid)

    def test_emergency_stop_rejects_observation_with_zero_task_attestations(self):
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE control SET value='1' WHERE key='emergency_stop'")
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.discover(self.handles[0])

    def test_missing_scope_policy_and_revocation_reject_whole_report(self):
        handle = self.handles[0]
        with self.assertRaises(ValueError):
            self.discover(handle, work={key: row for key, row in self.work.items()
                                        if key != next(iter(self.scope))})
        changed = copy.deepcopy(self.work)
        key = next(iter(changed))
        changed[key]["policy_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            self.discover(handle, work=changed)
        blocked = copy.deepcopy(self.work)
        blocked[key]["eligible"] = False
        blocked[key]["source_attestation"] = self.attestation(blocked[key])
        with self.assertRaises(ValueError):
            self.discover(handle, work=blocked)
        with self.assertRaises(ValueError):
            self.discover(handle, policies={key: value for key, value in self.policies.items()
                                            if key != self.projects[-1]})
        with self.assertRaises(ValueError):
            self.discover(handle, expected_scope_sha256="0" * 64)
        with sqlite3.connect(self.path) as db:
            db.execute("DROP TRIGGER stateless_observation_keys_no_delete")
            db.execute("DELETE FROM stateless_observation_keys WHERE identity_id=? AND work_key=?",
                       (handle.invocation.identity_id, key))
        with self.assertRaises(ValueError):
            self.discover(handle)
        with sqlite3.connect(self.path) as db:
            stateless_shift.revoke_observation(db, handle.invocation.identity_id,
                                               actor="fixture", now=1001.0)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.discover(handle)
        self.assertEqual(27, self.discover(self.handles[1])["metrics"]["ranked_keys"])

    def test_observation_grant_never_expands_action_or_checkpoint_scope(self):
        foreign_key = next(key for key, project in self.scope.items() if project == self.projects[1])
        handle = self.handles[0]
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            with self.assertRaises(stateless_shift.ShiftRejected):
                stateless_shift.claim_action(db, handle.invocation.identity_id, handle.token,
                    handle.invocation, foreign_key, foreign_key + "::action:supervisor:synthetic",
                    now=1000.0)
            with self.assertRaises(stateless_shift.ShiftRejected):
                stateless_shift.read_checkpoint(db, handle.invocation.identity_id, handle.token,
                    handle.invocation, foreign_key, now=1000.0)
            self.assertEqual(0, db.execute("SELECT count(*) FROM stateless_shift_action_claims").fetchone()[0])
        self.assertEqual(27, self.discover(handle)["metrics"]["ranked_keys"])

    def test_observation_invocation_cannot_use_its_ordinary_scope(self):
        handle = self.handles[0]
        key = next(iter(self.scope))
        action = key + "::action:supervisor:own-scope"
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            flow = ShiftWorkflow.observational(db, clock=lambda: 1000.0,
                                               read_immutable_artifact=lambda *_: None)
            attached = flow.attach(handle.invocation, handle.token, key)
            for operation in (
                lambda: stateless_shift.claim_action(db, handle.invocation.identity_id,
                    handle.token, handle.invocation, key, action, now=1000.0),
                lambda: stateless_shift.checkpoint(db, handle.invocation.identity_id,
                    handle.token, handle.invocation, key, None, {"fixture": True}, "fixture", now=1000.0),
                lambda: stateless_shift.read_checkpoint(db, handle.invocation.identity_id,
                    handle.token, handle.invocation, key, now=1000.0),
                lambda: stateless_shift.release_action(db, handle.invocation.identity_id,
                    handle.token, handle.invocation, key, action, {"outcome": "not_started"}, now=1000.0),
                lambda: flow.claim_action(attached, "own-scope"),
                lambda: flow.checkpoint(attached, None, {"fixture": True}, "fixture"),
            ):
                with self.assertRaisesRegex(stateless_shift.ShiftRejected, "purpose"):
                    operation()
            db.execute("BEGIN IMMEDIATE")
            with self.assertRaisesRegex(stateless_shift.ShiftRejected, "purpose"):
                stateless_shift.verify_invocation(db, handle.invocation.identity_id,
                    handle.token, handle.invocation, key, clock=lambda: 1000.0)
            db.rollback()
            candidate = CandidateProvenance("fixture-candidate", self.projects[0], key,
                "a" * 64, "fixture-task", 1, 1, handle.invocation.identity_id,
                handle.invocation.execution_id, "fixture-writer", "fixture-writer-run")
            with self.assertRaisesRegex(stateless_shift.ShiftRejected, "purpose"):
                flow.register_candidate(attached, candidate)
            self.assertEqual(0, db.execute("SELECT count(*) FROM stateless_shift_action_claims").fetchone()[0])
            self.assertEqual(0, db.execute("SELECT count(*) FROM stateless_shift_checkpoints").fetchone()[0])
            self.assertEqual(0, db.execute("SELECT count(*) FROM shift_gate_candidates").fetchone()[0])
        self.assertEqual(27, self.discover(handle)["metrics"]["ranked_keys"])

    def test_execution_invocation_keeps_own_scope_writes_and_cannot_observe(self):
        old = self.handles[0]
        key = next(iter(self.scope))
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            flow = ShiftWorkflow.observational(db, clock=lambda: 1002.0,
                                               read_immutable_artifact=lambda *_: None)
            with self.assertRaisesRegex(stateless_shift.ShiftRejected, "observation requires an unbound"):
                stateless_shift.begin(db, old.invocation.identity_id, old.token,
                                      work_key=key, purpose="observation", now=1002.0)
            with self.assertRaisesRegex(stateless_shift.ShiftRejected, "purpose rejected"):
                stateless_shift.begin(db, old.invocation.identity_id, old.token,
                                      work_key=key, purpose="claim", now=1002.0)
            execution = flow.begin(old.invocation.identity_id, old.token, key)
            self.assertEqual("execution", db.execute("SELECT purpose FROM stateless_shift_runs WHERE execution_id=?",
                (execution.invocation.execution_id,)).fetchone()[0])
            self.assertEqual(1, flow.checkpoint(execution, None, {"fixture": True}, "fixture")["revision"])
            self.assertTrue(flow.claim_action(execution, "own-scope")["claimed"])
            self.assertTrue(flow.release_action(execution, "own-scope", {"outcome": "not_started"})["released"])
            unbound_execution = stateless_shift.begin(db, old.invocation.identity_id,
                old.token, now=1400.0)
            db.execute("BEGIN")
            with self.assertRaisesRegex(stateless_shift.ShiftRejected, "purpose"):
                stateless_shift.verify_observation_invocation(db, unbound_execution,
                                                               old.token, clock=lambda: 1400.0)
            db.rollback()
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("UPDATE stateless_shift_runs SET purpose='observation' WHERE execution_id=?",
                           (execution.invocation.execution_id,))

    def test_execution_confidentiality_hold_is_distinct_from_denied_observation(self):
        work = copy.deepcopy(self.work)
        key = next(iter(work))
        work[key]["blockers"] = ["confidentiality_restricted"]
        work[key]["source_attestation"] = self.attestation(work[key])
        report = self.discover(self.handles[0], work=work)["report"]
        ranked = {row["work_key"]: row for row in report["ranked"]}
        self.assertIn("confidentiality_restricted", ranked[key]["execution_blockers"])
        self.assertFalse(ranked[key]["execution_authorized"])
        denied = copy.deepcopy(work)
        denied[key]["classification"] = "secret"
        denied[key]["source_attestation"] = self.attestation(denied[key])
        with self.assertRaisesRegex(ValueError, "observation portfolio ranking is incomplete"):
            self.discover(self.handles[0], work=denied)

    def test_run_without_persisted_purpose_fails_both_lanes(self):
        old = self.handles[0]
        key = next(iter(self.scope))
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            fence = old.invocation.fencing_token + 1
            execution_id = "synthetic-pre-purpose-run"
            db.execute("""INSERT INTO stateless_shift_runs
                (execution_id,identity_id,fencing_token,state,started,lease_until,
                 budget_until,effective_role,work_key)
                VALUES(?,?,?,'active',1002,1100,1100,'supervisor',NULL)""",
                (execution_id, old.invocation.identity_id, fence))
            db.execute("""UPDATE stateless_shift_heads SET fencing_token=?,
                execution_id=?,lease_until=1100 WHERE identity_id=?""",
                (fence, execution_id, old.invocation.identity_id))
            db.commit()
            run = stateless_shift.Invocation(old.invocation.identity_id, "supervisor",
                self.projects[0], execution_id, fence, 1100.0, 1100.0)
            with self.assertRaisesRegex(stateless_shift.ShiftRejected, "purpose"):
                stateless_shift.claim_action(db, run.identity_id, old.token, run, key,
                    key + "::action:supervisor:legacy", now=1002.0)
            db.execute("BEGIN")
            with self.assertRaisesRegex(stateless_shift.ShiftRejected, "purpose"):
                stateless_shift.verify_observation_invocation(db, run, old.token,
                                                               clock=lambda: 1002.0)
            db.rollback()
            self.assertEqual(0, db.execute("SELECT count(*) FROM stateless_shift_action_claims").fetchone()[0])

    def test_current_engine_policy_change_rejects_report(self):
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE projects SET policy=? WHERE id=?",
                       (json.dumps({"read_only": False}), self.projects[-1]))
        with self.assertRaises(ValueError):
            self.discover(self.handles[0])

    def test_wal_revoke_committed_inside_verifier_rejects_whole_report(self):
        with sqlite3.connect(self.path) as writer:
            self.assertEqual("wal", writer.execute("PRAGMA journal_mode=WAL").fetchone()[0])
        called = False
        def verify(row):
            nonlocal called
            if not called:
                called = True
                with sqlite3.connect(self.path, timeout=1) as writer:
                    stateless_shift.revoke_observation(writer, self.handles[0].invocation.identity_id,
                                                       actor="fixture", now=1001.0)
            return row.get("source_attestation") == self.attestation(row)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.discover(self.handles[0], verify_work=verify)
        self.assertTrue(called)
        self.assertFalse(self.read.in_transaction)
        self.assertEqual(27, self.discover(self.handles[1])["metrics"]["ranked_keys"])

    def test_wal_policy_change_committed_inside_verifier_rejects_whole_report(self):
        with sqlite3.connect(self.path) as writer:
            self.assertEqual("wal", writer.execute("PRAGMA journal_mode=WAL").fetchone()[0])
        called = False
        def verify(row):
            nonlocal called
            if not called:
                called = True
                with sqlite3.connect(self.path, timeout=1) as writer:
                    writer.execute("UPDATE projects SET policy=? WHERE id=?",
                                   (json.dumps({"read_only": False}), self.projects[-1]))
            return row.get("source_attestation") == self.attestation(row)
        with self.assertRaisesRegex(ValueError, "project policy changed"):
            self.discover(self.handles[0], verify_work=verify)
        self.assertTrue(called)
        self.assertFalse(self.read.in_transaction)

    def test_wrong_token_and_superseded_handle_reject_without_report(self):
        handle = self.handles[0]
        bad = type(handle)(handle.invocation, "wrong-synthetic-token-" + "x" * 32, None)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.discover(bad)
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            flow = ShiftWorkflow.observational(db, clock=lambda: 1002.0,
                                               read_immutable_artifact=lambda *_: None)
            replacement = flow.begin_observation(handle.invocation.identity_id, handle.token)
            head = db.execute("SELECT execution_id,fencing_token FROM stateless_shift_heads WHERE identity_id=?",
                              (handle.invocation.identity_id,)).fetchone()
            self.assertEqual((head["execution_id"], head["fencing_token"]),
                             (replacement.invocation.execution_id, replacement.invocation.fencing_token))
            self.assertNotEqual(head["execution_id"], handle.invocation.execution_id)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.discover(handle, at=1002.0)
        self.assertEqual(27, self.discover(replacement, at=1002.0)["metrics"]["ranked_keys"])

    def test_trusted_local_grant_cli_failure_rolls_back_and_revoke_is_terminal(self):
        now = time.time()
        identity = "cli-observer"
        key = next(iter(self.scope))
        code, issued = self.cli("stateless-provision", "--identity", identity,
            "--project", self.projects[0], "--role", "supervisor",
            "--work-keys", json.dumps([key]), "--actor", "fixture", "--trusted-local")
        self.assertEqual(0, code)
        token = issued.pop("token_once")
        grant_args = ("stateless-observation-grant", "--identity", identity,
            "--project-by-key", json.dumps(self.scope), "--expires-at", now + 600,
            "--review-reference", "fixture-reviewed", "--actor", "fixture", "--trusted-local")
        code, failed = self.cli(*grant_args, "--reviewed-scope-sha256", "0" * 64)
        self.assertEqual(2, code)
        self.assertIn("error", failed)
        with sqlite3.connect(self.path) as db:
            self.assertEqual(0, db.execute("SELECT count(*) FROM stateless_observation_grants WHERE identity_id=?",
                                           (identity,)).fetchone()[0])
            self.assertEqual(0, db.execute("SELECT count(*) FROM stateless_observation_keys WHERE identity_id=?",
                                           (identity,)).fetchone()[0])
            db.execute(f"""CREATE TRIGGER fixture_observation_abort BEFORE INSERT ON stateless_observation_keys
                WHEN NEW.identity_id='cli-observer' AND NEW.work_key='{sorted(self.scope)[1]}'
                BEGIN SELECT RAISE(ABORT,'synthetic insert failure'); END""")
        code, failed = self.cli(*grant_args, "--reviewed-scope-sha256", self.scope_digest)
        self.assertEqual(2, code)
        self.assertIn("error", failed)
        with sqlite3.connect(self.path) as db:
            self.assertEqual(0, db.execute("SELECT count(*) FROM stateless_observation_grants WHERE identity_id=?",
                                           (identity,)).fetchone()[0])
            self.assertEqual(0, db.execute("SELECT count(*) FROM stateless_observation_keys WHERE identity_id=?",
                                           (identity,)).fetchone()[0])
            db.execute("DROP TRIGGER fixture_observation_abort")
        code, granted = self.cli(*grant_args, "--reviewed-scope-sha256", self.scope_digest)
        self.assertEqual((code, granted["granted"]), (0, True))
        self.assertNotIn(token, json.dumps(granted))
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            flow = ShiftWorkflow.observational(db, clock=time.time,
                                               read_immutable_artifact=lambda *_: None)
            handle = flow.begin_observation(identity, token)
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            stateless_shift.verify_observation_invocation(db, handle.invocation, token, clock=time.time)
            db.execute("ROLLBACK")
        code, revoked = self.cli("stateless-observation-revoke", "--identity", identity,
                                 "--actor", "fixture", "--trusted-local")
        self.assertEqual((code, revoked["revoked"]), (0, True))
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.discover(handle, at=time.time())
        code, _ = self.cli(*grant_args, "--reviewed-scope-sha256", self.scope_digest)
        self.assertEqual(2, code)

    def test_expiry_role_and_query_only_are_hard_gates(self):
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.discover(self.handles[0], at=1200.0)
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            with self.assertRaises(stateless_shift.ShiftRejected):
                stateless_shift.grant_observation(db, self.handles[1].invocation.identity_id,
                    self.scope, actor="fixture", review_reference="wrong-digest",
                    reviewed_scope_sha256="0" * 64, expires=1200, now=900.0)
            token = stateless_shift.provision(db, "pilot-qa", self.projects[0], "qa",
                                              [next(iter(self.scope))], actor="fixture", now=900.0)
            with self.assertRaises(stateless_shift.ShiftRejected):
                stateless_shift.grant_observation(db, "pilot-qa", self.scope, actor="fixture",
                    review_reference="review", reviewed_scope_sha256=self.scope_digest,
                    expires=1200, now=900.0)
            self.assertIsInstance(token, str)
            ungranted_token = stateless_shift.provision(
                db, "pilot-ungranted", self.projects[0], "supervisor",
                [next(iter(self.scope))], actor="fixture", now=900.0)
            flow = ShiftWorkflow.observational(db, clock=lambda: 1000.0,
                                               read_immutable_artifact=lambda *_: None)
            ungranted = flow.begin_observation("pilot-ungranted", ungranted_token)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.discover(ungranted)
        with sqlite3.connect(self.path) as writable:
            with self.assertRaises(ValueError):
                self.discover(self.handles[1], read=writable)
        with sqlite3.connect(self.path) as db:
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("UPDATE stateless_observation_grants SET expires=1300 WHERE identity_id=?",
                           (self.handles[1].invocation.identity_id,))


if __name__ == "__main__":
    unittest.main()
