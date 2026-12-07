"""Disposable SQLite evidence for the read-only neutral inventory bridge."""
import copy
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from lido_orchestrator.engine import Engine
from lido_orchestrator.neutral_inventory import policy_content_digest
from lido_orchestrator.neutral_inventory_bridge import bridge_portfolio
from lido_orchestrator.neutral_ranking import PHASE_ORDER


class NeutralInventoryBridgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db_path = self.root / "fixture.sqlite3"
        engine = Engine(self.db_path, clock=lambda: 1000.0)
        try:
            engine.register_project("fixture-project", str(self.root), read_only=True)
            engine.db.execute("""INSERT INTO supervisors
              (id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since)
              VALUES('fixture-owner','fixture-project','synthetic-label',?,1000,NULL,1,1000,'active',1000)""",
                              ("0" * 64,))
            for actor in ("neutral-a", "neutral-b"):
                engine.db.execute("""INSERT INTO supervisors
                  (id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since)
                  VALUES(?,'fixture-project','synthetic-label',?,1000,NULL,1,1000,'active',1000)""",
                                  (actor, "0" * 64))
            self.keys = [f"work:fixture-project:neutral-{index:02d}" for index in range(27)]
            self.task_ids = []
            for key in self.keys:
                engine.db.execute("""INSERT INTO responsibilities
                  (supervisor_id,generation,work_key,description,created,updated)
                  VALUES('fixture-owner',1,?,'synthetic work',1000,1000)""", (key,))
                engine.db.execute("""INSERT INTO responsibility_owners
                  (work_key,supervisor_id,generation,assigned)
                  VALUES(?,'fixture-owner',1,1000)""", (key,))
                for actor in ("neutral-a", "neutral-b"):
                    engine.db.execute("""INSERT INTO supervisor_pool_grants
                      (work_key,owner_id,owner_generation,delegate_id,delegate_generation,
                       created,state,revoked,actor)
                      VALUES(?,'fixture-owner',1,?,1,1000,'active',NULL,NULL)""", (key, actor))
                task_id = engine.submit("fixture-project", "inspect synthetic metadata",
                                        read_only=True, responsibility_work_key=key)
                engine.approve(task_id, actor="fixture-operator")
                self.task_ids.append(task_id)
            raw_policy = engine.db.execute("SELECT policy FROM projects WHERE id='fixture-project'").fetchone()[0]
        finally:
            engine.close()

        project_policy = {
            "project_id": "fixture-project",
            "policy_id": "fixture-neutral-policy",
            "version": "1",
            "neutral_inventory_allowed": True,
            "allowed_classifications": ["public", "internal", "restricted"],
            "engine_policy_sha256": hashlib.sha256(raw_policy.encode()).hexdigest(),
        }
        project_policy["sha256"] = policy_content_digest(project_policy)
        project_policy["signature"] = "fixture-project-signature:" + project_policy["sha256"]
        self.project_policies = {"fixture-project": project_policy}
        self.work_policies = {}
        for index, key in enumerate(self.keys):
            row = {
                "work_key": key,
                "project_id": "fixture-project",
                "policy_id": project_policy["policy_id"],
                "policy_sha256": project_policy["sha256"],
                "classification": "internal",
                "eligible": True,
                "phase": PHASE_ORDER[index % len(PHASE_ORDER)],
                "priority": index,
                "readiness": 50,
                "impact": 50,
                "wait_seconds": 8 * 24 * 60 * 60 if index == 26 else index * 60,
                "blockers": [],
            }
            row["source_attestation"] = self.work_attestation(row)
            self.work_policies[key] = row

        self.conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
        self.conn.execute("PRAGMA query_only=ON")

    def tearDown(self):
        self.conn.close()
        self.temp.cleanup()

    @staticmethod
    def work_attestation(row):
        data = {field: row.get(field) for field in (
            "work_key", "project_id", "policy_id", "policy_sha256", "classification",
            "eligible", "phase", "priority", "readiness", "impact", "wait_seconds", "blockers",
        )}
        return "fixture-work-signature:" + hashlib.sha256(
            json.dumps(data, sort_keys=True).encode()).hexdigest()

    @staticmethod
    def verify_project(policy):
        return policy.get("signature") == "fixture-project-signature:" + policy.get("sha256", "")

    @classmethod
    def verify_work(cls, row):
        return row.get("source_attestation") == cls.work_attestation(row)

    def report(self, *, identity="neutral-a", work_keys=None, work_policies=None, project_policies=None,
               authorize=None):
        if authorize is None:
            authorize = lambda actor, actor_generation, _key, owner, generation, project: (
                actor == identity and actor_generation == 1
                and identity in {"neutral-a", "neutral-b"}
                and owner == "fixture-owner" and generation == 1
                and project == "fixture-project")
        return bridge_portfolio(
            self.conn,
            actor_id=identity,
            actor_generation=1,
            work_keys=self.keys if work_keys is None else work_keys,
            work_policies=self.work_policies if work_policies is None else work_policies,
            project_policies=self.project_policies if project_policies is None else project_policies,
            authorize=authorize,
            verify_project_policy=self.verify_project,
            verify_work_policy=self.verify_work,
            now=1000.0,
        )

    def edit_task(self, index, **changes):
        columns = ",".join(f"{column}=?" for column in changes)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(f"UPDATE tasks SET {columns} WHERE id=?",
                         (*changes.values(), self.task_ids[index]))

    def test_two_neutral_identities_receive_same_27_key_report_and_metrics(self):
        history_a = {key: dict(row, creator="historical-a", owner="former-a",
                               last_actor="actor-a") for key, row in self.work_policies.items()}
        history_b = {key: dict(row, creator="historical-b", owner="former-b",
                               last_actor="actor-b") for key, row in self.work_policies.items()}
        first = self.report(identity="neutral-a", work_policies=history_a)
        second = self.report(identity="neutral-b", work_policies=history_b)
        self.assertEqual(first["report"], second["report"])
        self.assertEqual(27, first["report"]["coverage"]["accounted_keys"])
        self.assertEqual(27, first["report"]["coverage"]["ranked_keys"])
        self.assertEqual(27, first["metrics"]["authorized_keys"])
        self.assertEqual(27, first["metrics"]["ready_candidates"])
        self.assertEqual(1, first["metrics"]["starvation_risk_keys"])
        self.assertEqual([self.keys[26]], first["report"]["coverage"]["starvation_risk_keys"])
        self.assertEqual(27, first["summary"]["total_keys"])
        self.assertEqual("fixture-project", first["summary"]["concentration"]["by_project"][0]["name"])
        self.assertIn("registry", first["provenance"])
        self.assertNotIn("fixture-owner", repr(first["report"]))

    def test_checkpoint_claims_are_ignored_and_never_authorize_scope(self):
        claimed = copy.deepcopy(self.work_policies)
        claimed[self.keys[0]]["checkpoint"] = {
            "approval": "granted", "owner": "neutral-a", "dispatch": "safe",
            "priority": 100, "secret": "SYNTHETIC-CHECKPOINT-SECRET",
        }
        baseline = self.report()
        claimed_report = self.report(work_policies=claimed)
        self.assertEqual(baseline["report"], claimed_report["report"])
        self.assertEqual(baseline["summary"], claimed_report["summary"])
        self.assertNotIn("SYNTHETIC-CHECKPOINT-SECRET", repr(claimed_report))
        with self.assertRaises(PermissionError):
            self.report(work_policies=claimed, authorize=lambda *_args: False)

    def test_blocked_and_ambiguous_tasks_skip_without_replaying(self):
        self.edit_task(0, status="awaiting_approval", approval_required=1)
        self.edit_task(1, status="needs_review", attempts=1)
        self.edit_task(2, read_only=0)
        result = self.report()
        skipped = {row["work_key"]: row["blockers"] for row in result["report"]["skipped"]}
        self.assertEqual(["approval_required"], skipped[self.keys[0]])
        self.assertEqual(["ambiguous"], skipped[self.keys[1]])
        self.assertEqual(["policy_blocked"], skipped[self.keys[2]])
        self.assertEqual(27, result["report"]["coverage"]["accounted_keys"])
        self.assertEqual(24, result["report"]["coverage"]["ranked_keys"])

    def test_confidentiality_and_work_provenance_are_verified_before_selection(self):
        policies = copy.deepcopy(self.work_policies)
        policies[self.keys[0]]["classification"] = "restricted"
        policies[self.keys[0]]["source_attestation"] = self.work_attestation(policies[self.keys[0]])
        policies[self.keys[1]]["priority"] = 100
        result = self.report(work_policies=policies)
        reasons = {row["work_key"]: row["skip_reason"] for row in result["report"]["skipped"]}
        self.assertEqual("confidentiality_restricted", reasons[self.keys[0]])
        self.assertEqual("record_unverified", reasons[self.keys[1]])
        self.assertEqual(26, result["metrics"]["work_policies_verified"])
        self.assertEqual(27, result["report"]["coverage"]["accounted_keys"])

    def test_project_policy_provenance_is_separate_from_selection(self):
        policies = copy.deepcopy(self.project_policies)
        policies["fixture-project"]["signature"] = "unverified"
        result = self.report(project_policies=policies)
        self.assertEqual(27, result["metrics"]["ready_candidates"])
        self.assertEqual(0, result["report"]["coverage"]["ranked_keys"])
        self.assertEqual({"policy_unverified": 27}, result["report"]["coverage"]["skip_counts"])

    def test_missing_source_blockers_preserves_registry_blocker(self):
        self.edit_task(0, status="awaiting_approval", approval_required=1)
        policies = copy.deepcopy(self.work_policies)
        policies[self.keys[0]].pop("blockers")
        policies[self.keys[0]]["source_attestation"] = self.work_attestation(policies[self.keys[0]])
        result = self.report(work_policies=policies)
        self.assertEqual(["approval_required"], result["report"]["skipped"][0]["blockers"])

    def test_missing_trusted_metadata_and_authorization_fail_closed(self):
        smaller = self.report(work_keys=self.keys[1:],
                              work_policies={key: value for key, value in self.work_policies.items()
                                             if key != self.keys[0]})
        self.assertEqual(26, smaller["report"]["coverage"]["accounted_keys"])
        with self.assertRaisesRegex(ValueError, "exactly cover"):
            self.report(work_policies={key: value for key, value in self.work_policies.items()
                                       if key != self.keys[0]})
        with self.assertRaisesRegex(ValueError, "1 to 10000"):
            self.report(work_keys=[], work_policies={})
        with self.assertRaisesRegex(ValueError, "project policy evidence"):
            self.report(project_policies={})
        with self.assertRaises(PermissionError):
            self.report(authorize=lambda *_args: False)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("DELETE FROM supervisor_pool_grants WHERE work_key=? AND delegate_id='neutral-a'",
                         (self.keys[0],))
        with self.assertRaisesRegex(PermissionError, "exact work scope"):
            self.report()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("DELETE FROM responsibility_owners WHERE work_key=?", (self.keys[0],))
        with self.assertRaisesRegex(ValueError, "complete portfolio"):
            self.report()

    def test_bridge_requires_query_only_connection(self):
        with sqlite3.connect(self.db_path) as writable:
            with self.assertRaisesRegex(ValueError, "query-only"):
                bridge_portfolio(
                    writable, actor_id="neutral-a", actor_generation=1, work_keys=self.keys,
                    work_policies=self.work_policies,
                    project_policies=self.project_policies,
                    authorize=lambda *_args: True,
                    verify_project_policy=self.verify_project,
                    verify_work_policy=self.verify_work, now=1000.0,
                )


if __name__ == "__main__":
    unittest.main()
