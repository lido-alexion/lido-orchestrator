import sqlite3
import tempfile
import threading
import unittest
import hashlib
import json
import subprocess
import sys
import time

from lido_orchestrator.release_coordinator import ReleaseCoordinator


def _fixture_responsibility(project, owner):
    suffix=hashlib.sha256(owner.encode()).hexdigest()[:20]
    return [{"project":project,"work_id":"release-fixture-"+suffix,"description":"synthetic release coordinator fixture"}]
from lido_orchestrator.engine import Engine
from lido_orchestrator.provider_contract import (ReleaseExpectation, FixtureGitHubAdapter,
    FixtureCIBoundary, FixtureProductionAcceptanceBoundary)
from lido_orchestrator.provider_observation import FixtureObservationTransport
from lido_orchestrator.release_evidence import digest as evidence_digest


class _GovernedActivationFixture:
    """Disposable verifier backed by explicit fixture source records."""
    def __init__(self):
        self.policy = None
        self.records = {}
        self.qas = {}
        self.check_source_available = True

    def verify_policy(self, *, policy, requirements, stored_sha256):
        return (self.policy is not None and policy.get("project_id") == self.policy["project_id"]
                and policy.get("version") == self.policy["version"]
                and stored_sha256 == self.policy["sha256"] == evidence_digest(requirements)
                and requirements == self.policy["requirements"])

    def verify_evidence(self, *, record, stored_sha256):
        expected = self.records.get(record.get("record_id"))
        return expected == record and stored_sha256 == evidence_digest(expected) if expected else False

    def verify_artifact(self, *, artifact, candidate, policy, evidence_sha256):
        return (candidate == self.policy["candidate"]
                and policy == {"version": self.policy["version"], "sha256": self.policy["sha256"]}
                and artifact.get("sha256") == self.policy["artifact_sha256"]
                and artifact.get("id") in self.policy["artifact_ids"]
                and len(evidence_sha256) == 64)

    def verify_check_source(self, *, provider, candidate, policy, evidence_sha256):
        return (self.check_source_available and candidate == self.policy["candidate"]
                and policy == {"version": self.policy["version"], "sha256": self.policy["sha256"]}
                and provider == self.policy["provider"] and len(evidence_sha256) == 64)

    def verify_accepted_qa(self, *, qa, record):
        expected = self.qas.get(record["reviewer"]["request_id"])
        return (expected is not None and qa["state"] == "accepted"
                and {key: qa[key] for key in expected} == expected
                and record["reviewer"]["role"] == expected["owner"])

    def verify_execution(self, *, row, result, proof):
        return proof == {"fixture": "execution", "request_id": row["request_id"],
                        "result_sha256": evidence_digest(result)}

    def verify_reviewer(self, *, row, result, proof):
        return proof == {"fixture": "reviewer", "request_id": row["request_id"],
                        "result_sha256": evidence_digest(result)}

    def verify_liveness(self, **_): return True
    def verify_progress(self, **_): return True
    def verify_applicability(self, **_): return False
    def verify_promotion_authorization(self, **_): return False
    def verify_synthetic_consumption_intent(self, **_): return False
    def verify_synthetic_consumption_result(self, **_): return False
    def verify_recovery(self, **_): return False


class ReleaseCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = self.tmp.name + "/release.sqlite3"
        self.db = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.engine = Engine(self.path)
        self.db = self.engine.db
        self.rc = ReleaseCoordinator(self.db, enabled=True, aging_seconds=10, supervisor_engine=self.engine)
        self.tokens = {}

    def tearDown(self):
        self.db.close(); self.tmp.cleanup()

    def test_capture_provenance_is_append_only_and_metrics_distinguish_absence(self):
        empty = self.rc.metrics()
        self.assertEqual("not_observed", empty["observation_data_state"])
        self.assertIsNone(empty["latest_observation"])
        result = {"classification": "missing_data", "pagination_complete": False,
                  "authoritative_acceptance": False, "provider_write_authorized": False,
                  "locks_may_be_released": False}
        capture = self.rc.record_observation_capture(result, source="fixture-connector", observer="operator",
            captured_at="2026-11-29T12:00:00+05:30", authentication="fixture", input_sha256="a" * 64)
        replay = self.rc.record_observation_capture(result, source="fixture-connector", observer="operator",
            captured_at="2026-11-29T06:30:00Z", authentication="fixture", input_sha256="a" * 64)
        self.assertEqual(capture["capture_id"], replay["capture_id"])
        self.assertTrue(capture["advisory_only"])
        self.assertEqual("2026-11-29T06:30:00Z", capture["captured_at"])
        measured = self.rc.metrics()
        self.assertEqual("observed", measured["observation_data_state"])
        self.assertEqual(1, measured["observation_captures"])
        self.assertEqual(1, measured["missing_observation_captures"])
        self.assertEqual("missing_data", measured["latest_observation"]["classification"])
        stored=json.loads(self.db.execute("SELECT result FROM release_observation_captures").fetchone()[0])
        self.assertEqual("advisory_shadow_only",stored["authority"])
        self.assertFalse(stored["authoritative_acceptance"])
        self.assertFalse(stored["provider_write_authorized"])
        self.assertFalse(stored["locks_may_be_released"])
        self.assertNotIn("raw_capture",stored)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "append-only"):
            self.db.execute("UPDATE release_observation_captures SET source='changed'")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "append-only"):
            self.db.execute("DELETE FROM release_observation_captures")

    def test_capture_sanitizes_authority_and_counts_malformed_incomplete_result(self):
        result={"classification":"malformed_identity","pagination_complete":False,
                "authoritative_acceptance":True,"provider_write_authorized":True,
                "locks_may_be_released":True,"raw_capture":{"secret":"must not persist"},
                "authority":"provider_authoritative","snapshot_sha256":"c"*64,
                "provenance":{"transport":"injected_authenticated_get","source":"operator"},
                "enforcement":{"state":"observed_inventory","branch_protection":{"state":"observed","settings":{"secret":"omit"}},
                    "rulesets":{"state":"observed","items":[{"id":1,"applicability":"applies","rules":[{"type":"private"}]}]}}}
        capture=self.rc.record_observation_capture(result,source="connector",observer="operator",
            captured_at="2026-11-29T12:00:00Z",authentication="operator_asserted_read_only",input_sha256="b"*64)
        self.assertFalse(capture["authoritative_acceptance"])
        self.assertFalse(capture["provider_write_authorized"])
        self.assertFalse(capture["locks_may_be_released"])
        stored=json.loads(self.db.execute("SELECT result FROM release_observation_captures").fetchone()[0])
        self.assertEqual("malformed_identity",stored["classification"])
        self.assertEqual("advisory_shadow_only",stored["authority"])
        self.assertFalse(stored["pagination_complete"])
        self.assertNotIn("raw_capture",stored)
        self.assertEqual("c"*64,stored["snapshot_sha256"])
        self.assertEqual(1,stored["enforcement"]["ruleset_count"])
        self.assertEqual(1,stored["enforcement"]["applicable_ruleset_count"])
        self.assertNotIn("settings",stored["enforcement"])
        metrics=self.rc.metrics()
        self.assertEqual(1,metrics["incomplete_observation_captures"])
        self.assertEqual("c"*64,metrics["latest_observation"]["summary"]["snapshot_sha256"])
        self.assertEqual("operator_asserted_read_only",metrics["latest_observation"]["authentication"])
        self.assertEqual(1,metrics["enforcement_observation_captures"])
        self.assertEqual(0,metrics["unknown_enforcement_captures"])
        self.rc.record_observation_capture({"classification":"required_gate_unknown","pagination_complete":True},
            source="connector",observer="operator",captured_at="2026-11-29T12:01:00Z",
            authentication="operator_asserted_read_only",input_sha256="d"*64)
        self.assertEqual(2,self.rc.metrics()["incomplete_observation_captures"])

    def test_capture_replay_rejects_different_normalized_result(self):
        provenance=dict(source="connector",observer="operator",captured_at="2026-11-29T12:00:00Z",
                        authentication="unknown",input_sha256="c"*64)
        self.rc.record_observation_capture({"classification":"missing_data","pagination_complete":False},**provenance)
        with self.assertRaisesRegex(ValueError,"replay conflicts"):
            self.rc.record_observation_capture({"classification":"malformed_identity","pagination_complete":False},**provenance)

    def test_capture_rejects_timezone_free_provenance(self):
        with self.assertRaisesRegex(ValueError, "timezone-qualified"):
            self.rc.record_observation_capture({"classification":"missing_data"}, source="x", observer="y",
                captured_at="2026-11-29T12:00:00", authentication="unknown", input_sha256="a" * 64)

    def test_capture_library_write_requires_shadow_opt_in(self):
        disabled=ReleaseCoordinator(self.db,enabled=False,supervisor_engine=self.engine)
        with self.assertRaisesRegex(ValueError, "shadow mode is disabled"):
            disabled.record_observation_capture({"classification":"missing_data"},source="x",observer="y",
                captured_at="2026-11-29T12:00:00Z",authentication="unknown",input_sha256="a"*64)
        with self.assertRaisesRegex(ValueError, "provenance is incomplete"):
            self.rc.record_observation_capture({"classification":"missing_data"},source="s"*129,observer="y",
                captured_at="2026-11-29T12:00:00Z",authentication="unknown",input_sha256="a"*64)

    def test_capture_cli_is_explicit_and_reports_missing_data_provenance(self):
        base=[sys.executable,"-m","lido_orchestrator","--db",self.path,"release","capture","{}",
              '{"responses":{}}',"--source","synthetic-connector","--observer","fixture-operator",
              "--captured-at","2026-11-29T12:00:00Z","--authentication","fixture","--fixture-only"]
        disabled=subprocess.run(base,text=True,capture_output=True,timeout=10)
        self.assertNotEqual(0,disabled.returncode)
        captured=subprocess.run(base+["--enable-shadow"],text=True,capture_output=True,timeout=10)
        self.assertEqual(0,captured.returncode,captured.stderr)
        output=json.loads(captured.stdout)
        self.assertEqual("malformed_identity",output["classification"])
        metrics=subprocess.run([sys.executable,"-m","lido_orchestrator","--db",self.path,"release","metrics"],
                               text=True,capture_output=True,timeout=10)
        self.assertEqual(0,metrics.returncode,metrics.stderr)
        data=json.loads(metrics.stdout)
        self.assertEqual("observed",data["observation_data_state"])
        self.assertEqual("malformed_identity",data["latest_observation"]["classification"])

    def enqueue(self, key, domain, deps=(), _required_checks=("ci",), _required_approvals=1, _required_acceptance=("healthy",), hold_reason=None, **extra):
        project = "project-" + key
        repo = domain.split(":", 1)[1].split("/pull/", 1)[0] if domain.startswith("repository:") else "fixture/" + key
        domains = sorted({domain, "repository:" + repo})
        self.engine.register_project(project, self.tmp.name)
        self.rc.set_project_policy(project, version="fixture-v1", domains=domains, actor="fixture-operator", required_checks=_required_checks, required_approvals=_required_approvals, required_acceptance=_required_acceptance)
        pr_number = str(sum(ord(c) for c in key) + 1)
        payload = {"project_id": project, "domains": domains, "pr_identity": repo + "#" + pr_number, "head_sha": "b" * 40, "target_sha": "a" * 40, "action": "record-only", **extra}
        return self.rc.enqueue(key, payload, dependencies=deps, hold_reason=hold_reason)

    def claim(self, owner, domains, generation=1):
        # Bind each synthetic owner to the project whose queued fixture it can claim.
        candidates = self.db.execute("SELECT payload FROM release_items WHERE state='queued' ORDER BY created,id").fetchall()
        project = None
        for row in candidates:
            payload = __import__("json").loads(row[0])
            if any(self.rc._overlap(requested, configured) for requested in domains for configured in payload["domains"]):
                project = payload["project_id"]; break
        if project is None:
            # Policy and disabled-mode negative assertions still use a real registered identity.
            project = self.db.execute("SELECT id FROM projects ORDER BY id LIMIT 1").fetchone()[0]
        try:
            self.engine.register_supervisor(owner, project, "fixture-worker", token_hash=hashlib.sha256((owner + "-token").encode()).hexdigest(), responsibilities=_fixture_responsibility(project, owner))
        except sqlite3.IntegrityError:
            pass
        token = owner + "-token"
        self.tokens[owner] = token
        # Non-repository fixtures also lock their canonical synthetic PR repository.
        p = next((__import__("json").loads(r[0]) for r in candidates if __import__("json").loads(r[0])["project_id"] == project), None)
        if p:
            domains = sorted(set(domains) | {d for d in p["domains"] if d.startswith("repository:fixture/")})
        return self.rc.claim(owner, domains, generation=generation, token=token)

    def cause_owner(self, item, owner):
        project = json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?", (item,)).fetchone()[0])["project_id"]
        token = owner + "-token"
        self.engine.register_supervisor(owner, project, "fixture-worker", token_hash=hashlib.sha256(token.encode()).hexdigest(), responsibilities=_fixture_responsibility(project, owner))
        self.tokens[owner] = token
        return {"owner": owner, "token": token}

    def external_intent(self, item, owner, generation, operation, request):
        request = {"head_sha": "b"*40, "target_sha": "a"*40, **request}
        return self.rc.create_external_intent(item, owner, generation, operation, request, token=self.tokens[owner])

    def resolve(self, item, owner, generation, state, **kwargs):
        return self.rc.resolve(item, owner, generation, state, token=self.tokens.get(owner), **kwargs)

    def heartbeat(self, item, owner, generation):
        return self.rc.heartbeat(item, owner, generation, token=self.tokens.get(owner))

    def evidence(self, item, owner="worker", generation=1, intent=None):
        if intent is None: intent = self.external_intent(item, owner, generation, "fixture-operation", {"target_sha": "a" * 40})
        return self.rc.record_evidence(item, kind="synthetic-check", issuer="fixture", exact_sha="a" * 40,
                                       policy_version="fixture-v1", body={"result": "pass", "outcome": "accepted"}, intent_id=intent,
                                       owner=owner, generation=generation, token=self.tokens[owner])

    def accept_fixture_merge(self,item,owner,candidate):
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        policy=json.loads(self.db.execute("SELECT policy_requirements FROM release_items WHERE id=?",(item,)).fetchone()[0])
        snapshot={"head_sha":payload["head_sha"],"base_sha":payload["target_sha"],"policy_version":"fixture-v1",
            "pr_identity":payload["pr_identity"],"checks":{name:"success" for name in policy["required_checks"]},
            "approvals":policy["required_approvals"],"draft":False,"hold":False}
        intent=self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snapshot,candidate_sha=candidate)
        self.rc.observe_fixture_merge(item,owner,1,token=self.tokens[owner],intent_id=intent,
            observation={"head_sha":payload["head_sha"],"base_sha":payload["target_sha"],"merged":True,"merged_sha":candidate})

    def test_policy_scope_is_required_complete_and_rechecked_atomically(self):
        self.engine.register_project("p", self.tmp.name)
        self.rc.set_project_policy("p", version="v1", domains=["repository:org/a", "environment:prod"], actor="operator")
        with self.assertRaises(ValueError): self.rc.enqueue("missing", {"project_id": "p", "domains": ["repository:org/a"], "pr_identity":"org/a#1", "head_sha":"b"*40, "target_sha":"a"*40})
        with self.assertRaises(ValueError): self.rc.enqueue("extra", {"project_id": "p", "domains": ["repository:org/a", "environment:prod", "project:x"]})
        item = self.rc.enqueue("full", {"project_id": "p", "domains": ["repository:org/a", "environment:prod"], "pr_identity":"org/a#1", "head_sha":"b"*40, "target_sha": "a"*40})
        self.rc.set_project_policy("p", version="v2", domains=["repository:org/a", "environment:prod"], actor="operator")
        self.assertIsNone(self.claim("owner", ["repository:org/a"]))
        self.assertEqual("held", next(i["state"] for i in self.rc.list() if i["id"] == item))
        self.assertIsNone(self.claim("owner", ["repository:org/a", "environment:prod"]))
        self.assertEqual("held", next(i["state"] for i in self.rc.list() if i["id"] == item))

    def test_same_clock_enqueue_uses_durable_fifo_sequence_for_priority_ties(self):
        self.rc.clock = lambda: 1234.0
        project = "fifo-project"; domains = ["repository:org/fifo"]
        self.engine.register_project(project, self.tmp.name)
        self.rc.set_project_policy(project, version="v1", domains=domains, actor="fixture")
        def add(key, pr):
            return self.rc.enqueue(key, {"project_id":project,"domains":domains,"pr_identity":f"org/fifo#{pr}","head_sha":"b"*40,"target_sha":"a"*40})
        first, second = add("fifo-one",1), add("fifo-two",2)
        orders = self.db.execute("SELECT enqueue_order FROM release_items WHERE id IN (?,?) ORDER BY enqueue_order",(first,second)).fetchall()
        self.assertEqual([1,2],[r[0] for r in orders])
        token="fifo-token"; owner="fifo-owner"
        self.engine.register_supervisor(owner,project,"worker",token_hash=hashlib.sha256(token.encode()).hexdigest(),responsibilities=_fixture_responsibility(project,owner))
        self.assertEqual(first,self.rc.claim(owner,domains,token=token))

    def test_ordered_typed_batch_identity_is_immutable_and_conflicts_fail_closed(self):
        project="batch-identity-project"; domains=["repository:org/batch"]
        self.engine.register_project(project,self.tmp.name)
        self.rc.set_project_policy(project,version="v1",domains=domains,actor="fixture")
        members=[{"type":"pull_request","identity":"org/batch#12","head_sha":"d"*40},
                 {"type":"commit","identity":"b"*40,"authorization":{"type":"direct_commit","reference":"operator-record-7"}},
                 {"type":"pull_request","identity":"org/batch#13","head_sha":"c"*40},
                 {"type":"commit","identity":"c"*40,"authorization":{"type":"revert","reference":"change-99"}}]
        payload={"project_id":project,"domains":domains,"identity_members":members,"head_sha":"d"*40,"target_sha":"a"*40}
        item=self.rc.enqueue("batch-set",payload)
        stored=self.db.execute("SELECT member_type,identity,authorization FROM release_identity_members WHERE item_id=? ORDER BY ordinal",(item,)).fetchall()
        self.assertEqual([("pull_request","org/batch#12",None),("commit","b"*40,'{"reference":"operator-record-7","type":"direct_commit"}'),
                          ("pull_request","org/batch#13",None),("commit","c"*40,'{"reference":"change-99","type":"revert"}')],
                         [tuple(r) for r in stored])
        with self.assertRaisesRegex(sqlite3.IntegrityError,"immutable"):
            self.db.execute("UPDATE release_identity_members SET identity='org/batch#14' WHERE item_id=? AND ordinal=0",(item,))
        reversed_payload={**payload,"identity_members":list(reversed(members))}
        with self.assertRaisesRegex(ValueError,"different request|already has release work|conflict|first PR member"):
            self.rc.enqueue("batch-set",reversed_payload)
        duplicate=[members[0],members[0]]
        with self.assertRaisesRegex(ValueError,"duplicate"):
            self.rc.enqueue("batch-duplicate",{**payload,"identity_members":duplicate})
        unauthorized=[members[0],{"type":"commit","identity":"e"*40}]
        with self.assertRaisesRegex(ValueError,"explicit"):
            self.rc.enqueue("batch-unauthorized",{**payload,"identity_members":unauthorized})
        conflict=[{"type":"pull_request","identity":"org/batch#14"},members[1]]
        with self.assertRaisesRegex(ValueError,"different work"):
            self.rc.enqueue("batch-commit-conflict",{**payload,"identity_members":conflict})
        changed_second_head=[*members]
        changed_second_head[2]={**members[2],"head_sha":"e"*40}
        with self.assertRaisesRegex(ValueError,"different request|already has release work|conflict"):
            self.rc.enqueue("batch-set",{**payload,"identity_members":changed_second_head})

    def test_legacy_single_pr_membership_backfills_without_inventing_commits(self):
        item=self.enqueue("legacy-member-backfill","repository:org/legacy-member-backfill")
        self.db.execute("DROP TABLE release_identity_members")
        restarted=ReleaseCoordinator(self.db,enabled=True,supervisor_engine=self.engine)
        members=self.db.execute("SELECT member_type,identity,authorization FROM release_identity_members WHERE item_id=? ORDER BY ordinal",(item,)).fetchall()
        self.assertEqual([("pull_request",json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])["pr_identity"],None)],
                         [tuple(r) for r in members])
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_identity_members WHERE item_id=?",(item,)).fetchone()[0])

    def test_predecessor_batch_shape_without_member_head_replays_unchanged(self):
        project="legacy-batch-shape"; domains=["repository:org/legacy-batch-shape"]
        self.engine.register_project(project,self.tmp.name)
        self.rc.set_project_policy(project,version="v1",domains=domains,actor="fixture")
        payload={"project_id":project,"domains":domains,"identity_members":[{"type":"pull_request","identity":"org/legacy-batch-shape#4"}],
            "head_sha":"b"*40,"target_sha":"a"*40}
        first=self.rc.enqueue("legacy-batch-shape-key",payload)
        replay=self.rc.enqueue("legacy-batch-shape-key",payload)
        self.assertEqual(first,replay)

    def test_multi_pr_missing_head_sha_is_a_controlled_admission_error(self):
        project="malformed-multi-pr"; domains=["repository:org/multi-a","repository:org/multi-b"]
        self.engine.register_project(project,self.tmp.name)
        self.rc.set_project_policy(project,version="v1",domains=domains,actor="fixture")
        payload={"project_id":project,"domains":domains,"identity_members":[
            {"type":"pull_request","identity":"org/multi-a#1","head_sha":"b"*40},
            {"type":"pull_request","identity":"org/multi-b#2"}],"head_sha":"b"*40,"target_sha":"a"*40}
        with self.assertRaisesRegex(ValueError,"every PR in a multi-member batch requires an exact head_sha"):
            self.rc.enqueue("malformed-multi-pr",payload)
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_items WHERE idempotency_key='malformed-multi-pr'").fetchone()[0])

    def test_schedule_cause_rejects_stale_timeout_suspension_and_takeover_without_writes(self):
        now=[time.time()]
        self.rc.clock=lambda:now[0]
        self.engine.clock=lambda:now[0]
        self.engine.supervisor_stale_seconds=20000
        def claimed(key,owner):
            item=self.enqueue(key,"repository:org/"+key)
            self.assertEqual(item,self.claim(owner,["repository:org/"+key]))
            return item,owner+"-token"
        def receipt_state():
            return tuple(self.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                         for table in ("release_schedule_candidates","release_schedule_cause_receipts","release_audit"))
        # Item heartbeat freshness has its own 900 second fence.
        item,token=claimed("cause-stale-attempt","cause-stale-owner")
        before=receipt_state()
        now[0]+=901
        with self.assertRaisesRegex(ValueError,"stale or timed-out"):
            self.rc.record_schedule_cause(item,1,1,owner="cause-stale-owner",token=token,cause_type="manual",cause_id="stale")
        self.assertEqual(before,receipt_state())

        # A fresh supervisor heartbeat cannot make an attempt past its absolute deadline eligible.
        item,token=claimed("cause-timeout-attempt","cause-timeout-owner")
        self.engine.supervisor_heartbeat("cause-timeout-owner",token=token,generation=1)
        now[0]+=10801
        self.db.execute("UPDATE release_items SET intent_at=?,heartbeat=? WHERE id=?",(now[0]-10801,now[0],item))
        before=receipt_state()
        with self.assertRaisesRegex(ValueError,"stale or timed-out"):
            self.rc.record_schedule_cause(item,1,1,owner="cause-timeout-owner",token=token,cause_type="manual",cause_id="timeout")
        self.assertEqual(before,receipt_state())

        item,token=claimed("cause-suspended","cause-suspended-owner")
        self.engine.supervisor_lifecycle("cause-suspended-owner",action="suspend",actor="fixture")
        before=receipt_state()
        with self.assertRaisesRegex(ValueError,"current authenticated supervisor generation"):
            self.rc.record_schedule_cause(item,1,1,owner="cause-suspended-owner",token=token,cause_type="manual",cause_id="suspended")
        self.assertEqual(before,receipt_state())

        item,token=claimed("cause-takeover","cause-takeover-owner")
        new_token="new-current-generation-token"
        now[0]+=self.engine.supervisor_stale_seconds+1
        self.engine.supervisor_lifecycle("cause-takeover-owner",action="takeover",actor="fixture",
            token_hash=hashlib.sha256(new_token.encode()).hexdigest())
        before=receipt_state()
        with self.assertRaisesRegex(ValueError,"current authenticated supervisor generation"):
            self.rc.record_schedule_cause(item,1,1,owner="cause-takeover-owner",token=token,cause_type="manual",cause_id="old-generation")
        self.assertEqual(before,receipt_state())
        self.assertEqual(2,self.engine.supervisor_status("cause-takeover-owner")["generation"])

    def test_schedule_cause_receipts_converge_replay_and_survive_restart(self):
        item=self.enqueue("cause-receipt","repository:org/cause-receipt")
        auth=self.cause_owner(item,"cause-receipt-owner")
        threshold=self.rc.record_schedule_cause(item,0,1,**auth,cause_type="threshold",cause_id="check-42")
        daily=self.rc.record_schedule_cause(item,0,1,**auth,cause_type="daily",cause_id="2026-12-04")
        manual=self.rc.record_schedule_cause(item,0,1,**auth,cause_type="manual",cause_id="operator-request-1")
        self.assertTrue(threshold["candidate_created"])
        self.assertTrue(daily["candidate_attempt_deduplicated"])
        self.assertEqual(threshold["identity_sha256"],daily["identity_sha256"])
        self.assertEqual(threshold["identity_sha256"],manual["identity_sha256"])
        replay=self.rc.record_schedule_cause(item,0,1,**auth,cause_type="daily",cause_id="2026-12-04")
        self.assertTrue(replay["duplicate_cause"])
        self.assertFalse(replay["merge_authorized"])
        self.assertEqual(3,self.db.execute("SELECT COUNT(*) FROM release_schedule_cause_receipts WHERE item_id=? AND attempt=0",(item,)).fetchone()[0])
        with self.assertRaisesRegex(ValueError,"stale"):
            self.rc.record_schedule_cause(item,1,1,**auth,cause_type="manual",cause_id="stale")
        reopened_db=sqlite3.connect(self.path,isolation_level=None,timeout=10)
        restarted=ReleaseCoordinator(reopened_db,enabled=True,supervisor_engine=self.engine)
        recovered=restarted.record_schedule_cause(item,0,1,**auth,cause_type="threshold",cause_id="check-42")
        self.assertTrue(recovered["duplicate_cause"])
        self.assertEqual(1,reopened_db.execute("SELECT COUNT(*) FROM release_schedule_candidates WHERE item_id=? AND attempt=0",(item,)).fetchone()[0])
        reopened_db.close()

    def test_schedule_causes_respect_hold_and_emergency_stop(self):
        held=self.enqueue("cause-held","repository:org/cause-held",hold_reason="operator hold")
        held_auth=self.cause_owner(held,"cause-held-owner")
        with self.assertRaisesRegex(ValueError,"held, review"):
            self.rc.record_schedule_cause(held,0,1,**held_auth,cause_type="manual",cause_id="blocked")
        queued=self.enqueue("cause-stopped","repository:org/cause-stopped")
        queued_auth=self.cause_owner(queued,"cause-stopped-owner")
        self.db.execute("UPDATE control SET value='1' WHERE key='emergency_stop'")
        with self.assertRaisesRegex(ValueError,"emergency stop"):
            self.rc.record_schedule_cause(queued,0,1,**queued_auth,cause_type="threshold",cause_id="blocked-by-stop")
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_schedule_cause_receipts").fetchone()[0])

    def test_disabled_mode_rejects_schedule_cause_receipts_without_mutation(self):
        item=self.enqueue("cause-disabled","repository:org/cause-disabled")
        disabled=ReleaseCoordinator(self.db,enabled=False,supervisor_engine=self.engine)
        with self.assertRaisesRegex(ValueError,"shadow enablement"):
            disabled.record_schedule_cause(item,0,1,cause_type="manual",cause_id="offline-request")
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_schedule_candidates WHERE item_id=?",(item,)).fetchone()[0])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_schedule_cause_receipts WHERE item_id=?",(item,)).fetchone()[0])

    def test_frozen_snapshot_records_squash_merge_provenance_without_pr_merge_gate(self):
        key="frozen-squash-snapshot"; repo="org/frozen-squash-snapshot"
        pr_identity=repo+"#"+str(sum(ord(c) for c in key)+1)
        second_pr=repo+"#"+str(sum(ord(c) for c in key)+2)
        item=self.enqueue(key,"repository:"+repo,identity_members=[{"type":"pull_request","identity":pr_identity,"head_sha":"b"*40},
            {"type":"pull_request","identity":second_pr,"head_sha":"f"*40}])
        owner="frozen-snapshot-owner"; self.claim(owner,["repository:"+repo])
        original=[{"type":"pull_request","identity":pr_identity,"source_sha":"b"*40},
            {"type":"pull_request","identity":second_pr,"source_sha":"f"*40}]
        snapshot={"type":"frozen_verification_snapshot","verification_sha":"c"*40,"original_members":original,
            "checkpoint":{"status":"accepted","checkpoint_sha":"d"*40,"evidence_id":"accepted-checkpoint-77","included_members":original},
            "ancestry":{"status":"verified","evidence_id":"ancestry-proof-91","ancestor_sha":"d"*40,
                "descendant_sha":"c"*40,"relation":"ancestor"}}
        first=self.rc.record_verification_snapshot(item,owner,1,token=self.tokens[owner],snapshot=snapshot,artifact_sha256="e"*64)
        reopened_engine=Engine(self.path)
        reopened=ReleaseCoordinator(reopened_engine.db,enabled=True,supervisor_engine=reopened_engine)
        replay=reopened.record_verification_snapshot(item,owner,1,token=self.tokens[owner],snapshot=snapshot,artifact_sha256="e"*64)
        reopened_engine.db.close()
        self.assertFalse(first["duplicate"]); self.assertTrue(replay["duplicate"])
        self.assertEqual(first["snapshot_id"],replay["snapshot_id"])
        self.assertTrue(first["verification_only"])
        self.assertFalse(first["provider_authority"] or first["merge_authorized"] or first["deploy_authorized"])
        with self.assertRaisesRegex(ValueError,"verification-only snapshot"):
            self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snapshot,candidate_sha="d"*40)
        stored=self.db.execute("SELECT verification_sha,artifact_sha256,checkpoint_sha,checkpoint_evidence,ancestry_evidence FROM release_verification_snapshots WHERE snapshot_id=?",(first["snapshot_id"],)).fetchone()
        self.assertEqual(("c"*40,"e"*64,"d"*40),tuple(stored[:3]))
        self.assertEqual("accepted",json.loads(stored[3])["status"])
        self.assertEqual("verified",json.loads(stored[4])["status"])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_external_intents WHERE item_id=?",(item,)).fetchone()[0])
        self.assertEqual("intent",next(row["state"] for row in self.rc.list() if row["id"]==item))
        with self.assertRaisesRegex(ValueError,"replay conflicts"):
            self.rc.record_verification_snapshot(item,owner,1,token=self.tokens[owner],snapshot=snapshot,artifact_sha256="f"*64)
        with self.assertRaisesRegex(sqlite3.IntegrityError,"immutable"):
            self.db.execute("UPDATE release_verification_snapshots SET artifact_sha256=? WHERE snapshot_id=?",("f"*64,first["snapshot_id"]))

    def test_frozen_snapshot_rejects_ambiguous_or_incomplete_provenance_and_ancestry(self):
        key="frozen-ambiguous-snapshot"; repo="org/frozen-ambiguous-snapshot"
        pr_identity=repo+"#"+str(sum(ord(c) for c in key)+1)
        item=self.enqueue(key,"repository:"+repo,identity_members=[{"type":"pull_request","identity":pr_identity,"head_sha":"b"*40}])
        owner="frozen-ambiguous-owner"; self.claim(owner,["repository:"+repo])
        originals=[{"type":"pull_request","identity":pr_identity,"source_sha":"b"*40}]
        base={"type":"frozen_verification_snapshot","verification_sha":"c"*40,"original_members":originals,
            "checkpoint":{"status":"accepted","checkpoint_sha":"d"*40,"evidence_id":"accepted-checkpoint-1","included_members":originals},
            "ancestry":{"status":"verified","evidence_id":"ancestry-proof-1","ancestor_sha":"d"*40,"descendant_sha":"c"*40,"relation":"ancestor"}}
        variants=[
            {**base,"checkpoint":{**base["checkpoint"],"status":"unknown"}},
            {**base,"checkpoint":{**base["checkpoint"],"included_members":[]}},
            {**base,"ancestry":{**base["ancestry"],"ancestor_sha":"a"*40}},
            {**base,"ancestry":{**base["ancestry"],"descendant_sha":"b"*40}},
            {**base,"original_members":[]},
        ]
        for candidate in variants:
            with self.assertRaises(ValueError):
                self.rc.record_verification_snapshot(item,owner,1,token=self.tokens[owner],snapshot=candidate,artifact_sha256="e"*64)
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_verification_snapshots WHERE item_id=?",(item,)).fetchone()[0])
        with self.assertRaisesRegex(ValueError,"SHA-256"):
            self.rc.record_verification_snapshot(item,owner,1,token=self.tokens[owner],snapshot=base,artifact_sha256="uploaded-but-unhashed")

    def test_schedule_cause_receipts_follow_candidate_across_claim_attempt(self):
        item=self.enqueue("cause-claim-transition","repository:org/cause-claim-transition")
        auth=self.cause_owner(item,"cause-claim-owner")
        first=self.rc.record_schedule_cause(item,0,1,**auth,cause_type="threshold",cause_id="checks-failed")
        self.assertEqual(item,self.claim("cause-claim-owner",["repository:org/cause-claim-transition"]))
        daily=self.rc.record_schedule_cause(item,1,1,**auth,cause_type="daily",cause_id="2026-12-04")
        replay=self.rc.record_schedule_cause(item,1,1,**auth,cause_type="threshold",cause_id="checks-failed")
        self.assertEqual(first["identity_sha256"],daily["identity_sha256"])
        self.assertTrue(daily["candidate_attempt_deduplicated"])
        self.assertTrue(replay["duplicate_cause"])
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_schedule_candidates WHERE item_id=?",(item,)).fetchone()[0])
        self.assertEqual(2,self.db.execute("SELECT COUNT(*) FROM release_schedule_cause_receipts WHERE item_id=?",(item,)).fetchone()[0])

    def test_authorized_commit_only_admission_and_cross_batch_identity_conflict(self):
        project="commit-only-project"; domains=["repository:org/commit-only"]
        self.engine.register_project(project,self.tmp.name)
        self.rc.set_project_policy(project,version="v1",domains=domains,actor="fixture")
        members=[{"type":"commit","identity":"a"*40,"authorization":{"type":"direct_commit","reference":"approval-record-1"}},
                 {"type":"commit","identity":"b"*40,"authorization":{"type":"revert","reference":"revert-record-2"}}]
        payload={"project_id":project,"domains":domains,"identity_members":members,"head_sha":"c"*40,"target_sha":"d"*40}
        item=self.rc.enqueue("commit-only",payload)
        self.assertEqual(item,self.rc.enqueue("commit-only",payload))
        self.assertIsNone(self.db.execute("SELECT pr_identity FROM release_items WHERE id=?",(item,)).fetchone()[0])
        self.assertEqual(2,self.db.execute("SELECT COUNT(*) FROM release_identity_members WHERE item_id=?",(item,)).fetchone()[0])
        self.db.execute("UPDATE release_items SET state='failed' WHERE id=?",(item,))
        conflicting={**payload,"identity_members":[{**members[0],"authorization":{"type":"revert","reference":"different-record"}}]}
        with self.assertRaisesRegex(ValueError,"different work"):
            self.rc.enqueue("commit-cumulative-conflict",conflicting)
        with self.assertRaisesRegex(ValueError,"no PR merge-readiness path"):
            self.rc.create_fixture_merge_intent(item,"nobody",1,token="x",snapshot={},candidate_sha="e"*40)

    def test_single_pr_member_head_must_match_batch_and_readiness_evidence(self):
        project="single-member-head"; domains=["repository:org/single-member-head"]
        self.engine.register_project(project,self.tmp.name)
        self.rc.set_project_policy(project,version="v1",domains=domains,actor="fixture")
        pr="org/single-member-head#8"
        members=[{"type":"pull_request","identity":pr,"head_sha":"b"*40}]
        payload={"project_id":project,"domains":domains,"identity_members":members,"head_sha":"a"*40,"target_sha":"c"*40}
        with self.assertRaisesRegex(ValueError,"member head_sha must match"):
            self.rc.enqueue("single-member-mismatch",payload)
        payload["head_sha"]="b"*40
        item=self.rc.enqueue("single-member-head",payload)
        owner="single-member-owner"; self.assertEqual(item,self.claim(owner,domains))
        def snapshot(head):
            return {"pr_identity":pr,"head_sha":head,"base_sha":"c"*40,"policy_version":"v1",
                "checks":{"ci":"success"},"approvals":1,"draft":False,"hold":False}
        with self.assertRaisesRegex(ValueError,"readiness is not established"):
            self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snapshot("a"*40),candidate_sha="d"*40)
        merge=self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snapshot("b"*40),candidate_sha="d"*40)
        self.assertEqual("fixture_github_merge",self.db.execute("SELECT operation FROM release_external_intents WHERE id=?",(merge,)).fetchone()[0])

    def test_multiple_durable_schedule_candidates_fail_closed(self):
        item=self.enqueue("cause-ambiguous-candidates","repository:org/cause-ambiguous-candidates")
        itemrow=self.db.execute("SELECT * FROM release_items WHERE id=?",(item,)).fetchone()
        members=[dict(row) for row in self.db.execute("SELECT ordinal,member_type,identity,authorization,identity_sha256,head_sha FROM release_identity_members WHERE item_id=? ORDER BY ordinal",(item,))]
        for attempt in (0,1):
            identity={"item_id":item,"attempt":attempt,"generation":1,"policy_version":itemrow["policy_version"],
                "policy_domains":itemrow["policy_domains"],"members":members}
            identity_sha=hashlib.sha256(json.dumps(identity,sort_keys=True,separators=(",",":")).encode()).hexdigest()
            self.db.execute("INSERT INTO release_schedule_candidates VALUES(?,?,?,?,?,?)",(item,attempt,1,itemrow["policy_version"],identity_sha,self.rc.clock()))
            receipt_body={**identity,"identity_sha256":identity_sha,"cause_type":"threshold","cause_id":"predecessor-%d"%attempt}
            receipt_sha=hashlib.sha256(json.dumps(receipt_body,sort_keys=True,separators=(",",":")).encode()).hexdigest()
            result={"item_id":item,"attempt":attempt,"generation":1,"policy_version":itemrow["policy_version"],
                "identity_sha256":identity_sha,"cause_type":"threshold","cause_id":"predecessor-%d"%attempt,
                "candidate_created":True,"candidate_attempt_deduplicated":False,"offline_receipt_only":True,"merge_authorized":False}
            self.db.execute("INSERT INTO release_schedule_cause_receipts VALUES(?,?,?,?,?,?,?,?,?,?)",
                (item,attempt,"threshold","predecessor-%d"%attempt,1,itemrow["policy_version"],identity_sha,receipt_sha,
                 json.dumps(result,sort_keys=True,separators=(",",":")),self.rc.clock()))
        with self.assertRaisesRegex(ValueError,"multiple durable schedule candidates"):
            auth=self.cause_owner(item,"cause-ambiguous-owner")
            self.rc.record_schedule_cause(item,0,1,**auth,cause_type="manual",cause_id="new-cause")
        self.assertEqual(2,self.db.execute("SELECT COUNT(*) FROM release_schedule_candidates WHERE item_id=?",(item,)).fetchone()[0])
        self.assertEqual(2,self.db.execute("SELECT COUNT(*) FROM release_schedule_cause_receipts WHERE item_id=?",(item,)).fetchone()[0])

    def test_multi_pr_batch_requires_readiness_for_each_exact_member_head(self):
        project="multi-ready-project"; domains=["repository:org/multi-a","repository:org/multi-b"]
        self.engine.register_project(project,self.tmp.name)
        self.rc.set_project_policy(project,version="v1",domains=domains,actor="fixture")
        members=[{"type":"pull_request","identity":"org/multi-a#12","head_sha":"d"*40},
                 {"type":"pull_request","identity":"org/multi-b#13","head_sha":"c"*40}]
        item=self.rc.enqueue("multi-ready",{"project_id":project,"domains":domains,"identity_members":members,
            "head_sha":"d"*40,"target_sha":"a"*40})
        owner="multi-ready-owner"; self.assertEqual(item,self.claim(owner,domains))
        def snapshot(pr,head):
            return {"pr_identity":pr,"head_sha":head,"base_sha":"a"*40,"policy_version":"v1",
                "checks":{"ci":"success"},"approvals":1,"draft":False,"hold":False}
        incomplete=snapshot("org/multi-a#12","d"*40)
        with self.assertRaisesRegex(ValueError,"one readiness snapshot per exact PR"):
            self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=incomplete,candidate_sha="e"*40)
        complete={**incomplete,"member_snapshots":[
            {"pr_identity":"org/multi-a#12","snapshot":snapshot("org/multi-a#12","d"*40)},
            {"pr_identity":"org/multi-b#13","snapshot":snapshot("org/multi-b#13","c"*40)}]}
        merge=self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=complete,candidate_sha="e"*40)
        readiness=json.loads(self.db.execute("SELECT exact_request FROM release_external_intents WHERE item_id=? AND operation='fixture_github_readiness'",(item,)).fetchone()[0])
        self.assertEqual(["org/multi-a#12","org/multi-b#13"],[r["pr_identity"] for r in readiness["member_readiness"]])
        self.assertEqual("fixture_github_merge",self.db.execute("SELECT operation FROM release_external_intents WHERE id=?",(merge,)).fetchone()[0])

    def test_predecessor_schedule_candidate_identity_migrates_across_claim(self):
        item=self.enqueue("cause-legacy-candidate","repository:org/cause-legacy-candidate")
        itemrow=self.db.execute("SELECT * FROM release_items WHERE id=?",(item,)).fetchone()
        old_members=[dict(row) for row in self.db.execute("SELECT ordinal,member_type,identity,authorization,identity_sha256 FROM release_identity_members WHERE item_id=? ORDER BY ordinal",(item,))]
        old_identity={"item_id":item,"attempt":0,"generation":1,"policy_version":itemrow["policy_version"],
            "policy_domains":itemrow["policy_domains"],"members":old_members}
        old_identity_sha=hashlib.sha256(json.dumps(old_identity,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        self.db.execute("INSERT INTO release_schedule_candidates VALUES(?,?,?,?,?,?)",(item,0,1,itemrow["policy_version"],old_identity_sha,self.rc.clock()))
        old_receipt_body={**old_identity,"identity_sha256":old_identity_sha,"cause_type":"threshold","cause_id":"same-receipt"}
        old_receipt_sha=hashlib.sha256(json.dumps(old_receipt_body,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        old_result={"item_id":item,"attempt":0,"generation":1,"policy_version":itemrow["policy_version"],
            "identity_sha256":old_identity_sha,"cause_type":"threshold","cause_id":"same-receipt",
            "candidate_created":True,"candidate_attempt_deduplicated":False,"offline_receipt_only":True,"merge_authorized":False}
        self.db.execute("INSERT INTO release_schedule_cause_receipts VALUES(?,?,?,?,?,?,?,?,?,?)",
            (item,0,"threshold","same-receipt",1,itemrow["policy_version"],old_identity_sha,old_receipt_sha,
             json.dumps(old_result,sort_keys=True,separators=(",",":")),self.rc.clock()))
        self.assertEqual(item,self.claim("cause-legacy-owner",["repository:org/cause-legacy-candidate"]))
        # Existing predecessor rows stored candidate and receipt attempt 0. A
        # reopened coordinator recognizes that immutable identity at attempt 1.
        reopened=ReleaseCoordinator(self.db,enabled=True,supervisor_engine=self.engine)
        replay=reopened.record_schedule_cause(item,1,1,owner="cause-legacy-owner",token=self.tokens["cause-legacy-owner"],cause_type="threshold",cause_id="same-receipt")
        self.assertTrue(replay["duplicate_cause"])
        self.assertEqual(old_identity_sha,replay["identity_sha256"])

    def test_concurrent_same_schedule_cause_commits_one_candidate_and_receipt(self):
        item=self.enqueue("cause-concurrent","repository:org/cause-concurrent")
        auth=self.cause_owner(item,"cause-concurrent-owner")
        barrier=threading.Barrier(2); outcomes=[]; errors=[]
        def record():
            try:
                engine=Engine(self.path)
                rc=ReleaseCoordinator(engine.db,enabled=True,supervisor_engine=engine)
                barrier.wait(timeout=5)
                outcomes.append(rc.record_schedule_cause(item,0,1,**auth,cause_type="manual",cause_id="same-request"))
                engine.db.close()
            except BaseException as exc: errors.append(exc)
        threads=[threading.Thread(target=record) for _ in range(2)]
        [t.start() for t in threads]; [t.join(10) for t in threads]
        self.assertFalse(errors)
        self.assertTrue(all(not t.is_alive() for t in threads))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_schedule_candidates WHERE item_id=? AND attempt=0",(item,)).fetchone()[0])
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_schedule_cause_receipts WHERE item_id=? AND attempt=0",(item,)).fetchone()[0])
        self.assertEqual(1,sum(1 for result in outcomes if result.get("duplicate_cause")))

    def test_priority_precedes_fifo_and_aged_old_work_catches_new_high_priority(self):
        project="priority-project"; domains=["repository:org/priority"]
        self.engine.register_project(project,self.tmp.name); self.rc.set_project_policy(project,version="v1",domains=domains,actor="fixture")
        clock=[1000.0]; self.rc.clock=lambda:clock[0]; self.rc.aging_seconds=1
        def add(key,number,priority):
            return self.rc.enqueue(key,{"project_id":project,"domains":domains,"pr_identity":f"org/priority#{number}","head_sha":"b"*40,"target_sha":"a"*40},priority=priority)
        old=add("priority-old",1,-1000)
        owner="priority-owner"; token="priority-token"
        self.engine.register_supervisor(owner,project,"worker",token_hash=hashlib.sha256(token.encode()).hexdigest(),responsibilities=_fixture_responsibility(project,owner))
        clock[0]+=1
        high=add("priority-high",2,1000)
        self.assertEqual(high,self.rc.claim(owner,domains,token=token))
        self.rc.run_synthetic_lifecycle(high,owner,1,token=token)
        # Promotion is capped exactly at the admitted priority range. Just
        # before the cap a new maximum-priority item wins; at the cap the old
        # item ties and durable FIFO guarantees it is selected first.
        clock[0]+=1998
        late=add("priority-late-high",3,1000)
        self.assertEqual(late,self.rc.claim(owner,domains,token=token))
        self.rc.run_synthetic_lifecycle(late,owner,1,token=token)
        clock[0]+=1
        boundary=add("priority-boundary-high",4,1000)
        self.assertEqual(old,self.rc.claim(owner,domains,token=token))
        self.rc.run_synthetic_lifecycle(old,owner,1,token=token)
        self.assertEqual(boundary,self.rc.claim(owner,domains,token=token))

    def test_reprioritization_does_not_change_idempotent_admission_identity(self):
        item=self.enqueue("priority-idempotency","repository:org/priority-idempotency")
        row=self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()
        payload=json.loads(row["payload"])
        self.rc.prioritize(item,25,actor="fixture-operator")
        self.assertEqual(item,self.rc.enqueue("priority-idempotency",payload,priority=0))
        self.assertEqual(item,self.rc.enqueue("priority-idempotency-retry",payload,priority=0))
        self.assertEqual(25,self.db.execute("SELECT priority FROM release_items WHERE id=?",(item,)).fetchone()[0])
        with self.assertRaisesRegex(ValueError,"different request"):
            self.rc.enqueue("priority-idempotency",payload,priority=1)

    def test_initial_hold_is_immutable_admission_identity_but_later_hold_edits_are_not(self):
        item=self.enqueue("hold-identity","repository:org/hold-identity")
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        with self.assertRaisesRegex(ValueError,"different request"):
            self.rc.enqueue("hold-identity",payload,hold_reason="operator requested hold")
        held=self.enqueue("hold-identity-held","repository:org/hold-identity-held",hold_reason="initial hold")
        held_payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(held,)).fetchone()[0])
        self.assertEqual(held,self.rc.enqueue("hold-identity-held",held_payload,hold_reason="initial hold"))
        with self.assertRaisesRegex(ValueError,"different request"):
            self.rc.enqueue("hold-identity-held",held_payload)
        # Current hold/release state is mutable through authorized transitions;
        # retries compare the recorded admission request, not today's state.
        self.rc.set_hold(held,actor="fixture-operator",reason=None)
        self.assertEqual(held,self.rc.enqueue("hold-identity-held",held_payload,hold_reason="initial hold"))
        self.rc.set_hold(item,actor="fixture-operator",reason="later hold")
        self.rc.set_hold(item,actor="fixture-operator",reason=None)
        self.assertEqual(item,self.rc.enqueue("hold-identity",payload))

    def test_legacy_admission_identity_is_unknown_and_never_guessed_on_retry(self):
        item=self.enqueue("legacy-admission","repository:org/legacy-admission")
        self.db.execute("DROP TRIGGER release_item_admission_hold_immutable")
        self.db.execute("UPDATE release_items SET admission_identity_known=0 WHERE id=?",(item,))
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        with self.assertRaisesRegex(ValueError,"identity is unknown"):
            self.rc.enqueue("legacy-admission",payload)

    def test_duplicate_pr_admission_records_fail_closed_as_ambiguous(self):
        item=self.enqueue("duplicate-pr-evidence","repository:org/duplicate-pr-evidence")
        self.db.execute("INSERT INTO release_items(id,idempotency_key,payload,state,priority,admission_priority,created,updated,hold_reason,dependencies,pr_identity,policy_version,policy_domains,policy_requirements,enqueue_order,admission_hold_reason,admission_identity_known) SELECT 'synthetic-corrupt-copy','synthetic-corrupt-key',payload,state,priority,admission_priority,created,updated,hold_reason,dependencies,pr_identity,policy_version,policy_domains,policy_requirements,enqueue_order+100000,admission_hold_reason,admission_identity_known FROM release_items WHERE id=?",(item,))
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            self.rc.enqueue("duplicate-pr-retry",payload)
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            self.rc.enqueue("duplicate-pr-evidence",payload)
    def test_legacy_same_clock_queue_migration_is_deterministic_and_translates_cursor(self):
        legacy=sqlite3.connect(":memory:",isolation_level=None)
        legacy.execute("CREATE TABLE release_items(id TEXT PRIMARY KEY,idempotency_key TEXT,payload TEXT,state TEXT,priority INTEGER,created REAL,updated REAL,generation INTEGER,owner TEXT,intent_at REAL,hold_reason TEXT,dependencies TEXT,result TEXT,release_fence INTEGER,pr_identity TEXT,policy_version TEXT,policy_domains TEXT,policy_requirements TEXT,heartbeat REAL,attempt INTEGER)")
        legacy.execute("CREATE TABLE release_scan_state(singleton INTEGER PRIMARY KEY,created REAL,item_id TEXT)")
        legacy.execute("INSERT INTO release_scan_state VALUES(1,10,'z-item')")
        for item_id in ("z-item","a-item"):
            legacy.execute("INSERT INTO release_items VALUES(?,?,?, 'queued',0,10,10,1,NULL,NULL,NULL,'[]',NULL,0,?, 'v1','[]','{}',NULL,0)",(item_id,item_id,'{}',item_id+"#1"))
        migrated=ReleaseCoordinator(legacy,enabled=True)
        order={row["id"]:row["enqueue_order"] for row in legacy.execute("SELECT id,enqueue_order FROM release_items")}
        self.assertEqual({"a-item":1,"z-item":2},order)
        self.assertEqual(2,legacy.execute("SELECT enqueue_order FROM release_scan_state WHERE singleton=1").fetchone()[0])
        # Reopening is restartable and preserves the assigned enqueue identities.
        ReleaseCoordinator(legacy,enabled=True)
        self.assertEqual(order,{row["id"]:row["enqueue_order"] for row in legacy.execute("SELECT id,enqueue_order FROM release_items")})
        legacy.close()

    def test_bounded_queue_scan_rotates_past_blocked_window_without_starvation(self):
        ids=[]; projects=[]; scopes=[]
        for n in range(4):
            project=f"window-project-{n}"; domain=f"repository:org/window-{n}"; domains=[domain]
            self.engine.register_project(project,self.tmp.name); self.rc.set_project_policy(project,version="v1",domains=domains,actor="fixture")
            projects.append(project); scopes.extend(domains)
            ids.append(self.rc.enqueue(f"window-{n}",{"project_id":project,"domains":domains,"pr_identity":f"org/window-{n}#{n+1}","head_sha":"b"*40,"target_sha":"a"*40}))
        token="window-token"; owner="window-owner"
        self.engine.register_supervisor(owner,projects[2],"worker",token_hash=hashlib.sha256(token.encode()).hexdigest(),responsibilities=_fixture_responsibility(projects[2],owner))
        self.assertEqual(ids[2],self.rc.claim(owner,scopes,token=token))

    def test_priority_is_global_across_legacy_scan_window_and_fifo_ties(self):
        project="global-priority"; domains=[f"repository:org/global-{n}" for n in range(3)]; ids=[]
        self.engine.register_project(project,self.tmp.name); self.rc.set_project_policy(project,version="v1",domains=domains,actor="fixture")
        for n,priority in enumerate((0,0,1000)):
            ids.append(self.rc.enqueue(f"global-priority-key-{n}",{"project_id":project,"domains":domains,"pr_identity":f"org/global-{n}#1","head_sha":"b"*40,"target_sha":"a"*40},priority=priority))
        owner="global-priority-owner"; token="global-priority-token"
        self.engine.register_supervisor(owner,project,"worker",token_hash=hashlib.sha256(token.encode()).hexdigest(),responsibilities=_fixture_responsibility(project,owner))
        # The winning item is beyond the historical two-row FIFO prefix.
        self.assertEqual(ids[2],self.rc.claim(owner,domains,token=token))

    def test_queue_capacity_fails_closed_at_admission(self):
        self.rc.QUEUE_CAPACITY=1
        self.enqueue("capacity-one","repository:org/capacity")
        with self.assertRaisesRegex(ValueError,"queue capacity reached"):
            self.enqueue("capacity-two","repository:org/capacity")

    def test_tick_cursor_wraps_by_scan_order_and_fallback_survives_restart(self):
        items=[]; owner="tick-cursor-owner"
        for n in range(3):
            item=self.enqueue(f"tick-cursor-{n}",f"repository:org/tick-{n}")
            self.claim(f"tick-owner-{n}",[f"repository:org/tick-{n}"])
            items.append(item)
        self.rc.fallback_seconds=47
        # Keep cursor at the final row, then exercise an uneven wrapped page.
        self.db.execute("UPDATE release_tick_state SET enqueue_order=3 WHERE singleton=1")
        self.db.execute("UPDATE release_items SET state='needs_review' WHERE id=?",(items[1],))
        first=self.rc.reconciliation_tick(limit=1)
        self.assertEqual(1,first["processed"])
        self.assertEqual(1,self.db.execute("SELECT enqueue_order FROM release_tick_state WHERE singleton=1").fetchone()[0])
        second=self.rc.reconciliation_tick(limit=1)
        self.assertEqual(1,second["processed"])
        self.assertEqual(3,self.db.execute("SELECT enqueue_order FROM release_tick_state WHERE singleton=1").fetchone()[0])
        reopened=ReleaseCoordinator(sqlite3.connect(self.path,isolation_level=None,timeout=10),enabled=True,
                                    supervisor_engine=self.engine,fallback_seconds=47)
        self.assertEqual(47,reopened.reconciliation_tick(limit=1)["next_fallback_seconds"])
        self.assertEqual(47,reopened.run_dry_run_driver(passes=1,limit=1)["fallback_seconds"])

    def test_fixture_provider_observation_is_advisory_and_reconciliation_tick_is_bounded(self):
        item=self.enqueue("advisory-observation","repository:org/advisory-observation")
        owner="advisory-owner"; self.claim(owner,["repository:org/advisory-observation"])
        before=(self.db.execute("SELECT state FROM release_items WHERE id=?",(item,)).fetchone()[0],self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])
        expected={"item_id":item,"attempt":1,"generation":1,"project_id":"project-advisory-observation","repository":"org/advisory-observation","pr_identity":"org/advisory-observation#"+str(sum(ord(c) for c in "advisory-observation")+1),"head_sha":"b"*40,"base_sha":"a"*40,"candidate_sha":"c"*40,"policy_version":"fixture-v1","run_id":"run-1","required_checks":["ci"],"required_approvals":1}
        snapshot={**expected,"pagination_complete":True,"checks":{"ci":"success"},"required_checks":["ci"],"reviews":{"approvals":1},"required_approvals":1,"status":"success","final":True,"draft":False,"hold":False,"merged":True,"merged_sha":"f"*40}
        result=FixtureObservationTransport().observe(expected,snapshot)
        self.assertEqual("external_merge_observed",result["classification"])
        self.assertFalse(result["authoritative_acceptance"])
        self.assertFalse(result["provider_write_authorized"])
        self.assertFalse(result["locks_may_be_released"])
        self.assertEqual(before,(self.db.execute("SELECT state FROM release_items WHERE id=?",(item,)).fetchone()[0],self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0]))
        snapshot["merged"]=False
        self.assertEqual("incomplete_data",FixtureObservationTransport().observe(expected,{**snapshot,"pagination_complete":False})["classification"])
        self.assertEqual("required_gate_unknown",FixtureObservationTransport().observe(expected,{**snapshot,"checks":{},"merged":False})["classification"])
        failed={**snapshot,"checks":{"ci":"failure"},"merged":True,"merged_sha":"c"*40}
        self.assertEqual("candidate_merge_observed_with_gate_failure",FixtureObservationTransport().observe(expected,failed)["classification"])
        self.assertEqual("draft_or_hold",FixtureObservationTransport().observe(expected,{**snapshot,"draft":True,"hold":False})["classification"])
        self.assertEqual("missing_data",FixtureObservationTransport().observe(expected,{k:v for k,v in snapshot.items() if k!="draft"})["classification"])
        snapshot["pr_identity"]="org/other#9"
        self.assertEqual("identity_mismatch",FixtureObservationTransport().observe(expected,snapshot)["classification"])
        self.assertEqual("identity_mismatch",FixtureObservationTransport().observe(expected,{**snapshot,"merged":True,"merged_sha":"d"*40,"head_sha":"e"*40})["classification"])
        tick=self.rc.reconciliation_tick(limit=1)
        self.assertLessEqual(tick["processed"],1)
        self.assertFalse(tick["provider_fetch_performed"])
        self.assertFalse(tick["locks_released"])
    def test_complete_owner_scope_overlap_and_independent_domains(self):
        one = self.enqueue("one", "repository:org/repo")
        self.enqueue("two", "repository:org/repo/pull/2")
        self.enqueue("free", "repository:org/free")
        both = "project-both"
        self.engine.register_project(both, self.tmp.name)
        self.rc.set_project_policy(both, version="v1", domains=["repository:org/x", "environment:prod"], actor="operator")
        partial_item = self.rc.enqueue("partial", {"project_id": both, "domains": ["repository:org/x", "environment:prod"], "pr_identity":"org/x#1", "head_sha":"b"*40, "target_sha": "a"*40})
        self.assertFalse(self.rc._covers(["repository:org"], ["repository:org/x", "environment:prod"]))
        self.assertEqual("queued", next(i["state"] for i in self.rc.list() if i["id"] == partial_item))
        claimed = self.claim("one-owner", ["repository:org/repo"])
        self.assertEqual(one, claimed)
        self.assertIsNotNone(self.claim("free-owner", ["repository:org/free"]))
        self.assertIsNone(self.claim("overlap", ["repository:org/repo/pull/2"]))

    def test_distinct_shared_resources_are_independent_but_ancestors_overlap(self):
        first = self.enqueue("shared-a", "shared:cache/a")
        second = self.enqueue("shared-b", "shared:cache/b")
        self.assertEqual(first, self.claim("a", ["shared:cache/a"]))
        self.assertEqual(second, self.claim("b", ["shared:cache/b"]))
        self.enqueue("shared-child", "shared:cache/a/child")
        self.assertIsNone(self.claim("child", ["shared:cache/a/child"]))
        self.assertFalse(self.rc._covers(["shared:cache/a"], ["repository:org/repo"]))

    def test_unresolved_external_intent_and_missing_evidence_keep_locks(self):
        item = self.enqueue("ambiguous", "repository:org/repo")
        self.assertEqual(item, self.claim("worker", ["repository:org/repo"]))
        self.external_intent(item, "worker", 1, "fixture-operation", {"target_sha": "a"*40})
        with self.assertRaises(ValueError): self.resolve(item, "worker", 1, "accepted")
        with self.assertRaises(ValueError): self.resolve(item, "worker", 1, "accepted", evidence_id="not-evidence")
        self.assertIsNone(self.claim("other", ["repository:org/repo"]))
        self.resolve(item, "worker", 1, "needs_review")
        self.assertIsNone(self.claim("other", ["repository:org/repo"]))

    def test_recovery_from_needs_review_is_legal_only_with_exact_bound_evidence(self):
        item = self.enqueue("recover", "repository:org/repo")
        self.claim("worker", ["repository:org/repo"])
        with self.assertRaises(ValueError): self.rc.recover(item, actor="operator", reason="review", quiescent=True, outcome="accepted", evidence_id="missing")
        with self.assertRaises(ValueError): self.resolve(item,"worker",1,"accepted",evidence_id="missing")
        with self.assertRaises(RuntimeError): self.rc.run_synthetic_lifecycle(item,"worker",1,token=self.tokens["worker"],crash_at="after_acceptance")
        evidence = self.db.execute("SELECT evidence_id FROM release_synthetic_stages WHERE item_id=? AND stage='acceptance'",(item,)).fetchone()[0]
        self.rc.recover(item, actor="operator", reason="quiescent and verified", quiescent=True, outcome="accepted", evidence_id=evidence)
        self.assertEqual("accepted", next(i["state"] for i in self.rc.list() if i["id"] == item))
        next_item = self.enqueue("after-recovery", "repository:org/repo")
        self.assertEqual(next_item, self.claim("next", ["repository:org/repo"]))

    def test_needs_review_transition_retains_lock_and_stale_owner_cannot_resolve(self):
        item = self.enqueue("stale", "repository:org/repo")
        self.claim("old", ["repository:org/repo"])
        with self.assertRaises(ValueError): self.resolve(item, "old", 2, "accepted")
        self.resolve(item, "old", 1, "needs_review")
        with self.assertRaises(ValueError): self.resolve(item, "old", 1, "failed")
        self.assertIsNone(self.claim("new", ["repository:org/repo"]))

    def test_crash_windows_preserve_unresolved_intent_and_locks_after_restart(self):
        item = self.enqueue("crash-window", "repository:org/repo")
        self.claim("worker", ["repository:org/repo"])
        self.external_intent(item, "worker", 1, "fixture-operation", {"target_sha": "a"*40})
        reopened = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        rc2 = ReleaseCoordinator(reopened, enabled=True, supervisor_engine=self.engine)
        self.assertEqual("intent", rc2.list()[0]["state"])
        self.assertIsNone(self.claim("replacement", ["repository:org/repo"]))
        reopened.close()

    def test_stale_detection_retains_locks_and_heartbeat_is_exact_owner_fenced(self):
        now = [100.0]
        rc = self.rc; rc.clock = lambda: now[0]
        item = self.enqueue("heartbeat", "repository:org/repo")
        self.claim("worker", ["repository:org/repo"])
        with self.assertRaises(ValueError): self.heartbeat(item, "worker", 2)
        self.heartbeat(item, "worker", 1)
        now[0] += 20
        rc.mark_stale(item, stale_after=10, actor="fixture-operator")
        self.assertEqual("needs_review", next(i["state"] for i in rc.list() if i["id"] == item))
        self.assertIsNone(self.claim("replacement", ["repository:org/repo"]))

    def test_sha_policy_attempt_binding_and_immutable_evidence(self):
        item = self.enqueue("sha", "repository:org/repo")
        self.claim("worker", ["repository:org/repo"])
        intent = self.external_intent(item, "worker", 1, "fixture-operation", {"target_sha": "a"*40})
        with self.assertRaises(ValueError): self.rc.record_evidence(item, kind="check", issuer="fixture", exact_sha="b"*40, policy_version="fixture-v1", body={}, intent_id=intent, owner="worker", generation=1, token=self.tokens["worker"])
        evidence = self.rc.record_evidence(item, kind="check", issuer="fixture", exact_sha="a"*40, policy_version="fixture-v1", body={"pass": True, "outcome": "accepted"}, intent_id=intent, owner="worker", generation=1, token=self.tokens["worker"])
        duplicate_evidence = self.rc.record_evidence(item, kind="check", issuer="fixture", exact_sha="a"*40, policy_version="fixture-v1", body={"pass": True, "outcome": "accepted"}, intent_id=intent, owner="worker", generation=1, token=self.tokens["worker"])
        self.assertEqual(evidence,duplicate_evidence)
        with self.assertRaises(sqlite3.IntegrityError): self.db.execute("DELETE FROM release_evidence WHERE id=?", (evidence,))
        with self.assertRaises(sqlite3.IntegrityError): self.db.execute("DELETE FROM release_external_intents WHERE id=?", (intent,))
        with self.assertRaises(sqlite3.IntegrityError): self.db.execute("UPDATE release_audit SET action='rewritten' WHERE item_id=?", (item,))
        with self.assertRaisesRegex(ValueError,"merge, deployment, and acceptance"):
            self.resolve(item, "worker", 1, "accepted", evidence_id=evidence)

    def test_hold_and_dependencies_do_not_starve_independent_candidates(self):
        parent = self.enqueue("parent", "repository:org/a")
        child = self.enqueue("child", "repository:org/b", (parent,))
        held = self.enqueue("held", "repository:org/c")
        self.rc.set_hold(held, actor="operator", reason="manual hold")
        self.assertIsNone(self.claim("b-owner", ["repository:org/b"]))
        free = self.enqueue("free", "repository:org/d")
        self.assertEqual(free, self.claim("d-owner", ["repository:org/d"]))
        claimed = self.claim("a-owner", ["repository:org/a"])
        self.rc.run_synthetic_lifecycle(claimed,"a-owner",1,token=self.tokens["a-owner"])
        self.assertEqual(child, self.claim("b-owner", ["repository:org/b"]))

    def test_five_real_parallel_supervisors_claim_independent_domains(self):
        domains = ("repository:org/a", "repository:org/b", "repository:org/c", "environment:prod", "project:beta")
        items = [self.enqueue("parallel-" + str(i), d) for i, d in enumerate(domains)]
        for i in range(5):
            owner = "supervisor-" + str(i)
            project="project-parallel-"+str(i)
            self.engine.register_supervisor(owner, project, "fixture-worker", token_hash=hashlib.sha256((owner+"-token").encode()).hexdigest(), responsibilities=_fixture_responsibility(project,owner))
        scopes = [__import__("json").loads(self.db.execute("SELECT domains FROM release_project_policies WHERE project_id=?", ("project-parallel-"+str(i),)).fetchone()[0]) for i in range(5)]
        barrier = threading.Barrier(5); result = []; errors = []
        def claimant(i, domain):
            try:
                thread_engine = Engine(self.path)
                rc = ReleaseCoordinator(thread_engine.db, enabled=True, supervisor_engine=thread_engine); barrier.wait(timeout=5)
                owner = "supervisor-" + str(i); token = owner + "-token"
                result.append((i, rc.claim(owner, [domain] + [d for d in scopes[i] if d.startswith("repository:fixture/")], generation=1, token=token)))
                thread_engine.db.close()
            except BaseException as e: errors.append(e)
        threads = [threading.Thread(target=claimant, args=(i,d)) for i,d in enumerate(domains)]
        [t.start() for t in threads]; [t.join(10) for t in threads]
        self.assertFalse(errors); self.assertTrue(all(not t.is_alive() for t in threads))
        self.assertEqual(set(items), {item for _, item in result})

    def test_five_supervisors_serialize_shared_domain_and_claim_independent_domains(self):
        domains = ("repository:org/shared", "repository:org/shared/pull/2", "repository:org/one", "repository:org/two", "environment:fixture")
        items = [self.enqueue("mix-"+str(i), domain) for i,domain in enumerate(domains)]
        for i in range(5):
            owner="mix-supervisor-"+str(i)
            project=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(items[i],)).fetchone()[0])["project_id"]
            self.engine.register_supervisor(owner,project,"fixture-worker",token_hash=hashlib.sha256((owner+"-token").encode()).hexdigest(),responsibilities=_fixture_responsibility(project,owner))
        barrier=threading.Barrier(5); claims=[]; errors=[]
        def contend(i):
            try:
                e=Engine(self.path); rc=ReleaseCoordinator(e.db,enabled=True,supervisor_engine=e)
                barrier.wait(timeout=5); owner="mix-supervisor-"+str(i)
                scope=json.loads(rc.db.execute("SELECT policy_domains FROM release_items WHERE id=?",(items[i],)).fetchone()[0])
                claimed=rc.claim(owner,scope,generation=1,token=owner+"-token")
                claims.append((i,claimed)); e.db.close()
            except BaseException as exc: errors.append(exc)
        threads=[threading.Thread(target=contend,args=(i,)) for i in range(5)]
        [t.start() for t in threads]; [t.join(10) for t in threads]
        self.assertFalse(errors); self.assertTrue(all(not t.is_alive() for t in threads))
        self.assertEqual(4,sum(1 for _,item in claims if item is not None))
        self.assertEqual(1,sum(1 for i,item in claims if i in (0,1) and item is not None))

    def test_disabled_by_default_and_generation_boolean_rejected(self):
        self.enqueue("disabled", "repository:org/repo")
        self.assertIsNone(ReleaseCoordinator(self.db).claim("worker", ["repository:org/repo"]))
        with self.assertRaises(ValueError): self.claim("worker", ["repository:org/repo"], generation=True)
        with self.assertRaises(ValueError): self.enqueue("alias", "repository:Org/Repo")

    def test_missing_wrong_token_and_cross_project_owner_actions_fail_closed(self):
        item = self.enqueue("auth", "repository:org/auth")
        self.assertEqual(item, self.claim("auth-owner", ["repository:org/auth"]))
        with self.assertRaises(ValueError): self.rc.heartbeat(item, "auth-owner", 1)
        with self.assertRaises(ValueError): self.rc.heartbeat(item, "auth-owner", 1, token="wrong-token")
        with self.assertRaises(ValueError): self.rc.create_external_intent(item, "auth-owner", 1, "fixture-operation", {"head_sha":"b"*40,"target_sha":"a"*40})
        with self.assertRaises(ValueError): self.rc.create_external_intent(item, "auth-owner", 1, "fixture-operation", {"head_sha":"b"*40,"target_sha":"a"*40}, token="wrong-token")
        with self.assertRaises(ValueError): self.rc.resolve(item, "auth-owner", 1, "needs_review", token="wrong-token")
        self.engine.register_project("foreign-project", self.tmp.name)
        foreign_token = "foreign-token"
        self.engine.register_supervisor("foreign-owner", "foreign-project", "fixture-worker", token_hash=hashlib.sha256(foreign_token.encode()).hexdigest(), responsibilities=_fixture_responsibility("foreign-project","foreign-owner"))
        self.assertIsNone(self.rc.claim("foreign-owner", ["repository:org/auth"], token=foreign_token))
        self.assertEqual("auth", self.db.execute("SELECT idempotency_key FROM release_items WHERE id=?", (item,)).fetchone()[0])

    def test_cli_resolve_reads_current_token_from_stdin(self):
        item = self.enqueue("cli-auth", "repository:org/cli-auth")
        self.assertEqual(item, self.claim("cli-owner", ["repository:org/cli-auth"]))
        cmd = [sys.executable, "-m", "lido_orchestrator", "--db", self.path, "release", "resolve", item, "cli-owner", "1", "needs_review"]
        missing = subprocess.run(cmd, input="", text=True, capture_output=True, timeout=10)
        self.assertNotEqual(0, missing.returncode)
        wrong = subprocess.run(cmd, input="wrong-token\n", text=True, capture_output=True, timeout=10)
        self.assertNotEqual(0, wrong.returncode)
        accepted = subprocess.run(cmd + ["--enable-shadow"], input=self.tokens["cli-owner"]+"\n", text=True, capture_output=True, timeout=10)
        self.assertEqual(0, accepted.returncode, accepted.stderr)
        self.assertEqual("needs_review", next(row["state"] for row in self.rc.list() if row["id"] == item))

    def test_cli_fixture_source_management_and_metrics_emit_json(self):
        item=self.enqueue("cli-metrics","repository:org/cli-metrics")
        project=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])["project_id"]
        base=[sys.executable,"-m","lido_orchestrator","--db",self.path,"release"]
        enrolled=subprocess.run(base+["event-source","cli-source",project,"--actor","fixture-operator","--enable-shadow"],input="fixture-secret\n",text=True,capture_output=True,timeout=10)
        self.assertEqual(0,enrolled.returncode,enrolled.stderr)
        self.assertTrue(json.loads(enrolled.stdout)["fixture_only"])
        metrics=subprocess.run(base+["metrics"],text=True,capture_output=True,timeout=10)
        self.assertEqual(0,metrics.returncode,metrics.stderr)
        data=json.loads(metrics.stdout)
        self.assertEqual("local_fixture_shadow",data["mode"])
        self.assertEqual(1,data["states"]["queued"])
        self.assertEqual(0,data["quarantined_events"])

    def test_cli_fixture_poll_requires_explicit_scope_and_emits_json(self):
        item=self.enqueue("cli-fixture-poll","repository:org/cli-fixture-poll")
        owner="cli-poll-owner"; self.claim(owner,["repository:org/cli-fixture-poll"])
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        snapshot={"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":payload["pr_identity"],"checks":{"ci":"success"},"approvals":1,"draft":False,"hold":False}
        merge=self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snapshot,candidate_sha="c"*40)
        self.rc.observe_fixture_merge(item,owner,1,token=self.tokens[owner],intent_id=merge,observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"c"*40})
        self.rc.register_event_source("cli-poll-source",payload["project_id"],"cli-poll-secret",actor="fixture-operator")
        now=self.rc.clock()
        self.db.execute("UPDATE release_items SET intent_at=?,heartbeat=? WHERE id=?",(now-301,now,item))
        fixture=json.dumps([{"item_id":item,"sequence":1,"status":"success","exact_sha":"c"*40,"payload":{"head_sha":"c"*40,"status":"success","final":True}}],separators=(",",":"))
        base=[sys.executable,"-m","lido_orchestrator","--db",self.path,"release","poll",fixture,"--source","cli-poll-source","--owner",owner,"--generation","1","--limit","1","--enable-shadow","--fixture-only"]
        result=subprocess.run(base,input=self.tokens[owner]+"\n",text=True,capture_output=True,timeout=10)
        self.assertEqual(0,result.returncode,result.stderr)
        data=json.loads(result.stdout)
        self.assertTrue(data["fixture_only"])
        self.assertEqual("accepted",data["results"][0]["reconciliation"]["outcome"])
        self.assertEqual("intent",next(row["state"] for row in self.rc.list() if row["id"]==item))

    def test_cli_shadow_owner_lifecycle_uses_stdin_token_for_every_owner_action(self):
        item = self.enqueue("cli-lifecycle", "repository:org/cli-lifecycle")
        self.assertEqual(item, self.claim("lifecycle-owner", ["repository:org/cli-lifecycle"]))
        owner = "lifecycle-owner"; generation = "1"; token = self.tokens[owner] + "\n"
        base = [sys.executable, "-m", "lido_orchestrator", "--db", self.path, "release"]
        def invoke(args):
            result = subprocess.run(base + args + ([] if "--enable-shadow" in args else ["--enable-shadow"]), input=token, text=True, capture_output=True, timeout=10)
            self.assertEqual(0, result.returncode, result.stderr)
            return json.loads(result.stdout)
        invoke(["heartbeat", item, owner, generation])
        lifecycle = subprocess.run(base + ["synthetic",item,owner,generation,"--enable-shadow"],input=token,text=True,capture_output=True,timeout=10)
        self.assertEqual(0,lifecycle.returncode,lifecycle.stderr)
        self.assertEqual("accepted", next(row["state"] for row in self.rc.list() if row["id"] == item))

    def test_synthetic_lifecycle_reconciles_before_and_after_merge_crashes(self):
        for key, crash in (("crash-before", "before_merge"), ("crash-after", "after_merge"), ("crash-deploy", "during_deployment")):
            item = self.enqueue(key, "repository:org/" + key)
            self.assertEqual(item, self.claim("worker-" + key, ["repository:org/" + key]))
            owner = "worker-" + key
            with self.assertRaises(RuntimeError):
                self.rc.run_synthetic_lifecycle(item, owner, 1, token=self.tokens[owner], crash_at=crash)
            self.assertEqual("intent", next(i["state"] for i in self.rc.list() if i["id"] == item))
            self.assertIsNone(self.claim("other-" + key, ["repository:org/" + key]))
            reopened = sqlite3.connect(self.path, isolation_level=None, timeout=10)
            try:
                restarted = ReleaseCoordinator(reopened, enabled=True, supervisor_engine=Engine(self.path))
                result = restarted.run_synthetic_lifecycle(item, owner, 1, token=self.tokens[owner])
                self.assertEqual("accepted", result["state"])
                self.assertEqual(1, restarted.db.execute("SELECT COUNT(*) FROM release_synthetic_effects WHERE item_id=? AND stage='merge'", (item,)).fetchone()[0])
            finally: reopened.close()
            self.assertEqual("accepted", next(i["state"] for i in self.rc.list() if i["id"] == item))

    def test_synthetic_external_merge_is_ambiguous_and_failed_acceptance_reconciles_mixed_outcomes(self):
        ambiguous = self.enqueue("external-merge", "repository:org/external-merge")
        self.assertEqual(ambiguous, self.claim("merge-owner", ["repository:org/external-merge"]))
        self.assertEqual("needs_review", self.rc.run_synthetic_lifecycle(ambiguous,"merge-owner",1,token=self.tokens["merge-owner"],external_merge=True)["state"])
        self.assertIsNone(self.claim("blocked-owner", ["repository:org/external-merge"]))

        failed = self.enqueue("failed-acceptance", "repository:org/failed-acceptance")
        self.assertEqual(failed, self.claim("accept-owner", ["repository:org/failed-acceptance"]))
        result = self.rc.run_synthetic_lifecycle(failed,"accept-owner",1,token=self.tokens["accept-owner"],fail_acceptance=True)
        self.assertEqual(("failed","acceptance"),(result["state"],result["stage"]))
        outcomes = [r[0] for r in self.db.execute("SELECT outcome FROM release_operation_outcomes WHERE item_id=? ORDER BY rowid", (failed,))]
        self.assertEqual(["accepted","accepted","failed"], outcomes)

    def test_identical_stage_intent_and_evidence_are_idempotent(self):
        item = self.enqueue("intent-dedupe", "repository:org/intent-dedupe")
        self.assertEqual(item, self.claim("dedupe-owner", ["repository:org/intent-dedupe"]))
        request = {"head_sha":"b"*40,"target_sha":"a"*40,"base_sha":"a"*40,"stage":"merge","merge_sha":"c"*40}
        first = self.rc.create_external_intent(item,"dedupe-owner",1,"synthetic_merge",request,token=self.tokens["dedupe-owner"])
        second = self.rc.create_external_intent(item,"dedupe-owner",1,"synthetic_merge",request,token=self.tokens["dedupe-owner"])
        self.assertEqual(first, second)

    def test_emergency_stop_atomically_blocks_claim_intents_and_synthetic_effects(self):
        item = self.enqueue("stop-before-claim", "repository:org/stop-before-claim")
        self.engine.stop(True)
        with self.assertRaisesRegex(ValueError, "emergency stop"):
            self.claim("stopped-owner", ["repository:org/stop-before-claim"])
        self.assertEqual("queued", next(row["state"] for row in self.rc.list() if row["id"] == item))
        self.engine.stop(False)
        self.assertEqual(item, self.claim("stopped-owner", ["repository:org/stop-before-claim"]))
        self.engine.stop(True)
        with self.assertRaisesRegex(ValueError, "emergency stop"):
            self.rc.run_synthetic_lifecycle(item, "stopped-owner", 1, token=self.tokens["stopped-owner"])
        self.assertEqual(0, self.db.execute("SELECT COUNT(*) FROM release_external_intents WHERE item_id=?", (item,)).fetchone()[0])
        self.assertEqual(0, self.db.execute("SELECT COUNT(*) FROM release_synthetic_effects WHERE item_id=?", (item,)).fetchone()[0])
        self.assertEqual("intent", next(row["state"] for row in self.rc.list() if row["id"] == item))

    def test_conflicting_same_stage_intent_is_rejected_without_partial_rows(self):
        item = self.enqueue("conflicting-stage", "repository:org/conflicting-stage")
        self.claim("conflict-owner", ["repository:org/conflicting-stage"])
        first = {"head_sha":"b"*40,"target_sha":"a"*40,"stage":"merge","candidate_sha":"c"*40}
        second = {**first, "candidate_sha":"d"*40}
        intent = self.rc.create_external_intent(item,"conflict-owner",1,"synthetic_merge",first,token=self.tokens["conflict-owner"])
        with self.assertRaisesRegex(ValueError, "conflicting durable intent"):
            self.rc.create_external_intent(item,"conflict-owner",1,"synthetic_merge",second,token=self.tokens["conflict-owner"])
        self.assertEqual(1, self.db.execute("SELECT COUNT(*) FROM release_external_intents WHERE item_id=?", (item,)).fetchone()[0])
        self.assertEqual(intent, self.rc.create_external_intent(item,"conflict-owner",1,"synthetic_merge",first,token=self.tokens["conflict-owner"]))

    def test_concurrent_conflicting_stage_runners_leave_one_intent_and_no_partial_evidence(self):
        item = self.enqueue("concurrent-stage", "repository:org/concurrent-stage")
        self.claim("concurrent-owner", ["repository:org/concurrent-stage"])
        barrier = threading.Barrier(2); results = []; errors = []
        def runner(candidate):
            try:
                engine = Engine(self.path)
                rc = ReleaseCoordinator(engine.db, enabled=True, supervisor_engine=engine)
                request = {"head_sha":"b"*40,"target_sha":"a"*40,"stage":"merge","candidate_sha":candidate}
                barrier.wait(timeout=5)
                results.append(rc.create_external_intent(item,"concurrent-owner",1,"synthetic_merge",request,token="concurrent-owner-token"))
                engine.db.close()
            except ValueError as exc:
                errors.append(str(exc))
        threads = [threading.Thread(target=runner,args=(sha,)) for sha in ("c"*40,"d"*40)]
        [t.start() for t in threads]; [t.join(10) for t in threads]
        self.assertTrue(all(not t.is_alive() for t in threads))
        self.assertEqual(1,len(results)); self.assertEqual(1,len(errors))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_external_intents WHERE item_id=?",(item,)).fetchone()[0])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_operation_outcomes WHERE item_id=?",(item,)).fetchone()[0])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_evidence WHERE item_id=?",(item,)).fetchone()[0])

    def test_conflicting_evidence_is_domain_error_and_preserves_original_outcome(self):
        item = self.enqueue("conflicting-evidence", "repository:org/conflicting-evidence")
        self.claim("evidence-owner", ["repository:org/conflicting-evidence"])
        iid = self.external_intent(item,"evidence-owner",1,"fixture-op",{"target_sha":"a"*40})
        original = self.rc.record_evidence(item,kind="check",issuer="fixture",exact_sha="a"*40,policy_version="fixture-v1",body={"outcome":"accepted"},intent_id=iid,owner="evidence-owner",generation=1,token=self.tokens["evidence-owner"])
        with self.assertRaisesRegex(ValueError, "immutable outcome evidence"):
            self.rc.record_evidence(item,kind="check",issuer="fixture",exact_sha="a"*40,policy_version="fixture-v1",body={"outcome":"failed"},intent_id=iid,owner="evidence-owner",generation=1,token=self.tokens["evidence-owner"])
        self.assertEqual(original, self.db.execute("SELECT evidence_id FROM release_operation_outcomes WHERE intent_id=?", (iid,)).fetchone()[0])
        self.assertEqual(1, self.db.execute("SELECT COUNT(*) FROM release_evidence WHERE intent_id=?", (iid,)).fetchone()[0])

    def test_fixture_provider_contract_readiness_drift_merge_and_acceptance(self):
        exp = ReleaseExpectation("b"*40,"a"*40,"fixture-v1","c"*40,required_checks=("unit","security"),required_approvals=2,required_acceptance=("smoke","health"))
        snapshot = {"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","checks":{"unit":"success","security":"success"},"approvals":2,"draft":False,"hold":False}
        self.assertTrue(FixtureGitHubAdapter.readiness(snapshot,exp)["ready"])
        self.assertEqual("required_checks_missing_or_failed", FixtureGitHubAdapter.readiness({**snapshot,"checks":{"unit":"success"}},exp)["reason"])
        request = FixtureGitHubAdapter.merge_request(snapshot,exp)
        self.assertEqual("b"*40, request["expected_head_sha"])
        self.assertEqual("accepted", FixtureGitHubAdapter.observe_merge({"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"c"*40},exp)["outcome"])
        self.assertEqual("ambiguous", FixtureGitHubAdapter.observe_merge({"head_sha":"d"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"c"*40},exp)["outcome"])
        self.assertEqual("ambiguous", FixtureCIBoundary.observe({"head_sha":"b"*40,"status":"failure"},exp)["outcome"])
        self.assertEqual("ambiguous", FixtureCIBoundary.observe({"head_sha":"b"*40,"status":"running"},exp)["outcome"])
        self.assertEqual("failed", FixtureCIBoundary.observe({"head_sha":"b"*40,"status":"failure","final":True},exp)["outcome"])
        deployment = {"release_sha":"c"*40,"status":"succeeded"}
        self.assertEqual("accepted", FixtureProductionAcceptanceBoundary.observe(deployment,{"release_sha":"c"*40,"smoke":True,"health":True},exp)["outcome"])
        self.assertEqual("ambiguous", FixtureProductionAcceptanceBoundary.observe(deployment,{"release_sha":"c"*40,"smoke":True},exp)["outcome"])
        self.assertEqual("ambiguous", FixtureProductionAcceptanceBoundary.observe({"release_sha":"c"*40,"status":"running"},{"release_sha":"c"*40,"smoke":True},exp)["outcome"])
        self.assertEqual("ambiguous", FixtureProductionAcceptanceBoundary.observe(deployment,{"release_sha":"c"*40,"smoke":False},exp)["outcome"])
        self.assertEqual("failed", FixtureProductionAcceptanceBoundary.observe(deployment,{"release_sha":"c"*40,"smoke":False,"final":True},exp)["outcome"])

    def test_fixture_github_readiness_fences_merge_intent_and_external_merge_recovery(self):
        item = self.enqueue("provider-shaped", "repository:org/provider-shaped",_required_checks=("unit","release"),_required_approvals=2)
        self.claim("provider-owner", ["repository:org/provider-shaped"])
        snapshot = {"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])["pr_identity"],"checks":{"unit":"success","release":"success"},"approvals":2,"draft":False,"hold":False}
        with self.assertRaisesRegex(ValueError, "required_checks_missing"):
            self.rc.create_fixture_merge_intent(item,"provider-owner",1,token=self.tokens["provider-owner"],snapshot={**snapshot,"checks":{"unit":"success"}},candidate_sha="c"*40,required_checks=("unit","release"),required_approvals=2)
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_external_intents WHERE item_id=?",(item,)).fetchone()[0])
        iid = self.rc.create_fixture_merge_intent(item,"provider-owner",1,token=self.tokens["provider-owner"],snapshot=snapshot,candidate_sha="c"*40,required_checks=("unit","release"),required_approvals=2)
        request = json.loads(self.db.execute("SELECT exact_request FROM release_external_intents WHERE id=?",(iid,)).fetchone()[0])
        self.assertEqual(("b"*40,"a"*40,"c"*40),(request["expected_head_sha"],request["base_sha"],request["candidate_sha"]))
        observed = self.rc.observe_fixture_merge(item,"provider-owner",1,token=self.tokens["provider-owner"],intent_id=iid,observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"c"*40})
        self.assertEqual("accepted",observed["outcome"])
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_operation_outcomes WHERE intent_id=?",(iid,)).fetchone()[0])

    def test_fixture_merge_drift_and_external_merge_require_review_and_never_replay(self):
        for key, observation in (("head-drift",{"head_sha":"d"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"c"*40}),
                                 ("external-merge",{"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"e"*40})):
            item = self.enqueue(key,"repository:org/"+key); owner="provider-"+key
            self.claim(owner,["repository:org/"+key])
            snapshot={"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])["pr_identity"],"checks":{"ci":"success"},"approvals":1,"draft":False,"hold":False}
            iid=self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snapshot,candidate_sha="c"*40)
            outcome=self.rc.observe_fixture_merge(item,owner,1,token=self.tokens[owner],intent_id=iid,observation=observation)
            self.assertEqual("ambiguous",outcome["outcome"])
            self.assertEqual("needs_review",outcome["item_state"])
            self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_synthetic_effects WHERE item_id=?",(item,)).fetchone()[0])
            self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])
            reopened=sqlite3.connect(self.path,isolation_level=None,timeout=10)
            try:
                restarted=ReleaseCoordinator(reopened,enabled=True,supervisor_engine=Engine(self.path))
                self.assertEqual("needs_review",next(row["state"] for row in restarted.list() if row["id"]==item))
                with self.assertRaises(ValueError):
                    restarted.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snapshot,candidate_sha="c"*40)
            finally: reopened.close()

    def test_fixture_ci_and_production_acceptance_observations_are_durable_and_configurable(self):
        item=self.enqueue("natural-ci-production","repository:org/natural-ci-production",_required_checks=("unit",),_required_acceptance=("smoke","health"))
        self.claim("ci-prod-owner",["repository:org/natural-ci-production"])
        snapshot={"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])["pr_identity"],"checks":{"unit":"success"},"approvals":1,"draft":False,"hold":False}
        with self.assertRaisesRegex(ValueError,"exact admitted PR identity"):
            self.rc.create_fixture_merge_intent(item,"ci-prod-owner",1,token=self.tokens["ci-prod-owner"],snapshot={**snapshot,"pr_identity":"org/other#99"},candidate_sha="c"*40)
        merge_id=self.rc.create_fixture_merge_intent(item,"ci-prod-owner",1,token=self.tokens["ci-prod-owner"],snapshot=snapshot,candidate_sha="c"*40,required_checks=("unit",))
        merge=self.rc.observe_fixture_merge(item,"ci-prod-owner",1,token=self.tokens["ci-prod-owner"],intent_id=merge_id,observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"c"*40})
        self.assertEqual("accepted",merge["outcome"])
        ci=self.rc.record_fixture_ci_observation(item,"ci-prod-owner",1,token=self.tokens["ci-prod-owner"],run={"head_sha":"c"*40,"status":"success","final":True},candidate_sha="c"*40)
        self.assertEqual("accepted",ci["outcome"])
        self.assertEqual("c"*40,self.db.execute("SELECT exact_sha FROM release_evidence WHERE id=?",(ci["evidence_id"],)).fetchone()[0])
        accepted=self.rc.record_fixture_production_acceptance(item,"ci-prod-owner",1,token=self.tokens["ci-prod-owner"],
            deployment={"release_sha":"c"*40,"status":"succeeded"},evidence={"release_sha":"c"*40,"smoke":True,"health":True},
            candidate_sha="c"*40,required_acceptance=("smoke","health"))
        self.assertEqual("accepted",accepted["outcome"])
        self.assertEqual(4,self.db.execute("SELECT COUNT(*) FROM release_operation_outcomes WHERE item_id=?",(item,)).fetchone()[0])
        self.rc.resolve(item,"ci-prod-owner",1,"accepted",evidence_id=accepted["evidence_id"],token=self.tokens["ci-prod-owner"])
        self.assertEqual("accepted",next(row["state"] for row in self.rc.list() if row["id"]==item))
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])

        failed=self.enqueue("missing-production-evidence","repository:org/missing-production-evidence",_required_checks=("unit",),_required_acceptance=("smoke","health"))
        self.claim("failed-prod-owner",["repository:org/missing-production-evidence"])
        snap={"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(failed,)).fetchone()[0])["pr_identity"],"checks":{"unit":"success"},"approvals":1,"draft":False,"hold":False}
        mid=self.rc.create_fixture_merge_intent(failed,"failed-prod-owner",1,token=self.tokens["failed-prod-owner"],snapshot=snap,candidate_sha="d"*40)
        self.rc.observe_fixture_merge(failed,"failed-prod-owner",1,token=self.tokens["failed-prod-owner"],intent_id=mid,observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"d"*40})
        self.rc.record_fixture_ci_observation(failed,"failed-prod-owner",1,token=self.tokens["failed-prod-owner"],run={"head_sha":"d"*40,"status":"success","final":True},candidate_sha="d"*40)
        result=self.rc.record_fixture_production_acceptance(failed,"failed-prod-owner",1,token=self.tokens["failed-prod-owner"],
            deployment={"release_sha":"d"*40,"status":"succeeded"},evidence={"release_sha":"d"*40,"smoke":True},candidate_sha="d"*40)
        self.assertEqual("ambiguous",result["outcome"])
        self.assertEqual("intent",next(row["state"] for row in self.rc.list() if row["id"]==failed))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(failed,)).fetchone()[0])

    def test_typed_evidence_boundary_rejects_forgery_and_candidate_drift(self):
        item=self.enqueue("evidence-boundary","repository:org/evidence-boundary",_required_checks=("unit",),_required_acceptance=("smoke",))
        owner="boundary-owner"; self.claim(owner,["repository:org/evidence-boundary"])
        snapshot={"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])["pr_identity"],"checks":{"unit":"success"},"approvals":1,"draft":False,"hold":False}
        merge_id=self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snapshot,candidate_sha="c"*40)
        with self.assertRaisesRegex(ValueError,"generic evidence recording"):
            self.rc.record_evidence(item,kind="merge-observation",issuer="arbitrary-provider",exact_sha="b"*40,
                policy_version="fixture-v1",body={"outcome":"accepted","merged_sha":"c"*40},intent_id=merge_id,
                owner=owner,generation=1,token=self.tokens[owner])
        self.rc.observe_fixture_merge(item,owner,1,token=self.tokens[owner],intent_id=merge_id,
            observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"c"*40})
        self.rc.record_fixture_ci_observation(item,owner,1,token=self.tokens[owner],run={"head_sha":"c"*40,"status":"success","final":True},candidate_sha="c"*40)
        with self.assertRaisesRegex(ValueError,"accepted CI evidence"):
            self.rc.record_fixture_production_acceptance(item,owner,1,token=self.tokens[owner],
                deployment={"release_sha":"d"*40,"status":"succeeded"},evidence={"release_sha":"d"*40,"smoke":True},candidate_sha="d"*40)
        with self.assertRaisesRegex(ValueError,"cannot be mixed"):
            self.rc.run_synthetic_lifecycle(item,owner,1,token=self.tokens[owner])
        reopened=sqlite3.connect(self.path,isolation_level=None)
        try:
            restarted=ReleaseCoordinator(reopened,enabled=True,supervisor_engine=self.engine)
            self.assertEqual("intent",restarted.list()[0]["state"])
            self.assertEqual(1,reopened.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])
            self.assertEqual(3,reopened.execute("SELECT COUNT(*) FROM release_operation_outcomes WHERE item_id=? AND outcome='accepted'",(item,)).fetchone()[0])
        finally:
            reopened.close()
            if "engine" in locals(): engine.db.close()

    def test_failed_fixture_ci_is_known_terminal_failure_with_exact_candidate(self):
        item=self.enqueue("failed-ci","repository:org/failed-ci",_required_checks=("unit",))
        owner="failed-ci-owner"; self.claim(owner,["repository:org/failed-ci"])
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        snapshot={"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":payload["pr_identity"],"checks":{"unit":"success"},"approvals":1,"draft":False,"hold":False}
        merge_id=self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snapshot,candidate_sha="e"*40)
        self.rc.observe_fixture_merge(item,owner,1,token=self.tokens[owner],intent_id=merge_id,
            observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"e"*40})
        failed=self.rc.record_fixture_ci_observation(item,owner,1,token=self.tokens[owner],
            run={"head_sha":"e"*40,"status":"failure","final":True},candidate_sha="e"*40)
        self.assertEqual("failed",failed["outcome"])
        self.assertEqual("failed",next(row["state"] for row in self.rc.list() if row["id"]==item))
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])

    def test_fixture_stage_order_requirements_draft_hold_and_reserved_names_fail_closed(self):
        item=self.enqueue("strict-fixture","repository:org/strict-fixture",_required_checks=("unit",),_required_acceptance=("smoke",))
        self.claim("strict-owner",["repository:org/strict-fixture"])
        snapshot={"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])["pr_identity"],"checks":{"unit":"success"},"approvals":1,"draft":False,"hold":False}
        with self.assertRaisesRegex(ValueError,"draft_or_hold"):
            self.rc.create_fixture_merge_intent(item,"strict-owner",1,token=self.tokens["strict-owner"],snapshot={**snapshot,"draft":True},candidate_sha="c"*40)
        with self.assertRaisesRegex(ValueError,"draft_or_hold"):
            self.rc.create_fixture_merge_intent(item,"strict-owner",1,token=self.tokens["strict-owner"],snapshot={**snapshot,"hold":True},candidate_sha="c"*40)
        with self.assertRaisesRegex(ValueError,"reserved"):
            self.external_intent(item,"strict-owner",1,"fixture_ci_observation",{"head_sha":"b"*40,"target_sha":"a"*40})
        merge_id=self.rc.create_fixture_merge_intent(item,"strict-owner",1,token=self.tokens["strict-owner"],snapshot=snapshot,candidate_sha="c"*40)
        with self.assertRaisesRegex(ValueError,"exact accepted merge"):
            self.rc.record_fixture_ci_observation(item,"strict-owner",1,token=self.tokens["strict-owner"],run={"head_sha":"c"*40,"status":"success","final":True},candidate_sha="c"*40)
        with self.assertRaisesRegex(ValueError,"requires accepted CI"):
            self.rc.record_fixture_production_acceptance(item,"strict-owner",1,token=self.tokens["strict-owner"],deployment={"release_sha":"c"*40,"status":"succeeded"},evidence={"release_sha":"c"*40,"smoke":True},candidate_sha="c"*40)
        self.rc.observe_fixture_merge(item,"strict-owner",1,token=self.tokens["strict-owner"],intent_id=merge_id,observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"c"*40})
        ci=self.rc.record_fixture_ci_observation(item,"strict-owner",1,token=self.tokens["strict-owner"],run={"head_sha":"c"*40,"status":"success","final":True},candidate_sha="c"*40)
        with self.assertRaisesRegex(ValueError,"fixed by the captured project policy"):
            self.rc.record_fixture_production_acceptance(item,"strict-owner",1,token=self.tokens["strict-owner"],deployment={"release_sha":"c"*40,"status":"succeeded"},evidence={"release_sha":"c"*40,"smoke":True},candidate_sha="c"*40,required_acceptance=())
        with self.assertRaises(ValueError):
            self.rc.set_project_policy("project-strict-fixture",version="fixture-v1",domains=["repository:org/strict-fixture"],actor="operator",required_checks=(),required_acceptance=())
        self.assertEqual("intent",next(row["state"] for row in self.rc.list() if row["id"]==item))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])

    def test_disabled_mode_blocks_side_effects_for_an_already_claimed_item(self):
        item=self.enqueue("disable-after-claim","repository:org/disable-after-claim")
        self.claim("disable-owner",["repository:org/disable-after-claim"])
        disabled=ReleaseCoordinator(self.db,enabled=False,supervisor_engine=self.engine)
        with self.assertRaisesRegex(ValueError,"disabled"):
            disabled.create_external_intent(item,"disable-owner",1,"fixture-operation",{"head_sha":"b"*40,"target_sha":"a"*40},token=self.tokens["disable-owner"])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_external_intents WHERE item_id=?",(item,)).fetchone()[0])

    def test_authenticated_event_replay_binding_conflict_order_and_restart(self):
        item=self.enqueue("event-binding","repository:org/event-binding")
        self.claim("event-owner",["repository:org/event-binding"])
        self.accept_fixture_merge(item,"event-owner","f"*40)
        secret="fixture-event-secret"
        self.rc.register_event_source("fixture-ci","project-event-binding",secret,actor="fixture-operator")
        envelope={"source_id":"fixture-ci","event_id":"evt-1","item_id":item,"attempt":1,"generation":1,"project_id":"project-event-binding",
            "policy_version":"fixture-v1","exact_sha":"f"*40,"stage":"ci","sequence":1,"payload":{"run":{"head_sha":"f"*40,"status":"pending"}}}
        signature=self.rc.event_signature(secret,envelope)
        self.assertEqual("recorded",self.rc.ingest_fixture_event("fixture-ci",secret,envelope,signature)["status"])
        stored=self.db.execute("SELECT envelope_sha256,signature_sha256 FROM release_events WHERE source_id='fixture-ci' AND event_id='evt-1'").fetchone()
        self.assertTrue(all(len(value)==64 for value in stored))
        self.assertEqual("duplicate",self.rc.ingest_fixture_event("fixture-ci",secret,envelope,signature)["status"])
        self.assertEqual("intent",next(row["state"] for row in self.rc.list() if row["id"]==item))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])
        conflict={**envelope,"payload":{"run":{"head_sha":"f"*40,"status":"success","final":True}}}
        self.assertEqual("quarantined",self.rc.ingest_fixture_event("fixture-ci",secret,conflict,self.rc.event_signature(secret,conflict))["status"])
        out_of_order={**envelope,"event_id":"evt-old","sequence":1,"payload":{"run":{"head_sha":"f"*40,"status":"success","final":True}}}
        # Same sequence with another event is rejected as conflict/order violation.
        self.assertEqual("quarantined",self.rc.ingest_fixture_event("fixture-ci",secret,out_of_order,self.rc.event_signature(secret,out_of_order))["status"])
        bad={**envelope,"event_id":"evt-bad","generation":2}
        self.assertEqual("quarantined",self.rc.ingest_fixture_event("fixture-ci",secret,bad,self.rc.event_signature(secret,bad))["status"])
        reopened=sqlite3.connect(self.path,isolation_level=None)
        try:
            restarted=ReleaseCoordinator(reopened,enabled=True,supervisor_engine=Engine(self.path))
            self.assertEqual("duplicate",restarted.ingest_fixture_event("fixture-ci",secret,envelope,signature)["status"])
            self.assertEqual(1,reopened.execute("SELECT COUNT(*) FROM release_events WHERE item_id=?",(item,)).fetchone()[0])
        finally: reopened.close()

    def test_malformed_authenticated_event_is_quarantined_without_poisoning_valid_sequence(self):
        item=self.enqueue("malformed-event","repository:org/malformed-event",_required_checks=("unit",))
        owner="malformed-event-owner"; self.claim(owner,["repository:org/malformed-event"])
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        snap={"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":payload["pr_identity"],"checks":{"unit":"success"},"approvals":1,"draft":False,"hold":False}
        merge=self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snap,candidate_sha="e"*40)
        self.rc.observe_fixture_merge(item,owner,1,token=self.tokens[owner],intent_id=merge,observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"e"*40})
        secret="malformed-event-secret"; project=payload["project_id"]
        self.rc.register_event_source("malformed-source",project,secret,actor="fixture-operator")
        malformed={"source_id":"malformed-source","event_id":"bad-1","item_id":item,"attempt":1,"generation":1,"project_id":project,
            "policy_version":"fixture-v1","exact_sha":"e"*40,"stage":"ci","sequence":1,"payload":{"status":"pending"}}
        self.assertEqual("quarantined",self.rc.ingest_fixture_event("malformed-source",secret,malformed,self.rc.event_signature(secret,malformed))["status"])
        wrong_candidate={**malformed,"event_id":"wrong-candidate","exact_sha":"b"*40,
            "payload":{"run":{"head_sha":"b"*40,"status":"success","final":True}}}
        self.assertEqual("quarantined",self.rc.ingest_fixture_event("malformed-source",secret,wrong_candidate,self.rc.event_signature(secret,wrong_candidate))["status"])
        valid={**malformed,"event_id":"valid-1","payload":{"run":{"head_sha":"e"*40,"status":"success","final":True}}}
        self.assertEqual("recorded",self.rc.ingest_fixture_event("malformed-source",secret,valid,self.rc.event_signature(secret,valid))["status"])
        result=self.rc.reconcile_fixture_event("malformed-source","valid-1",owner,1,token=self.tokens[owner])
        self.assertEqual("accepted",result["result"]["outcome"])
        self.assertEqual(2,self.db.execute("SELECT COUNT(*) FROM release_quarantine WHERE channel='event'").fetchone()[0])

    def test_event_outcome_conflict_with_manual_reconciliation_is_quarantined_and_sequence_advances(self):
        item=self.enqueue("event-manual-conflict","repository:org/event-manual-conflict")
        owner="event-manual-owner"; self.claim(owner,["repository:org/event-manual-conflict"])
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        snap={"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":payload["pr_identity"],"checks":{"ci":"success"},"approvals":1,"draft":False,"hold":False}
        merge=self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snap,candidate_sha="d"*40)
        self.rc.observe_fixture_merge(item,owner,1,token=self.tokens[owner],intent_id=merge,observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"d"*40})
        self.rc.record_fixture_ci_observation(item,owner,1,token=self.tokens[owner],run={"head_sha":"d"*40,"status":"success","final":True},candidate_sha="d"*40)
        secret="event-manual-secret"; project=payload["project_id"]
        self.rc.register_event_source("event-manual-source",project,secret,actor="fixture-operator")
        def event(sequence,status):
            run={"head_sha":"d"*40,"status":status}
            if status in {"failure","success"}: run["final"]=True
            value={"source_id":"event-manual-source","event_id":f"manual-{sequence}","item_id":item,"attempt":1,"generation":1,"project_id":project,
                "policy_version":"fixture-v1","exact_sha":"d"*40,"stage":"ci","sequence":sequence,"payload":{"run":run}}
            return value,self.rc.event_signature(secret,value)
        bad,bad_sig=event(1,"failure")
        self.rc.ingest_fixture_event("event-manual-source",secret,bad,bad_sig)
        self.assertEqual("quarantined",self.rc.reconcile_fixture_event("event-manual-source","manual-1",owner,1,token=self.tokens[owner])["status"])
        good,good_sig=event(2,"success")
        self.rc.ingest_fixture_event("event-manual-source",secret,good,good_sig)
        self.assertEqual("processed",self.rc.reconcile_fixture_event("event-manual-source","manual-2",owner,1,token=self.tokens[owner])["status"])
        self.assertEqual("intent",next(row["state"] for row in self.rc.list() if row["id"]==item))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])

    def test_poll_same_sequence_with_changed_exact_sha_is_quarantined(self):
        item=self.enqueue("poll-sha-conflict","repository:org/poll-sha-conflict")
        self.claim("poll-sha-owner",["repository:org/poll-sha-conflict"])
        self.accept_fixture_merge(item,"poll-sha-owner","f"*40)
        self.rc.register_event_source("poll-sha-source","project-poll-sha-conflict","poll-sha-secret",actor="fixture-operator")
        base={"source_id":"poll-sha-source","item_id":item,"attempt":1,"generation":1,"project_id":"project-poll-sha-conflict","policy_version":"fixture-v1","stage":"ci","sequence":1,"status":"pending"}
        first=self.rc.record_poll_observation(**{k:base[k] for k in ("source_id","item_id")},owner="poll-sha-owner",generation=1,token=self.tokens["poll-sha-owner"],stage="ci",sequence=1,status="pending",exact_sha="f"*40,payload={"head_sha":"f"*40,"status":"pending"})
        self.assertEqual("recorded",first["status"])
        conflict=self.rc.record_poll_observation("poll-sha-source","poll-sha-owner",1,item,token=self.tokens["poll-sha-owner"],stage="ci",sequence=1,status="pending",exact_sha="a"*40,payload={"head_sha":"a"*40,"status":"pending"})
        self.assertEqual("quarantined",conflict["status"])
        self.assertEqual("duplicate",self.rc.record_poll_observation("poll-sha-source","poll-sha-owner",1,item,token=self.tokens["poll-sha-owner"],stage="ci",sequence=1,status="pending",exact_sha="f"*40,payload={"head_sha":"f"*40,"status":"pending"})["status"])
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_quarantine WHERE channel='poll'").fetchone()[0])

    def test_wrong_pr_head_terminal_poll_cannot_poison_merge_candidate_sequence_or_restart_recovery(self):
        item=self.enqueue("poll-poison-regression","repository:org/poll-poison-regression")
        owner="poll-poison-owner"; self.claim(owner,["repository:org/poll-poison-regression"])
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        self.accept_fixture_merge(item,owner,"f"*40)
        self.rc.register_event_source("poll-poison-source",payload["project_id"],"poll-poison-secret",actor="fixture-operator")
        wrong=self.rc.record_poll_observation("poll-poison-source",owner,1,item,token=self.tokens[owner],stage="ci",sequence=1,
            status="success",exact_sha="b"*40,payload={"head_sha":"b"*40,"status":"success","final":True})
        self.assertEqual("quarantined",wrong["status"])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_poll_observations WHERE item_id=?",(item,)).fetchone()[0])
        correct=self.rc.record_poll_observation("poll-poison-source",owner,1,item,token=self.tokens[owner],stage="ci",sequence=1,
            status="success",exact_sha="f"*40,payload={"head_sha":"f"*40,"status":"success","final":True})
        self.assertEqual("recorded",correct["status"])
        reopened=sqlite3.connect(self.path,isolation_level=None)
        try:
            engine=Engine(self.path); restarted=ReleaseCoordinator(engine.db,enabled=True,supervisor_engine=engine)
            recovered=restarted.reconcile_latest_poll("poll-poison-source",item,owner,1,token=self.tokens[owner])
            self.assertEqual("accepted",recovered["outcome"])
            replay=restarted.record_poll_observation("poll-poison-source",owner,1,item,token=self.tokens[owner],stage="ci",sequence=1,
                status="success",exact_sha="f"*40,payload={"head_sha":"f"*40,"status":"success","final":True})
            self.assertEqual("duplicate",replay["status"])
            self.assertEqual("accepted",restarted.reconcile_latest_poll("poll-poison-source",item,owner,1,token=self.tokens[owner])["outcome"])
            self.assertEqual(1,reopened.execute("SELECT COUNT(*) FROM release_operation_outcomes WHERE item_id=? AND intent_id IN (SELECT id FROM release_external_intents WHERE operation='fixture_ci_observation')",(item,)).fetchone()[0])
            self.assertEqual(1,reopened.execute("SELECT COUNT(*) FROM release_poll_processing WHERE item_id=?",(item,)).fetchone()[0])
        finally: reopened.close()

    def test_legacy_poisoned_poll_is_quarantined_and_does_not_block_next_exact_sequence(self):
        item=self.enqueue("legacy-poll-poison","repository:org/legacy-poll-poison")
        owner="legacy-poll-owner"; self.claim(owner,["repository:org/legacy-poll-poison"])
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        self.accept_fixture_merge(item,owner,"f"*40)
        source="legacy-poll-source"; self.rc.register_event_source(source,payload["project_id"],"legacy-secret",actor="fixture-operator")
        poisoned={"head_sha":"b"*40,"status":"success","final":True}
        encoded=json.dumps(poisoned,sort_keys=True,separators=(",",":")); digest=hashlib.sha256(encoded.encode()).hexdigest()
        self.db.execute("INSERT INTO release_poll_observations VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (source,item,1,1,payload["project_id"],"fixture-v1","b"*40,"ci",1,"success",encoded,digest,self.rc.clock()))
        old=self.rc.reconcile_latest_poll(source,item,owner,1,token=self.tokens[owner])
        self.assertEqual("quarantined",old["status"])
        self.assertEqual("recorded",self.rc.record_poll_observation(source,owner,1,item,token=self.tokens[owner],stage="ci",sequence=2,
            status="success",exact_sha="f"*40,payload={"head_sha":"f"*40,"status":"success","final":True})["status"])
        reconciled=self.rc.reconcile_latest_poll(source,item,owner,1,token=self.tokens[owner])
        self.assertEqual("accepted",reconciled["outcome"])
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_quarantine WHERE channel='poll' AND reason='poll_candidate_or_stage_not_authoritatively_admitted'").fetchone()[0])
        self.assertEqual(2,self.db.execute("SELECT COUNT(*) FROM release_poll_processing WHERE item_id=?",(item,)).fetchone()[0])

    def test_management_actions_are_json_safe_and_reject_attempted_or_ambiguous_replay(self):
        item=self.enqueue("management-safe","repository:org/management-safe")
        self.rc.prioritize(item,25,actor="fixture-operator")
        self.rc.set_hold(item,actor="fixture-operator",reason="paused for review")
        self.rc.set_hold(item,actor="fixture-operator")
        self.rc.cancel(item,actor="fixture-operator",reason="withdrawn before attempt")
        self.rc.retry(item,actor="fixture-operator",reason="explicitly requeue never-attempted work")
        self.assertEqual("queued",next(row["state"] for row in self.rc.list() if row["id"]==item))
        self.assertEqual(6,len(self.rc.history(item)))
        self.assertEqual(item,self.claim("management-owner",["repository:org/management-safe"]))
        with self.assertRaisesRegex(ValueError,"never-attempted"):
            self.rc.prioritize(item,1,actor="fixture-operator")
        with self.assertRaisesRegex(ValueError,"attempted"):
            self.rc.cancel(item,actor="fixture-operator",reason="cannot cancel in-flight")
        with self.assertRaisesRegex(ValueError,"zero attempts"):
            self.rc.retry(item,actor="fixture-operator",reason="must not replay")
        base=[sys.executable,"-m","lido_orchestrator","--db",self.path,"release"]
        result=subprocess.run(base+["inspect",item],text=True,capture_output=True,timeout=10)
        self.assertEqual(0,result.returncode,result.stderr)
        self.assertEqual(item,json.loads(result.stdout)["item"]["id"])

    def test_five_supervisors_recover_exact_candidate_after_adversarial_poll_poison_attempts(self):
        cases=[]
        for i in range(5):
            item=self.enqueue("five-poll-"+str(i),"repository:org/five-poll-"+str(i))
            owner="five-poll-owner-"+str(i)
            self.assertEqual(item,self.claim(owner,["repository:org/five-poll-"+str(i)]))
            self.accept_fixture_merge(item,owner,format(i+10,"x")*40)
            project=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])["project_id"]
            source="five-poll-source-"+str(i)
            self.rc.register_event_source(source,project,"secret-"+str(i),actor="fixture-operator")
            candidate=format(i+10,"x")*40
            wrong=self.rc.record_poll_observation(source,owner,1,item,token=self.tokens[owner],stage="ci",sequence=1,status="success",
                exact_sha="0"*40,payload={"head_sha":"0"*40,"status":"success","final":True})
            self.assertEqual("quarantined",wrong["status"])
            self.rc.record_poll_observation(source,owner,1,item,token=self.tokens[owner],stage="ci",sequence=1,status="success",
                exact_sha=candidate,payload={"head_sha":candidate,"status":"success","final":True})
            cases.append((source,item,owner))
        barrier=threading.Barrier(5); results=[]; errors=[]
        def reconcile(case):
            source,item,owner=case
            try:
                engine=Engine(self.path); coordinator=ReleaseCoordinator(engine.db,enabled=True,supervisor_engine=engine)
                barrier.wait(timeout=5)
                result=coordinator.reconcile_latest_poll(source,item,owner,1,token=self.tokens[owner])
                results.append((item,result))
                engine.db.close()
            except BaseException as exc: errors.append(exc)
        threads=[threading.Thread(target=reconcile,args=(case,)) for case in cases]
        [thread.start() for thread in threads]; [thread.join(10) for thread in threads]
        self.assertFalse(errors)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(5,len(results))
        self.assertTrue(all(result["outcome"]=="accepted" for _,result in results))
        self.assertEqual(5,self.db.execute("SELECT COUNT(*) FROM release_quarantine WHERE channel='poll' AND reason='poll_candidate_or_stage_not_authoritatively_admitted'").fetchone()[0])

    def test_bounded_fixture_poll_driver_processes_only_due_supplied_snapshots(self):
        item=self.enqueue("poll-driver","repository:org/poll-driver")
        owner="poll-driver-owner"; self.claim(owner,["repository:org/poll-driver"])
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        snapshot={"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":payload["pr_identity"],"checks":{"ci":"success"},"approvals":1,"draft":False,"hold":False}
        merge=self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snapshot,candidate_sha="f"*40)
        self.rc.observe_fixture_merge(item,owner,1,token=self.tokens[owner],intent_id=merge,observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"f"*40})
        self.rc.register_event_source("poll-driver-source",payload["project_id"],"poll-driver-secret",actor="fixture-operator")
        started=self.db.execute("SELECT intent_at FROM release_items WHERE id=?",(item,)).fetchone()[0]
        self.rc.clock=lambda:started+301
        fixtures=[{"item_id":item,"sequence":1,"status":"success","exact_sha":"f"*40,"payload":{"head_sha":"f"*40,"status":"success","final":True}}]
        result=self.rc.run_fixture_poll_batch("poll-driver-source",owner,1,token=self.tokens[owner],observations=fixtures,limit=1)
        self.assertTrue(result["fixture_only"])
        self.assertEqual("recorded",result["results"][0]["poll"]["status"])
        self.assertEqual("accepted",result["results"][0]["reconciliation"]["outcome"])
        self.assertEqual("intent",next(row["state"] for row in self.rc.list() if row["id"]==item))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])
        with self.assertRaisesRegex(ValueError,"at most 100"):
            self.rc.run_fixture_poll_batch("poll-driver-source",owner,1,token=self.tokens[owner],observations=fixtures,limit=101)
        with self.assertRaisesRegex(ValueError,"one observation per item"):
            self.rc.run_fixture_poll_batch("poll-driver-source",owner,1,token=self.tokens[owner],observations=fixtures*2,limit=2)
        with self.assertRaisesRegex(ValueError,"64 KiB"):
            self.rc.run_fixture_poll_batch("poll-driver-source",owner,1,token=self.tokens[owner],observations=[{**fixtures[0],"payload":{"head_sha":"f"*40,"status":"pending","extra":"x"*66000}}],limit=1)

    def test_poll_observations_are_monotonic_authenticated_and_never_infer_terminality(self):
        item=self.enqueue("poll-monotonic","repository:org/poll-monotonic")
        self.claim("poll-owner",["repository:org/poll-monotonic"])
        self.accept_fixture_merge(item,"poll-owner","f"*40)
        self.rc.register_event_source("fixture-poller","project-poll-monotonic","fixture-poll-secret",actor="fixture-operator")
        self.assertEqual((300,900,7200),(self.rc.poll_interval_seconds,self.rc.stale_seconds,self.rc.timeout_seconds))
        first=self.rc.record_poll_observation("fixture-poller","poll-owner",1,item,token=self.tokens["poll-owner"],stage="ci",sequence=1,status="pending",exact_sha="f"*40,payload={"head_sha":"f"*40,"status":"pending"})
        self.assertEqual("recorded",first["status"])
        self.assertEqual("duplicate",self.rc.record_poll_observation("fixture-poller","poll-owner",1,item,token=self.tokens["poll-owner"],stage="ci",sequence=1,status="pending",exact_sha="f"*40,payload={"head_sha":"f"*40,"status":"pending"})["status"])
        self.rc.record_poll_observation("fixture-poller","poll-owner",1,item,token=self.tokens["poll-owner"],stage="ci",sequence=2,status="success",exact_sha="f"*40,payload={"head_sha":"f"*40,"status":"success","final":True})
        self.assertEqual("quarantined",self.rc.record_poll_observation("fixture-poller","poll-owner",1,item,token=self.tokens["poll-owner"],stage="ci",sequence=1,status="failure",exact_sha="f"*40,payload={"head_sha":"f"*40,"status":"failure","final":True})["status"])
        self.assertEqual("quarantined",self.rc.record_poll_observation("fixture-poller","poll-owner",1,item,token=self.tokens["poll-owner"],stage="ci",sequence=3,status="failure",exact_sha="f"*40,payload={"head_sha":"f"*40,"status":"failure","final":True})["status"])
        with self.assertRaisesRegex(ValueError,"authenticated"):
            self.rc.record_poll_observation("fixture-poller","poll-owner",1,item,token="wrong",stage="ci",sequence=3,status="success",exact_sha="f"*40,payload={"head_sha":"f"*40,"status":"success","final":True})
        self.assertEqual("intent",next(row["state"] for row in self.rc.list() if row["id"]==item))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])
        anchor=self.db.execute("SELECT heartbeat FROM release_items WHERE id=?",(item,)).fetchone()[0]
        now=[anchor+7300]; self.rc.clock=lambda:now[0]
        self.heartbeat(item,"poll-owner",1)
        timing=self.rc.poll_due(item)
        self.assertTrue(timing["poll_due"] and not timing["stale"] and timing["timed_out"])
        self.assertGreaterEqual(timing["heartbeat_age_seconds"],0)
        self.assertFalse(timing["quiescent"])
        expired=self.rc.run_fixture_poll_batch("fixture-poller","poll-owner",1,token=self.tokens["poll-owner"],observations=[{"item_id":item,"sequence":3,"status":"pending","exact_sha":"f"*40,"payload":{"head_sha":"f"*40,"status":"pending"}}],limit=1)
        self.assertEqual("needs_review",expired["results"][0]["status"])
        self.assertEqual([],self.rc.reconcile_timers())
        self.assertEqual("needs_review",next(row["state"] for row in self.rc.list() if row["id"]==item))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])

    def test_pending_ci_can_be_repolled_to_success_without_terminal_overwrite(self):
        item=self.enqueue("pending-ci","repository:org/pending-ci",_required_checks=("unit",))
        owner="pending-ci-owner"; self.claim(owner,["repository:org/pending-ci"])
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        snapshot={"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":payload["pr_identity"],"checks":{"unit":"success"},"approvals":1,"draft":False,"hold":False}
        merge_id=self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snapshot,candidate_sha="e"*40)
        self.rc.observe_fixture_merge(item,owner,1,token=self.tokens[owner],intent_id=merge_id,observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"e"*40})
        secret="pending-ci-event-secret"; project=payload["project_id"]
        self.rc.register_event_source("pending-ci-source",project,secret,actor="fixture-operator")
        def event(seq,status):
            env={"source_id":"pending-ci-source","event_id":f"pending-{seq}","item_id":item,"attempt":1,"generation":1,"project_id":project,
                "policy_version":"fixture-v1","exact_sha":"e"*40,"stage":"ci","sequence":seq,
                "payload":{"run":{"head_sha":"e"*40,"status":status,**({"final":True} if status=="success" else {})}}}
            return env,self.rc.event_signature(secret,env)
        pending_env,pending_sig=event(1,"pending")
        self.rc.ingest_fixture_event("pending-ci-source",secret,pending_env,pending_sig)
        success_env,success_sig=event(2,"success")
        self.rc.ingest_fixture_event("pending-ci-source",secret,success_env,success_sig)
        with self.assertRaisesRegex(ValueError,"sequence order"):
            self.rc.reconcile_fixture_event("pending-ci-source","pending-2",owner,1,token=self.tokens[owner])
        pending=self.rc.reconcile_fixture_event("pending-ci-source","pending-1",owner,1,token=self.tokens[owner])["result"]
        self.assertIsNone(pending["evidence_id"])
        self.assertEqual("intent",pending["item_state"])
        with self.assertRaisesRegex(ValueError,"authenticated"):
            self.rc.reconcile_fixture_event("pending-ci-source","pending-2",owner,1,token="wrong")
        self.assertEqual("intent",next(row["state"] for row in self.rc.list() if row["id"]==item))
        self.rc.record_poll_observation("pending-ci-source",owner,1,item,token=self.tokens[owner],stage="ci",sequence=1,status="success",exact_sha="e"*40,payload={"head_sha":"e"*40,"status":"success","final":True})
        barrier=threading.Barrier(2); outcomes=[]; errors=[]
        def reconcile_event_and_poll(use_event):
            try:
                worker_engine=Engine(self.path)
                worker_rc=ReleaseCoordinator(worker_engine.db,enabled=True,supervisor_engine=worker_engine)
                barrier.wait(timeout=5)
                if use_event: outcomes.append(worker_rc.reconcile_fixture_event("pending-ci-source","pending-2",owner,1,token=self.tokens[owner]))
                else: outcomes.append(worker_rc.reconcile_latest_poll("pending-ci-source",item,owner,1,token=self.tokens[owner]))
                worker_engine.db.close()
            except BaseException as exc: errors.append(exc)
        threads=[threading.Thread(target=reconcile_event_and_poll,args=(flag,)) for flag in (True,False)]
        [t.start() for t in threads]; [t.join(10) for t in threads]
        self.assertFalse(errors); self.assertTrue(all(not t.is_alive() for t in threads))
        success=next(result["result"] for result in outcomes if result.get("status")=="processed")
        self.assertEqual("accepted",success["outcome"])
        self.assertEqual("intent",success["item_state"])
        self.assertEqual("duplicate",self.rc.reconcile_fixture_event("pending-ci-source","pending-2",owner,1,token=self.tokens[owner])["status"])
        with self.assertRaisesRegex(ValueError,"authenticated owner"):
            self.rc.reconcile_fixture_event("pending-ci-source","pending-2",owner,1,token="wrong")
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_operation_outcomes WHERE item_id=? AND outcome='accepted' AND intent_id IN (SELECT id FROM release_external_intents WHERE operation='fixture_ci_observation')",(item,)).fetchone()[0])

    def test_merge_negative_requires_authoritative_final_no_effect_proof(self):
        item=self.enqueue("merge-negative","repository:org/merge-negative")
        owner="merge-negative-owner"; self.claim(owner,["repository:org/merge-negative"])
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        snapshot={"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":payload["pr_identity"],"checks":{"ci":"success"},"approvals":1,"draft":False,"hold":False}
        merge_id=self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snapshot,candidate_sha="f"*40)
        pending=self.rc.observe_fixture_merge(item,owner,1,token=self.tokens[owner],intent_id=merge_id,observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":False})
        self.assertEqual("ambiguous",pending["outcome"])
        self.assertEqual("intent",pending["item_state"])
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])
        terminal=self.rc.observe_fixture_merge(item,owner,1,token=self.tokens[owner],intent_id=merge_id,observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":False,"final":True,"no_effect":True})
        self.assertEqual("failed",terminal["outcome"])
        self.assertEqual("failed",terminal["item_state"])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])

    def test_event_reconciliation_restarts_across_evidence_before_resolve_crash(self):
        item=self.enqueue("event-crash-window","repository:org/event-crash-window",_required_checks=("unit",))
        owner="event-crash-owner"; self.claim(owner,["repository:org/event-crash-window"])
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        snap={"head_sha":"b"*40,"base_sha":"a"*40,"policy_version":"fixture-v1","pr_identity":payload["pr_identity"],"checks":{"unit":"success"},"approvals":1,"draft":False,"hold":False}
        merge=self.rc.create_fixture_merge_intent(item,owner,1,token=self.tokens[owner],snapshot=snap,candidate_sha="f"*40)
        self.rc.observe_fixture_merge(item,owner,1,token=self.tokens[owner],intent_id=merge,observation={"head_sha":"b"*40,"base_sha":"a"*40,"merged":True,"merged_sha":"f"*40})
        secret="event-crash-secret"; project=payload["project_id"]
        self.rc.register_event_source("event-crash-source",project,secret,actor="fixture-operator")
        env={"source_id":"event-crash-source","event_id":"event-crash-1","item_id":item,"attempt":1,"generation":1,"project_id":project,"policy_version":"fixture-v1",
            "exact_sha":"f"*40,"stage":"ci","sequence":1,"payload":{"run":{"head_sha":"f"*40,"status":"failure","final":True}}}
        self.rc.ingest_fixture_event("event-crash-source",secret,env,self.rc.event_signature(secret,env))
        original_evidence=self.rc._record_evidence
        def crash_before_evidence(*args,**kwargs): raise RuntimeError("fixture crash after intent commit")
        self.rc._record_evidence=crash_before_evidence
        with self.assertRaisesRegex(RuntimeError,"after intent"):
            self.rc.reconcile_fixture_event("event-crash-source","event-crash-1",owner,1,token=self.tokens[owner])
        self.rc._record_evidence=original_evidence
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_external_intents WHERE item_id=? AND operation='fixture_ci_observation'",(item,)).fetchone()[0])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_evidence WHERE item_id=? AND kind='ci-result'",(item,)).fetchone()[0])
        original_resolve=self.rc.resolve
        def crash_before_resolve(*args,**kwargs): raise RuntimeError("fixture crash after evidence commit")
        self.rc.resolve=crash_before_resolve
        with self.assertRaisesRegex(RuntimeError,"after evidence"):
            self.rc.reconcile_fixture_event("event-crash-source","event-crash-1",owner,1,token=self.tokens[owner])
        self.rc.resolve=original_resolve
        self.assertEqual("intent",next(row["state"] for row in self.rc.list() if row["id"]==item))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_evidence WHERE item_id=? AND kind='ci-result'",(item,)).fetchone()[0])
        recovered=self.rc.reconcile_fixture_event("event-crash-source","event-crash-1",owner,1,token=self.tokens[owner])
        self.assertEqual("processed",recovered["status"])
        self.assertEqual("failed",next(row["state"] for row in self.rc.list() if row["id"]==item))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_evidence WHERE item_id=? AND kind='ci-result'",(item,)).fetchone()[0])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])

    def test_failed_deployment_is_distinct_terminal_failure_and_locks_release(self):
        item = self.enqueue("failed-deployment", "repository:org/failed-deployment")
        self.claim("deploy-owner", ["repository:org/failed-deployment"])
        result = self.rc.run_synthetic_lifecycle(item,"deploy-owner",1,token=self.tokens["deploy-owner"],fail_deployment=True)
        self.assertEqual(("failed","deploy"),(result["state"],result["stage"]))
        rows = self.db.execute("SELECT stage,outcome FROM release_synthetic_stages WHERE item_id=? ORDER BY rowid", (item,)).fetchall()
        self.assertEqual([("merge","accepted"),("deploy","failed")],[(r[0],r[1]) for r in rows])
        self.assertEqual("failed", next(row["state"] for row in self.rc.list() if row["id"] == item))
        self.assertEqual(0, self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?", (item,)).fetchone()[0])

    def test_ambiguous_deployment_retains_lock_and_restart_does_not_retry_effect(self):
        item=self.enqueue("ambiguous-deployment","repository:org/ambiguous-deployment")
        self.claim("ambiguous-deploy-owner",["repository:org/ambiguous-deployment"])
        result=self.rc.run_synthetic_lifecycle(item,"ambiguous-deploy-owner",1,token=self.tokens["ambiguous-deploy-owner"],ambiguous_deployment=True)
        self.assertEqual(("needs_review","deploy"),(result["state"],result["stage"]))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_synthetic_effects WHERE item_id=? AND stage='deploy'",(item,)).fetchone()[0])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_synthetic_stages WHERE item_id=? AND stage='acceptance'",(item,)).fetchone()[0])
        result=self.rc.run_synthetic_lifecycle(item,"ambiguous-deploy-owner",1,token=self.tokens["ambiguous-deploy-owner"],ambiguous_deployment=True)
        self.assertEqual(("needs_review","deploy"),(result["state"],result["stage"]))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_synthetic_effects WHERE item_id=? AND stage='deploy'",(item,)).fetchone()[0])

    def _verification_fixture(self, key, priority=0, dependencies=(), project=None):
        project=project or "verify-project-"+key
        if not self.db.execute("SELECT 1 FROM projects WHERE id=?",(project,)).fetchone():
            self.engine.register_project(project,self.tmp.name)
        grouped=project in {"verify-shared-project","verify-parallel-project"}
        domains=["repository:org/verify-shared"] if grouped else ["repository:org/verify-"+key]
        self.rc.set_project_policy(project,version="verify-v1",domains=domains,actor="fixture-operator",required_checks=("unit","integration"))
        number=int(hashlib.sha256(key.encode()).hexdigest()[:6],16)+1
        repo="org/verify-shared" if grouped else "org/verify-"+key
        payload={"project_id":project,"domains":domains,"pr_identity":f"{repo}#{number}","head_sha":"b"*40,"target_sha":"a"*40}
        item=self.rc.enqueue("verify-key-"+key,payload,priority=priority,dependencies=dependencies)
        owner="verify-owner-"+key; token=owner+"-token"
        self.engine.register_supervisor(owner,project,"fixture-worker",token_hash=hashlib.sha256(token.encode()).hexdigest(),responsibilities=_fixture_responsibility(project,owner))
        return item,owner,token

    def _verification_evidence(self, job):
        checks=[{"name":name,"status":"success","source":"fixture-ci","run_id":"run-"+name,
                 "candidate_sha":"c"*40,"base_sha":job["base_sha"]} for name in ("unit","integration")]
        test_inventory=[{"name":check["name"],"result":"PASS"} for check in checks]
        return {"candidate_sha":"c"*40,"base_sha":job["base_sha"],"policy_version":job["policy_version"],
                "candidate_tree_sha":"e"*40,"candidate_binding":{"source":"fixture-tree-reader","evidence_id":"tree-binding-1","candidate_sha":"c"*40,"tree_sha":"e"*40},
                "identity_sha256":job["identity_sha256"],"artifact_sha256":"d"*64,
                "inventory_sha256":hashlib.sha256(json.dumps(test_inventory,sort_keys=True,separators=(",",":")).encode()).hexdigest(),
                "environment_sha256":hashlib.sha256(b"fixture-environment").hexdigest(),
                "config_sha256":hashlib.sha256(b"fixture-config").hexdigest(),
                "dependency_sha256":hashlib.sha256(b"fixture-dependencies").hexdigest(),
                "test_inventory":test_inventory,
                "compatibility":{"state":"compatible","source":"fixture-compatibility","evidence_id":"compat-1"},"checks":checks}

    def _governed_stage_evidence(self, item, job, candidate, requirements, policy_sha, qa_ids, *, omit=None, corrupt=None, binding_mismatch=None):
        frozen=self._verification_evidence(job)
        test={key:frozen[key] for key in ("inventory_sha256","environment_sha256","config_sha256","dependency_sha256")}
        test["tests"]=frozen["test_inventory"]
        stages=("source_review","hosted_verification","integration_acceptance")
        record_ids={stage:f"{item}-{stage}" for stage in stages}
        predecessors={"source_review":[],"hosted_verification":[],
            "integration_acceptance":[record_ids["source_review"],record_ids["hosted_verification"]]}
        output=[]
        for stage in stages:
            if stage == omit:
                continue
            owner=f"qa-{stage}-{item}"
            provider={"run_id":"run-unit","job_id":"job-integration","attempt":1,"check_source":"fixture-ci"}
            record={"record_id":record_ids[stage],"item_id":item,"stage":stage,"status":"PASS",
                "candidate":candidate,"policy":{"version":"verify-v1","sha256":policy_sha},
                "requirements":requirements["requirement_ids"],
                "reviewer":{"role":owner,"generation":job["generation"],"request_id":qa_ids[stage],
                             "attempt_id":job["verification_attempt"]},
                "test":test,"provenance":{"class":"hosted" if stage=="hosted_verification" else "independent",
                    "author":owner,"source":"disposable-independent-fixture"},
                "provider":provider,"timestamps":{"observed_at":self.rc.clock()-1,"expires_at":self.rc.clock()+300},
                "artifact":{"id":f"artifact-{stage}","sha256":frozen["artifact_sha256"]},
                "limitations":["synthetic fixture"],"predecessors":predecessors[stage]}
            if binding_mismatch:
                record["reviewer"][binding_mismatch[0]]=binding_mismatch[1]
            if corrupt == (stage,"candidate"):
                record["candidate"]={**candidate,"tree":"f"*40}
            if corrupt == (stage,"artifact"):
                record["artifact"]={**record["artifact"],"sha256":"f"*64}
            output.append(record)
        return output

    def _prepare_governed_candidate(self, key, *, priority=0, dependencies=(), omit=None, corrupt=None, hold=False, binding_mismatch=None):
        boundary=_GovernedActivationFixture()
        item,owner,token=self._verification_fixture(key,priority=priority,dependencies=dependencies,project="governed-activation-project")
        self.rc.evidence_ledger.evidence_boundary=boundary
        payload=json.loads(self.db.execute("SELECT payload FROM release_items WHERE id=?",(item,)).fetchone()[0])
        requirements={"stages":["source_review","hosted_verification","integration_acceptance"],
            "require_independent":True,"max_age_seconds":3600,"not_applicable_allowed":[],
            "requirement_ids":["101","102","103"]}
        policy_sha=evidence_digest(requirements)
        candidate={"repository":payload["pr_identity"].rsplit("#",1)[0],"project_id":payload["project_id"],
            "head":"c"*40,"base":"a"*40,"tree":"e"*40,"manifest_sha256":None}
        boundary.policy={"project_id":payload["project_id"],"version":"verify-v1","sha256":policy_sha,
            "requirements":requirements,"candidate":candidate,"artifact_sha256":"d"*64,
            "artifact_ids":{f"artifact-{stage}" for stage in ("source_review","hosted_verification","integration_acceptance")},
            "provider":{"run_id":"run-unit","job_id":"job-integration","attempt":1,"check_source":"fixture-ci"}}
        gate=self.rc.configure_evidence_gate(payload["project_id"],version="verify-v1",requirements=requirements)
        self.assertEqual(policy_sha,gate["policy_sha256"])
        job=self.rc.claim_verifications(owner,generation=1,token=token)[0]
        self.assertFalse(job["activation_lock_acquired"])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks").fetchone()[0])
        complete=self._verification_evidence(job)
        self.assertEqual((candidate["head"],candidate["base"],candidate["tree"]),
                         (complete["candidate_sha"],complete["base_sha"],complete["candidate_tree_sha"]))
        self.rc.complete_verification(job["verification_id"],owner,1,token=token,evidence=complete)
        qa_ids={}
        for stage in ("source_review","hosted_verification","integration_acceptance"):
            qa_ids[stage]=f"{item}-qa-{stage}"
            deps=[qa_ids[x] for x in ("source_review","hosted_verification")] if stage=="integration_acceptance" else []
            qa_owner=f"qa-{stage}-{item}"
            boundary.qas[qa_ids[stage]]={"item_id":item,"attempt":job["verification_attempt"],"generation":1,
                "stage":stage,"candidate_sha256":evidence_digest(candidate),"owner":qa_owner}
            qa=self.rc.evidence_ledger.request_qa(request_id=qa_ids[stage],item_id=item,
                attempt=job["verification_attempt"],generation=1,owner=qa_owner,dependencies=deps,
                stage=stage,candidate=candidate)
            qa=self.rc.evidence_ledger.transition_qa(qa["request_id"],expected_state="requested",state="ready",generation=1)
            qa=self.rc.evidence_ledger.transition_qa(qa["request_id"],expected_state="ready",state="running",generation=1,
                worker=f"worker-{stage}",session_id=f"session-{stage}")
            result={"outcome":"terminal_success","source_record":f"{stage}-source"}
            qa=self.rc.evidence_ledger.transition_qa(qa["request_id"],expected_state="running",state="accepted",generation=1,
                result=result,execution_proof={"fixture":"execution","request_id":qa_ids[stage],"result_sha256":evidence_digest(result)},
                reviewer_proof={"fixture":"reviewer","request_id":qa_ids[stage],"result_sha256":evidence_digest(result)})
        records=self._governed_stage_evidence(item,job,candidate,requirements,gate["policy_sha256"],qa_ids,
            omit=omit,corrupt=corrupt,binding_mismatch=binding_mismatch)
        for record in records:
            boundary.records[record["record_id"]]=record
            self.rc.record_stage_evidence(record)
        if hold:
            self.rc.set_hold(item,actor="fixture-operator",reason="synthetic activation hold")
        return item,owner,token,boundary,job,candidate

    def test_governed_stage_evidence_activates_atomically_only_after_real_evaluation(self):
        item,owner,token,boundary,job,candidate=self._prepare_governed_candidate("governed-positive")
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])
        evaluation=self.rc.evaluate_stage_evidence(item_id=item,attempt=job["verification_attempt"],generation=1,candidate=candidate)
        self.assertEqual("PASS",evaluation["state"],evaluation)
        self.assertTrue(evaluation["trusted_execution"])
        self.assertTrue(evaluation["promotion_eligible"])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])
        self.assertIsNone(self.rc.claim(owner,["repository:org/verify-governed-positive"],token=token))
        self.assertEqual(item,self.rc.claim_verified_candidate(owner,["repository:org/verify-governed-positive"],token=token))
        state,attempt=self.db.execute("SELECT state,attempt FROM release_items WHERE id=?",(item,)).fetchone()
        locks=self.db.execute("SELECT domain,owner,generation FROM release_locks WHERE item_id=? ORDER BY domain",(item,)).fetchall()
        self.assertEqual(("intent",1),(state,attempt))
        self.assertEqual([("repository:org/verify-governed-positive",owner,1)],[tuple(row) for row in locks])
        audit=self.db.execute("SELECT COUNT(*) FROM release_audit WHERE item_id=? AND action='intent_created'",(item,)).fetchone()[0]
        self.assertEqual(1,audit)

    def test_governed_activation_rejects_mismatches_withdrawn_sources_missing_stage_and_hold(self):
        cases=(("wrong-candidate",None,("source_review","candidate"),None,False),
               ("wrong-artifact",None,("hosted_verification","artifact"),None,False),
               ("wrong-generation",None,None,("generation",2),False),
               ("wrong-attempt",None,None,("attempt_id",2),False),
               ("withdrawn-check-source",None,None,None,True),
               ("missing-stage","integration_acceptance",None,None,False),
               ("active-hold",None,None,None,False))
        for key,omit,corrupt,binding_mismatch,withdraw_source in cases:
            with self.subTest(case=key):
                item,owner,token,boundary,job,candidate=self._prepare_governed_candidate(
                    key,omit=omit,corrupt=corrupt,binding_mismatch=binding_mismatch,hold=key=="active-hold")
                if withdraw_source:
                    boundary.check_source_available=False
                evaluated=self.rc.evaluate_stage_evidence(item_id=item,attempt=job["verification_attempt"],generation=1,candidate=candidate)
                self.assertEqual("BLOCKED",evaluated["state"],evaluated)
                self.assertIsNone(self.rc.claim_verified_candidate(owner,["repository:org/verify-"+key],token=token))
                self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])

    def test_independent_verification_leases_allow_parallel_candidates_without_activation_locks(self):
        project="verify-parallel-project"
        first,owner,token=self._verification_fixture("parallel-a",priority=0,project=project)
        second,_,_=self._verification_fixture("parallel-b",priority=5,project=project)
        jobs=self.rc.claim_verifications(owner,generation=1,token=token,limit=2)
        self.assertEqual({first,second},{j["item_id"] for j in jobs})
        self.assertTrue(all(j["activation_lock_acquired"] is False for j in jobs))
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id IN (?,?)",(first,second)).fetchone()[0])
        before={r["id"]:(r["state"],r["attempt"]) for r in self.db.execute("SELECT id,state,attempt FROM release_items WHERE id IN (?,?)",(first,second))}
        self.assertEqual({first,second},set(before))
        self.assertTrue(all(state=="queued" and attempt==0 for state,attempt in before.values()))
        for job in jobs:
            self.rc.complete_verification(job["verification_id"],owner,1,token=token,evidence=self._verification_evidence(job))
        self.assertEqual(2,self.db.execute("SELECT COUNT(*) FROM release_verification_attempts WHERE state='verified'").fetchone()[0])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks").fetchone()[0])

    def test_frozen_verification_rejects_empty_inventory_and_inventory_digest_substitution(self):
        _,owner,token=self._verification_fixture("exact-test-inventory")
        job=self.rc.claim_verifications(owner,token=token)[0]
        evidence=self._verification_evidence(job)
        evidence["test_inventory"]=[]
        with self.assertRaisesRegex(ValueError,"non-empty exact test-case inventory"):
            self.rc.complete_verification(job["verification_id"],owner,1,token=token,evidence=evidence)
        evidence=self._verification_evidence(job)
        evidence["inventory_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"does not bind"):
            self.rc.complete_verification(job["verification_id"],owner,1,token=token,evidence=evidence)
        row=self.db.execute("SELECT state FROM release_verification_attempts WHERE verification_id=?",(job["verification_id"],)).fetchone()
        self.assertEqual("verifying",row[0])

    def test_verified_candidate_without_independent_gate_cannot_activate_claimant_evidence(self):
        project="verify-activation-project"
        item,owner,token=self._verification_fixture("activation",project=project)
        domains=["repository:org/verify-activation"]
        self.assertIsNone(self.rc.claim_verified_candidate(owner,domains,token=token))
        jobs=self.rc.claim_verifications(owner,token=token)
        self.rc.complete_verification(jobs[0]["verification_id"],owner,1,token=token,evidence=self._verification_evidence(jobs[0]))
        self.assertIsNone(self.rc.claim_verified_candidate(owner,domains,token=token))
        self.assertEqual(("queued",0),tuple(self.db.execute("SELECT state,attempt FROM release_items WHERE id=?",(item,)).fetchone()))
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])

    def test_coordinator_evidence_boundary_is_explicitly_injected_and_defaults_to_deny(self):
        self.assertIsNone(self.rc.evidence_ledger.evidence_boundary)
        boundary=object()
        db=sqlite3.connect(":memory:",isolation_level=None)
        injected=ReleaseCoordinator(db,evidence_boundary=boundary)
        self.assertIs(boundary,injected.evidence_ledger.evidence_boundary)
        db.close()

    def test_verified_candidate_fences_frozen_verification_to_current_generation(self):
        from unittest.mock import Mock
        project="verify-generation-fence-project"
        item,owner,token=self._verification_fixture("generation-fence",project=project)
        job=self.rc.claim_verifications(owner,token=token)[0]
        self.rc.complete_verification(job["verification_id"],owner,1,token=token,evidence=self._verification_evidence(job))
        requirements={"stages":["source_review","hosted_verification","integration_acceptance"],"require_independent":True,
            "max_age_seconds":3600,"not_applicable_allowed":[],"requirement_ids":["101","102","103"]}
        self.rc.configure_evidence_gate(project,version="verify-v1",requirements=requirements)
        # Model a pre-existing/corrupt frozen row: the normal ledger trigger
        # prevents this mutation, so remove it only inside this disposable DB.
        self.db.execute("DROP TRIGGER release_verification_frozen_update")
        self.db.execute("UPDATE release_verification_attempts SET generation=2 WHERE verification_id=?",(job["verification_id"],))
        self.db.execute("CREATE TRIGGER release_verification_frozen_update BEFORE UPDATE ON release_verification_attempts WHEN OLD.state='verified' BEGIN SELECT RAISE(ABORT,'verified candidate evidence is immutable'); END")
        evaluate=Mock(return_value={"state":"PASS","trusted_execution":True,"promotion_eligible":True})
        self.rc.evidence_ledger.evaluate=evaluate
        self.assertIsNone(self.rc.claim_verified_candidate(owner,["repository:org/verify-generation-fence"],token=token))
        evaluate.assert_not_called()
        self.assertEqual(("queued",0),tuple(self.db.execute("SELECT state,attempt FROM release_items WHERE id=?",(item,)).fetchone()))
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])

    def test_explicit_evidence_gate_closes_legacy_activation_claim_path(self):
        project="verify-gated-activation-project"
        item,owner,token=self._verification_fixture("gated-activation",project=project)
        domains=["repository:org/verify-gated-activation"]
        job=self.rc.claim_verifications(owner,token=token)[0]
        self.rc.complete_verification(job["verification_id"],owner,1,token=token,evidence=self._verification_evidence(job))
        requirements={"stages":["source_review","hosted_verification","integration_acceptance"],"require_independent":True,"max_age_seconds":3600,
            "not_applicable_allowed":[],"requirement_ids":["101","102","103"]}
        with self.assertRaisesRegex(ValueError,"must equal"):
            self.rc.configure_evidence_gate(project,version="wrong-policy-version",requirements=requirements)
        self.rc.configure_evidence_gate(project,version="verify-v1",requirements=requirements)
        self.assertIsNone(self.rc.claim(owner,domains,token=token))
        self.assertIsNone(self.rc.claim_verified_candidate(owner,domains,token=token))
        self.assertEqual(("queued",0),tuple(self.db.execute("SELECT state,attempt FROM release_items WHERE id=?",(item,)).fetchone()))
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id=?",(item,)).fetchone()[0])

    def test_verified_activation_keeps_reviewed_and_verified_candidates_queued_without_evidence_gate(self):
        project="verify-shared-project"
        blocked,owner,token=self._verification_fixture("activation-review-high",priority=1000,project=project)
        ready,_,_=self._verification_fixture("activation-ready-low",priority=-1000,project=project)
        blocked_job=self.rc.claim_verifications(owner,token=token,limit=1)[0]
        self.assertEqual(blocked,blocked_job["item_id"])
        self.rc.review_verification(blocked_job["verification_id"],actor="fixture-operator",reason="verification worker outcome unknown")
        ready_job=self.rc.claim_verifications(owner,token=token,limit=1)[0]
        self.assertEqual(ready,ready_job["item_id"])
        self.rc.complete_verification(ready_job["verification_id"],owner,1,token=token,evidence=self._verification_evidence(ready_job))
        self.assertIsNone(self.rc.claim_verified_candidate(owner,["repository:org/verify-shared"],token=token))
        self.assertEqual(("queued",0),tuple(self.db.execute("SELECT state,attempt FROM release_items WHERE id=?",(blocked,)).fetchone()))
        self.assertEqual("needs_review",self.db.execute("SELECT state FROM release_verification_attempts WHERE item_id=? ORDER BY verification_attempt DESC LIMIT 1",(blocked,)).fetchone()[0])
        self.assertEqual(("queued",0),tuple(self.db.execute("SELECT state,attempt FROM release_items WHERE id=?",(ready,)).fetchone()))
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks WHERE item_id IN (?,?)",(blocked,ready)).fetchone()[0])

    def test_blocked_high_priority_candidate_is_skipped_and_dependencies_are_explicit(self):
        project="verify-shared-project"
        parent,owner,token=self._verification_fixture("dependency-parent",priority=-10,project=project)
        blocked,_,_=self._verification_fixture("dependency-child",priority=1000,dependencies=(parent,),project=project)
        independent,_,_=self._verification_fixture("dependency-independent",priority=1,project=project)
        state=self.rc.verification_eligibility(blocked)
        self.assertEqual(("waiting","dependencies_pending"),(state["state"],state["reason"]))
        job=self.rc.claim_verifications(owner,generation=1,token=token)[0]
        self.assertEqual(independent,job["item_id"])
        self.assertEqual("waiting",self.rc.verification_eligibility(blocked)["state"])

    def test_concurrent_verification_claims_are_serialized_and_do_not_double_lease(self):
        _,owner,token=self._verification_fixture("concurrent")
        second_db=sqlite3.connect(self.path,isolation_level=None,check_same_thread=False,timeout=10)
        second=ReleaseCoordinator(second_db,enabled=True,supervisor_engine=self.engine)
        barrier=threading.Barrier(2); results=[]; errors=[]
        def claim(rc):
            try:
                barrier.wait(timeout=5)
                results.extend(rc.claim_verifications(owner,generation=1,token=token,limit=1))
            except Exception as exc:
                errors.append(exc)
        workers=[threading.Thread(target=claim,args=(rc,)) for rc in (self.rc,second)]
        for worker in workers: worker.start()
        for worker in workers: worker.join(timeout=10)
        second_db.close()
        self.assertEqual([],errors)
        self.assertEqual(1,len(results))
        self.assertEqual(1,self.db.execute("SELECT COUNT(*) FROM release_verification_attempts WHERE state='verifying'").fetchone()[0])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks").fetchone()[0])

    def test_dependency_cycle_is_blocked_even_if_legacy_rows_are_mutated(self):
        project="verify-shared-project"
        first,_,_=self._verification_fixture("cycle-first",project=project)
        second,_,_=self._verification_fixture("cycle-second",dependencies=(first,),project=project)
        self.db.execute("UPDATE release_items SET dependencies=? WHERE id=?",(json.dumps([second]),first))
        self.assertEqual("dependency_cycle",self.rc.verification_eligibility(first)["reason"])
        self.assertEqual("dependency_cycle",self.rc.verification_eligibility(second)["reason"])

    def test_verification_rejects_stale_evidence_and_hold_and_never_replays_lease(self):
        item,owner,token=self._verification_fixture("stale")
        job=self.rc.claim_verifications(owner,generation=1,token=token)[0]
        evidence=self._verification_evidence(job); evidence["base_sha"]="e"*40
        with self.assertRaisesRegex(ValueError,"stale or bound"):
            self.rc.complete_verification(job["verification_id"],owner,1,token=token,evidence=evidence)
        self.rc.set_hold(item,actor="fixture-operator",reason="review hold")
        with self.assertRaisesRegex(ValueError,"policy changed or HOLD"):
            self.rc.complete_verification(job["verification_id"],owner,1,token=token,evidence=self._verification_evidence(job))
        self.assertEqual("verifying",self.db.execute("SELECT state FROM release_verification_attempts WHERE verification_id=?",(job["verification_id"],)).fetchone()[0])
        self.assertEqual([],self.rc.claim_verifications(owner,generation=1,token=token))
        self.rc.set_hold(item,actor="fixture-operator")
        self.rc.review_verification(job["verification_id"],actor="fixture-operator",reason="worker outcome unavailable after restart")
        restarted=ReleaseCoordinator(self.db,enabled=True,supervisor_engine=self.engine)
        self.assertEqual("needs_review",self.db.execute("SELECT state FROM release_verification_attempts WHERE verification_id=?",(job["verification_id"],)).fetchone()[0])
        self.assertEqual([],restarted.claim_verifications(owner,generation=1,token=token))
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_locks").fetchone()[0])


if __name__ == "__main__": unittest.main()
