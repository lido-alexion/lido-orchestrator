import hashlib
import asyncio
import sqlite3
import tempfile
import threading
import unittest
import json
import pathlib
import subprocess
import sys
import time
import uuid

from lido_orchestrator.release_evidence import QAOutcomeAcknowledgementUnavailable, QAOutcomePendingOuterTransaction, ReleaseEvidenceLedger, digest


def h(value):
    return hashlib.sha256(value.encode()).hexdigest()


def re_full_sha(value):
    return type(value) is str and len(value)==64 and all(ch in "0123456789abcdef" for ch in value)


def recover_consumption_in_new_process(db_path, consumption_id):
    """Reopen a disposable on-disk ledger in a separate interpreter process."""
    code = (
        "import json, sqlite3, sys\n"
        "from lido_orchestrator.release_evidence import ReleaseEvidenceLedger\n"
        "db = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
        "db.row_factory = sqlite3.Row\n"
        "try:\n"
        " result = ReleaseEvidenceLedger(db).recover_synthetic_consumption(consumption_id=sys.argv[2])\n"
        " print(json.dumps({k: result[k] for k in ('state', 'replay_allowed')}))\n"
        "finally:\n"
        " db.close()\n"
    )
    completed = subprocess.run([sys.executable, "-c", code, str(db_path), consumption_id],
                               text=True, capture_output=True, timeout=10)
    if completed.returncode:
        raise AssertionError(completed.stderr)
    return json.loads(completed.stdout)


def run_consumption_race_process(db_path, mode, request, ready_path, go_path, result_path):
    """Run one deterministic, bounded on-disk consumption race participant."""
    code = r'''import json, pathlib, sqlite3, sys, time
from lido_orchestrator.release_evidence import ReleaseEvidenceLedger
from tests.test_release_evidence import SyntheticEvidenceBoundary
db_path, mode, raw, ready_path, go_path, result_path = sys.argv[1:]
request = json.loads(raw)
ready, go, result = map(pathlib.Path, (ready_path, go_path, result_path))
deadline = time.monotonic() + 8
init_lock = pathlib.Path(go_path + ".init-lock")
while True:
    try:
        init_lock.open("x").close()
        break
    except FileExistsError:
        if time.monotonic() >= deadline: raise SystemExit("schema initialization barrier timed out")
        time.sleep(0.005)
db = sqlite3.connect(db_path, isolation_level=None, timeout=8)
db.row_factory = sqlite3.Row
try:
    ledger = ReleaseEvidenceLedger(db, evidence_boundary=SyntheticEvidenceBoundary(), clock=lambda:1000.0)
finally:
    init_lock.unlink(missing_ok=True)
ready.write_text("ready")
while not go.exists():
    if time.monotonic() >= deadline: raise SystemExit("race barrier timed out")
    time.sleep(0.005)
try:
    if mode == "begin":
        answer = ledger.begin_synthetic_consumption(**request)
    elif mode == "complete":
        answer = ledger.complete_synthetic_consumption(**request)
    else:
        answer = ledger.recover_synthetic_consumption(**request)
    output = {"ok":True, "state":answer.get("state", "intent")}
except ValueError as exc:
    output = {"ok":False, "error":str(exc)}
finally:
    db.close()
result.write_text(json.dumps(output))
'''
    return subprocess.Popen([sys.executable, "-c", code, str(db_path), mode, json.dumps(request),
                             str(ready_path), str(go_path), str(result_path)],
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def wait_for_race_results(processes, ready_paths, go_path, result_paths):
    deadline = time.monotonic() + 8
    while not all(path.exists() for path in ready_paths):
        if time.monotonic() >= deadline:
            for process in processes: process.kill()
            raise AssertionError("race participants did not reach the start barrier")
        time.sleep(0.005)
    go_path.write_text("go")
    for process in processes:
        stdout, stderr = process.communicate(timeout=10)
        if process.returncode:
            raise AssertionError(stderr or stdout)
    return [json.loads(path.read_text()) for path in result_paths]


class SyntheticEvidenceBoundary:
    """Explicit disposable verifier fixture; never wired by the package CLI.

    Deterministic fixture values model an embedding contract for local tests;
    they are not credentials, provider attestations, or a production trust root.
    """
    def verify_execution(self, *, row, result, proof):
        independent=getattr(self,"execution_sources",{}).get(row.get("request_id"))
        if independent is not None:
            expected={k:row.get(k) for k in independent["identity"]}
            return expected==independent["identity"] and result==independent["result"] and proof==independent["proof"]
        return proof == {"fixture": "execution", "request_id": row["request_id"], "item_id": row["item_id"],
            "attempt": row["attempt"], "generation": row["generation"], "authority_generation": row["authority_generation"],
            "candidate_sha256": row["candidate_sha256"], "worker": row["worker"], "session_id": row["session_id"],
            "result_sha256": digest(result)}
    def verify_reviewer(self, *, row, result, proof):
        independent=getattr(self,"reviewer_sources",{}).get(row.get("request_id"))
        if independent is not None:
            expected={k:row.get(k) for k in independent["identity"]}
            return expected==independent["identity"] and result==independent["result"] and proof==independent["proof"]
        return proof == {"fixture": "reviewer", "request_id": row["request_id"], "item_id": row["item_id"],
            "attempt": row["attempt"], "generation": row["generation"], "authority_generation": row["authority_generation"],
            "candidate_sha256": row["candidate_sha256"], "owner": row["owner"], "result_sha256": digest(result)}
    def verify_evidence(self, *, record, stored_sha256):
        return bool(record and stored_sha256 == digest(record))
    def verify_policy(self, *, policy, requirements, stored_sha256):
        base={"stages":["source_review","hosted_verification","integration_acceptance"],
            "require_independent":True,"max_age_seconds":100,"not_applicable_allowed":[],
            "requirement_ids":["7436678066","7436706505","7437430458"]}
        independent_requirements=[base,{**base,"stages":[*base["stages"],"production_acceptance"]}]
        return (policy.get("project_id")=="project-a" and policy.get("version")=="policy-v1"
                and requirements in independent_requirements
                and policy.get("policy_sha256") == stored_sha256 == digest(requirements)
                and policy.get("requirements_json") == json.dumps(requirements,sort_keys=True,separators=(",",":")))
    def verify_artifact(self, *, artifact, candidate, policy, evidence_sha256):
        independent_candidate={"repository":"org/repo","project_id":"project-a","head":"a"*40,
            "base":"b"*40,"tree":"c"*40,"manifest_sha256":h("manifest")}
        base={"stages":["source_review","hosted_verification","integration_acceptance"],
            "require_independent":True,"max_age_seconds":100,"not_applicable_allowed":[],
            "requirement_ids":["7436678066","7436706505","7437430458"]}
        independent_policies=[{"version":"policy-v1","sha256":digest(req)} for req in
            (base,{**base,"stages":[*base["stages"],"production_acceptance"]})]
        return (type(artifact) is dict and artifact.get("id") in {"artifact-source_review","artifact-hosted_verification","artifact-integration_acceptance"}
                and artifact.get("sha256")==h("artifact") and candidate==independent_candidate
                and policy in independent_policies and re_full_sha(evidence_sha256))
    def verify_check_source(self, *, provider, candidate, policy, evidence_sha256):
        independent_candidate={"repository":"org/repo","project_id":"project-a","head":"a"*40,
            "base":"b"*40,"tree":"c"*40,"manifest_sha256":h("manifest")}
        base={"stages":["source_review","hosted_verification","integration_acceptance"],
            "require_independent":True,"max_age_seconds":100,"not_applicable_allowed":[],
            "requirement_ids":["7436678066","7436706505","7437430458"]}
        independent_policies=[{"version":"policy-v1","sha256":digest(req)} for req in
            (base,{**base,"stages":[*base["stages"],"production_acceptance"]})]
        return (getattr(self,"check_source_available",True)
                and provider=={"run_id":"run-9","job_id":"job-2","attempt":1,"check_source":"hosted-ci"}
                and candidate==independent_candidate and policy in independent_policies and re_full_sha(evidence_sha256))
    def verify_accepted_qa(self, *, qa, record):
        return qa["state"] == "accepted" and bool(qa["worker"] and qa["session_id"])
    def verify_recovery(self, *, row, reason, proof):
        return proof == {"fixture":"recovery", "request_id":row["request_id"], "reason":reason}
    def verify_liveness(self, **evidence):
        return True
    def verify_progress(self, *, row, progress):
        previous=json.loads(row["progress_json"])
        old_sequence=previous.get("sequence",0) if type(previous) is dict else 0
        return (getattr(self,"allow_progress",False)
                and type(progress) is dict and type(progress.get("sequence")) is int
                and progress["sequence"] > old_sequence
                and row["state"] == "running" and bool(row["worker"] and row["session_id"]))
    def verify_applicability(self, *, contract, source_evidence, proof):
        return (getattr(self,"allow_applicability",True)
                and proof == {"fixture":"applicability","id":contract["applicability_id"]}
                and source_evidence["record_id"]==contract["source"]["record_id"])
    def verify_promotion_authorization(self, *, evaluation, evaluation_sha256, prior_evaluation_sha256, item_id, attempt, generation, candidate, candidate_sha256, policy_version, policy_sha256, frozen_verification_sha256, proof):
        return (evaluation.get("promotion_eligible") is True and evaluation.get("trusted_execution") is True
                and proof == {"fixture":"promotion-review","sha256":evaluation_sha256,"item_id":item_id,
                    "attempt":attempt,"generation":generation,"candidate_sha256":candidate_sha256,
                    "policy_version":policy_version,"policy_sha256":policy_sha256,
                    "frozen_verification_sha256":frozen_verification_sha256})
    def verify_synthetic_consumption_intent(self, *, authorization, authorization_sha256, proof):
        return proof == {"fixture":"consume-intent","authorization_id":authorization["authorization_id"],"sha256":authorization_sha256}
    def verify_synthetic_consumption_result(self, *, intent, result, proof):
        return proof == {"fixture":"consume-result","consumption_id":intent["consumption_id"],"result_sha256":digest(result)}


class EvidenceBoundaryContractTests(unittest.TestCase):
    def test_synthetic_boundary_covers_every_public_hook_and_unknown_hooks_fail_closed(self):
        from lido_orchestrator.release_evidence import EvidenceBoundary
        expected={
            "verify_policy", "verify_applicability", "verify_promotion_authorization",
            "verify_synthetic_consumption_intent", "verify_synthetic_consumption_result",
            "verify_evidence", "verify_artifact", "verify_check_source", "verify_accepted_qa",
            "verify_liveness", "verify_execution", "verify_reviewer", "verify_progress", "verify_recovery",
        }
        declared={name for name, value in EvidenceBoundary.__dict__.items() if callable(value) and name.startswith("verify_")}
        fixture={name for name in dir(SyntheticEvidenceBoundary) if name.startswith("verify_")}
        self.assertEqual(expected,declared)
        self.assertEqual(expected,fixture)
        ledger=ReleaseEvidenceLedger(sqlite3.connect(":memory:"),evidence_boundary=SyntheticEvidenceBoundary())
        self.assertFalse(ledger._verify_boundary("verify_unknown_hook",record={}))
        self.assertFalse(ledger._verify_boundary("verify_execution",row={},result={},proof={}))

    def test_disposable_source_records_are_distinct_and_bind_policy_tree_artifact_and_check_origin(self):
        boundary=SyntheticEvidenceBoundary()
        candidate={"repository":"org/repo","project_id":"project-a","head":"a"*40,
            "base":"b"*40,"tree":"c"*40,"manifest_sha256":h("manifest")}
        requirements={"stages":["source_review","hosted_verification","integration_acceptance"],
            "require_independent":True,"max_age_seconds":100,"not_applicable_allowed":[],
            "requirement_ids":["7436678066","7436706505","7437430458"]}
        policy={"version":"policy-v1","sha256":digest(requirements)}
        artifact={"id":"artifact-hosted_verification","sha256":h("artifact")}
        provider={"run_id":"run-9","job_id":"job-2","attempt":1,"check_source":"hosted-ci"}
        source_digest=h("independently-reviewed-evidence")
        self.assertTrue(boundary.verify_policy(policy={"project_id":"project-a","version":"policy-v1",
            "policy_sha256":policy["sha256"],"requirements_json":json.dumps(requirements,sort_keys=True,separators=(",",":"))},
            requirements=requirements,stored_sha256=policy["sha256"]))
        self.assertTrue(boundary.verify_artifact(artifact=artifact,candidate=candidate,policy=policy,evidence_sha256=source_digest))
        self.assertTrue(boundary.verify_check_source(provider=provider,candidate=candidate,policy=policy,evidence_sha256=source_digest))
        changed_tree={**candidate,"tree":"d"*40}
        self.assertFalse(boundary.verify_artifact(artifact=artifact,candidate=changed_tree,policy=policy,evidence_sha256=source_digest))
        self.assertFalse(boundary.verify_artifact(artifact={**artifact,"sha256":h("claimant-artifact")},candidate=candidate,policy=policy,evidence_sha256=source_digest))
        self.assertFalse(boundary.verify_check_source(provider={**provider,"run_id":"claimant-run"},candidate=candidate,policy=policy,evidence_sha256=source_digest))

    def test_disposable_execution_and_reviewer_records_reject_claimant_substitution(self):
        boundary=SyntheticEvidenceBoundary()
        identity={"request_id":"qa-independent-7","item_id":"item-a","attempt":2,"generation":3,
            "authority_generation":4,"candidate_sha256":h("candidate"),"worker":"worker-a","session_id":"session-a"}
        result={"outcome":"terminal_success","result_id":"fixture-result-7"}
        execution_proof={"fixture":"independent-execution","source_id":"execution-source-7","result_sha256":digest(result)}
        reviewer_identity={**identity,"owner":"qa-reviewer"}
        reviewer_proof={"fixture":"independent-reviewer","source_id":"reviewer-source-7","result_sha256":digest(result)}
        boundary.execution_sources={identity["request_id"]:{"identity":identity,"result":result,"proof":execution_proof}}
        boundary.reviewer_sources={identity["request_id"]:{"identity":reviewer_identity,"result":result,"proof":reviewer_proof}}
        self.assertTrue(boundary.verify_execution(row=identity,result=result,proof=execution_proof))
        self.assertTrue(boundary.verify_reviewer(row=reviewer_identity,result=result,proof=reviewer_proof))
        self.assertFalse(boundary.verify_execution(row={**identity,"worker":"claimant-worker"},result=result,proof=execution_proof))
        self.assertFalse(boundary.verify_reviewer(row=reviewer_identity,result={**result,"result_id":"claimant-result"},proof=reviewer_proof))


class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.now = [1000.0]
        self.db = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.boundary=SyntheticEvidenceBoundary()
        self.ledger = ReleaseEvidenceLedger(self.db, clock=lambda: self.now[0], evidence_boundary=self.boundary)
        self.candidate = {"repository":"org/repo","project_id":"project-a","head":"a"*40,"base":"b"*40,"tree":"c"*40,"manifest_sha256":h("manifest")}
        self.requirements = {"stages":["source_review","hosted_verification","integration_acceptance"],
            "require_independent":True,"max_age_seconds":100,"not_applicable_allowed":[],
            "requirement_ids":["7436678066","7436706505","7437430458"]}
        self.policy_sha = self.ledger.set_gate_policy("project-a",version="policy-v1",requirements=self.requirements)["policy_sha256"]
        self.frozen={"inventory_sha256":h("inventory"),"environment_sha256":h("env"),"config_sha256":h("config"),"dependency_sha256":h("deps"),"tests":[{"name":"synthetic","result":"PASS"}],"artifact_sha256":h("artifact")}
        qa=self.ledger.request_qa(request_id="qa-source",item_id="item-a",attempt=2,generation=3,owner="qa-owner",dependencies=[],stage="source_review",candidate=self.candidate)
        qa=self.ledger.transition_qa(qa["request_id"],expected_state="requested",state="ready",generation=3)
        qa=self.ledger.transition_qa(qa["request_id"],expected_state="ready",state="running",generation=3,worker="independent-worker",session_id="qa-session",liveness="alive")
        self.accept(self.ledger, qa)

    def accept(self, ledger, qa, **changes):
        proofs=self.accept_proofs(ledger,qa)
        proofs.update(changes)
        row=ledger.qa_request(qa["request_id"])
        return ledger.transition_qa(row["request_id"],expected_state="running",state="accepted",generation=row["generation"],authority_generation=row["authority_generation"],**proofs)

    def accept_proofs(self, ledger, qa):
        result={"outcome":"terminal_success","result_id":"fixture-result"}
        row=ledger.qa_request(qa["request_id"])
        proofs={"result":result,"execution_proof":{"fixture":"execution","request_id":row["request_id"],"item_id":row["item_id"],
            "attempt":row["attempt"],"generation":row["generation"],"authority_generation":row["authority_generation"],
            "candidate_sha256":row["candidate_sha256"],"worker":row["worker"],"session_id":row["session_id"],"result_sha256":digest(result)},
            "reviewer_proof":{"fixture":"reviewer","request_id":row["request_id"],"item_id":row["item_id"],
            "attempt":row["attempt"],"generation":row["generation"],"authority_generation":row["authority_generation"],
            "candidate_sha256":row["candidate_sha256"],"owner":row["owner"],"result_sha256":digest(result)}}
        return proofs

    def accepted_qa(self, ledger, request_id, stage, dependencies=()):
        qa=ledger.request_qa(request_id=request_id,item_id="item-a",attempt=2,generation=3,owner="qa-owner",dependencies=list(dependencies),stage=stage,candidate=self.candidate)
        qa=ledger.transition_qa(qa["request_id"],expected_state="requested",state="ready",generation=3)
        qa=ledger.transition_qa(qa["request_id"],expected_state="ready",state="running",generation=3,worker="qa-"+stage,session_id="session-"+stage)
        return self.accept(ledger,qa)

    def tearDown(self):
        self.db.close()

    def test_legacy_consumption_without_operation_binding_blocks_new_consumption(self):
        legacy={"consumption_id":"legacy-consumption","authorization_id":"legacy-auth","state":"intent"}
        body=json.dumps(legacy,sort_keys=True,separators=(",",":"))
        self.db.execute("INSERT INTO release_promotion_consumptions(consumption_id,authorization_id,intent_json,intent_sha256,recorded_at,operation_sha256) VALUES(?,?,?,?,?,NULL)",
            (legacy["consumption_id"],legacy["authorization_id"],body,hashlib.sha256(body.encode()).hexdigest(),self.now[0]))
        with self.assertRaisesRegex(ValueError,"legacy consumption operation binding is unavailable"):
            self.ledger.begin_synthetic_consumption(consumption_id="new-intent",authorization_id="missing",item_id="item-a",
                attempt=1,generation=1,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,
                frozen_verification=self.frozen,proof={})

    def evidence(self, stage, record_id=None, predecessors=(), **changes):
        ev={"record_id":record_id or stage,"item_id":"item-a","stage":stage,"status":"PASS",
            "candidate":dict(self.candidate),"policy":{"version":"policy-v1","sha256":self.policy_sha},
            "requirements":list(self.requirements["requirement_ids"]),
            "reviewer":{"role":"qa-owner","generation":3,"request_id":"qa-source" if stage=="source_review" else "qa-integration","attempt_id":2},
            "test":{"inventory_sha256":h("inventory"),"environment_sha256":h("env"),"config_sha256":h("config"),"dependency_sha256":h("deps"),"tests":list(self.frozen["tests"])},
            "provenance":{"class":"hosted" if stage=="hosted_verification" else "independent","author":"reviewer-x","source":"fixture-independent-review"},
            "provider":{"run_id":"run-9","job_id":"job-2","attempt":1,"check_source":"hosted-ci"},
            "timestamps":{"observed_at":950.0,"expires_at":1100.0},
            "artifact":{"id":"artifact-"+stage,"sha256":h("artifact")},
            "limitations":["synthetic evidence only"],"predecessors":list(predecessors)}
        ev.update(changes)
        return ev

    def test_canonical_replay_is_idempotent_conflict_and_row_mutation_rejected(self):
        ev=self.evidence("source_review")
        first=self.ledger.record(ev); replay=self.ledger.record(ev)
        self.assertFalse(first["duplicate"]); self.assertTrue(replay["duplicate"])
        altered={**ev,"status":"FAIL"}
        with self.assertRaisesRegex(ValueError,"conflicts"):
            self.ledger.record(altered)
        with self.assertRaisesRegex(sqlite3.IntegrityError,"append-only"):
            self.db.execute("UPDATE release_evidence_ledger SET status='FAIL'")
        with self.assertRaisesRegex(sqlite3.IntegrityError,"append-only"):
            self.db.execute("DELETE FROM release_evidence_ledger")

    def test_empty_arbitrary_duplicate_failed_or_substituted_test_inventory_is_rejected(self):
        for tests in ([],[{"name":"synthetic","result":"PASS"},{"name":"synthetic","result":"PASS"}],
                      [{"name":"synthetic","result":"FAIL"}]):
            evidence=self.evidence("source_review",record_id="bad-"+str(len(tests))+str(tests))
            evidence["test"]["tests"]=tests
            if tests and tests[0].get("result")=="FAIL": evidence["status"]="PASS"
            with self.assertRaises(ValueError): self.ledger.validate_evidence(evidence)
        arbitrary=self.evidence("source_review",record_id="arbitrary-inventory")
        arbitrary["test"]["tests"]=[{"name":"made-up","result":"PASS"}]
        self.ledger.record(arbitrary)
        result=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",result["state"])

    def test_frozen_environment_artifact_and_test_bindings_are_exact(self):
        source=self.evidence("source_review")
        self.ledger.record(source)
        for key,value in (("environment_sha256",h("substitution")),("artifact_sha256",h("other")),("tests",[{"name":"other","result":"PASS"}])):
            changed=dict(self.frozen); changed[key]=value
            result=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=changed)
            self.assertEqual("BLOCKED",result["state"])

    def test_missing_candidate_identity_cannot_match_missing_qa_digest(self):
        result=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=None,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",result["state"])
        self.assertEqual("candidate_identity_unavailable_or_malformed",result["reason"])
        self.assertFalse(result["promotion_authorized"])
        row=self.db.execute("SELECT decision_json,decision_sha256 FROM release_evidence_decisions WHERE decision_id=?",(result["decision_id"],)).fetchone()
        self.assertEqual(hashlib.sha256(row["decision_json"].encode()).hexdigest(),row["decision_sha256"])
        with self.assertRaisesRegex(sqlite3.IntegrityError,"append-only"):
            self.db.execute("UPDATE release_evidence_decisions SET decision_json='{}' WHERE decision_id=?",(result["decision_id"],))

    def test_malformed_persisted_policy_json_returns_structured_block(self):
        self.db.execute("DROP TRIGGER release_evidence_gate_policy_no_update")
        self.db.execute("UPDATE release_evidence_gate_policy SET requirements_json=? WHERE project_id='project-a'",('{"stages":"not-a-list"}',))
        result=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",result["state"])
        self.assertEqual("persisted_gate_policy_malformed_or_digest_mismatch",result["reason"])
        self.assertEqual("release_policy_persisted_json_invalid",result["defects"][0]["code"])
        self.db.execute("UPDATE release_evidence_gate_policy SET requirements_json=? WHERE project_id='project-a'",(
            json.dumps({"stages":[{}],"require_independent":True,"max_age_seconds":100,"not_applicable_allowed":[],"requirement_ids":["1"]}),))
        structured=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",structured["state"])
        self.assertEqual("persisted_gate_policy_malformed_or_digest_mismatch",structured["reason"])

    def test_malformed_persisted_evidence_and_qa_dependency_json_fail_closed(self):
        row=self.ledger.record(self.evidence("source_review"))
        self.db.execute("DROP TRIGGER release_evidence_immutable_update")
        self.db.execute("UPDATE release_evidence_ledger SET evidence_json=? WHERE record_id='source_review'",('{"bad":NaN}',))
        result=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",result["state"])
        self.assertIn("release_evidence_persisted_record_invalid",{d["code"] for d in result["defects"]})
        req=self.ledger.request_qa(request_id="malformed-deps",item_id="malformed-item",attempt=1,generation=1,owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.db.execute("UPDATE release_qa_requests SET dependency_json='not-json' WHERE request_id=?",(req["request_id"],))
        progress_req=self.ledger.request_qa(request_id="malformed-progress",item_id="progress-item",attempt=1,generation=1,owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.db.execute("UPDATE release_qa_requests SET progress_json='NaN' WHERE request_id=?",(progress_req["request_id"],))
        scan=self.ledger.scan_qa()
        found=next(x for x in scan["items"] if x["request_id"]==req["request_id"])
        self.assertEqual("malformed_persisted_dependencies",found["classification"])
        self.assertFalse(found["defect"]["replay_allowed"])
        found_progress=next(x for x in scan["items"] if x["request_id"]==progress_req["request_id"])
        self.assertEqual("malformed_persisted_progress",found_progress["classification"])
        scheduled=self.ledger.schedule_qa(limit=100)
        self.assertEqual([],scheduled["ready"])
        self.assertEqual({"qa_dependency_json_invalid","qa_progress_json_invalid"},{x["code"] for x in scheduled["defects"]})

    def test_cross_item_applicability_is_exact_immutable_and_verifier_gated(self):
        source=self.evidence("source_review",record_id="source-for-reuse")
        recorded=self.ledger.record(source)
        target={"item_id":"item-b","attempt":8,"generation":9,"candidate":dict(self.candidate),
            "policy":{"version":"policy-v1","sha256":self.policy_sha},
            "requirements_sha256":digest(self.requirements["requirement_ids"]),
            "frozen_verification_sha256":digest(self.frozen)}
        contract={"applicability_id":"reuse-1","source":{"item_id":"item-a","record_id":source["record_id"],"evidence_sha256":recorded["evidence_sha256"]},
            "target":target,"artifact_sha256":source["artifact"]["sha256"],"provenance_sha256":digest(source["provenance"]),
            "freshness":dict(source["timestamps"])}
        proof={"fixture":"applicability","id":"reuse-1"}
        first=self.ledger.record_applicability(contract,proof=proof)
        second=self.ledger.record_applicability(contract,proof=proof)
        self.assertFalse(first["duplicate"]); self.assertTrue(second["duplicate"])
        result=self.ledger.evaluate(item_id="item-b",attempt=8,generation=9,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("PASS",result["stages"]["source_review"]["state"])
        self.boundary.allow_applicability=False
        revoked=self.ledger.evaluate(item_id="item-b",attempt=8,generation=9,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",revoked["stages"]["source_review"]["state"])
        self.boundary.allow_applicability=True
        wrong={**self.candidate,"head":"d"*40}
        mismatched=self.ledger.evaluate(item_id="item-b",attempt=8,generation=9,candidate=wrong,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",mismatched["stages"]["source_review"]["state"])
        for field,value in (("candidate",wrong),("requirements_sha256",h("other-requirements")),
                ("policy",{"version":"other-policy","sha256":h("other-policy")})):
            bad_target={**target,field:value}
            bad_contract={**contract,"applicability_id":"bad-"+field,"target":bad_target}
            with self.assertRaises(ValueError): self.ledger.record_applicability(bad_contract,proof={"fixture":"applicability","id":bad_contract["applicability_id"]})
        for field,value in (("artifact_sha256",h("other-artifact")),("provenance_sha256",h("other-provenance")),
                ("freshness",{"observed_at":949.0,"expires_at":1100.0})):
            bad_contract={**contract,"applicability_id":"bad-"+field,field:value}
            with self.assertRaises(ValueError): self.ledger.record_applicability(bad_contract,proof={"fixture":"applicability","id":bad_contract["applicability_id"]})
        stale_target={**target,"item_id":"item-c","frozen_verification_sha256":h("other-frozen-verification")}
        stale_contract={**contract,"applicability_id":"stale-frozen","target":stale_target}
        self.ledger.record_applicability(stale_contract,proof={"fixture":"applicability","id":"stale-frozen"})
        stale_eval=self.ledger.evaluate(item_id="item-c",attempt=8,generation=9,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",stale_eval["stages"]["source_review"]["state"])
        with self.assertRaisesRegex(sqlite3.IntegrityError,"append-only"):
            self.db.execute("DELETE FROM release_evidence_applicability WHERE applicability_id='reuse-1'")

    def test_promotion_authorization_re_evaluates_expiry_bindings_and_eligibility(self):
        stale={"item_id":"item-a","attempt":2,"generation":3,"state":"PASS","promotion_eligible":False}
        body=json.dumps(stale,sort_keys=True,separators=(",",":"))
        sha=hashlib.sha256(body.encode()).hexdigest()
        self.db.execute("INSERT INTO release_evidence_decisions VALUES(?,?,?,?,?,?,?,?,?)",("fake-pass","item-a",2,3,digest(self.candidate),self.policy_sha,body,sha,self.now[0]))
        args=dict(evaluation_decision_id="fake-pass",item_id="item-a",attempt=2,generation=3,candidate=self.candidate,
                  policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        denied=self.ledger.authorize_promotion(authorization_id="auth-denied",**args,proof={"caller":"authorize"})
        self.assertEqual("DENIED",denied["state"]); self.assertFalse(denied["promotion_authorized"])

        source=self.evidence("source_review")
        hosted=self.evidence("hosted_verification")
        self.accepted_qa(self.ledger,"qa-hosted-auth","hosted_verification")
        qa=self.ledger.request_qa(request_id="qa-integration",item_id="item-a",attempt=2,generation=3,owner="qa-owner",dependencies=["qa-source","qa-hosted-auth"],stage="integration_acceptance",candidate=self.candidate)
        self.ledger.transition_qa(qa["request_id"],expected_state="requested",state="ready",generation=3)
        self.ledger.transition_qa(qa["request_id"],expected_state="ready",state="running",generation=3,worker="qa-worker",session_id="qa-integration",liveness="alive")
        self.accept(self.ledger,qa)
        integration=self.evidence("integration_acceptance",predecessors=[source["record_id"],hosted["record_id"]])
        for ev in (source,hosted,integration): self.ledger.record(ev)
        evaluated=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertTrue(evaluated["promotion_eligible"]); self.assertTrue(evaluated["trusted_execution"])
        # A prior PASS cannot survive evidence expiry at authorization time.
        self.now[0]=1200.0
        proof={"fixture":"promotion-review","sha256":digest({k:v for k,v in evaluated.items() if k not in {"decision_id","decision_sha256","promotion_authorized"}}),
            "item_id":"item-a","attempt":2,"generation":3,"candidate_sha256":digest(self.candidate),"policy_version":"policy-v1",
            "policy_sha256":self.policy_sha,"frozen_verification_sha256":digest(self.frozen)}
        expired=self.ledger.authorize_promotion(authorization_id="auth-expired",evaluation_decision_id=evaluated["decision_id"],item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen,proof=proof)
        self.assertEqual("DENIED",expired["state"])

        self.now[0]=1000.0
        current=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        fresh_eval={k:v for k,v in current.items() if k not in {"decision_id","decision_sha256","promotion_authorized"}}
        proof={"fixture":"promotion-review","sha256":digest(fresh_eval),"item_id":"item-a","attempt":2,"generation":3,
            "candidate_sha256":digest(self.candidate),"policy_version":"policy-v1","policy_sha256":self.policy_sha,
            "frozen_verification_sha256":digest(self.frozen)}
        authorized=self.ledger.authorize_promotion(authorization_id="auth-approved",evaluation_decision_id=current["decision_id"],item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen,proof=proof)
        self.assertEqual("AUTHORIZED",authorized["state"]); self.assertTrue(authorized["promotion_authorized"]); self.assertFalse(authorized["promotion_performed"])
        with self.assertRaisesRegex(sqlite3.IntegrityError,"append-only"):
            self.db.execute("UPDATE release_promotion_authorizations SET authorization_json='{}' WHERE authorization_id='auth-approved'")

        intent_proof={"fixture":"consume-intent","authorization_id":"auth-approved","sha256":authorized["authorization_sha256"]}
        consume_args=dict(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",
            policy_sha256=self.policy_sha,frozen_verification=self.frozen,activated=False)
        # Two separate interpreters contend for the same exact on-disk
        # operation behind a deterministic start barrier. Only one intent may
        # be committed even when SQLite is coordinating distinct processes.
        raced_auth=self.ledger.authorize_promotion(authorization_id="auth-race-second",evaluation_decision_id=current["decision_id"],item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen,proof=proof)
        with tempfile.TemporaryDirectory(prefix="lido-consumption-race-") as temporary:
            durable_path=temporary+"/ledger.sqlite3"
            durable=sqlite3.connect(durable_path,isolation_level=None)
            self.db.backup(durable); durable.close()
            race_proof={"fixture":"consume-intent","authorization_id":"auth-approved","sha256":authorized["authorization_sha256"]}
            race_request={**consume_args,"consumption_id":"disk-race-a","authorization_id":"auth-approved","proof":race_proof}
            race_paths=[temporary+"/ready-a",temporary+"/ready-b",temporary+"/go",
                        temporary+"/result-a",temporary+"/result-b"]
            second_race_request={**consume_args,"consumption_id":"disk-race-b","authorization_id":"auth-race-second",
                "proof":{"fixture":"consume-intent","authorization_id":"auth-race-second","sha256":raced_auth["authorization_sha256"]}}
            processes=[run_consumption_race_process(durable_path,"begin",{**race_request,"consumption_id":"disk-race-a"},*race_paths[0:1],race_paths[2],race_paths[3]),
                       run_consumption_race_process(durable_path,"begin",second_race_request,*race_paths[1:2],race_paths[2],race_paths[4])]
            outcomes=wait_for_race_results(processes,[pathlib.Path(x) for x in race_paths[:2]],pathlib.Path(race_paths[2]),[pathlib.Path(x) for x in race_paths[3:]])
            self.assertEqual(1,sum(result["ok"] for result in outcomes),outcomes)
            check=sqlite3.connect(durable_path)
            self.assertEqual(1,check.execute("SELECT COUNT(*) FROM release_promotion_consumptions").fetchone()[0])
            check.close()
        # Named shared-memory SQLite gives two independent connections and real
        # SQLite writer contention without creating a database, journal, or temp
        # directory. A held writer lock is released before the losing operation
        # retries, proving both lock behavior and the durable one-time key.
        memory_uri="file:consumption-"+uuid.uuid4().hex+"?mode=memory&cache=shared"
        conn_a=sqlite3.connect(memory_uri,uri=True,isolation_level=None,timeout=0)
        conn_a.row_factory=sqlite3.Row
        self.db.backup(conn_a)
        ledger_a=ReleaseEvidenceLedger(conn_a,clock=lambda:self.now[0],evidence_boundary=self.boundary)
        conn_b=sqlite3.connect(memory_uri,uri=True,isolation_level=None,timeout=0)
        conn_b.row_factory=sqlite3.Row
        ledger_b=ReleaseEvidenceLedger(conn_b,clock=lambda:self.now[0],evidence_boundary=SyntheticEvidenceBoundary())
        try:
            self.now[0]=1200.0
            with self.assertRaisesRegex(ValueError,"stale, expired, invalidated"):
                ledger_a.begin_synthetic_consumption(consumption_id="consume-expired",authorization_id="auth-approved",proof=intent_proof,**consume_args)
            self.now[0]=1000.0
            conn_b.execute("BEGIN IMMEDIATE")
            with self.assertRaises(sqlite3.OperationalError):
                ledger_a.begin_synthetic_consumption(consumption_id="contended",authorization_id="auth-approved",proof=intent_proof,**consume_args)
            conn_b.rollback()

            intent=ledger_b.begin_synthetic_consumption(consumption_id="consume-once",authorization_id="auth-approved",proof=intent_proof,**consume_args)
            with self.assertRaisesRegex(ValueError,"already consumed"):
                ledger_a.begin_synthetic_consumption(consumption_id="consume-again",authorization_id="auth-approved",proof=intent_proof,**consume_args)
            result={"fixture":"synthetic-ledger-consumption","outcome":"recorded"}
            receipt_proof={"fixture":"consume-result","consumption_id":intent["consumption_id"],"result_sha256":digest(result)}
            completed=ledger_a.complete_synthetic_consumption(consumption_id="consume-once",result=result,proof=receipt_proof)
            self.assertEqual("consumed",completed["state"])
            with self.assertRaisesRegex(ValueError,"ambiguous|terminal"):
                ledger_b.complete_synthetic_consumption(consumption_id="consume-once",result=result,proof=receipt_proof)

            # Non-unique integrity failures must escape unchanged, not be
            # translated into an idempotency conflict.
            conn_a.execute("CREATE TRIGGER injected_unrelated_consumption_integrity BEFORE INSERT ON release_promotion_consumptions BEGIN SELECT RAISE(ABORT,'unrelated integrity failure'); END")
            second_auth=ledger_a.authorize_promotion(authorization_id="auth-second",evaluation_decision_id=current["decision_id"],item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen,proof=proof)
            second_intent_proof={"fixture":"consume-intent","authorization_id":"auth-second","sha256":second_auth["authorization_sha256"]}
            with self.assertRaisesRegex(sqlite3.IntegrityError,"unrelated integrity"):
                ledger_a.begin_synthetic_consumption(consumption_id="unrelated-trigger",authorization_id="auth-second",proof=second_intent_proof,**consume_args)
            conn_a.execute("DROP TRIGGER injected_unrelated_consumption_integrity")
            with self.assertRaisesRegex(ValueError,"already consumed"):
                ledger_b.begin_synthetic_consumption(consumption_id="consume-interrupted",authorization_id="auth-second",proof=second_intent_proof,**consume_args)

            # An activation-bound operation has a different exact operation
            # identity and is left unresolved to exercise fail-closed recovery.
            active_eval=ledger_a.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen,activated=True)
            active_proof={"fixture":"promotion-review","sha256":digest({k:v for k,v in active_eval.items() if k not in {"decision_id","decision_sha256","promotion_authorized"}}),
                "item_id":"item-a","attempt":2,"generation":3,"candidate_sha256":digest(self.candidate),
                "policy_version":"policy-v1","policy_sha256":self.policy_sha,"frozen_verification_sha256":digest(self.frozen)}
            active_auth=ledger_a.authorize_promotion(authorization_id="auth-active",evaluation_decision_id=active_eval["decision_id"],item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen,activated=True,proof=active_proof)
            active_intent_proof={"fixture":"consume-intent","authorization_id":"auth-active","sha256":active_auth["authorization_sha256"]}
            active_args={**consume_args,"activated":True}
            ledger_b.begin_synthetic_consumption(consumption_id="connection-loss",authorization_id="auth-active",proof=active_intent_proof,**active_args)

            # Persist the unresolved intent to a disposable on-disk database,
            # then recover it from two fresh interpreter processes. This checks
            # process restart and durable no-replay disposition, not power loss.
            with tempfile.TemporaryDirectory(prefix="lido-release-evidence-") as temporary:
                durable_path=temporary+"/ledger.sqlite3"
                durable=sqlite3.connect(durable_path,isolation_level=None)
                conn_a.backup(durable)
                durable.close()
                result={"fixture":"synthetic-ledger-consumption","outcome":"recorded"}
                completion_proof={"fixture":"consume-result","consumption_id":"connection-loss","result_sha256":digest(result)}
                paths=[temporary+"/ready-recover",temporary+"/ready-complete",temporary+"/go",
                       temporary+"/result-recover",temporary+"/result-complete"]
                processes=[run_consumption_race_process(durable_path,"recover",{"consumption_id":"connection-loss"},
                            pathlib.Path(paths[0]),pathlib.Path(paths[2]),pathlib.Path(paths[3])),
                           run_consumption_race_process(durable_path,"complete",{"consumption_id":"connection-loss","result":result,"proof":completion_proof},
                            pathlib.Path(paths[1]),pathlib.Path(paths[2]),pathlib.Path(paths[4]))]
                outcomes=wait_for_race_results(processes,[pathlib.Path(x) for x in paths[:2]],pathlib.Path(paths[2]),[pathlib.Path(x) for x in paths[3:]])
                self.assertEqual(1,sum(result["ok"] for result in outcomes),outcomes)
                check=sqlite3.connect(durable_path)
                terminal=check.execute("SELECT state,COUNT(*) FROM release_promotion_consumption_events WHERE consumption_id='connection-loss' AND state IN ('consumed','needs_review') GROUP BY state").fetchall()
                self.assertEqual(1,sum(count for _,count in terminal),terminal)
                check.close()

            # Closing and reopening one connection simulates connection loss;
            # conn_b keeps the shared database alive, so this is not process
            # restart or durable on-disk recovery.
            conn_a.close()
            conn_a=sqlite3.connect(memory_uri,uri=True,isolation_level=None,timeout=0)
            conn_a.row_factory=sqlite3.Row
            ledger_a=ReleaseEvidenceLedger(conn_a,clock=lambda:self.now[0],evidence_boundary=self.boundary)
            recovered=ledger_a.recover_synthetic_consumption(consumption_id="connection-loss")
            self.assertEqual("needs_review",recovered["state"])
            self.assertFalse(recovered["replay_allowed"])

            # Reproduce the reported corruption: keep the intent JSON and its
            # digest valid while changing only the indexed operation column to
            # another valid SHA. Admission, completion, and recovery must each
            # reject it without attempting repair.
            conn_a.execute("DROP TRIGGER release_promotion_consumption_no_update")
            conn_a.execute("UPDATE release_promotion_consumptions SET operation_sha256=? WHERE consumption_id='consume-once'",("f"*64,))
            with self.assertRaisesRegex(ValueError,"operation binding.*mismatched"):
                ledger_a.begin_synthetic_consumption(consumption_id="replay-after-column-tamper",authorization_id="auth-second",proof=second_intent_proof,**consume_args)
            with self.assertRaisesRegex(ValueError,"operation binding.*mismatched"):
                ledger_a.complete_synthetic_consumption(consumption_id="consume-once",result={"fixture":"late"},proof={})
            with self.assertRaisesRegex(ValueError,"operation binding.*mismatched"):
                ledger_b.recover_synthetic_consumption(consumption_id="consume-once")

            # Tampering with a terminal receipt is detected and cannot be
            # repaired by recovery.
            conn_a.execute("DROP TRIGGER release_promotion_consumption_event_no_update")
            conn_a.execute("UPDATE release_promotion_consumption_events SET event_json='{}' WHERE consumption_id='consume-once'")
            with self.assertRaisesRegex(ValueError,"malformed or digest-mismatched"):
                ledger_b.recover_synthetic_consumption(consumption_id="consume-once")
        finally:
            conn_a.close()
            conn_b.close()
        substitutions=(
            {**consume_args,"candidate":{**self.candidate,"head":"d"*40}},
            {**consume_args,"policy_version":"policy-other"},
            {**consume_args,"policy_sha256":"0"*64},
            {**consume_args,"attempt":3},
            {**consume_args,"generation":4},
            {**consume_args,"activated":True},
        )
        for index,substitution in enumerate(substitutions):
            with self.assertRaisesRegex(ValueError,"exact candidate"):
                self.ledger.begin_synthetic_consumption(consumption_id="consume-substituted-"+str(index),authorization_id="auth-approved",proof=intent_proof,**substitution)
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_promotion_consumptions").fetchone()[0])
        self.now[0]=1000.0

    def test_hosted_provenance_cannot_satisfy_independent_source_review(self):
        hosted_as_source=self.evidence("source_review",provenance={"class":"hosted","author":"ci","source":"ci"})
        self.ledger.record(hosted_as_source)
        result=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",result["state"])

    def test_production_acceptance_is_waiting_until_activation_and_dag_requires_both_branches(self):
        policy={**self.requirements,"stages":["source_review","hosted_verification","integration_acceptance","production_acceptance"]}
        other_db=sqlite3.connect(":memory:",isolation_level=None); other_db.row_factory=sqlite3.Row
        other=ReleaseEvidenceLedger(other_db,clock=lambda:self.now[0],evidence_boundary=SyntheticEvidenceBoundary())
        policy_sha=other.set_gate_policy("project-a",version="policy-v1",requirements=policy)["policy_sha256"]
        self.policy_sha=policy_sha
        qa_source=other.request_qa(request_id="qa-source",item_id="item-a",attempt=2,generation=3,owner="qa-owner",dependencies=[],stage="source_review",candidate=self.candidate)
        other.transition_qa(qa_source["request_id"],expected_state="requested",state="ready",generation=3)
        other.transition_qa(qa_source["request_id"],expected_state="ready",state="running",generation=3,worker="qa",session_id="source-session",liveness="alive")
        self.accept(other, qa_source)
        # A production PASS record cannot complete the pre-activation gate.
        source=self.evidence("source_review")
        hosted=self.evidence("hosted_verification")
        self.accepted_qa(other,"qa-hosted","hosted_verification")
        qa=other.request_qa(request_id="qa-integration",item_id="item-a",attempt=2,generation=3,owner="qa-owner",dependencies=["qa-source","qa-hosted"],stage="integration_acceptance",candidate=self.candidate)
        other.transition_qa(qa["request_id"],expected_state="requested",state="ready",generation=3)
        other.transition_qa(qa["request_id"],expected_state="ready",state="running",generation=3,worker="qa",session_id="session",liveness="alive")
        self.accept(other, qa)
        integration=self.evidence("integration_acceptance",predecessors=[source["record_id"],hosted["record_id"]])
        production=self.evidence("production_acceptance",record_id="production",predecessors=[integration["record_id"]])
        for ev in (source,hosted,integration,production): other.record(ev)
        before=other.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=policy_sha,frozen_verification=self.frozen,activated=False)
        self.assertEqual("BLOCKED",before["state"])
        self.assertEqual("activation_not_observed",before["stages"]["production_acceptance"]["reason"])
        after=other.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=policy_sha,frozen_verification=self.frozen,activated=True)
        self.assertEqual("BLOCKED",after["state"])  # Production requires independent QA and exact activation evidence.
        other_db.close()

    def test_complete_cross_stage_gate_and_substitution_rejection(self):
        source=self.evidence("source_review")
        hosted=self.evidence("hosted_verification")
        self.accepted_qa(self.ledger,"qa-hosted","hosted_verification")
        qa=self.ledger.request_qa(request_id="qa-integration",item_id="item-a",attempt=2,generation=3,owner="qa-owner",dependencies=["qa-source","qa-hosted"],stage="integration_acceptance",candidate=self.candidate)
        self.ledger.transition_qa(qa["request_id"],expected_state="requested",state="ready",generation=3)
        self.ledger.transition_qa(qa["request_id"],expected_state="ready",state="running",generation=3,worker="qa-worker",session_id="qa-integration-session",liveness="alive")
        self.accept(self.ledger, qa)
        integration=self.evidence("integration_acceptance",predecessors=[source["record_id"],hosted["record_id"]])
        for ev in (source,hosted,integration): self.ledger.record(ev)
        good=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("PASS",good["state"])
        self.boundary.check_source_available=False
        revoked=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",revoked["state"])
        self.boundary.check_source_available=True
        other=sqlite3.connect(":memory:",isolation_level=None); other.row_factory=sqlite3.Row
        missing=ReleaseEvidenceLedger(other,clock=lambda:self.now[0])
        missing.set_gate_policy("project-a",version="policy-v1",requirements=self.requirements)
        missing.record(source); missing.record(integration)
        # Integration evidence cannot substitute for the absent hosted stage.
        bad=missing.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",bad["state"])
        other.close()

    def test_evaluator_requires_exact_predecessor_edges(self):
        source=self.evidence("source_review")
        hosted=self.evidence("hosted_verification")
        self.accepted_qa(self.ledger,"qa-hosted-exact-edges","hosted_verification")
        qa=self.ledger.request_qa(request_id="qa-integration-exact-edges",item_id="item-a",attempt=2,generation=3,owner="qa-owner",dependencies=["qa-source","qa-hosted-exact-edges"],stage="integration_acceptance",candidate=self.candidate)
        self.ledger.transition_qa(qa["request_id"],expected_state="requested",state="ready",generation=3)
        self.ledger.transition_qa(qa["request_id"],expected_state="ready",state="running",generation=3,worker="qa-worker",session_id="qa-integration-session")
        self.accept(self.ledger,qa)
        integration=self.evidence("integration_acceptance",predecessors=[source["record_id"],hosted["record_id"],"unrelated-predecessor"],reviewer={"role":"qa-owner","generation":3,"request_id":qa["request_id"],"attempt_id":2})
        for ev in (source,hosted,integration): self.ledger.record(ev)
        result=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",result["state"])
        self.assertEqual("dag_predecessors_not_exact",result["stages"]["integration_acceptance"]["reason"])
        self.assertEqual({"stage":"integration_acceptance","code":"release_dag_predecessors_not_exact","severity":"blocked","action":"review_exact_predecessor_edges","replay_allowed":False},result["defects"][0])
        duplicate=self.evidence("integration_acceptance",record_id="duplicate-edge",predecessors=[source["record_id"],source["record_id"],hosted["record_id"]])
        with self.assertRaisesRegex(ValueError,"duplicate predecessor"):
            self.ledger.validate_evidence(duplicate)

    def test_author_only_candidate_policy_and_stale_evidence_fail_closed(self):
        author=self.evidence("source_review",provenance={"class":"author","author":"candidate-author","source":"self-test"})
        self.ledger.record(author)
        result=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",result["state"])
        independent=self.evidence("source_review")
        independent["record_id"]="fresh-source"
        independent["timestamps"]={"observed_at":800.0,"expires_at":900.0}
        self.ledger.record(independent)
        stale=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",stale["state"])
        wrong={**self.candidate,"head":"d"*40}
        substituted=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=wrong,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",substituted["state"])

    def test_policy_digest_attempt_generation_and_requirement_ids_are_exact(self):
        self.ledger.record(self.evidence("source_review"))
        self.assertEqual("BLOCKED",self.ledger.evaluate(item_id="item-a",attempt=1,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)["state"])
        self.assertEqual("BLOCKED",self.ledger.evaluate(item_id="item-a",attempt=2,generation=4,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)["state"])
        self.assertEqual("BLOCKED",self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256="0"*64,frozen_verification=self.frozen)["state"])
        wrong=self.evidence("source_review",record_id="wrong-requirements",requirements=["7436678066"])
        self.ledger.record(wrong)
        self.assertEqual("BLOCKED",self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)["state"])

    def test_two_current_rows_for_one_stage_are_ambiguous(self):
        self.ledger.record(self.evidence("source_review",record_id="source-one"))
        self.ledger.record(self.evidence("source_review",record_id="source-two"))
        result=self.ledger.evaluate(item_id="item-a",attempt=2,generation=3,candidate=self.candidate,policy_version="policy-v1",policy_sha256=self.policy_sha,frozen_verification=self.frozen)
        self.assertEqual("BLOCKED",result["state"])
        self.assertEqual("conflicting_stage_evidence",result["stages"]["source_review"]["reason"])

    def test_gate_policy_is_opt_in_and_cannot_silently_migrate_or_rewrite(self):
        row=self.db.execute("SELECT COUNT(*) FROM release_evidence_gate_policy").fetchone()[0]
        self.assertEqual(1,row)
        with self.assertRaisesRegex(ValueError,"immutable"):
            self.ledger.set_gate_policy("project-a",version="policy-v2",requirements=self.requirements)
        with self.assertRaisesRegex(ValueError,"replay conflicts"):
            self.ledger.set_gate_policy("project-a",version="policy-v1",requirements={**self.requirements,"max_age_seconds":101})

    def test_cli_info_advertises_json_commands_and_disabled_defaults(self):
        result=subprocess.run([sys.executable,"-m","lido_orchestrator","info"],text=True,capture_output=True,timeout=10)
        self.assertEqual(0,result.returncode,result.stderr)
        data=json.loads(result.stdout)
        commands=" ".join(data["commands"])
        self.assertIn("release enqueue|claim|verify-claim",commands)
        for command in ("evidence-policy","evidence-record","evidence-evaluate","qa-request","qa-transition","qa-heartbeat","qa-scan"):
            self.assertIn(command,commands)
        self.assertIn("disabled until explicit per-project evidence-policy",data["defaults"]["release_evidence_gate"])
        help_result=subprocess.run([sys.executable,"-m","lido_orchestrator","release","qa-request","--help"],text=True,capture_output=True,timeout=10)
        self.assertEqual(0,help_result.returncode,help_result.stderr)
        self.assertIn("--stage",help_result.stdout); self.assertIn("--candidate",help_result.stdout)

    def test_qa_lifecycle_is_fenced_and_liveness_stays_unknown(self):
        req=self.ledger.request_qa(request_id="qa-lifecycle-test",item_id="item-a",attempt=2,generation=3,owner="qa-owner",dependencies=[],stage="source_review",candidate=self.candidate)
        self.assertEqual("requested",req["state"]); self.assertEqual("unknown",req["liveness"])
        req=self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=3)
        req=self.ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=3,worker="worker-1",session_id="session-1",progress={"tests_done":1},liveness="alive")
        self.assertEqual("alive",req["liveness"]); self.assertEqual("session-1",req["session_id"])
        with self.assertRaisesRegex(ValueError,"fence mismatch"):
            self.ledger.transition_qa(req["request_id"],expected_state="running",state="accepted",generation=2,liveness="alive")
        with self.assertRaisesRegex(ValueError,"invalid QA request transition"):
            self.ledger.transition_qa(req["request_id"],expected_state="running",state="ready",generation=3)
        done=self.ledger.transition_qa(req["request_id"],expected_state="running",state="blocked",generation=3,liveness="unknown",progress={"reason":"dependency_pending"})
        self.assertEqual("blocked",done["state"])
        self.assertGreaterEqual(done["age_seconds"],0)
        self.now[0]+=2
        scan=self.ledger.scan_qa(limit=10,stalled_after=1)
        self.assertEqual("stalled",scan["items"][0]["classification"])
        self.assertEqual([],scan["items"][0]["dependencies"])
        self.assertFalse(scan["execution_authorized"])
        with self.assertRaises(ValueError): self.ledger.scan_qa(limit=101)

    def test_qa_acceptance_fences_identity_and_requires_injected_terminal_provenance(self):
        req=self.ledger.request_qa(request_id="qa-proof",item_id="item-a",attempt=2,generation=3,authority_generation=7,owner="qa-owner",dependencies=[],stage="source_review",candidate=self.candidate)
        req=self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=3,authority_generation=7)
        req=self.ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=3,authority_generation=7,worker="worker-A",session_id="session-A",liveness="alive")
        with self.assertRaisesRegex(ValueError,"immutable"):
            self.ledger.transition_qa(req["request_id"],expected_state="running",state="blocked",generation=3,authority_generation=7,worker="worker-B")
        with self.assertRaisesRegex(ValueError,"terminal result"):
            self.ledger.transition_qa(req["request_id"],expected_state="running",state="accepted",generation=3,authority_generation=7,result={"outcome":"failure"},execution_proof={},reviewer_proof={})
        with self.assertRaisesRegex(ValueError,"verified execution provenance"):
            self.ledger.transition_qa(req["request_id"],expected_state="running",state="accepted",generation=3,authority_generation=7,result={"outcome":"success"},execution_proof={"caller":"says so"},reviewer_proof={})
        valid=self.accept_proofs(self.ledger,req)
        with self.assertRaisesRegex(ValueError,"verified execution provenance"):
            self.ledger.transition_qa(req["request_id"],expected_state="running",state="accepted",generation=3,authority_generation=7,
                result=valid["result"],execution_proof={**valid["execution_proof"],"generation":4},reviewer_proof=valid["reviewer_proof"])
        with self.assertRaisesRegex(ValueError,"verified reviewer provenance"):
            self.ledger.transition_qa(req["request_id"],expected_state="running",state="accepted",generation=3,authority_generation=7,
                result=valid["result"],execution_proof=valid["execution_proof"],reviewer_proof={**valid["reviewer_proof"],"owner":"other-reviewer"})
        accepted=self.accept(self.ledger,req)
        self.assertEqual(7,accepted["authority_generation"])
        self.assertEqual(3,accepted["generation"])

    def test_unresolved_qa_dependencies_are_not_ready_or_replayable(self):
        with self.assertRaisesRegex(ValueError,"complete exact-candidate"):
            self.ledger.request_qa(request_id="qa-blocked-dep",item_id="item-a",attempt=2,generation=3,owner="qa-owner",dependencies=["missing-predecessor"],stage="integration_acceptance",candidate=self.candidate)

    def test_bounded_scheduler_readies_only_after_exact_dependency_acceptance(self):
        first=self.ledger.request_qa(request_id="qa-dep",item_id="item-a",attempt=2,generation=3,owner="qa-owner",dependencies=[],stage="source_review",candidate=self.candidate)
        self.ledger.transition_qa(first["request_id"],expected_state="requested",state="ready",generation=3)
        self.ledger.transition_qa(first["request_id"],expected_state="ready",state="running",generation=3,worker="worker",session_id="session")
        self.accept(self.ledger,first)
        hosted=self.accepted_qa(self.ledger,"qa-hosted","hosted_verification")
        dependent=self.ledger.request_qa(request_id="qa-dependent",item_id="item-a",attempt=2,generation=3,owner="qa-owner",dependencies=[first["request_id"],hosted["request_id"]],stage="integration_acceptance",candidate=self.candidate)
        result=self.ledger.schedule_qa(limit=1)
        self.assertEqual([dependent["request_id"]],result["ready"])
        self.assertEqual("ready",self.ledger.qa_request(dependent["request_id"])["state"])

    def test_scheduler_readies_exact_unassigned_stage_without_authorizing_execution(self):
        ready=self.ledger.request_qa(request_id="z-ready",item_id="item-c",attempt=1,generation=1,owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        first=self.ledger.schedule_qa(limit=1)
        self.assertEqual([ready["request_id"]],first["ready"])
        self.assertEqual("ready",self.ledger.qa_request(ready["request_id"])["state"])
        self.assertFalse(first["execution_authorized"])

    def test_bounded_scan_rotates_across_open_requests_without_state_changes(self):
        first=self.ledger.request_qa(request_id="scan-a",item_id="scan-item-a",attempt=1,generation=1,owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        second=self.ledger.request_qa(request_id="scan-z",item_id="scan-item-z",attempt=1,generation=1,owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        page1=self.ledger.scan_qa(limit=1)
        page2=self.ledger.scan_qa(limit=1)
        self.assertEqual(first["request_id"],page1["items"][0]["request_id"])
        self.assertEqual(second["request_id"],page2["items"][0]["request_id"])
        self.assertEqual("requested",self.ledger.qa_request(first["request_id"])["state"])
        self.assertEqual("requested",self.ledger.qa_request(second["request_id"])["state"])

    def test_dependency_must_match_exact_item_attempt_generation_candidate_and_prior_stage(self):
        dep=self.ledger.request_qa(request_id="accepted-other-item",item_id="item-other",attempt=2,generation=3,owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.ledger.transition_qa(dep["request_id"],expected_state="requested",state="ready",generation=3)
        self.ledger.transition_qa(dep["request_id"],expected_state="ready",state="running",generation=3,worker="w",session_id="s")
        self.accept(self.ledger,dep)
        hosted=self.ledger.request_qa(request_id="cross-item-hosted",item_id="item-a",attempt=2,generation=3,owner="qa",dependencies=[],stage="hosted_verification",candidate=self.candidate)
        with self.assertRaisesRegex(ValueError,"complete exact-candidate"):
            self.ledger.request_qa(request_id="cross-item-child",item_id="item-a",attempt=2,generation=3,owner="qa",dependencies=[dep["request_id"],hosted["request_id"]],stage="integration_acceptance",candidate=self.candidate)

    def test_dead_worker_is_immediate_unknown_stays_distinct_and_progress_refreshes(self):
        dead=self.ledger.request_qa(request_id="dead-now",item_id="dead-item",attempt=1,generation=1,owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.ledger.transition_qa(dead["request_id"],expected_state="requested",state="ready",generation=1)
        self.ledger.transition_qa(dead["request_id"],expected_state="ready",state="running",generation=1,worker="dead-worker",session_id="dead-session",liveness="dead")
        unknown=self.ledger.request_qa(request_id="unknown-now",item_id="unknown-item",attempt=1,generation=1,owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.ledger.transition_qa(unknown["request_id"],expected_state="requested",state="ready",generation=1)
        self.ledger.transition_qa(unknown["request_id"],expected_state="ready",state="running",generation=1,worker="unknown-worker",session_id="unknown-session",liveness="unknown")
        scan=self.ledger.scan_qa(stalled_after=100)
        by_id={item["request_id"]:item for item in scan["items"]}
        self.assertEqual("dead_worker",by_id[dead["request_id"]]["classification"])
        self.assertEqual("qa_worker_dead",by_id[dead["request_id"]]["defect"]["code"])
        self.assertEqual("unknown_liveness",by_id[unknown["request_id"]]["classification"])
        self.now[0]+=500
        refreshed=self.ledger.heartbeat_qa(unknown["request_id"],generation=1,worker="unknown-worker",session_id="unknown-session",progress={"sequence":1,"checks":2})
        self.assertEqual("unknown",refreshed["liveness"])
        self.assertFalse(refreshed["progress_trusted"])
        scan=self.ledger.scan_qa(stalled_after=100)
        self.assertGreaterEqual(next(x["progress_age_seconds"] for x in scan["items"] if x["request_id"]==unknown["request_id"]),500)

    def test_qa_transition_and_heartbeat_roll_back_state_digest_and_audit_together(self):
        db=sqlite3.connect(":memory:",isolation_level=None)
        db.row_factory=sqlite3.Row
        ledger=ReleaseEvidenceLedger(db,clock=lambda:1000.0,evidence_boundary=self.boundary)
        req=ledger.request_qa(request_id="atomic-transition",item_id="atomic-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        before=ledger.qa_request(req["request_id"])
        db.execute("CREATE TRIGGER fail_qa_audit BEFORE INSERT ON release_qa_request_events WHEN NEW.sequence=2 BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        after=ledger.qa_request(req["request_id"])
        self.assertEqual((before["state"],before["state_sha256"]),(after["state"],after["state_sha256"]))
        self.assertEqual(1,db.execute("SELECT COUNT(*) FROM release_qa_request_events WHERE request_id=?",(req["request_id"],)).fetchone()[0])
        db.execute("DROP TRIGGER fail_qa_audit")
        ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=1,worker="w",session_id="s")
        self.boundary.allow_progress=True
        running=ledger.qa_request(req["request_id"])
        db.execute("CREATE TRIGGER fail_qa_heartbeat_audit BEFORE INSERT ON release_qa_request_events WHEN NEW.prior_state='running' AND NEW.state='running' BEGIN SELECT RAISE(ABORT,'fixture heartbeat audit failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            ledger.heartbeat_qa(req["request_id"],generation=1,worker="w",session_id="s",progress={"sequence":1,"checks":1})
        after=ledger.qa_request(req["request_id"])
        self.assertEqual((running["progress"],running["state_sha256"]),(after["progress"],after["state_sha256"]))
        self.assertEqual(3,db.execute("SELECT COUNT(*) FROM release_qa_request_events WHERE request_id=?",(req["request_id"],)).fetchone()[0])
        db.close()

    def test_exact_qa_request_replay_survives_open_and_terminal_stage_occupancy(self):
        req=self.ledger.request_qa(request_id="replay-exact",item_id="replay-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.assertTrue(self.ledger.request_qa(request_id="replay-exact",item_id="replay-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)["duplicate"])
        self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        self.ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=1,worker="w",session_id="s")
        self.ledger.transition_qa(req["request_id"],expected_state="running",state="rejected",generation=1)
        replay=self.ledger.request_qa(request_id="replay-exact",item_id="replay-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.assertEqual(("rejected",True),(replay["state"],replay["duplicate"]))
        self.assertEqual(4,self.db.execute("SELECT COUNT(*) FROM release_qa_request_events WHERE request_id='replay-exact'").fetchone()[0])
        with self.assertRaisesRegex(ValueError,"replay conflicts"):
            self.ledger.request_qa(request_id="replay-exact",item_id="replay-item",attempt=1,generation=2,
                owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)

    def test_concurrent_same_id_admissions_are_idempotent_or_conflict_without_orphans(self):
        with tempfile.TemporaryDirectory() as td:
            path=td+"/qa.sqlite3"
            setup=sqlite3.connect(path,isolation_level=None); setup.row_factory=sqlite3.Row
            ReleaseEvidenceLedger(setup,clock=lambda:1000.0)
            setup.close()
            barrier=threading.Barrier(2); outcomes=[]
            def admit(stage, item):
                db=sqlite3.connect(path,timeout=5,isolation_level=None); db.row_factory=sqlite3.Row
                participant=ReleaseEvidenceLedger(db,clock=lambda:1000.0)
                barrier.wait(timeout=5)
                try:
                    value=participant.request_qa(request_id="raced-same-id",item_id=item,attempt=1,generation=1,
                        owner="qa",dependencies=[],stage=stage,candidate=self.candidate)
                    outcomes.append(("accepted",value["stage"],value.get("duplicate",False)))
                except ValueError as exc:
                    outcomes.append(("rejected",str(exc)))
                finally: db.close()
            threads=[threading.Thread(target=admit,args=("source_review","race-item")),
                     threading.Thread(target=admit,args=("hosted_verification","race-item"))]
            for thread in threads: thread.start()
            for thread in threads: thread.join(timeout=10)
            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertEqual(1,sum(outcome[0]=="accepted" for outcome in outcomes),outcomes)
            check=sqlite3.connect(path)
            self.assertEqual(1,check.execute("SELECT COUNT(*) FROM release_qa_requests").fetchone()[0])
            self.assertEqual(1,check.execute("SELECT COUNT(*) FROM release_qa_request_events").fetchone()[0])
            check.close()

    def test_verified_qa_progress_sequence_and_timestamp_are_monotonic(self):
        req=self.ledger.request_qa(request_id="monotonic-progress",item_id="progress-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        self.ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=1,worker="w",session_id="s")
        self.boundary.allow_progress=True
        first=self.ledger.heartbeat_qa(req["request_id"],generation=1,worker="w",session_id="s",progress={"sequence":1,"checks":5})
        self.assertEqual((1,"alive"),(first["progress"]["sequence"],first["liveness"]))
        with self.assertRaisesRegex(ValueError,"strictly increasing"):
            self.ledger.heartbeat_qa(req["request_id"],generation=1,worker="w",session_id="s",progress={"sequence":1,"checks":1})
        self.now[0]-=1
        with self.assertRaisesRegex(ValueError,"cannot move backwards"):
            self.ledger.heartbeat_qa(req["request_id"],generation=1,worker="w",session_id="s",progress={"sequence":2,"checks":6})

    def test_competing_verified_qa_heartbeats_have_one_progress_and_audit_winner(self):
        for iteration in range(100):
            with self.subTest(iteration=iteration):
                uri="file:qa-heartbeat-"+uuid.uuid4().hex+"?mode=memory&cache=shared"
                setup=sqlite3.connect(uri,uri=True,isolation_level=None,check_same_thread=False); setup.row_factory=sqlite3.Row
                boundary=SyntheticEvidenceBoundary(); boundary.allow_progress=True
                ledger=ReleaseEvidenceLedger(setup,clock=lambda:1000.0,evidence_boundary=boundary)
                request_id=f"heartbeat-race-{iteration}"
                req=ledger.request_qa(request_id=request_id,item_id=f"heartbeat-item-{iteration}",attempt=2,generation=3,
                    authority_generation=7,owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
                ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=3,authority_generation=7)
                ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=3,authority_generation=7,worker="w",session_id="s")
                barrier=threading.Barrier(2); outcomes=[]
                def heartbeat(value):
                    db=sqlite3.connect(uri,uri=True,isolation_level=None,check_same_thread=False,timeout=5); db.row_factory=sqlite3.Row
                    verifier=SyntheticEvidenceBoundary(); verifier.allow_progress=True
                    participant=ReleaseEvidenceLedger(db,clock=lambda:1000.0,evidence_boundary=verifier)
                    barrier.wait(timeout=5)
                    try:
                        accepted=participant.heartbeat_qa(req["request_id"],generation=3,authority_generation=7,worker="w",session_id="s",progress={"sequence":1,"checks":value})
                        outcomes.append(("accepted",accepted["progress"]))
                    except ValueError as exc:
                        outcomes.append(("rejected",str(exc)))
                    except sqlite3.OperationalError as exc:
                        outcomes.append(("operational_error",str(exc)))
                    finally: db.close()
                threads=[threading.Thread(target=heartbeat,args=(value,)) for value in (4,9)]
                for thread in threads: thread.start()
                for thread in threads: thread.join(timeout=10)
                self.assertTrue(all(not thread.is_alive() for thread in threads))
                self.assertEqual(1,sum(result[0]=="accepted" for result in outcomes),outcomes)
                self.assertEqual(1,sum(result[0]=="rejected" for result in outcomes),outcomes)
                current=ledger.qa_request(req["request_id"])
                self.assertEqual("running",current["state"])
                self.assertEqual(1,current["progress"]["sequence"])
                self.assertEqual(4,setup.execute("SELECT COUNT(*) FROM release_qa_request_events WHERE request_id=?",(req["request_id"],)).fetchone()[0])
                setup.close()

    def test_qa_heartbeat_retries_postcommit_readback_without_replaying_write(self):
        req=self.ledger.request_qa(request_id="heartbeat-readback",item_id="heartbeat-readback-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        self.ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=1,worker="w",session_id="s")
        self.boundary.allow_progress=True
        original=self.ledger.qa_request
        failures=[sqlite3.OperationalError("database table is locked")]
        failures[0].sqlite_errorcode=sqlite3.SQLITE_LOCKED
        def locked_once(request_id):
            if failures:
                raise failures.pop()
            return original(request_id)
        self.ledger.qa_request=locked_once
        answer=self.ledger.heartbeat_qa(req["request_id"],generation=1,worker="w",session_id="s",progress={"sequence":1,"checks":3})
        self.ledger.qa_request=original
        self.assertEqual(1,answer["progress"]["sequence"])
        self.assertEqual(4,self.db.execute("SELECT COUNT(*) FROM release_qa_request_events WHERE request_id=?",(req["request_id"],)).fetchone()[0])

    def test_qa_heartbeat_reports_committed_acknowledgement_failure_without_replay(self):
        req=self.ledger.request_qa(request_id="heartbeat-ack-unavailable",item_id="heartbeat-ack-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        self.ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=1,worker="w",session_id="s")
        self.boundary.allow_progress=True
        original=self.ledger.qa_request
        def always_locked(_request_id):
            error=sqlite3.OperationalError("database table is locked")
            error.sqlite_errorcode=sqlite3.SQLITE_LOCKED
            raise error
        self.ledger.qa_request=always_locked
        try:
            with self.assertRaises(QAOutcomeAcknowledgementUnavailable) as raised:
                self.ledger.heartbeat_qa(req["request_id"],generation=1,worker="w",session_id="s",progress={"sequence":1,"checks":3})
        finally:
            self.ledger.qa_request=original
        self.assertEqual(("committed_acknowledgement_unavailable",False,req["request_id"]),
            (raised.exception.outcome,raised.exception.replay_allowed,raised.exception.request_id))
        row=self.db.execute("SELECT progress_json FROM release_qa_requests WHERE request_id=?",(req["request_id"],)).fetchone()
        self.assertEqual({"sequence":1,"checks":3},json.loads(row[0]))
        self.assertEqual(4,self.db.execute("SELECT COUNT(*) FROM release_qa_request_events WHERE request_id=?",(req["request_id"],)).fetchone()[0])

    def test_qa_heartbeat_wraps_nonretryable_postcommit_readback_failure_without_replay(self):
        req=self.ledger.request_qa(request_id="heartbeat-ioerr",item_id="heartbeat-ioerr-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        self.ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=1,worker="w",session_id="s")
        self.boundary.allow_progress=True
        original=self.ledger.qa_request
        def ioerr(_request_id):
            error=sqlite3.OperationalError("simulated readback I/O failure")
            error.sqlite_errorcode=sqlite3.SQLITE_IOERR
            raise error
        self.ledger.qa_request=ioerr
        try:
            with self.assertRaises(QAOutcomeAcknowledgementUnavailable) as raised:
                self.ledger.heartbeat_qa(req["request_id"],generation=1,worker="w",session_id="s",progress={"sequence":1,"checks":3})
        finally:
            self.ledger.qa_request=original
        self.assertEqual(("committed_acknowledgement_unavailable",False,req["request_id"]),
            (raised.exception.outcome,raised.exception.replay_allowed,raised.exception.request_id))
        row=self.db.execute("SELECT progress_json FROM release_qa_requests WHERE request_id=?",(req["request_id"],)).fetchone()
        self.assertEqual({"sequence":1,"checks":3},json.loads(row[0]))
        self.assertEqual(4,self.db.execute("SELECT COUNT(*) FROM release_qa_request_events WHERE request_id=?",(req["request_id"],)).fetchone()[0])

    def test_qa_heartbeat_wraps_ordinary_postcommit_ack_failure_and_keeps_audit_monotonic(self):
        req=self.ledger.request_qa(request_id="heartbeat-valueerror",item_id="heartbeat-valueerror-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        self.ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=1,worker="w",session_id="s")
        self.boundary.allow_progress=True
        original=self.ledger.qa_request
        def value_error(_request_id):
            raise ValueError("simulated acknowledgement decoder failure")
        self.ledger.qa_request=value_error
        try:
            with self.assertRaises(QAOutcomeAcknowledgementUnavailable) as raised:
                self.ledger.heartbeat_qa(req["request_id"],generation=1,worker="w",session_id="s",progress={"sequence":1,"checks":3})
        finally:
            self.ledger.qa_request=original
        self.assertEqual(("committed_acknowledgement_unavailable",False,req["request_id"]),
            (raised.exception.outcome,raised.exception.replay_allowed,raised.exception.request_id))
        self.assertFalse(self.db.in_transaction)
        current=self.ledger.qa_request(req["request_id"])
        self.assertEqual({"sequence":1,"checks":3},current["progress"])
        events=self.db.execute("SELECT sequence,event_json,event_sha256 FROM release_qa_request_events WHERE request_id=? ORDER BY sequence",(req["request_id"],)).fetchall()
        self.assertEqual([1,2,3,4],[row["sequence"] for row in events])
        last=json.loads(events[-1]["event_json"])
        self.assertEqual({"sequence":1,"checks":3},last["progress"])
        self.assertEqual(hashlib.sha256(events[-1]["event_json"].encode()).hexdigest(),events[-1]["event_sha256"])

    def test_qa_heartbeat_ack_failure_inside_nested_transaction_is_pending_then_rollbackable(self):
        req=self.ledger.request_qa(request_id="heartbeat-nested-valueerror",item_id="heartbeat-nested-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        self.ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=1,worker="w",session_id="s")
        self.boundary.allow_progress=True
        self.db.execute("BEGIN")
        original=self.ledger.qa_request
        def value_error(_request_id):
            raise ValueError("simulated acknowledgement decoder failure")
        self.ledger.qa_request=value_error
        try:
            with self.assertRaises(QAOutcomePendingOuterTransaction) as raised:
                self.ledger.heartbeat_qa(req["request_id"],generation=1,worker="w",session_id="s",progress={"sequence":1,"checks":3})
        finally:
            self.ledger.qa_request=original
        self.assertEqual(("pending_outer_transaction",False,req["request_id"]),
            (raised.exception.outcome,raised.exception.replay_allowed,raised.exception.request_id))
        self.assertTrue(self.db.in_transaction)
        self.assertEqual({"sequence":1,"checks":3},self.ledger.qa_request(req["request_id"])["progress"])
        self.db.rollback()
        self.assertIsNone(self.ledger.qa_request(req["request_id"])["progress"])
        self.assertEqual(3,self.db.execute("SELECT COUNT(*) FROM release_qa_request_events WHERE request_id=?",(req["request_id"],)).fetchone()[0])

    def test_qa_transition_ordinary_ack_failure_reports_committed_without_replay(self):
        req=self.ledger.request_qa(request_id="transition-valueerror",item_id="transition-valueerror-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        original=self.ledger.qa_request
        self.ledger.qa_request=lambda _request_id: (_ for _ in ()).throw(ValueError("simulated acknowledgement failure"))
        try:
            with self.assertRaises(QAOutcomeAcknowledgementUnavailable) as raised:
                self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        finally:
            self.ledger.qa_request=original
        self.assertEqual(("committed_acknowledgement_unavailable",False), (raised.exception.outcome,raised.exception.replay_allowed))
        self.assertEqual("ready",self.ledger.qa_request(req["request_id"])["state"])

    def test_qa_transition_does_not_swallow_cancellation_during_acknowledgement(self):
        req=self.ledger.request_qa(request_id="transition-cancelled-ack",item_id="transition-cancelled-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        original=self.ledger.qa_request
        def cancelled(_request_id):
            raise asyncio.CancelledError()
        self.ledger.qa_request=cancelled
        try:
            with self.assertRaises(asyncio.CancelledError):
                self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        finally:
            self.ledger.qa_request=original
        self.assertEqual("ready",self.ledger.qa_request(req["request_id"])["state"])

    def test_qa_heartbeat_readback_failure_in_outer_transaction_is_pending_then_rollbackable(self):
        req=self.ledger.request_qa(request_id="heartbeat-outer",item_id="heartbeat-outer-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        self.ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=1,worker="w",session_id="s")
        self.boundary.allow_progress=True
        self.db.execute("BEGIN")
        original=self.ledger.qa_request
        def ioerr(_request_id):
            error=sqlite3.OperationalError("simulated readback I/O failure")
            error.sqlite_errorcode=sqlite3.SQLITE_IOERR
            raise error
        self.ledger.qa_request=ioerr
        try:
            with self.assertRaises(QAOutcomePendingOuterTransaction) as raised:
                self.ledger.heartbeat_qa(req["request_id"],generation=1,worker="w",session_id="s",progress={"sequence":1,"checks":3})
        finally:
            self.ledger.qa_request=original
        self.assertEqual(("pending_outer_transaction",False,req["request_id"]),
            (raised.exception.outcome,raised.exception.replay_allowed,raised.exception.request_id))
        self.assertEqual({"sequence":1,"checks":3},json.loads(self.db.execute("SELECT progress_json FROM release_qa_requests WHERE request_id=?",(req["request_id"],)).fetchone()[0]))
        self.db.rollback()
        self.assertIsNone(json.loads(self.db.execute("SELECT progress_json FROM release_qa_requests WHERE request_id=?",(req["request_id"],)).fetchone()[0]))
        self.assertEqual(3,self.db.execute("SELECT COUNT(*) FROM release_qa_request_events WHERE request_id=?",(req["request_id"],)).fetchone()[0])

    def test_qa_heartbeat_success_inside_outer_transaction_is_explicitly_pending(self):
        req=self.ledger.request_qa(request_id="heartbeat-outer-success",item_id="heartbeat-outer-success-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        self.ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=1,worker="w",session_id="s")
        self.boundary.allow_progress=True
        self.db.execute("BEGIN")
        answer=self.ledger.heartbeat_qa(req["request_id"],generation=1,worker="w",session_id="s",progress={"sequence":1,"checks":3})
        self.assertEqual(("pending_outer_transaction",False), (answer["outcome"],answer["replay_allowed"]))
        self.db.rollback()
        current=self.ledger.qa_request(req["request_id"])
        self.assertIsNone(current["progress"])
        self.assertEqual(3,self.db.execute("SELECT COUNT(*) FROM release_qa_request_events WHERE request_id=?",(req["request_id"],)).fetchone()[0])

    def test_qa_transition_readback_failure_uses_same_outcome_boundary(self):
        req=self.ledger.request_qa(request_id="transition-ioerr",item_id="transition-ioerr-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        original=self.ledger.qa_request
        def ioerr(_request_id):
            error=sqlite3.OperationalError("simulated readback I/O failure")
            error.sqlite_errorcode=sqlite3.SQLITE_IOERR
            raise error
        self.ledger.qa_request=ioerr
        try:
            with self.assertRaises(QAOutcomeAcknowledgementUnavailable) as raised:
                self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=1)
        finally:
            self.ledger.qa_request=original
        self.assertEqual(("committed_acknowledgement_unavailable",False), (raised.exception.outcome,raised.exception.replay_allowed))
        self.assertEqual("ready",self.ledger.qa_request(req["request_id"])["state"])

    def test_qa_request_inside_outer_transaction_marks_savepoint_result_pending(self):
        self.db.execute("BEGIN")
        answer=self.ledger.request_qa(request_id="request-outer",item_id="request-outer-item",attempt=1,generation=1,
            owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.assertEqual(("pending_outer_transaction",False),(answer["outcome"],answer["replay_allowed"]))
        self.db.rollback()
        with self.assertRaisesRegex(ValueError,"unknown QA request"):
            self.ledger.qa_request("request-outer")

    def test_qa_admission_ack_failure_rolls_back_savepoint_without_commit_claim(self):
        self.db.execute("BEGIN")
        original=self.ledger.qa_request
        self.ledger.qa_request=lambda _request_id: (_ for _ in ()).throw(ValueError("synthetic in-transaction acknowledgement failure"))
        try:
            with self.assertRaisesRegex(ValueError,"synthetic in-transaction acknowledgement failure"):
                self.ledger.request_qa(request_id="request-ack-rollback",item_id="request-ack-item",attempt=1,generation=1,
                    owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        finally:
            self.ledger.qa_request=original
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_qa_requests WHERE request_id='request-ack-rollback'").fetchone()[0])
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM release_qa_request_events WHERE request_id='request-ack-rollback'").fetchone()[0])
        self.db.rollback()

    def test_scheduler_concurrency_rotates_without_duplicate_transition(self):
        for suffix in ("a","b"):
            self.ledger.request_qa(request_id="concurrent-"+suffix,item_id="item-"+suffix,attempt=1,generation=1,owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        self.db.commit()
        barrier=threading.Barrier(2); results=[]; errors=[]
        with tempfile.TemporaryDirectory() as td:
            path=td+"/schedule.sqlite3"
            target=sqlite3.connect(path); self.db.backup(target); target.close()
            def schedule():
                conn=sqlite3.connect(path,timeout=10,isolation_level=None); conn.row_factory=sqlite3.Row
                ledger=ReleaseEvidenceLedger(conn,clock=lambda:self.now[0]); barrier.wait(timeout=5)
                try: results.append(ledger.schedule_qa(limit=1))
                except BaseException as exc: errors.append(exc)
                finally: conn.close()
            threads=[threading.Thread(target=schedule) for _ in range(2)]
            for thread in threads: thread.start()
            for thread in threads: thread.join()
        self.assertEqual([],errors)
        self.assertEqual(2,sum(len(x["ready"]) for x in results))

    def test_recovery_records_verified_blocked_disposition_without_replay(self):
        req=self.ledger.request_qa(request_id="qa-recovery",item_id="item-a",attempt=2,generation=3,authority_generation=4,owner="qa-owner",dependencies=[],stage="source_review",candidate=self.candidate)
        req=self.ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=3,authority_generation=4)
        req=self.ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=3,authority_generation=4,worker="worker",session_id="session")
        req=self.ledger.transition_qa(req["request_id"],expected_state="running",state="needs_review",generation=3,authority_generation=4)
        blocked=self.ledger.recover_qa_blocked(req["request_id"],generation=3,authority_generation=4,reason="verified interrupted run",proof={"fixture":"recovery","request_id":req["request_id"],"reason":"verified interrupted run"})
        self.assertEqual("blocked",blocked["state"])
        with self.assertRaisesRegex(ValueError,"invalid QA request transition"):
            self.ledger.transition_qa(req["request_id"],expected_state="blocked",state="ready",generation=3,authority_generation=4)

    def test_cli_without_injected_provenance_boundary_cannot_accept_caller_claims(self):
        db=sqlite3.connect(":memory:",isolation_level=None); db.row_factory=sqlite3.Row
        ledger=ReleaseEvidenceLedger(db,clock=lambda:self.now[0])
        req=ledger.request_qa(request_id="qa-no-boundary",item_id="item-a",attempt=2,generation=3,owner="qa-owner",dependencies=[],stage="source_review",candidate=self.candidate)
        ledger.transition_qa(req["request_id"],expected_state="requested",state="ready",generation=3)
        req=ledger.transition_qa(req["request_id"],expected_state="ready",state="running",generation=3,worker="worker",session_id="session")
        with self.assertRaisesRegex(ValueError,"verified execution provenance"):
            ledger.transition_qa(req["request_id"],expected_state="running",state="accepted",generation=3,result={"outcome":"success"},execution_proof={"caller":"verified"},reviewer_proof={"caller":"reviewed"})
        db.close()

    def test_concurrent_exact_replay_commits_one_immutable_row(self):
        with tempfile.TemporaryDirectory() as td:
            path=td+"/evidence.sqlite3"
            setup=sqlite3.connect(path); ReleaseEvidenceLedger(setup,clock=lambda:self.now[0]); setup.close()
            record=self.evidence("source_review")
            outcomes=[]; errors=[]; barrier=threading.Barrier(4)
            def write():
                db=sqlite3.connect(path,timeout=10,isolation_level=None); db.row_factory=sqlite3.Row
                ledger=ReleaseEvidenceLedger(db,clock=lambda:self.now[0]); barrier.wait()
                try: outcomes.append(ledger.record(record))
                except BaseException as exc: errors.append(exc)
                finally: db.close()
            threads=[threading.Thread(target=write) for _ in range(4)]
            for thread in threads: thread.start()
            for thread in threads: thread.join()
            self.assertEqual([],errors)
            self.assertEqual(1,sum(not x["duplicate"] for x in outcomes))
            check=sqlite3.connect(path)
            self.assertEqual(1,check.execute("SELECT COUNT(*) FROM release_evidence_ledger").fetchone()[0])
            check.close()

    def test_legacy_qa_schema_migrates_stage_candidate_bindings(self):
        db=sqlite3.connect(":memory:",isolation_level=None); db.row_factory=sqlite3.Row
        db.execute("CREATE TABLE release_qa_requests(request_id TEXT PRIMARY KEY,item_id TEXT NOT NULL,attempt INTEGER NOT NULL,generation INTEGER NOT NULL,owner TEXT NOT NULL,dependency_json TEXT NOT NULL,state TEXT NOT NULL,worker TEXT,session_id TEXT,progress_json TEXT NOT NULL,liveness TEXT NOT NULL,requested_at REAL NOT NULL,updated REAL NOT NULL,state_sha256 TEXT NOT NULL)")
        db.execute("INSERT INTO release_qa_requests VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",("legacy-running","legacy-item",4,2,"legacy-owner","[]","running","legacy-worker","legacy-session",'{"step":3}',"unknown",10.0,25.0,"legacy-hash"))
        ReleaseEvidenceLedger(db,clock=lambda:1.0)
        columns={row["name"] for row in db.execute("PRAGMA table_info(release_qa_requests)")}
        self.assertTrue({"stage","candidate_sha256","authority_generation","progress_at"}.issubset(columns))
        self.assertIsNotNone(db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='release_qa_schedule_cursor'").fetchone())
        migrated=db.execute("SELECT request_id,state,worker,session_id,progress_at FROM release_qa_requests WHERE request_id='legacy-running'").fetchone()
        self.assertEqual(("legacy-running","needs_review","legacy-worker","legacy-session",25.0),tuple(migrated))
        db.close()

    def test_malformed_legacy_dependency_json_is_preserved_and_reviewed_once(self):
        db=sqlite3.connect(":memory:",isolation_level=None); db.row_factory=sqlite3.Row
        db.executescript("""
        CREATE TABLE release_qa_requests(request_id TEXT PRIMARY KEY,item_id TEXT NOT NULL,attempt INTEGER NOT NULL,generation INTEGER NOT NULL,owner TEXT NOT NULL,dependency_json TEXT NOT NULL,state TEXT NOT NULL,worker TEXT,session_id TEXT,progress_json TEXT NOT NULL,liveness TEXT NOT NULL,requested_at REAL NOT NULL,updated REAL NOT NULL,state_sha256 TEXT NOT NULL,stage TEXT,candidate_sha256 TEXT,authority_generation INTEGER NOT NULL DEFAULT 1,progress_at REAL);
        """)
        raw="[\"unfinished\""
        db.execute("INSERT INTO release_qa_requests VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",("legacy-malformed","legacy-item",1,1,"qa",raw,"running","worker","session",'{"step":2}',"alive",1.0,2.0,"old","source_review",h("candidate"),1,2.0))
        ledger=ReleaseEvidenceLedger(db)
        row=ledger.qa_request("legacy-malformed")
        self.assertEqual("needs_review",row["state"])
        self.assertEqual(["dependency_json"],row["legacy_json_invalid"])
        self.assertEqual(raw,row["legacy_dependency_json"])
        audit=db.execute("SELECT event_json FROM release_qa_request_events WHERE request_id='legacy-malformed'").fetchone()[0]
        self.assertEqual(raw,json.loads(audit)["legacy_dependency_json"])
        self.assertIn("legacy_malformed_dependency_json",json.loads(audit)["migration_reason"])
        ReleaseEvidenceLedger(db)
        self.assertEqual(1,db.execute("SELECT COUNT(*) FROM release_qa_request_events WHERE request_id='legacy-malformed'").fetchone()[0])
        with self.assertRaisesRegex(ValueError,"already has an exact request"):
            ledger.request_qa(request_id="legacy-replay",item_id="legacy-item",attempt=1,generation=1,owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
        db.close()

    def test_schema_and_migration_audit_roll_back_then_retry_atomically(self):
        db=sqlite3.connect(":memory:",isolation_level=None); db.row_factory=sqlite3.Row
        db.executescript("""
        CREATE TABLE release_qa_requests(request_id TEXT PRIMARY KEY,item_id TEXT NOT NULL,attempt INTEGER NOT NULL,generation INTEGER NOT NULL,owner TEXT NOT NULL,dependency_json TEXT NOT NULL,state TEXT NOT NULL,worker TEXT,session_id TEXT,progress_json TEXT NOT NULL,liveness TEXT NOT NULL,requested_at REAL NOT NULL,updated REAL NOT NULL,state_sha256 TEXT NOT NULL);
        CREATE TABLE release_qa_request_events(request_id TEXT NOT NULL,sequence INTEGER NOT NULL,prior_state TEXT,state TEXT NOT NULL,event_json TEXT NOT NULL,event_sha256 TEXT NOT NULL,created REAL NOT NULL,PRIMARY KEY(request_id,sequence));
        CREATE TRIGGER fail_migration_audit BEFORE INSERT ON release_qa_request_events BEGIN SELECT RAISE(ABORT,'synthetic audit failure'); END;
        """)
        db.execute("INSERT INTO release_qa_requests VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",("legacy-rollback","legacy-item",1,1,"qa","not-json","running","worker","session",'{"step":1}',"alive",1.0,2.0,"old"))
        with self.assertRaisesRegex(sqlite3.IntegrityError,"synthetic audit failure"):
            ReleaseEvidenceLedger(db)
        columns={row["name"] for row in db.execute("PRAGMA table_info(release_qa_requests)")}
        self.assertNotIn("stage",columns)
        self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='release_evidence_ledger'").fetchone())
        unchanged=db.execute("SELECT state,dependency_json FROM release_qa_requests WHERE request_id='legacy-rollback'").fetchone()
        self.assertEqual(("running","not-json"),tuple(unchanged))
        db.execute("DROP TRIGGER fail_migration_audit")
        ledger=ReleaseEvidenceLedger(db)
        self.assertEqual("needs_review",ledger.qa_request("legacy-rollback")["state"])
        self.assertEqual(1,db.execute("SELECT COUNT(*) FROM release_qa_request_events WHERE request_id='legacy-rollback'").fetchone()[0])
        db.close()

    def test_migration_preserves_duplicate_open_same_stage_rows_in_review(self):
        db=sqlite3.connect(":memory:",isolation_level=None); db.row_factory=sqlite3.Row
        db.executescript("""
        CREATE TABLE release_qa_requests(request_id TEXT PRIMARY KEY,item_id TEXT NOT NULL,attempt INTEGER NOT NULL,generation INTEGER NOT NULL,owner TEXT NOT NULL,dependency_json TEXT NOT NULL,state TEXT NOT NULL,worker TEXT,session_id TEXT,progress_json TEXT NOT NULL,liveness TEXT NOT NULL,requested_at REAL NOT NULL,updated REAL NOT NULL,state_sha256 TEXT NOT NULL,stage TEXT,candidate_sha256 TEXT,authority_generation INTEGER NOT NULL DEFAULT 1,progress_at REAL);
        """)
        candidate_sha=hashlib.sha256(json.dumps(self.candidate,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
        for rid,stamp in (("legacy-a",1.0),("legacy-b",2.0)):
            db.execute("INSERT INTO release_qa_requests VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",(rid,"legacy-item",1,1,"qa","[]","running","worker","session",'{}',"alive",stamp,stamp,"legacy","source_review",candidate_sha,1,stamp))
        ReleaseEvidenceLedger(db,clock=lambda:3.0)
        rows=db.execute("SELECT request_id,state,liveness FROM release_qa_requests ORDER BY request_id").fetchall()
        self.assertEqual([("legacy-a","needs_review","unknown"),("legacy-b","needs_review","unknown")],[tuple(r) for r in rows])
        db.close()

    def test_stage_scoped_uniqueness_allows_concurrent_source_and_hosted_requests(self):
        with tempfile.TemporaryDirectory() as td:
            path=td+"/qa-stage.sqlite3"
            setup=sqlite3.connect(path); setup.row_factory=sqlite3.Row; ReleaseEvidenceLedger(setup); setup.close()
            barrier=threading.Barrier(2); outcomes=[]; errors=[]
            def create(stage):
                db=sqlite3.connect(path,timeout=10,isolation_level=None); db.row_factory=sqlite3.Row
                ledger=ReleaseEvidenceLedger(db); barrier.wait(timeout=5)
                try: outcomes.append(ledger.request_qa(request_id="parallel-"+stage,item_id="parallel-item",attempt=1,generation=1,owner="qa",dependencies=[],stage=stage,candidate=self.candidate))
                except BaseException as exc: errors.append(exc)
                finally: db.close()
            threads=[threading.Thread(target=create,args=(stage,)) for stage in ("source_review","hosted_verification")]
            for thread in threads: thread.start()
            for thread in threads: thread.join()
            self.assertEqual([],errors); self.assertEqual(2,len(outcomes))
            check=sqlite3.connect(path,isolation_level=None); check.row_factory=sqlite3.Row
            with self.assertRaises((ValueError,sqlite3.IntegrityError)):
                ReleaseEvidenceLedger(check).request_qa(request_id="parallel-duplicate",item_id="parallel-item",attempt=1,generation=1,owner="qa",dependencies=[],stage="source_review",candidate=self.candidate)
            check.close()

    def test_concurrent_qa_transitions_preserve_single_state_winner(self):
        with tempfile.TemporaryDirectory() as td:
            path=td+"/qa.sqlite3"
            setup=sqlite3.connect(path); setup.row_factory=sqlite3.Row
            ledger=ReleaseEvidenceLedger(setup,clock=lambda:self.now[0])
            ledger.request_qa(request_id="qa-race",item_id="item-a",attempt=2,generation=3,owner="qa-owner",dependencies=[],stage="source_review",candidate=self.candidate)
            setup.commit()
            setup.close()
            barrier=threading.Barrier(2); winners=[]; errors=[]
            def transition():
                db=sqlite3.connect(path,timeout=10,isolation_level=None); db.row_factory=sqlite3.Row
                ledger=ReleaseEvidenceLedger(db,clock=lambda:self.now[0]); barrier.wait(timeout=5)
                try: winners.append(ledger.transition_qa("qa-race",expected_state="requested",state="ready",generation=3))
                except BaseException as exc: errors.append(exc)
                finally: db.close()
            threads=[threading.Thread(target=transition) for _ in range(2)]
            for thread in threads: thread.start()
            for thread in threads: thread.join()
            self.assertEqual(1,len(winners)); self.assertEqual(1,len(errors))


if __name__ == "__main__":
    unittest.main()
