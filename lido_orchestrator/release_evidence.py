"""Canonical append-only release evidence and independent QA request ledger.

Digests detect accidental changes and bind exact replay; they are not signatures
and do not authenticate the person or system named by a row.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager
from typing import Protocol


STAGES = ("source_review", "hosted_verification", "integration_acceptance", "production_acceptance")
STATUSES = ("PASS", "FAIL", "NEEDS_REVIEW", "BLOCKED", "NOT_APPLICABLE")
PROVENANCE = ("author", "independent", "hosted")
QA_STATES = ("requested", "ready", "running", "blocked", "accepted", "rejected", "needs_review")
TRANSITIONS = {
    "requested": {"ready", "blocked", "needs_review"},
    "ready": {"running", "blocked", "needs_review"},
    "running": {"accepted", "rejected", "blocked", "needs_review"},
    "blocked": {"needs_review"},
    "needs_review": {"blocked"},
    "accepted": set(), "rejected": set(),
}
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


class QAOutcomeAcknowledgementUnavailable(RuntimeError):
    """A top-level QA mutation committed, but its exact acknowledgement was unavailable."""

    outcome = "committed_acknowledgement_unavailable"
    replay_allowed = False

    def __init__(self, request_id):
        self.request_id = request_id
        super().__init__(f"QA mutation committed for {request_id!r}; acknowledgement unavailable; do not replay")


class QAOutcomePendingOuterTransaction(RuntimeError):
    """A QA savepoint succeeded, but its caller-owned transaction is unresolved."""

    outcome = "pending_outer_transaction"
    replay_allowed = False

    def __init__(self, request_id):
        self.request_id = request_id
        super().__init__(f"QA outcome for {request_id!r} is pending the caller-owned transaction; do not replay before resolving it")


class QAOutcomeUncertain(RuntimeError):
    """SQLite did not confirm rollback or commit for a QA mutation."""

    outcome = "ambiguous"
    replay_allowed = False


class EvidenceBoundary(Protocol):
    """Embedding contract for independently governed evidence verification.

    Implementations must derive decisions from an independently controlled
    source and bind the exact identities passed to each hook. Proof objects,
    labels, and digests supplied by callers are untrusted inputs. Missing hooks
    reject by default; the public CLI does not install an implementation.
    """

    def verify_policy(self, *, policy, requirements, stored_sha256) -> bool: ...
    def verify_applicability(self, *, contract, source_evidence, proof) -> bool: ...
    def verify_promotion_authorization(self, *, evaluation, evaluation_sha256, prior_evaluation_sha256,
            item_id, attempt, generation, candidate, candidate_sha256, policy_version, policy_sha256,
            frozen_verification_sha256, proof) -> bool: ...
    def verify_synthetic_consumption_intent(self, *, authorization, authorization_sha256, proof) -> bool: ...
    def verify_synthetic_consumption_result(self, *, intent, result, proof) -> bool: ...
    def verify_evidence(self, *, record, stored_sha256) -> bool: ...
    def verify_artifact(self, *, artifact, candidate, policy, evidence_sha256) -> bool: ...
    def verify_check_source(self, *, provider, candidate, policy, evidence_sha256) -> bool: ...
    def verify_accepted_qa(self, *, qa, record) -> bool: ...
    def verify_liveness(self, *, request_id, generation, authority_generation, worker, session_id, liveness) -> bool: ...
    def verify_execution(self, *, row, result, proof) -> bool: ...
    def verify_reviewer(self, *, row, result, proof) -> bool: ...
    def verify_progress(self, *, row, progress) -> bool: ...
    def verify_recovery(self, *, row, reason, proof) -> bool: ...


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _text(value, name):
    if type(value) is not str or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")


class ReleaseEvidenceLedger:
    """SQLite-backed append-only evidence rows and fenced QA requests."""

    def __init__(self, db: sqlite3.Connection, *, clock=time.time, evidence_boundary=None):
        self.db, self.clock, self.evidence_boundary = db, clock, evidence_boundary
        # SQLite's executescript() commits any open transaction before running
        # its input. Apply schema, data migration, and migration audit together
        # under a savepoint so any malformed legacy row or DDL failure can be
        # corrected and retried without a partially upgraded database.
        self.db.execute("SAVEPOINT release_evidence_init")
        try:
            self._execute_script("""
        CREATE TABLE IF NOT EXISTS release_evidence_ledger(
          record_id TEXT PRIMARY KEY, item_id TEXT NOT NULL, stage TEXT NOT NULL,
          attempt INTEGER NOT NULL, generation INTEGER NOT NULL, source_review_id TEXT,
          status TEXT NOT NULL, evidence_json TEXT NOT NULL, evidence_sha256 TEXT NOT NULL,
          recorded_at REAL NOT NULL, UNIQUE(item_id,stage,attempt,generation,record_id));
        CREATE INDEX IF NOT EXISTS release_evidence_lookup
          ON release_evidence_ledger(item_id,attempt,generation,stage);
        CREATE TRIGGER IF NOT EXISTS release_evidence_immutable_update
          BEFORE UPDATE ON release_evidence_ledger BEGIN SELECT RAISE(ABORT,'release evidence is append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_evidence_immutable_delete
          BEFORE DELETE ON release_evidence_ledger BEGIN SELECT RAISE(ABORT,'release evidence is append-only'); END;
        CREATE TABLE IF NOT EXISTS release_evidence_gate_policy(
          project_id TEXT PRIMARY KEY, version TEXT NOT NULL, policy_sha256 TEXT NOT NULL,
          requirements_json TEXT NOT NULL, updated REAL NOT NULL);
        CREATE TRIGGER IF NOT EXISTS release_evidence_gate_policy_no_delete
          BEFORE DELETE ON release_evidence_gate_policy BEGIN SELECT RAISE(ABORT,'evidence gate policy cannot be deleted'); END;
        CREATE TRIGGER IF NOT EXISTS release_evidence_gate_policy_no_update
          BEFORE UPDATE ON release_evidence_gate_policy BEGIN SELECT RAISE(ABORT,'evidence gate policy is immutable'); END;
        CREATE TABLE IF NOT EXISTS release_qa_requests(
          request_id TEXT PRIMARY KEY, item_id TEXT NOT NULL, attempt INTEGER NOT NULL,
          generation INTEGER NOT NULL, authority_generation INTEGER NOT NULL DEFAULT 1,
          owner TEXT NOT NULL, dependency_json TEXT NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('requested','ready','running','blocked','accepted','rejected','needs_review')),
          worker TEXT, session_id TEXT, progress_json TEXT NOT NULL, liveness TEXT NOT NULL,
          requested_at REAL NOT NULL, updated REAL NOT NULL, state_sha256 TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS release_qa_schedule_cursor(
          cursor_id INTEGER PRIMARY KEY CHECK(cursor_id IN (1,2)), last_request_id TEXT, updated REAL NOT NULL);
        CREATE TRIGGER IF NOT EXISTS release_qa_request_no_delete
          BEFORE DELETE ON release_qa_requests BEGIN SELECT RAISE(ABORT,'QA requests are append-only'); END;
        CREATE TABLE IF NOT EXISTS release_qa_request_events(
          request_id TEXT NOT NULL REFERENCES release_qa_requests(request_id), sequence INTEGER NOT NULL,
          prior_state TEXT, state TEXT NOT NULL, event_json TEXT NOT NULL, event_sha256 TEXT NOT NULL,
          created REAL NOT NULL, PRIMARY KEY(request_id,sequence));
        CREATE TRIGGER IF NOT EXISTS release_qa_event_no_update
          BEFORE UPDATE ON release_qa_request_events BEGIN SELECT RAISE(ABORT,'QA request history is append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_qa_event_no_delete
          BEFORE DELETE ON release_qa_request_events BEGIN SELECT RAISE(ABORT,'QA request history is append-only'); END;
        CREATE TABLE IF NOT EXISTS release_evidence_decisions(
          decision_id TEXT PRIMARY KEY,item_id TEXT NOT NULL,attempt INTEGER NOT NULL,generation INTEGER NOT NULL,
          candidate_sha256 TEXT NOT NULL,policy_sha256 TEXT NOT NULL,decision_json TEXT NOT NULL,
          decision_sha256 TEXT NOT NULL,recorded_at REAL NOT NULL);
        CREATE TRIGGER IF NOT EXISTS release_evidence_decision_no_update
          BEFORE UPDATE ON release_evidence_decisions BEGIN SELECT RAISE(ABORT,'evidence decisions are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_evidence_decision_no_delete
          BEFORE DELETE ON release_evidence_decisions BEGIN SELECT RAISE(ABORT,'evidence decisions are append-only'); END;
        CREATE TABLE IF NOT EXISTS release_evidence_applicability(
          applicability_id TEXT PRIMARY KEY, source_item_id TEXT NOT NULL, source_record_id TEXT NOT NULL,
          target_item_id TEXT NOT NULL, target_attempt INTEGER NOT NULL, target_generation INTEGER NOT NULL,
          contract_json TEXT NOT NULL, contract_sha256 TEXT NOT NULL, recorded_at REAL NOT NULL,
          proof_json TEXT);
        CREATE INDEX IF NOT EXISTS release_applicability_target
          ON release_evidence_applicability(target_item_id,target_attempt,target_generation);
        CREATE TRIGGER IF NOT EXISTS release_applicability_no_update
          BEFORE UPDATE ON release_evidence_applicability BEGIN SELECT RAISE(ABORT,'applicability contracts are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_applicability_no_delete
          BEFORE DELETE ON release_evidence_applicability BEGIN SELECT RAISE(ABORT,'applicability contracts are append-only'); END;
        CREATE TABLE IF NOT EXISTS release_promotion_authorizations(
          authorization_id TEXT PRIMARY KEY, item_id TEXT NOT NULL, attempt INTEGER NOT NULL,
          generation INTEGER NOT NULL, evaluation_decision_id TEXT NOT NULL,
          evaluation_sha256 TEXT NOT NULL, authorization_json TEXT NOT NULL,
          authorization_sha256 TEXT NOT NULL, recorded_at REAL NOT NULL);
        CREATE TRIGGER IF NOT EXISTS release_promotion_authorization_no_update
          BEFORE UPDATE ON release_promotion_authorizations BEGIN SELECT RAISE(ABORT,'promotion authorization decisions are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_promotion_authorization_no_delete
          BEFORE DELETE ON release_promotion_authorizations BEGIN SELECT RAISE(ABORT,'promotion authorization decisions are append-only'); END;
        CREATE TABLE IF NOT EXISTS release_promotion_consumptions(
          consumption_id TEXT PRIMARY KEY, authorization_id TEXT NOT NULL UNIQUE,
          intent_json TEXT NOT NULL, intent_sha256 TEXT NOT NULL, recorded_at REAL NOT NULL,
          operation_sha256 TEXT);
        CREATE TRIGGER IF NOT EXISTS release_promotion_consumption_no_update
          BEFORE UPDATE ON release_promotion_consumptions BEGIN SELECT RAISE(ABORT,'promotion consumption intents are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_promotion_consumption_no_delete
          BEFORE DELETE ON release_promotion_consumptions BEGIN SELECT RAISE(ABORT,'promotion consumption intents are append-only'); END;
        CREATE TABLE IF NOT EXISTS release_promotion_consumption_events(
          event_id TEXT PRIMARY KEY, consumption_id TEXT NOT NULL, state TEXT NOT NULL,
          event_json TEXT NOT NULL, event_sha256 TEXT NOT NULL, recorded_at REAL NOT NULL);
        CREATE INDEX IF NOT EXISTS release_promotion_consumption_event_order
          ON release_promotion_consumption_events(consumption_id,recorded_at,event_id);
        CREATE UNIQUE INDEX IF NOT EXISTS release_promotion_consumption_one_terminal
          ON release_promotion_consumption_events(consumption_id) WHERE state IN ('consumed','needs_review');
        CREATE TRIGGER IF NOT EXISTS release_promotion_consumption_event_no_update
          BEFORE UPDATE ON release_promotion_consumption_events BEGIN SELECT RAISE(ABORT,'promotion consumption events are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_promotion_consumption_event_no_delete
          BEFORE DELETE ON release_promotion_consumption_events BEGIN SELECT RAISE(ABORT,'promotion consumption events are append-only'); END;
            """)
            columns={r[1] for r in self.db.execute("PRAGMA table_info(release_qa_requests)")}
            if "stage" not in columns: self.db.execute("ALTER TABLE release_qa_requests ADD COLUMN stage TEXT")
            if "candidate_sha256" not in columns: self.db.execute("ALTER TABLE release_qa_requests ADD COLUMN candidate_sha256 TEXT")
            if "authority_generation" not in columns:
                self.db.execute("ALTER TABLE release_qa_requests ADD COLUMN authority_generation INTEGER NOT NULL DEFAULT 1")
            if "progress_at" not in columns:
                self.db.execute("ALTER TABLE release_qa_requests ADD COLUMN progress_at REAL")
                self.db.execute("UPDATE release_qa_requests SET progress_at=updated WHERE progress_at IS NULL")
            applicability_columns={r[1] for r in self.db.execute("PRAGMA table_info(release_evidence_applicability)")}
            if "proof_json" not in applicability_columns:
                self.db.execute("ALTER TABLE release_evidence_applicability ADD COLUMN proof_json TEXT")
            consumption_columns={r[1] for r in self.db.execute("PRAGMA table_info(release_promotion_consumptions)")}
            if "operation_sha256" not in consumption_columns:
                self.db.execute("ALTER TABLE release_promotion_consumptions ADD COLUMN operation_sha256 TEXT")
            self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS release_promotion_consumption_one_operation ON release_promotion_consumptions(operation_sha256) WHERE operation_sha256 IS NOT NULL")
            # Old rows did not carry enough stage or candidate identity to be safely
            # replayed. Keep them visible, but move them out of the schedulable path.
            self.db.execute("DROP INDEX IF EXISTS release_qa_one_open_exact")
            def decode_legacy(raw):
                try:
                    return json.loads(raw), True
                except (TypeError, ValueError):
                    return None, False

            def migrate_review(row, reason):
                prior=row["state"]
                dependencies, dependencies_ok = decode_legacy(row["dependency_json"])
                progress, progress_ok = decode_legacy(row["progress_json"])
                self.db.execute("UPDATE release_qa_requests SET state='needs_review',liveness='unknown' WHERE request_id=?",(row["request_id"],))
                body={"request_id":row["request_id"],"item_id":row["item_id"],"attempt":row["attempt"],
                      "generation":row["generation"],"authority_generation":row["authority_generation"],
                      "owner":row["owner"],"dependencies":dependencies if dependencies_ok else None,"state":"needs_review",
                      "worker":row["worker"],"session_id":row["session_id"],"progress":progress if progress_ok else None,
                      "liveness":"unknown","migration_reason":reason,"updated":row["updated"]}
                if not dependencies_ok:
                    body["legacy_dependency_json"] = row["dependency_json"]
                if not progress_ok:
                    body["legacy_progress_json"] = row["progress_json"]
                self.db.execute("UPDATE release_qa_requests SET state_sha256=? WHERE request_id=?",(digest(body),row["request_id"]))
                self._qa_event(row["request_id"],prior,"needs_review",body,row["updated"])
            legacy_rows=self.db.execute("SELECT * FROM release_qa_requests WHERE state!='needs_review'").fetchall()
            for row in legacy_rows:
                _, dependencies_ok = decode_legacy(row["dependency_json"])
                _, progress_ok = decode_legacy(row["progress_json"])
                identity_incomplete=(row["stage"] not in STAGES or row["candidate_sha256"] is None
                    or len(row["candidate_sha256"])!=64 or not HEX64.fullmatch(row["candidate_sha256"]))
                if not dependencies_ok or not progress_ok:
                    reasons=[]
                    if not dependencies_ok: reasons.append("dependency")
                    if not progress_ok: reasons.append("progress")
                    migrate_review(row,"legacy_malformed_"+"_and_".join(reasons)+"_json")
                elif identity_incomplete:
                    migrate_review(row,"legacy_stage_or_candidate_binding_missing")
            duplicates=self.db.execute("SELECT item_id,attempt,generation,stage FROM release_qa_requests WHERE state IN ('requested','ready','running','blocked') GROUP BY item_id,attempt,generation,stage HAVING COUNT(*)>1").fetchall()
            for group in duplicates:
                rows=self.db.execute("SELECT * FROM release_qa_requests WHERE item_id=? AND attempt=? AND generation=? AND stage=? AND state IN ('requested','ready','running','blocked') ORDER BY requested_at,request_id",tuple(group)).fetchall()
                for row in rows: migrate_review(row,"legacy_duplicate_open_stage_requests")
            self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS release_qa_one_open_exact_stage ON release_qa_requests(item_id,attempt,generation,COALESCE(stage,'legacy')) WHERE state IN ('requested','ready','running','blocked')")
            self.db.execute("RELEASE SAVEPOINT release_evidence_init")
        except BaseException:
            self.db.execute("ROLLBACK TO SAVEPOINT release_evidence_init")
            self.db.execute("RELEASE SAVEPOINT release_evidence_init")
            raise

    @contextmanager
    def _qa_atomic(self):
        """Keep a QA row, digest, and audit event in one SQLite unit of work.

        A savepoint also works with caller connections in autocommit mode and
        composes with an embedding caller's existing transaction.
        """
        self.db.execute("SAVEPOINT release_qa_mutation")
        try:
            yield
            self.db.execute("RELEASE SAVEPOINT release_qa_mutation")
        except BaseException:
            try:
                self.db.execute("ROLLBACK TO SAVEPOINT release_qa_mutation")
                self.db.execute("RELEASE SAVEPOINT release_qa_mutation")
            except BaseException as rollback_error:
                raise QAOutcomeUncertain("QA mutation outcome is ambiguous because rollback could not be confirmed; do not replay") from rollback_error
            raise

    @contextmanager
    def _qa_admission(self):
        """Serialize stage admission and its replay lookup with SQLite's writer lock."""
        nested=self.db.in_transaction
        if nested:
            self.db.execute("SAVEPOINT release_qa_admission")
        else:
            self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            if nested: self.db.execute("RELEASE SAVEPOINT release_qa_admission")
            else: self.db.commit()
        except BaseException:
            try:
                if nested:
                    self.db.execute("ROLLBACK TO SAVEPOINT release_qa_admission")
                    self.db.execute("RELEASE SAVEPOINT release_qa_admission")
                else:
                    self.db.rollback()
            except BaseException as rollback_error:
                raise QAOutcomeUncertain("QA admission outcome is ambiguous because rollback could not be confirmed; do not replay") from rollback_error
            raise

    def _execute_script(self, script):
        """Execute a schema script without the implicit commit in executescript."""
        statement = ""
        for line in script.splitlines(keepends=True):
            statement += line
            if sqlite3.complete_statement(statement):
                if statement.strip():
                    self.db.execute(statement)
                statement = ""
        if statement.strip():
            raise sqlite3.OperationalError("incomplete schema statement")

    @staticmethod
    def _json_or_invalid(raw):
        try:
            value=json.loads(raw)
            canonical_json(value)
            return value, False
        except (TypeError, ValueError):
            return None, True

    @staticmethod
    def _digest_or_none(value):
        try: return digest(value)
        except (TypeError,ValueError): return None

    def _verify_boundary(self, method, **evidence):
        verifier=getattr(self.evidence_boundary,method,None)
        if not callable(verifier): return False
        try: return verifier(**evidence) is True
        except Exception: return False

    @staticmethod
    def _valid_requirements(req):
        if type(req) is not dict or set(req) != {"stages", "require_independent", "max_age_seconds", "not_applicable_allowed", "requirement_ids"}:
            return False
        stages=req["stages"]
        mandatory=("source_review","hosted_verification","integration_acceptance")
        if (type(stages) is not list or any(type(s) is not str for s in stages)
                or stages[:3]!=list(mandatory) or len(set(stages))!=len(stages)
                or any(s not in STAGES for s in stages)
                or ("production_acceptance" in stages and stages[-1]!="production_acceptance")):
            return False
        allowed=req["not_applicable_allowed"]
        ids=req["requirement_ids"]
        return (type(req["require_independent"]) is bool
            and type(req["max_age_seconds"]) is int and req["max_age_seconds"]>=1
            and type(allowed) is list and all(type(s) is str for s in allowed)
            and len(set(allowed))==len(allowed) and all(s in stages for s in allowed)
            and type(ids) is list and bool(ids) and all(type(x) is str for x in ids)
            and len(set(ids))==len(ids) and all(re.fullmatch(r"[0-9]+",x) for x in ids))

    def record_applicability(self, contract, *, proof=None):
        """Record an exact cross-item evidence applicability contract.

        The contract is a binding between one immutable source evidence row and
        one exact target item/attempt/generation/candidate/policy/requirements/
        frozen-verification tuple. Similarity is never considered.
        """
        required={"applicability_id","source","target","artifact_sha256","provenance_sha256","freshness"}
        if type(contract) is not dict or set(contract)!=required:
            raise ValueError("applicability contract fields are incomplete or malformed")
        _text(contract["applicability_id"],"applicability_id")
        source,target,fresh=contract["source"],contract["target"],contract["freshness"]
        if type(source) is not dict or set(source)!={"item_id","record_id","evidence_sha256"}:
            raise ValueError("applicability source must bind exact evidence identity and digest")
        if type(target) is not dict or set(target)!={"item_id","attempt","generation","candidate","policy","requirements_sha256","frozen_verification_sha256"}:
            raise ValueError("applicability target must bind exact candidate, policy, requirements, and frozen verification")
        for k in ("item_id","record_id"): _text(source[k],"source."+k)
        for k in ("item_id",): _text(target[k],"target."+k)
        if source["item_id"]==target["item_id"]:
            raise ValueError("applicability contract must bind distinct source and target items")
        for k in ("attempt","generation"):
            if type(target[k]) is not int or target[k]<1: raise ValueError("applicability target attempt and generation must be positive integers")
        for k in ("evidence_sha256",):
            if type(source[k]) is not str or not HEX64.fullmatch(source[k]): raise ValueError("applicability source digest must be SHA-256")
        for k in ("requirements_sha256","frozen_verification_sha256"):
            if type(target[k]) is not str or not HEX64.fullmatch(target[k]): raise ValueError("applicability target digests must be SHA-256")
        candidate=target["candidate"]
        if type(candidate) is not dict or set(candidate)!={"repository","project_id","head","base","tree","manifest_sha256"}:
            raise ValueError("applicability target candidate identity is malformed")
        for k in ("repository","project_id"): _text(candidate[k],"target.candidate."+k)
        if any(type(candidate[k]) is not str or not SHA.fullmatch(candidate[k]) for k in ("head","base","tree")):
            raise ValueError("applicability target commit and tree identities must be exact")
        if candidate["manifest_sha256"] is not None and (type(candidate["manifest_sha256"]) is not str or not HEX64.fullmatch(candidate["manifest_sha256"])):
            raise ValueError("applicability target manifest digest is malformed")
        policy=target["policy"]
        if type(policy) is not dict or set(policy)!={"version","sha256"}:
            raise ValueError("applicability target policy identity is malformed")
        _text(policy["version"],"target.policy.version")
        if type(policy["sha256"]) is not str or not HEX64.fullmatch(policy["sha256"]):
            raise ValueError("applicability target policy digest is malformed")
        if type(fresh) is not dict or set(fresh)!={"observed_at","expires_at"} or any(type(fresh[k]) not in (int,float) for k in fresh) or fresh["expires_at"]<fresh["observed_at"]:
            raise ValueError("applicability freshness interval is malformed")
        for k in ("artifact_sha256","provenance_sha256"):
            if type(contract[k]) is not str or not HEX64.fullmatch(contract[k]): raise ValueError("applicability artifact and provenance digests must be SHA-256")
        source_row=self.db.execute("SELECT * FROM release_evidence_ledger WHERE item_id=? AND record_id=?",(source["item_id"],source["record_id"])).fetchone()
        if not source_row or source_row["evidence_sha256"]!=source["evidence_sha256"]:
            raise ValueError("applicability source evidence identity or digest is unavailable")
        ev,bad=self._json_or_invalid(source_row["evidence_json"])
        if bad or type(ev) is not dict or source_row["evidence_sha256"]!=self._digest_or_none(ev):
            raise ValueError("applicability source evidence is malformed or has a digest mismatch")
        try: self.validate_evidence(ev)
        except (TypeError,ValueError): raise ValueError("applicability source evidence is malformed") from None
        if (ev["item_id"]!=source_row["item_id"] or ev["stage"]!=source_row["stage"]
                or ev["status"]!=source_row["status"] or ev["reviewer"]["attempt_id"]!=source_row["attempt"]
                or ev["reviewer"]["generation"]!=source_row["generation"]):
            raise ValueError("applicability source evidence identity conflicts with its ledger row")
        now=self.clock()
        if (ev["status"]!="PASS" or ev["artifact"]["sha256"]!=contract["artifact_sha256"]
                or digest(ev["provenance"])!=contract["provenance_sha256"]
                or ev["candidate"]!=target["candidate"] or ev["policy"]!=target["policy"]
                or digest(ev["requirements"])!=target["requirements_sha256"]
                or fresh["observed_at"]!=ev["timestamps"]["observed_at"]
                or fresh["expires_at"]!=ev["timestamps"]["expires_at"]
                or fresh["observed_at"]>now or fresh["expires_at"]<now):
            raise ValueError("applicability contract does not exactly bind fresh passing source evidence")
        body=canonical_json(contract); sha=hashlib.sha256(body.encode()).hexdigest()
        if not self._verify_boundary("verify_applicability",contract=contract,source_evidence=ev,proof=proof):
            raise ValueError("applicability lacks trusted verifier approval")
        proof_body=canonical_json(proof)
        inserted=self.db.execute("INSERT OR IGNORE INTO release_evidence_applicability VALUES(?,?,?,?,?,?,?,?,?,?)",
            (contract["applicability_id"],source["item_id"],source["record_id"],target["item_id"],target["attempt"],target["generation"],body,sha,now,proof_body))
        row=self.db.execute("SELECT contract_sha256,proof_json FROM release_evidence_applicability WHERE applicability_id=?",(contract["applicability_id"],)).fetchone()
        if not row or row[0]!=sha or row[1]!=proof_body: raise ValueError("applicability ID replay conflicts with immutable contract or verifier proof")
        return {"applicability_id":contract["applicability_id"],"contract_sha256":sha,"duplicate":inserted.rowcount==0}

    def authorize_promotion(self, *, authorization_id, evaluation_decision_id, item_id, attempt, generation,
                            candidate, policy_version, policy_sha256, frozen_verification, activated=False, proof=None):
        """Re-evaluate exact current bindings before recording authorization; performs no promotion."""
        for val,name in ((authorization_id,"authorization_id"),(evaluation_decision_id,"evaluation_decision_id"),(item_id,"item_id")):_text(val,name)
        if type(attempt) is not int or attempt<1 or type(generation) is not int or generation<1:
            raise ValueError("promotion authorization requires positive attempt and generation")
        if type(activated) is not bool:
            raise ValueError("promotion authorization activation binding must be boolean")
        decision=self.db.execute("SELECT * FROM release_evidence_decisions WHERE decision_id=?",(evaluation_decision_id,)).fetchone()
        valid=False; evaluation=None; fresh=None
        if decision and (decision["item_id"],decision["attempt"],decision["generation"])==(item_id,attempt,generation):
            raw,bad=self._json_or_invalid(decision["decision_json"])
            if (not bad and type(raw) is dict and decision["decision_sha256"]==self._digest_or_none(raw)
                    and decision["candidate_sha256"]==self._digest_or_none(candidate)
                    and decision["policy_sha256"]==policy_sha256
                    and raw.get("frozen_verification_sha256")==self._digest_or_none(frozen_verification)
                    and raw.get("item_id")==item_id and raw.get("attempt")==attempt and raw.get("generation")==generation
                    and raw.get("policy_version")==policy_version and raw.get("policy_sha256")==policy_sha256
                    and raw.get("activated",False) is activated):
                evaluation=raw
                fresh=self._evaluate(item_id=item_id,attempt=attempt,generation=generation,candidate=candidate,
                    policy_version=policy_version,policy_sha256=policy_sha256,
                    frozen_verification=frozen_verification,activated=activated)
                valid=(fresh.get("state")=="PASS" and fresh.get("promotion_eligible") is True
                       and fresh.get("trusted_execution") is True)
        fresh_sha=self._digest_or_none(fresh) if fresh is not None else None
        trusted=bool(valid and self._verify_boundary("verify_promotion_authorization",evaluation=fresh,
            evaluation_sha256=fresh_sha,prior_evaluation_sha256=decision["decision_sha256"],
            item_id=item_id,attempt=attempt,generation=generation,candidate=candidate,
            candidate_sha256=self._digest_or_none(candidate),policy_version=policy_version,
            policy_sha256=policy_sha256,frozen_verification_sha256=self._digest_or_none(frozen_verification),proof=proof))
        body={"authorization_id":authorization_id,"item_id":item_id,"attempt":attempt,"generation":generation,
              "evaluation_decision_id":evaluation_decision_id,"prior_evaluation_sha256":decision["decision_sha256"] if decision else None,
              "fresh_evaluation_sha256":fresh_sha,"candidate_sha256":self._digest_or_none(candidate),
              "policy_version":policy_version,"policy_sha256":policy_sha256,
              "frozen_verification_sha256":self._digest_or_none(frozen_verification),
              "activated":activated is True,
              "state":"AUTHORIZED" if trusted else "DENIED","promotion_performed":False}
        encoded=canonical_json(body); sha=hashlib.sha256(encoded.encode()).hexdigest()
        self.db.execute("INSERT OR IGNORE INTO release_promotion_authorizations VALUES(?,?,?,?,?,?,?,?,?)",
            (authorization_id,item_id,attempt,generation,evaluation_decision_id,body["prior_evaluation_sha256"] or "",encoded,sha,self.clock()))
        existing=self.db.execute("SELECT authorization_sha256 FROM release_promotion_authorizations WHERE authorization_id=?",(authorization_id,)).fetchone()
        if not existing or existing[0]!=sha: raise ValueError("authorization ID replay conflicts with immutable decision")
        return body | {"authorization_sha256":sha,"promotion_authorized":trusted}

    @staticmethod
    def _unique_integrity_conflict(exc):
        code=getattr(exc,"sqlite_errorcode",None)
        return code in {sqlite3.SQLITE_CONSTRAINT_UNIQUE,sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY}

    def _validated_consumption_intent(self, row):
        """Validate all durable identity bindings before using a consumption row."""
        if row["operation_sha256"] is None:
            raise ValueError("legacy consumption operation binding is unavailable; new consumption is disabled pending review")
        intent,bad=self._json_or_invalid(row["intent_json"])
        if (bad or type(intent) is not dict or row["intent_sha256"]!=self._digest_or_none(intent)
                or intent.get("consumption_id")!=row["consumption_id"]
                or intent.get("authorization_id")!=row["authorization_id"]):
            raise ValueError("synthetic consumption intent is malformed or digest-mismatched")
        operation=intent.get("operation")
        expected_keys={"item_id","attempt","generation","candidate_sha256","policy_version",
                       "policy_sha256","frozen_verification_sha256","activated"}
        if (type(operation) is not dict or set(operation)!=expected_keys
                or type(operation.get("item_id")) is not str
                or type(operation.get("attempt")) is not int or operation["attempt"]<1
                or type(operation.get("generation")) is not int or operation["generation"]<1
                or type(operation.get("policy_version")) is not str
                or type(operation.get("activated")) is not bool
                or any(type(operation.get(k)) is not str or not HEX64.fullmatch(operation[k])
                       for k in ("candidate_sha256","policy_sha256","frozen_verification_sha256"))):
            raise ValueError("synthetic consumption operation identity is malformed")
        operation_sha=self._digest_or_none(operation)
        if (type(row["operation_sha256"]) is not str or not HEX64.fullmatch(row["operation_sha256"])
                or row["operation_sha256"]!=operation_sha
                or intent.get("operation_sha256")!=operation_sha
                or intent.get("state")!="intent" or intent.get("action")!="synthetic_ledger_only"):
            raise ValueError("synthetic consumption operation binding is malformed or digest-mismatched")
        auth=self.db.execute("SELECT * FROM release_promotion_authorizations WHERE authorization_id=?",
                             (row["authorization_id"],)).fetchone()
        auth_body,bad_auth=self._json_or_invalid(auth["authorization_json"]) if auth else (None,True)
        if (bad_auth or type(auth_body) is not dict
                or auth["authorization_sha256"]!=self._digest_or_none(auth_body)
                or intent.get("authorization_sha256")!=auth["authorization_sha256"]
                or auth_body.get("authorization_id")!=row["authorization_id"]
                or auth_body.get("item_id")!=operation["item_id"]
                or auth_body.get("attempt")!=operation["attempt"]
                or auth_body.get("generation")!=operation["generation"]
                or auth_body.get("candidate_sha256")!=operation["candidate_sha256"]
                or auth_body.get("policy_version")!=operation["policy_version"]
                or auth_body.get("policy_sha256")!=operation["policy_sha256"]
                or auth_body.get("frozen_verification_sha256")!=operation["frozen_verification_sha256"]
                or auth_body.get("activated") is not operation["activated"]
                or auth_body.get("state")!="AUTHORIZED"
                or auth_body.get("promotion_performed") is not False):
            raise ValueError("synthetic consumption authorization does not bind its exact operation")
        if ((auth["item_id"],auth["attempt"],auth["generation"],auth["evaluation_decision_id"],auth["evaluation_sha256"])
                !=(operation["item_id"],operation["attempt"],operation["generation"],
                   auth_body.get("evaluation_decision_id"),auth_body.get("prior_evaluation_sha256"))):
            raise ValueError("synthetic consumption authorization row conflicts with its immutable decision")
        decision=self.db.execute("SELECT * FROM release_evidence_decisions WHERE decision_id=?",
                                 (auth_body.get("evaluation_decision_id"),)).fetchone()
        prior,bad_prior=self._json_or_invalid(decision["decision_json"]) if decision else (None,True)
        if (bad_prior or type(prior) is not dict
                or decision["decision_sha256"]!=self._digest_or_none(prior)
                or decision["decision_sha256"]!=auth_body.get("prior_evaluation_sha256")
                or (decision["item_id"],decision["attempt"],decision["generation"],
                    decision["candidate_sha256"],decision["policy_sha256"])
                   !=(operation["item_id"],operation["attempt"],operation["generation"],
                      operation["candidate_sha256"],operation["policy_sha256"])
                or prior.get("item_id")!=operation["item_id"]
                or prior.get("attempt")!=operation["attempt"]
                or prior.get("generation")!=operation["generation"]
                or prior.get("candidate_sha256")!=operation["candidate_sha256"]
                or prior.get("policy_version")!=operation["policy_version"]
                or prior.get("policy_sha256")!=operation["policy_sha256"]
                or prior.get("frozen_verification_sha256")!=operation["frozen_verification_sha256"]
                or prior.get("activated",False) is not operation["activated"]):
            raise ValueError("synthetic consumption authorization references a mismatched evaluation decision")
        return intent

    def _validate_existing_consumptions(self):
        """Fail closed on every old or corrupt row before using uniqueness fences."""
        for row in self.db.execute("SELECT * FROM release_promotion_consumptions ORDER BY rowid"):
            self._validated_consumption_intent(row)
            if self._latest_consumption_event(row["consumption_id"]) is None:
                raise ValueError("synthetic consumption history has no initial intent")

    def begin_synthetic_consumption(self, *, consumption_id, authorization_id, item_id, attempt, generation,
                                    candidate, policy_version, policy_sha256, frozen_verification,
                                    activated=False, proof=None):
        """Revalidate and consume one exact operation into a synthetic ledger intent.

        The caller must not wrap this operation in a transaction: BEGIN IMMEDIATE
        is required so the authorization and current evidence are read under the
        same cross-process writer fence as the one-time operation insert.
        """
        for val,name in ((consumption_id,"consumption_id"),(authorization_id,"authorization_id"),(item_id,"item_id")):_text(val,name)
        if type(attempt) is not int or attempt<1 or type(generation) is not int or generation<1:
            raise ValueError("synthetic consumption requires positive attempt and generation")
        if type(activated) is not bool:
            raise ValueError("synthetic consumption activation binding must be boolean")
        if self.db.in_transaction:
            raise ValueError("synthetic consumption must start outside an existing transaction")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._validate_existing_consumptions()
            auth=self.db.execute("SELECT * FROM release_promotion_authorizations WHERE authorization_id=?",(authorization_id,)).fetchone()
            if not auth or auth["authorization_json"] is None:
                raise ValueError("promotion authorization is unavailable")
            auth_body,bad=self._json_or_invalid(auth["authorization_json"])
            if (bad or type(auth_body) is not dict or auth["authorization_sha256"]!=self._digest_or_none(auth_body)
                    or auth_body.get("authorization_id")!=authorization_id
                    or (auth["item_id"],auth["attempt"],auth["generation"],auth["evaluation_decision_id"])
                       !=(item_id,attempt,generation,auth_body.get("evaluation_decision_id"))
                    or auth_body.get("item_id")!=item_id or auth_body.get("attempt")!=attempt
                    or auth_body.get("generation")!=generation or auth_body.get("candidate_sha256")!=self._digest_or_none(candidate)
                    or auth_body.get("policy_version")!=policy_version or auth_body.get("policy_sha256")!=policy_sha256
                    or auth_body.get("frozen_verification_sha256")!=self._digest_or_none(frozen_verification)
                    or auth_body.get("activated",False) is not activated
                    or auth["evaluation_sha256"]!=auth_body.get("prior_evaluation_sha256")
                    or auth_body.get("state")!="AUTHORIZED" or auth_body.get("promotion_performed") is not False):
                raise ValueError("only an intact authorization for the exact candidate, policy, attempt, generation, and activation can be consumed")
            decision=self.db.execute("SELECT * FROM release_evidence_decisions WHERE decision_id=?",
                (auth_body.get("evaluation_decision_id"),)).fetchone()
            prior,bad_prior=self._json_or_invalid(decision["decision_json"]) if decision else (None,True)
            if (bad_prior or type(prior) is not dict or decision["decision_sha256"]!=auth_body.get("prior_evaluation_sha256")
                    or decision["decision_sha256"]!=self._digest_or_none(prior)
                    or (decision["item_id"],decision["attempt"],decision["generation"],decision["candidate_sha256"],decision["policy_sha256"])
                       !=(item_id,attempt,generation,self._digest_or_none(candidate),policy_sha256)
                    or prior.get("item_id")!=item_id or prior.get("attempt")!=attempt or prior.get("generation")!=generation
                    or prior.get("candidate_sha256")!=self._digest_or_none(candidate)
                    or prior.get("policy_version")!=policy_version or prior.get("policy_sha256")!=policy_sha256
                    or prior.get("frozen_verification_sha256")!=self._digest_or_none(frozen_verification)
                    or prior.get("activated",False) is not activated):
                raise ValueError("promotion authorization references a missing, changed, or mismatched evaluation decision")
            fresh=self._evaluate(item_id=item_id,attempt=attempt,generation=generation,candidate=candidate,
                policy_version=policy_version,policy_sha256=policy_sha256,
                frozen_verification=frozen_verification,activated=activated)
            fresh_sha=self._digest_or_none(fresh)
            if (fresh.get("state")!="PASS" or fresh.get("trusted_execution") is not True
                    or fresh.get("promotion_eligible") is not True
                    or fresh_sha!=auth_body.get("fresh_evaluation_sha256")):
                raise ValueError("promotion authorization is stale, expired, invalidated, or no longer matches the current gate")
            if not self._verify_boundary("verify_synthetic_consumption_intent",authorization=auth_body,
                    authorization_sha256=auth["authorization_sha256"],proof=proof):
                raise ValueError("synthetic consumption intent lacks trusted verifier approval")
            operation={"item_id":item_id,"attempt":attempt,"generation":generation,
                "candidate_sha256":self._digest_or_none(candidate),"policy_version":policy_version,
                "policy_sha256":policy_sha256,"frozen_verification_sha256":self._digest_or_none(frozen_verification),
                "activated":activated}
            operation_sha=self._digest_or_none(operation)
            intent={"consumption_id":consumption_id,"authorization_id":authorization_id,
                "authorization_sha256":auth["authorization_sha256"],"operation":operation,
                "operation_sha256":operation_sha,"state":"intent","action":"synthetic_ledger_only"}
            encoded=canonical_json(intent); sha=hashlib.sha256(encoded.encode()).hexdigest(); now=self.clock()
            self.db.execute("INSERT INTO release_promotion_consumptions(consumption_id,authorization_id,intent_json,intent_sha256,recorded_at,operation_sha256) VALUES(?,?,?,?,?,?)",
                            (consumption_id,authorization_id,encoded,sha,now,operation_sha))
            event={"consumption_id":consumption_id,"state":"intent","intent_sha256":sha}
            body=canonical_json(event)
            self.db.execute("INSERT INTO release_promotion_consumption_events VALUES(?,?,?,?,?,?)",
                            (uuid.uuid4().hex,consumption_id,"intent",body,hashlib.sha256(body.encode()).hexdigest(),now))
            self.db.commit()
            return intent
        except sqlite3.IntegrityError as exc:
            self.db.rollback()
            message=str(exc)
            if (self._unique_integrity_conflict(exc) and "release_promotion_consumptions." in message
                    and any(column in message for column in ("consumption_id", "authorization_id", "operation_sha256"))):
                raise ValueError("exact promotion operation or consumption identity was already consumed") from exc
            raise
        except BaseException:
            self.db.rollback()
            raise

    def complete_synthetic_consumption(self, *, consumption_id, result, proof=None):
        """Close an intent with trusted synthetic evidence; never invokes external work."""
        _text(consumption_id,"consumption_id")
        if self.db.in_transaction: raise ValueError("synthetic consumption completion must start outside an existing transaction")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("SELECT * FROM release_promotion_consumptions WHERE consumption_id=?",(consumption_id,)).fetchone()
            intent=self._validated_consumption_intent(row) if row else None
            latest=self._latest_consumption_event(consumption_id)
            if not row or not latest or latest["state"]!="intent":
                raise ValueError("synthetic consumption is missing, ambiguous, or already terminal")
            if not self._verify_boundary("verify_synthetic_consumption_result",intent=intent,result=result,proof=proof):
                raise ValueError("synthetic consumption result lacks trusted verifier evidence")
            event=self._append_consumption_event(consumption_id,"consumed",{"result":result,"result_sha256":self._digest_or_none(result)})
            self.db.commit()
            return event
        except BaseException:
            self.db.rollback(); raise

    def recover_synthetic_consumption(self, *, consumption_id):
        """Fence an interrupted intent as needs_review; it is never replayed."""
        _text(consumption_id,"consumption_id")
        if self.db.in_transaction: raise ValueError("synthetic consumption recovery must start outside an existing transaction")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            latest=self._latest_consumption_event(consumption_id)
            if latest and latest["state"]=="needs_review":
                event,bad=self._json_or_invalid(latest["event_json"])
                if bad or type(event) is not dict:
                    raise ValueError("synthetic consumption recovery receipt is malformed")
                self.db.commit()
                return event | {"event_sha256":latest["event_sha256"],"replay_allowed":False}
            if not latest or latest["state"]!="intent":
                raise ValueError("only an unresolved synthetic intent can move to needs_review")
            event=self._append_consumption_event(consumption_id,"needs_review",{"reason":"interrupted_or_ambiguous_outcome","replay_allowed":False})
            self.db.commit()
            return event
        except BaseException:
            self.db.rollback(); raise

    def _latest_consumption_event(self, consumption_id):
        intent_row=self.db.execute("SELECT * FROM release_promotion_consumptions WHERE consumption_id=?",(consumption_id,)).fetchone()
        if not intent_row: return None
        intent=self._validated_consumption_intent(intent_row)
        rows=self.db.execute("SELECT * FROM release_promotion_consumption_events WHERE consumption_id=? ORDER BY rowid",(consumption_id,)).fetchall()
        if not rows: return None
        if rows[0]["state"]!="intent": raise ValueError("synthetic consumption history has no initial intent")
        terminal=False
        for index,row in enumerate(rows):
            body,bad=self._json_or_invalid(row["event_json"])
            if (bad or type(body) is not dict or row["event_sha256"]!=self._digest_or_none(body)
                    or body.get("consumption_id")!=consumption_id or body.get("state")!=row["state"]):
                raise ValueError("synthetic consumption event is malformed or digest-mismatched")
            if index==0:
                if row["state"]!="intent" or body.get("intent_sha256")!=intent_row["intent_sha256"]:
                    raise ValueError("synthetic consumption intent receipt does not match its ledger intent")
            else:
                if terminal or row["state"] not in {"consumed","needs_review"}:
                    raise ValueError("synthetic consumption event order is invalid or replayed")
                terminal=True
        return rows[-1]

    def _append_consumption_event(self, consumption_id, state, detail):
        event={"consumption_id":consumption_id,"state":state,**detail}
        body=canonical_json(event); sha=hashlib.sha256(body.encode()).hexdigest()
        try:
            self.db.execute("INSERT INTO release_promotion_consumption_events VALUES(?,?,?,?,?,?)",
                            (uuid.uuid4().hex,consumption_id,state,body,sha,self.clock()))
        except sqlite3.IntegrityError as exc:
            if (self._unique_integrity_conflict(exc)
                    and "release_promotion_consumption_events.consumption_id" in str(exc)):
                raise ValueError("synthetic consumption already has a terminal disposition") from exc
            raise
        return event | {"event_sha256":sha,"replay_allowed":False}

    @staticmethod
    def validate_evidence(record):
        required = {
            "record_id", "item_id", "stage", "status", "candidate", "policy",
            "requirements", "reviewer", "test", "provenance", "provider", "timestamps", "artifact",
            "limitations", "predecessors",
        }
        if type(record) is not dict or set(record) != required:
            raise ValueError("evidence must contain exactly the canonical required fields")
        for key in ("record_id", "item_id"):
            _text(record[key], key)
        if record["stage"] not in STAGES or record["status"] not in STATUSES:
            raise ValueError("unknown evidence stage or status")
        candidate = record["candidate"]
        if type(candidate) is not dict or set(candidate) != {"repository", "project_id", "head", "base", "tree", "manifest_sha256"}:
            raise ValueError("candidate identity must bind repository, project, head, base, tree, and verified manifest")
        for k in ("repository", "project_id"):
            _text(candidate[k], "candidate." + k)
        for k in ("head", "base", "tree"):
            if type(candidate[k]) is not str or not SHA.fullmatch(candidate[k]):
                raise ValueError("candidate commit and tree identities must be exact lowercase Git object IDs")
        if candidate["manifest_sha256"] is not None and (type(candidate["manifest_sha256"]) is not str or not HEX64.fullmatch(candidate["manifest_sha256"])):
            raise ValueError("verified manifest digest must be SHA-256 or null")
        policy = record["policy"]
        if type(policy) is not dict or set(policy) != {"version", "sha256"}:
            raise ValueError("policy must bind exact version and digest")
        _text(policy["version"], "policy.version")
        if type(policy["sha256"]) is not str or not HEX64.fullmatch(policy["sha256"]):
            raise ValueError("policy digest must be lowercase SHA-256")
        if type(record["requirements"]) is not list or not record["requirements"] or len(set(record["requirements"])) != len(record["requirements"]) or any(type(x) is not str or not re.fullmatch(r"[0-9]+",x) for x in record["requirements"]):
            raise ValueError("requirements must be unique numeric administrator requirement IDs")
        reviewer = record["reviewer"]
        if type(reviewer) is not dict or set(reviewer) != {"role", "generation", "request_id", "attempt_id"}:
            raise ValueError("reviewer must bind role, generation, request, and attempt")
        _text(reviewer["role"], "reviewer.role")
        for k in ("generation", "attempt_id"):
            if type(reviewer[k]) is not int or reviewer[k] < 1: raise ValueError("reviewer generation and attempt must be positive integers")
        _text(reviewer["request_id"], "reviewer.request_id")
        test = record["test"]
        if type(test) is not dict or set(test) != {"inventory_sha256", "environment_sha256", "config_sha256", "dependency_sha256", "tests"}:
            raise ValueError("test evidence must bind inventory, environment, config, dependencies, and test results")
        for k in ("inventory_sha256", "environment_sha256", "config_sha256", "dependency_sha256"):
            if type(test[k]) is not str or not HEX64.fullmatch(test[k]): raise ValueError("test digests must be lowercase SHA-256")
        if type(test["tests"]) is not list or not test["tests"]:
            raise ValueError("tests must be a non-empty exact inventory")
        names=[]
        for case in test["tests"]:
            if type(case) is not dict or set(case)!={"name","result"}:
                raise ValueError("each test result must contain exactly name and result")
            _text(case["name"],"test name")
            if case["result"] not in {"PASS","FAIL","SKIP","ERROR"}:
                raise ValueError("unknown test result")
            names.append(case["name"])
        if len(set(names))!=len(names): raise ValueError("test case inventory must not contain duplicates")
        if record["status"]=="PASS" and any(case["result"]!="PASS" for case in test["tests"]):
            raise ValueError("PASS evidence requires every exact test case to pass")
        prov = record["provenance"]
        if type(prov) is not dict or set(prov) != {"class", "author", "source"} or prov["class"] not in PROVENANCE:
            raise ValueError("provenance must identify author, independent, or hosted origin")
        for k in ("author", "source"): _text(prov[k], "provenance." + k)
        provider = record["provider"]
        if type(provider) is not dict or set(provider) != {"run_id", "job_id", "attempt", "check_source"}:
            raise ValueError("provider evidence requires run, job, attempt, and check source fields")
        for k in ("run_id", "job_id", "check_source"):
            if provider[k] is not None: _text(provider[k], "provider." + k)
        if provider["attempt"] is not None and (type(provider["attempt"]) is not int or provider["attempt"] < 1): raise ValueError("provider attempt must be positive or null")
        stamps = record["timestamps"]
        if type(stamps) is not dict or set(stamps) != {"observed_at", "expires_at"}: raise ValueError("timestamps must bind observation and freshness expiry")
        if type(stamps["observed_at"]) not in (int, float) or type(stamps["expires_at"]) not in (int, float) or stamps["expires_at"] < stamps["observed_at"]:
            raise ValueError("timestamps must be numeric and freshness ordered")
        artifact = record["artifact"]
        if type(artifact) is not dict or set(artifact) != {"id", "sha256"}: raise ValueError("artifact must bind exact id and digest")
        _text(artifact["id"], "artifact.id")
        if type(artifact["sha256"]) is not str or not HEX64.fullmatch(artifact["sha256"]): raise ValueError("artifact digest must be lowercase SHA-256")
        if type(record["limitations"]) is not list or any(type(x) is not str for x in record["limitations"]): raise ValueError("limitations must be a string list")
        if type(record["predecessors"]) is not list or any(type(x) is not str or not x for x in record["predecessors"]): raise ValueError("predecessors must be evidence IDs")
        if len(set(record["predecessors"])) != len(record["predecessors"]): raise ValueError("duplicate predecessor evidence ID")
        return record

    def record(self, record):
        record = self.validate_evidence(record)
        body = canonical_json(record); sha = hashlib.sha256(body.encode()).hexdigest()
        cur=self.db.execute("INSERT OR IGNORE INTO release_evidence_ledger VALUES(?,?,?,?,?,?,?,?,?,?)", (
            record["record_id"], record["item_id"], record["stage"], record["reviewer"]["attempt_id"],
            record["reviewer"]["generation"], record["reviewer"]["request_id"], record["status"], body, sha, self.clock()))
        old = self.db.execute("SELECT evidence_sha256 FROM release_evidence_ledger WHERE record_id=?", (record["record_id"],)).fetchone()
        if old is None or old[0] != sha: raise ValueError("evidence record ID replay conflicts with immutable row")
        return {"record_id": record["record_id"], "evidence_sha256": sha, "duplicate": cur.rowcount == 0}

    def set_gate_policy(self, project_id, *, version, requirements):
        _text(project_id, "project_id"); _text(version, "version")
        if type(requirements) is not dict or set(requirements) != {"stages", "require_independent", "max_age_seconds", "not_applicable_allowed", "requirement_ids"}:
            raise ValueError("gate policy requires stage, independent-review, freshness, N/A, and requirement-ID policy")
        stages = requirements["stages"]
        mandatory=("source_review","hosted_verification","integration_acceptance")
        if (type(stages) is not list or not all(s in stages for s in mandatory)
                or stages[:3]!=list(mandatory) or len(set(stages)) != len(stages)
                or any(s not in STAGES for s in stages) or ("production_acceptance" in stages and stages[-1]!="production_acceptance")):
            raise ValueError("gate policy must require source, hosted, integration in DAG order and production last when configured")
        if type(requirements["require_independent"]) is not bool or type(requirements["max_age_seconds"]) is not int or requirements["max_age_seconds"] < 1:
            raise ValueError("gate policy independent flag and positive freshness limit required")
        if type(requirements["not_applicable_allowed"]) is not list or len(set(requirements["not_applicable_allowed"])) != len(requirements["not_applicable_allowed"]) or any(s not in stages for s in requirements["not_applicable_allowed"]):
            raise ValueError("N/A may be permitted only for explicitly configured required stages")
        if type(requirements["requirement_ids"]) is not list or not requirements["requirement_ids"] or len(set(requirements["requirement_ids"])) != len(requirements["requirement_ids"]) or any(type(x) is not str or not re.fullmatch(r"[0-9]+",x) for x in requirements["requirement_ids"]):
            raise ValueError("gate policy requires unique numeric administrator requirement IDs")
        body = canonical_json(requirements); sha = hashlib.sha256(body.encode()).hexdigest()
        row = self.db.execute("SELECT version,policy_sha256 FROM release_evidence_gate_policy WHERE project_id=?", (project_id,)).fetchone()
        if row and row["version"] == version and row["policy_sha256"] != sha:
            raise ValueError("gate policy version replay conflicts")
        if row and row["version"] != version:
            raise ValueError("gate policy is immutable; use a new project policy identity")
        self.db.execute("INSERT OR IGNORE INTO release_evidence_gate_policy VALUES(?,?,?,?,?)", (project_id, version, sha, body, self.clock()))
        return {"project_id": project_id, "version": version, "policy_sha256": sha, "enabled": True}

    def evaluate(self, *, item_id, attempt, generation, candidate, policy_version, policy_sha256,
                 frozen_verification=None, activated=False):
        result=self._evaluate(item_id=item_id,attempt=attempt,generation=generation,candidate=candidate,
                              policy_version=policy_version,policy_sha256=policy_sha256,
                              frozen_verification=frozen_verification,activated=activated)
        candidate_sha=digest(candidate) if type(candidate) is dict else digest({"unavailable":True})
        decision_id=uuid.uuid4().hex
        body=canonical_json(result); body_sha=hashlib.sha256(body.encode()).hexdigest()
        self.db.execute("INSERT INTO release_evidence_decisions VALUES(?,?,?,?,?,?,?,?,?)",
                        (decision_id,item_id,attempt,generation,candidate_sha,policy_sha256,body,body_sha,self.clock()))
        return result | {"decision_id":decision_id,"decision_sha256":body_sha,"promotion_authorized":False}

    def _evaluate(self, *, item_id, attempt, generation, candidate, policy_version, policy_sha256,
                 frozen_verification=None, activated=False):
        result = {"state": "PASS", "item_id": item_id, "attempt": attempt, "generation": generation,
                  "candidate_sha256":self._digest_or_none(candidate),"policy_version":policy_version,
                  "policy_sha256":policy_sha256,"frozen_verification_sha256":self._digest_or_none(frozen_verification),
                  "activated":activated is True,
                  "stages": {}, "defects": [], "trusted_execution": False, "promotion_eligible": False}
        if type(activated) is not bool:
            return result | {"state":"BLOCKED","reason":"activation_binding_malformed"}
        if type(candidate) is not dict or set(candidate)!={"repository","project_id","head","base","tree","manifest_sha256"}:
            return result | {"state":"BLOCKED","reason":"candidate_identity_unavailable_or_malformed"}
        if (type(candidate.get("repository")) is not str or not candidate["repository"].strip()
                or type(candidate.get("project_id")) is not str or not candidate["project_id"].strip()
                or any(type(candidate.get(k)) is not str or not SHA.fullmatch(candidate[k]) for k in ("head","base","tree"))
                or (candidate["manifest_sha256"] is not None and (type(candidate["manifest_sha256"]) is not str or not HEX64.fullmatch(candidate["manifest_sha256"])) )):
            return result | {"state":"BLOCKED","reason":"candidate_identity_unavailable_or_malformed"}
        policy = self.db.execute("SELECT * FROM release_evidence_gate_policy WHERE project_id=?", (candidate.get("project_id"),)).fetchone()
        if not policy: return result | {"state": "BLOCKED", "reason": "registered_gate_policy_unavailable"}
        if (policy["version"], policy["policy_sha256"]) != (policy_version, policy_sha256):
            return result | {"state": "BLOCKED", "reason": "gate_policy_mismatch"}
        req,bad_policy_json=self._json_or_invalid(policy["requirements_json"]); now = self.clock()
        if bad_policy_json or not self._valid_requirements(req) or self._digest_or_none(req)!=policy["policy_sha256"]:
            return result | {"state":"BLOCKED","reason":"persisted_gate_policy_malformed_or_digest_mismatch",
                "defects":[{"code":"release_policy_persisted_json_invalid","severity":"blocked","action":"repair_policy_through_reviewed_migration","replay_allowed":False}]}
        if not self._verify_boundary("verify_policy",policy=dict(policy),requirements=req,stored_sha256=policy["policy_sha256"]):
            return result | {"state":"BLOCKED","reason":"authenticated_policy_unavailable"}
        # These values must come from the immutable verification row, never from
        # the stage record being evaluated. Missing bindings make the candidate advisory.
        if type(frozen_verification) is not dict:
            return result | {"state":"BLOCKED","reason":"frozen_verification_bindings_unavailable"}
        binding_keys={"inventory_sha256","environment_sha256","config_sha256","dependency_sha256","tests","artifact_sha256"}
        if set(frozen_verification)!=binding_keys or any(type(frozen_verification[k]) is not str or not HEX64.fullmatch(frozen_verification[k]) for k in binding_keys-{"tests"}) or type(frozen_verification["tests"]) is not list or not frozen_verification["tests"]:
            return result | {"state":"BLOCKED","reason":"frozen_verification_bindings_malformed"}
        if "production_acceptance" in req["stages"] and not activated:
            result["stages"]["production_acceptance"]={"state":"BLOCKED","reason":"activation_not_observed"}
            result["state"]="BLOCKED"
        resolved_records={}
        for stage in req["stages"]:
            if stage=="production_acceptance" and not activated: continue
            rows = self.db.execute("SELECT * FROM release_evidence_ledger WHERE item_id=? AND attempt=? AND generation=? AND stage=? ORDER BY recorded_at DESC,record_id DESC", (item_id, attempt, generation, stage)).fetchall()
            applicable=self.db.execute("SELECT * FROM release_evidence_applicability WHERE target_item_id=? AND target_attempt=? AND target_generation=? ORDER BY applicability_id",(item_id,attempt,generation)).fetchall()
            applicable_rows=[]
            for app in applicable:
                contract,bad_contract=self._json_or_invalid(app["contract_json"])
                if bad_contract or type(contract) is not dict or app["contract_sha256"]!=self._digest_or_none(contract): continue
                target=contract.get("target"); source=contract.get("source"); fresh=contract.get("freshness")
                if (type(target) is not dict or type(source) is not dict or type(fresh) is not dict
                        or set(contract)!={"applicability_id","source","target","artifact_sha256","provenance_sha256","freshness"}
                        or app["applicability_id"]!=contract.get("applicability_id")
                        or app["source_item_id"]!=source.get("item_id") or app["source_record_id"]!=source.get("record_id")
                        or app["target_item_id"]!=target.get("item_id") or app["target_attempt"]!=target.get("attempt")
                        or app["target_generation"]!=target.get("generation")):
                    continue
                if (target.get("candidate")!=candidate or target.get("policy")!={"version":policy_version,"sha256":policy_sha256}
                        or target.get("requirements_sha256")!=self._digest_or_none(req["requirement_ids"])
                        or target.get("frozen_verification_sha256")!=self._digest_or_none(frozen_verification)
                        or type(fresh.get("observed_at")) not in (int,float) or type(fresh.get("expires_at")) not in (int,float)
                        or fresh.get("observed_at",now+1)>now or fresh.get("expires_at",0)<now
                        or now-fresh.get("observed_at",now+1)>req["max_age_seconds"]): continue
                source_row=self.db.execute("SELECT * FROM release_evidence_ledger WHERE item_id=? AND record_id=?",(source.get("item_id"),source.get("record_id"))).fetchone()
                if not source_row or source_row["evidence_sha256"]!=source.get("evidence_sha256"): continue
                source_ev,bad_source=self._json_or_invalid(source_row["evidence_json"])
                if (bad_source or type(source_ev) is not dict or source_row["evidence_sha256"]!=self._digest_or_none(source_ev)):
                    continue
                try: self.validate_evidence(source_ev)
                except (TypeError,ValueError): continue
                if (source_ev.get("item_id")!=source_row["item_id"] or source_ev.get("stage")!=source_row["stage"]
                        or source_ev.get("status")!="PASS" or source_ev.get("timestamps")!=fresh
                        or source_ev.get("candidate")!=candidate or source_ev.get("policy")!={"version":policy_version,"sha256":policy_sha256}
                        or source_ev.get("artifact",{}).get("sha256")!=contract.get("artifact_sha256")
                        or digest(source_ev.get("provenance"))!=contract.get("provenance_sha256")):
                    continue
                proof,bad_proof=self._json_or_invalid(app["proof_json"])
                if bad_proof or not self._verify_boundary("verify_applicability",contract=contract,source_evidence=source_ev,proof=proof):
                    continue
                applicable_rows.append((source_row,contract))
            acceptable = []
            for row,app_contract in [(r,None) for r in rows]+applicable_rows:
                ev,bad_evidence=self._json_or_invalid(row["evidence_json"])
                if bad_evidence or type(ev) is not dict or row["evidence_sha256"]!=self._digest_or_none(ev):
                    result["defects"].append({"stage":stage,"record_id":row["record_id"],"code":"release_evidence_persisted_record_invalid","severity":"blocked","action":"quarantine_exact_evidence_record","replay_allowed":False})
                    continue
                try: self.validate_evidence(ev)
                except (TypeError,ValueError):
                    result["defects"].append({"stage":stage,"record_id":row["record_id"],"code":"release_evidence_persisted_record_invalid","severity":"blocked","action":"quarantine_exact_evidence_record","replay_allowed":False})
                    continue
                if ev["item_id"]!=row["item_id"] or ev["stage"]!=row["stage"] or ev["status"]!=row["status"]:
                    result["defects"].append({"stage":stage,"record_id":row["record_id"],"code":"release_evidence_row_identity_mismatch","severity":"blocked","action":"quarantine_exact_evidence_record","replay_allowed":False})
                    continue
                if ev["candidate"] != candidate or ev["policy"] != {"version": policy_version, "sha256": policy_sha256}: continue
                if ev["requirements"] != req["requirement_ids"]: continue
                test=ev["test"]
                if any(test[k]!=frozen_verification[k] for k in ("inventory_sha256","environment_sha256","config_sha256","dependency_sha256","tests")): continue
                if ev["artifact"]["sha256"]!=frozen_verification["artifact_sha256"]: continue
                if app_contract is None and (ev["reviewer"]["generation"] != generation or ev["reviewer"]["attempt_id"] != attempt): continue
                if app_contract is not None and (ev["artifact"]["sha256"]!=app_contract["artifact_sha256"]
                        or digest(ev["provenance"])!=app_contract["provenance_sha256"]
                        or ev["timestamps"]!=app_contract["freshness"]): continue
                if ev["timestamps"]["observed_at"] > now or ev["timestamps"]["expires_at"] < now or now-ev["timestamps"]["observed_at"] > req["max_age_seconds"]: continue
                if ev["status"] == "NOT_APPLICABLE" and stage not in req["not_applicable_allowed"]: continue
                if not self._verify_boundary("verify_evidence",record=ev,stored_sha256=row["evidence_sha256"]): continue
                if not self._verify_boundary("verify_artifact",artifact=ev["artifact"],candidate=ev["candidate"],policy=ev["policy"],evidence_sha256=row["evidence_sha256"]): continue
                if stage=="source_review" and ev["provenance"]["class"]!="independent": continue
                if stage == "hosted_verification" and (ev["provenance"]["class"] != "hosted" or any(ev["provider"][k] is None for k in ("run_id","job_id","attempt","check_source"))): continue
                if stage == "hosted_verification" and not self._verify_boundary("verify_check_source",provider=ev["provider"],candidate=ev["candidate"],policy=ev["policy"],evidence_sha256=row["evidence_sha256"]): continue
                if stage in {"source_review","integration_acceptance","production_acceptance"}:
                    qa=self.db.execute("SELECT item_id,attempt,generation,authority_generation,owner,state,worker,session_id,liveness,stage,candidate_sha256,progress_json FROM release_qa_requests WHERE request_id=?",(ev["reviewer"]["request_id"],)).fetchone()
                    expected_item=row["item_id"]
                    if (not qa or (qa["item_id"],qa["attempt"],qa["generation"],qa["state"])!=(expected_item,row["attempt"],row["generation"],"accepted")
                            or qa["owner"]!=ev["reviewer"]["role"] or qa["stage"]!=stage
                            or qa["candidate_sha256"]!=digest(candidate) or not qa["worker"] or not qa["session_id"]
                            or not self._verify_boundary("verify_accepted_qa",qa=dict(qa),record=ev)): continue
                acceptable.append(ev)
            if not acceptable:
                result["stages"][stage] = {"state": "BLOCKED", "reason": "missing_stale_or_untrusted_evidence"}; result["state"] = "BLOCKED"; continue
            if len(acceptable) != 1:
                result["stages"][stage] = {"state": "BLOCKED", "reason": "conflicting_stage_evidence"}; result["state"] = "BLOCKED"; continue
            ev = acceptable[0]
            # Explicit DAG: source and hosted can proceed independently; integration
            # requires both, and production requires integration plus activation.
            required_predecessors={"integration_acceptance":{"source_review","hosted_verification"},
                                   "production_acceptance":{"integration_acceptance"}}.get(stage,set())
            expected_ids={resolved_records[p] for p in required_predecessors if p in resolved_records}
            supplied_ids=ev["predecessors"]
            if (len(expected_ids)!=len(required_predecessors) or len(supplied_ids)!=len(expected_ids)
                    or len(set(supplied_ids))!=len(supplied_ids) or set(supplied_ids)!=expected_ids):
                result["stages"][stage] = {"state": "BLOCKED", "reason": "dag_predecessors_not_exact"}
                result["defects"].append({"stage":stage,"code":"release_dag_predecessors_not_exact","severity":"blocked","action":"review_exact_predecessor_edges","replay_allowed":False})
                result["state"] = "BLOCKED"; continue
            result["stages"][stage] = {"state": ev["status"], "record_id": ev["record_id"]}
            if ev["status"] in {"PASS","NOT_APPLICABLE"}: resolved_records[stage]=ev["record_id"]
            if ev["status"] not in {"PASS", "NOT_APPLICABLE"}: result["state"] = "BLOCKED"
        if result["state"]=="PASS":
            result["trusted_execution"]=True
            result["promotion_eligible"]=True
        return result

    def request_qa(self, *, request_id, item_id, attempt, generation, owner, dependencies, stage=None, candidate=None, authority_generation=1):
        outer_transaction=self.db.in_transaction
        for x, n in ((request_id,"request_id"),(item_id,"item_id"),(owner,"owner")): _text(x,n)
        if type(attempt) is not int or attempt < 1 or type(generation) is not int or generation < 1 or type(authority_generation) is not int or authority_generation < 1 or type(dependencies) is not list or any(type(dep) is not str or not dep.strip() for dep in dependencies) or len(set(dependencies))!=len(dependencies):
            raise ValueError("QA request requires positive attempt/generation and dependency list")
        if stage is not None and stage not in STAGES: raise ValueError("unknown QA stage")
        if stage is not None and type(candidate) is not dict:
            raise ValueError("QA candidate identity is required")
        if candidate is not None:
            if set(candidate)!={"repository","project_id","head","base","tree","manifest_sha256"}:
                raise ValueError("QA candidate identity is incomplete or malformed")
            for key in ("repository","project_id"):_text(candidate[key],"candidate."+key)
            if any(type(candidate[k]) is not str or not SHA.fullmatch(candidate[k]) for k in ("head","base","tree")):
                raise ValueError("QA candidate commit and tree identities must be exact lowercase Git object IDs")
            if candidate["manifest_sha256"] is not None and (type(candidate["manifest_sha256"]) is not str or not HEX64.fullmatch(candidate["manifest_sha256"])):
                raise ValueError("QA candidate manifest identity must be SHA-256 or null")
        candidate_sha=digest(candidate) if candidate is not None else None
        dep = canonical_json(dependencies)
        with self._qa_admission():
            if stage in {"integration_acceptance","production_acceptance"}:
                required={"integration_acceptance":{"source_review","hosted_verification"},"production_acceptance":{"integration_acceptance"}}[stage]
                dep_rows=[self.db.execute("SELECT item_id,attempt,generation,authority_generation,stage,candidate_sha256 FROM release_qa_requests WHERE request_id=?",(dep_id,)).fetchone() for dep_id in dependencies]
                if len(dep_rows)!=len(required) or any(not row or (row["item_id"],row["attempt"],row["generation"],row["authority_generation"],row["candidate_sha256"])!=(item_id,attempt,generation,authority_generation,candidate_sha) for row in dep_rows) or {row["stage"] for row in dep_rows if row}!=required:
                    raise ValueError("QA request requires the complete exact-candidate predecessor stage DAG")
            elif stage in {"source_review","hosted_verification"} and dependencies:
                raise ValueError("source and hosted QA stages cannot have predecessors")
            # Keep DAG/identity validation above on every call. Then accept an
            # exact request-ID replay before the stage occupancy check, under
            # the same writer lock as competing admissions and insertion.
            old = self.db.execute("SELECT * FROM release_qa_requests WHERE request_id=?", (request_id,)).fetchone()
            if old:
                if (old["item_id"],old["attempt"],old["generation"],old["authority_generation"],old["owner"],old["dependency_json"],old["stage"],old["candidate_sha256"]) != (item_id,attempt,generation,authority_generation,owner,dep,stage,candidate_sha):
                    raise ValueError("QA request replay conflicts")
                answer=self.qa_request(request_id) | {"duplicate": True}
                if outer_transaction: answer |= {"outcome":"pending_outer_transaction","replay_allowed":False}
                return answer
            prior=self.db.execute("SELECT 1 FROM release_qa_requests WHERE item_id=? AND attempt=? AND generation=? AND stage=? AND state IN ('requested','ready','running','blocked','needs_review') LIMIT 1",(item_id,attempt,generation,stage)).fetchone() if stage else None
            if prior: raise ValueError("QA stage already has an exact request; review or continue that request")
            now=self.clock(); state={"request_id":request_id,"item_id":item_id,"attempt":attempt,"release_generation":generation,"authority_generation":authority_generation,"owner":owner,"dependencies":dependencies,"state":"requested","worker":None,"session_id":None,"progress":None,"liveness":"unknown","requested_at":now}
            sh=digest(state)
            self.db.execute("INSERT INTO release_qa_requests(request_id,item_id,attempt,generation,authority_generation,owner,dependency_json,state,worker,session_id,progress_json,liveness,requested_at,updated,state_sha256,stage,candidate_sha256) VALUES(?,?,?,?,?,?,?,'requested',NULL,NULL,'null','unknown',?,?,?,?,?)",(request_id,item_id,attempt,generation,authority_generation,owner,dep,now,now,sh,stage,candidate_sha))
            self._qa_event(request_id,None,"requested",state,now)
            answer=self.qa_request(request_id)
            if outer_transaction: answer |= {"outcome":"pending_outer_transaction","replay_allowed":False}
            return answer

    def _qa_dependencies_ready(self, consumer, dependencies):
        """Require each accepted dependency to be the exact same-candidate predecessor."""
        if type(dependencies) is not list or any(type(dep) is not str for dep in dependencies) or len(set(dependencies))!=len(dependencies): return False
        by_stage={stage:index for index,stage in enumerate(STAGES)}
        required={"integration_acceptance":{"source_review","hosted_verification"},"production_acceptance":{"integration_acceptance"}}.get(consumer["stage"],set())
        dep_rows=[self.db.execute("SELECT * FROM release_qa_requests WHERE request_id=?",(dep,)).fetchone() for dep in dependencies]
        if any(row is None for row in dep_rows) or {row["stage"] for row in dep_rows} != required:
            return False
        for dep in dep_rows:
            if (dep is None or dep["state"]!="accepted" or dep["item_id"]!=consumer["item_id"]
                    or dep["attempt"]!=consumer["attempt"] or dep["generation"]!=consumer["generation"]
                    or dep["authority_generation"]!=consumer["authority_generation"]
                    or dep["candidate_sha256"]!=consumer["candidate_sha256"]
                    or dep["stage"] not in by_stage or consumer["stage"] not in by_stage
                    or by_stage[dep["stage"]]>=by_stage[consumer["stage"]]):
                return False
        return True

    def _qa_event(self, request_id, prior_state, state, body, at):
        sequence=self.db.execute("SELECT COALESCE(MAX(sequence),0)+1 FROM release_qa_request_events WHERE request_id=?",(request_id,)).fetchone()[0]
        encoded=canonical_json(body)
        self.db.execute("INSERT INTO release_qa_request_events VALUES(?,?,?,?,?,?,?)",(request_id,sequence,prior_state,state,encoded,hashlib.sha256(encoded.encode()).hexdigest(),at))

    def qa_request(self, request_id):
        row=self.db.execute("SELECT * FROM release_qa_requests WHERE request_id=?",(request_id,)).fetchone()
        if not row: raise ValueError("unknown QA request")
        dependencies,bad_dependencies=self._json_or_invalid(row["dependency_json"])
        progress,bad_progress=self._json_or_invalid(row["progress_json"])
        result={"request_id":row["request_id"],"item_id":row["item_id"],"attempt":row["attempt"],"generation":row["generation"],"authority_generation":row["authority_generation"],"owner":row["owner"],"dependencies":dependencies,"state":row["state"],"worker":row["worker"],"session_id":row["session_id"],"progress":progress,"liveness":row["liveness"],"stage":row["stage"],"candidate_sha256":row["candidate_sha256"],"age_seconds":max(0,self.clock()-row["requested_at"]),"updated":row["updated"],"state_sha256":row["state_sha256"]}
        if bad_dependencies or bad_progress:
            result["legacy_json_invalid"]=[key for key,bad in (("dependency_json",bad_dependencies),("progress_json",bad_progress)) if bad]
            result["legacy_dependency_json"]=row["dependency_json"] if bad_dependencies else None
            result["legacy_progress_json"]=row["progress_json"] if bad_progress else None
        return result

    def transition_qa(self, request_id, *, expected_state, state, generation, authority_generation=1, worker=None, session_id=None, progress=None, liveness="unknown", result=None, execution_proof=None, reviewer_proof=None):
        outer_transaction=self.db.in_transaction
        row=self.db.execute("SELECT * FROM release_qa_requests WHERE request_id=?",(request_id,)).fetchone()
        if not row or row["generation"]!=generation or row["authority_generation"]!=authority_generation or row["state"]!=expected_state: raise ValueError("QA request state or generation fence mismatch")
        stored_dependencies,bad_dependencies=self._json_or_invalid(row["dependency_json"])
        stored_progress,bad_progress=self._json_or_invalid(row["progress_json"])
        if bad_dependencies or type(stored_dependencies) is not list or bad_progress:
            raise ValueError("QA request contains malformed persisted JSON and requires review")
        if state not in TRANSITIONS.get(expected_state,set()): raise ValueError("invalid QA request transition")
        if liveness not in {"alive","dead","unknown"}: raise ValueError("QA liveness must be alive, dead, or unknown")
        if liveness != "unknown" and not self._verify_boundary("verify_liveness",request_id=request_id,generation=generation,authority_generation=authority_generation,worker=worker,session_id=session_id,liveness=liveness):
            liveness="unknown"
        if state=="running" and (not worker or not session_id): raise ValueError("running QA request requires worker and session identifiers")
        if ((row["worker"] is not None and worker is not None and worker != row["worker"])
                or (row["session_id"] is not None and session_id is not None and session_id != row["session_id"])):
            raise ValueError("QA execution identity is immutable")
        if state == "ready" and (row["worker"] is not None or row["session_id"] is not None):
            raise ValueError("attempted QA work cannot be replayed; use explicit recovery")
        if state == "ready":
            if not self._qa_dependencies_ready(row,stored_dependencies):
                raise ValueError("QA dependencies are unresolved or do not match exact candidate, attempt, generation, and predecessor stage")
        if state=="accepted":
            if not row["worker"] or not row["session_id"] or type(result) is not dict or not result:
                raise ValueError("QA acceptance requires the exact terminal execution result")
            if result.get("outcome") not in {"success","terminal_success"}:
                raise ValueError("QA acceptance requires a successful terminal result")
            if not self._verify_boundary("verify_execution",row=dict(row),result=result,proof=execution_proof):
                raise ValueError("QA acceptance lacks verified execution provenance")
            if not self._verify_boundary("verify_reviewer",row=dict(row),result=result,proof=reviewer_proof):
                raise ValueError("QA acceptance lacks verified reviewer provenance")
        now=self.clock(); progress_json=canonical_json(progress) if progress is not None else row["progress_json"]
        worker=worker if worker is not None else row["worker"]
        session_id=session_id if session_id is not None else row["session_id"]
        if state == "accepted": progress_json=canonical_json({"progress":stored_progress,"result":result})
        progress_at=now if progress is not None or state=="running" else row["progress_at"]
        body={"request_id":request_id,"item_id":row["item_id"],"attempt":row["attempt"],"generation":generation,"authority_generation":authority_generation,"owner":row["owner"],"dependencies":stored_dependencies,"state":state,"worker":worker,"session_id":session_id,"progress":progress,"liveness":liveness,"result":result if state=="accepted" else None,"updated":now}
        sh=digest(body)
        with self._qa_atomic():
            cur=self.db.execute("UPDATE release_qa_requests SET state=?,worker=?,session_id=?,progress_json=?,liveness=?,updated=?,progress_at=?,state_sha256=? WHERE request_id=? AND state=? AND generation=? AND authority_generation=? AND attempt=?",(state,worker,session_id,progress_json,liveness,now,progress_at,sh,request_id,expected_state,generation,authority_generation,row["attempt"]))
            if cur.rowcount!=1: raise ValueError("QA transition lost its exact identity/state fence")
            self._qa_event(request_id,expected_state,state,body,now)
        return self._qa_mutation_acknowledgement(request_id, outer_transaction=outer_transaction)

    def heartbeat_qa(self, request_id, *, generation, authority_generation=1, worker, session_id, progress):
        """Record fresh progress, separating write retry from result acknowledgement.

        SQLite busy timeouts do not cover every ``SQLITE_LOCKED`` case from
        shared-cache in-memory databases. Retry only while the mutation is known
        not to have committed. Once it commits, retry readback independently;
        never replay a committed sequence just because acknowledgement failed.
        """
        outer_transaction=self.db.in_transaction
        deadline=time.monotonic()+2.0
        delay=0.001
        while True:
            try:
                changed=self._heartbeat_qa_mutate_once(request_id,generation=generation,
                    authority_generation=authority_generation,worker=worker,session_id=session_id,progress=progress)
                break
            except sqlite3.OperationalError as exc:
                code=getattr(exc,"sqlite_errorcode",None)
                retryable=(code is not None and code & 0xff in {sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED})
                if not retryable or time.monotonic()>=deadline:
                    raise
                time.sleep(min(delay,max(0,deadline-time.monotonic())))
                delay=min(delay*2,0.05)

        acknowledged=self._read_qa_acknowledgement(request_id, committed=changed, outer_transaction=outer_transaction)
        answer=acknowledged if changed else acknowledged | {"liveness":"unknown","progress_trusted":False}
        if outer_transaction:
            answer |= {"outcome":"pending_outer_transaction","replay_allowed":False}
        return answer

    def _qa_mutation_acknowledgement(self, request_id, *, outer_transaction):
        try:
            answer=self.qa_request(request_id)
        except Exception as exc:
            if outer_transaction:
                raise QAOutcomePendingOuterTransaction(request_id) from exc
            raise QAOutcomeAcknowledgementUnavailable(request_id) from exc
        if outer_transaction:
            answer |= {"outcome":"pending_outer_transaction","replay_allowed":False}
        return answer

    def _read_qa_acknowledgement(self, request_id, *, committed, outer_transaction):
        deadline=time.monotonic()+2.0
        delay=0.001
        while True:
            try:
                return self.qa_request(request_id)
            except sqlite3.OperationalError as exc:
                code=getattr(exc,"sqlite_errorcode",None)
                retryable=(code is not None and code & 0xff in {sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED})
                if not retryable or time.monotonic()>=deadline:
                    if outer_transaction:
                        raise QAOutcomePendingOuterTransaction(request_id) from exc
                    if committed:
                        raise QAOutcomeAcknowledgementUnavailable(request_id) from exc
                    raise
                time.sleep(min(delay,max(0,deadline-time.monotonic())))
                delay=min(delay*2,0.05)
            except Exception as exc:
                # A write may already be durable when any ordinary readback
                # failure escapes (including decoder, adapter, and test-hook
                # exceptions). State the transaction boundary explicitly and
                # never invite a caller to replay the write. BaseException is
                # deliberately not caught so cancellation and process-control
                # signals retain their normal behavior.
                if outer_transaction:
                    raise QAOutcomePendingOuterTransaction(request_id) from exc
                if committed:
                    raise QAOutcomeAcknowledgementUnavailable(request_id) from exc
                raise

    def _heartbeat_qa_mutate_once(self, request_id, *, generation, authority_generation, worker, session_id, progress):
        """Record fresh progress for the exact running execution; return whether it committed."""
        row=self.db.execute("SELECT * FROM release_qa_requests WHERE request_id=?",(request_id,)).fetchone()
        if (not row or row["state"]!="running" or row["generation"]!=generation
                or row["authority_generation"]!=authority_generation or row["worker"]!=worker
                or row["session_id"]!=session_id):
            raise ValueError("QA progress heartbeat identity or state fence mismatch")
        dependencies,bad_dependencies=self._json_or_invalid(row["dependency_json"])
        stored_progress,bad_progress=self._json_or_invalid(row["progress_json"])
        if bad_dependencies or type(dependencies) is not list or bad_progress:
            raise ValueError("QA request contains malformed persisted JSON and requires review")
        if type(progress) is not dict:
            raise ValueError("QA progress must be a JSON object")
        sequence=progress.get("sequence")
        previous_sequence=stored_progress.get("sequence",0) if type(stored_progress) is dict else 0
        if (type(sequence) is not int or sequence < 1
                or type(previous_sequence) is not int or sequence <= previous_sequence):
            raise ValueError("verified QA progress requires a strictly increasing integer sequence")
        # A caller heartbeat is not execution evidence. Only an injected trusted
        # local boundary may advance progress or assert liveness.
        if not self._verify_boundary("verify_progress",row=dict(row),progress=progress):
            return False
        now=self.clock(); encoded=canonical_json(progress)
        if now < (row["progress_at"] if row["progress_at"] is not None else row["updated"]):
            raise ValueError("verified QA progress timestamp cannot move backwards")
        body={"request_id":request_id,"item_id":row["item_id"],"attempt":row["attempt"],"generation":generation,
              "authority_generation":authority_generation,"owner":row["owner"],"dependencies":dependencies,
              "state":"running","worker":worker,"session_id":session_id,"progress":progress,"liveness":"alive","updated":now}
        with self._qa_atomic():
            cur=self.db.execute("UPDATE release_qa_requests SET progress_json=?,progress_at=?,updated=?,liveness='alive',state_sha256=? WHERE request_id=? AND state='running' AND generation=? AND authority_generation=? AND attempt=? AND worker=? AND session_id=? AND progress_json=? AND COALESCE(progress_at,updated)=?",
                (encoded,now,now,digest(body),request_id,generation,authority_generation,row["attempt"],worker,session_id,row["progress_json"],row["progress_at"] if row["progress_at"] is not None else row["updated"]))
            if cur.rowcount!=1: raise ValueError("QA progress heartbeat lost its exact execution/progress fence")
            self._qa_event(request_id,"running","running",body,now)
        return True

    def scan_qa(self, *, limit=50, stalled_after=900):
        """Bounded advisory scan with a durable rotating cursor; it never changes QA state."""
        if type(limit) is not int or not 1<=limit<=100 or type(stalled_after) is not int or stalled_after<1:
            raise ValueError("QA scan bounds are invalid")
        if self.db.in_transaction: raise ValueError("QA scan requires a SQLite connection with no open transaction")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            cursor=self.db.execute("SELECT last_request_id FROM release_qa_schedule_cursor WHERE cursor_id=2").fetchone()
            last=cursor[0] if cursor else None
            active="'requested','ready','running','blocked','needs_review'"
            rows=self.db.execute(f"SELECT request_id,state,owner,stage,candidate_sha256,dependency_json,progress_json,worker,session_id,liveness,updated,progress_at,item_id,attempt,generation,authority_generation FROM release_qa_requests WHERE state IN ({active}) AND (? IS NULL OR request_id>?) ORDER BY request_id LIMIT ?",(last,last,limit)).fetchall()
            if not rows and last is not None:
                rows=self.db.execute(f"SELECT request_id,state,owner,stage,candidate_sha256,dependency_json,progress_json,worker,session_id,liveness,updated,progress_at,item_id,attempt,generation,authority_generation FROM release_qa_requests WHERE state IN ({active}) ORDER BY request_id LIMIT ?",(limit,)).fetchall()
            now=self.clock(); items=[]
            for row in rows:
                age=max(0,now-row["updated"])
                deps,bad_deps=self._json_or_invalid(row["dependency_json"])
                progress,bad_progress=self._json_or_invalid(row["progress_json"])
                deps_ready=(not bad_deps and type(deps) is list and (not deps or self._qa_dependencies_ready(row,deps)))
                progress_age=max(0,now-(row["progress_at"] if row["progress_at"] is not None else row["updated"]))
                if row["state"]=="running" and row["liveness"]=="dead":
                    classification="dead_worker"; defect={"code":"qa_worker_dead","severity":"high","action":"review_exact_attempt","replay_allowed":False}
                elif row["state"]=="running" and row["liveness"]=="unknown":
                    classification="unknown_liveness"; defect={"code":"qa_worker_liveness_unknown","severity":"review","action":"obtain_trusted_liveness_or_review","replay_allowed":False}
                elif row["state"]=="running" and progress_age>=stalled_after:
                    classification="stalled"; defect={"code":"qa_progress_stale","severity":"review","action":"inspect_exact_worker_session","replay_allowed":False}
                elif row["state"] in {"blocked","needs_review"} and age>=stalled_after:
                    classification="stalled"; defect={"code":"qa_disposition_stale","severity":"review","action":"review_exact_attempt_disposition","replay_allowed":False}
                elif bad_progress:
                    classification="malformed_persisted_progress"; defect={"code":"qa_progress_json_invalid","severity":"blocked","action":"move_exact_request_to_review","replay_allowed":False}
                elif bad_deps or type(deps) is not list:
                    classification="malformed_persisted_dependencies"; defect={"code":"qa_dependency_json_invalid","severity":"blocked","action":"move_exact_request_to_review","replay_allowed":False}
                elif row["state"] in {"requested","ready"} and deps and not deps_ready:
                    classification="blocked_dependencies"; defect={"code":"qa_dependency_unresolved_or_mismatched","severity":"blocked","action":"resolve_exact_predecessor_identity","replay_allowed":False}
                elif row["state"] in {"requested","ready"} and not row["worker"] and (not deps or deps_ready):
                    classification="ready_unassigned"; defect=None
                else:
                    classification="active_or_waiting"; defect=None
                items.append({"request_id":row["request_id"],"state":row["state"],"owner":row["owner"],"stage":row["stage"],"candidate_sha256":row["candidate_sha256"],"dependencies":deps,"classification":classification,"age_seconds":age,"progress_age_seconds":progress_age,"liveness":row["liveness"],"defect":defect})
            next_cursor=rows[-1]["request_id"] if len(rows)==limit else None
            self.db.execute("INSERT INTO release_qa_schedule_cursor(cursor_id,last_request_id,updated) VALUES(2,?,?) ON CONFLICT(cursor_id) DO UPDATE SET last_request_id=excluded.last_request_id,updated=excluded.updated",(next_cursor,now))
            self.db.commit()
            return {"items":items,"limit":limit,"scanned":len(items),"truncated":len(items)==limit,"cursor":next_cursor,"execution_authorized":False}
        except BaseException:
            self.db.rollback(); raise

    def schedule_qa(self, *, limit=25):
        """Durable rotating bounded dependency pass; never launches or replays work."""
        if type(limit) is not int or not 1<=limit<=100: raise ValueError("QA schedule bound must be between 1 and 100")
        if self.db.in_transaction: raise ValueError("QA scheduler requires a SQLite connection with no open transaction")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            cursor=self.db.execute("SELECT last_request_id FROM release_qa_schedule_cursor WHERE cursor_id=1").fetchone()
            last=cursor[0] if cursor else None
            rows=self.db.execute("SELECT * FROM release_qa_requests WHERE state='requested' AND (? IS NULL OR request_id>?) ORDER BY request_id LIMIT ?",(last,last,limit)).fetchall()
            wrapped=False
            if not rows and last is not None:
                rows=self.db.execute("SELECT * FROM release_qa_requests WHERE state='requested' ORDER BY request_id LIMIT ?",(limit,)).fetchall()
                wrapped=True
            ready=[]; blocked=[]; defects=[]
            for row in rows:
                request_id=row["request_id"]; deps,bad_deps=self._json_or_invalid(row["dependency_json"])
                _,bad_progress=self._json_or_invalid(row["progress_json"])
                if bad_progress:
                    blocked.append(request_id); defects.append({"request_id":request_id,"code":"qa_progress_json_invalid","severity":"blocked","action":"move_exact_request_to_review","replay_allowed":False}); continue
                if bad_deps or type(deps) is not list:
                    blocked.append(request_id); defects.append({"request_id":request_id,"code":"qa_dependency_json_invalid","severity":"blocked","action":"move_exact_request_to_review","replay_allowed":False}); continue
                if deps and not self._qa_dependencies_ready(row,deps):
                    blocked.append(request_id); defects.append({"request_id":request_id,"code":"qa_dependency_unresolved_or_mismatched","severity":"blocked","action":"resolve_exact_predecessor_identity","replay_allowed":False}); continue
                try:
                    self.transition_qa(request_id,expected_state="requested",state="ready",generation=row["generation"],authority_generation=row["authority_generation"])
                    ready.append(request_id)
                except ValueError:
                    blocked.append(request_id); defects.append({"request_id":request_id,"code":"qa_request_fence_or_transition_rejected","severity":"review","action":"inspect_exact_request_state","replay_allowed":False})
            new_last=rows[-1]["request_id"] if rows else None
            if rows and last is not None and new_last<=last: wrapped=True
            next_cursor=None if len(rows)<limit else new_last
            self.db.execute("INSERT INTO release_qa_schedule_cursor(cursor_id,last_request_id,updated) VALUES(1,?,?) ON CONFLICT(cursor_id) DO UPDATE SET last_request_id=excluded.last_request_id,updated=excluded.updated",(next_cursor,self.clock()))
            self.db.commit()
            return {"ready":ready,"blocked":blocked,"defects":defects,"scanned":len(rows),"limit":limit,"wrapped":wrapped,"cursor":next_cursor,"execution_authorized":False}
        except BaseException:
            self.db.rollback(); raise

    def recover_qa_blocked(self, request_id, *, generation, authority_generation, reason, proof):
        """Record an explicitly verified recovery disposition without restarting work."""
        _text(reason,"recovery reason")
        row=self.db.execute("SELECT * FROM release_qa_requests WHERE request_id=?",(request_id,)).fetchone()
        if (not row or row["state"]!="needs_review" or row["generation"]!=generation
                or row["authority_generation"]!=authority_generation):
            raise ValueError("QA recovery state or generation fence mismatch")
        if not self._verify_boundary("verify_recovery",row=dict(row),reason=reason,proof=proof):
            raise ValueError("QA recovery lacks verified disposition evidence")
        # A recovered ambiguous attempt remains blocked and can never be put
        # back into ready/running by this API.
        return self.transition_qa(request_id,expected_state="needs_review",state="blocked",generation=generation,
                                  authority_generation=authority_generation,progress={"recovery_reason":reason,"recovery_verified":True})
