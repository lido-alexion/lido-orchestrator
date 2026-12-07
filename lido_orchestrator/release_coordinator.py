"""Disabled-by-default, local-only release coordination ledger.

This module deliberately has no provider adapter. An intent fences a resource
until an independently established outcome is recorded with bound evidence.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
import uuid
import hmac
from datetime import datetime, timezone
from .release_evidence import ReleaseEvidenceLedger


class ReleaseCoordinator:
    PRIORITY_MIN = -1000
    PRIORITY_MAX = 1000
    MAX_AGING_STEPS = PRIORITY_MAX - PRIORITY_MIN
    DOMAIN_KINDS = {"project", "repository", "branch", "environment", "shared"}
    TERMINAL = {"accepted", "failed", "cancelled"}
    QUEUE_CAPACITY = 5000
    CAPTURE_CAPACITY = 1000
    CAPTURE_CLASSIFICATIONS = frozenset({
        "access_denied", "authentication_failure", "candidate_checks_and_reviews_ready_merge_not_observed",
        "candidate_merge_observed", "candidate_merge_observed_with_gate_failure",
        "candidate_merge_observed_with_unknown_gates", "checks_reviews_and_run_final",
        "contradictory_merge_and_post_merge_run", "deadline_exceeded", "draft_or_hold",
        "external_merge_observed", "identity_mismatch", "incomplete_data", "limit_exceeded",
        "malformed_data", "malformed_identity", "malformed_pagination", "malformed_pr_or_run_identity",
        "merge_sha_unknown", "missing_data", "natural_post_merge_push_run_observed",
        "natural_post_merge_push_run_with_unknown_gates", "pending_or_nonfinal", "provider_failure",
        "rate_limited", "required_gate_failure", "required_gate_unknown", "transport_failure", "unsupported_endpoint",
    })
    COMPLETE_CAPTURE_CLASSIFICATIONS = frozenset({
        "candidate_checks_and_reviews_ready_merge_not_observed", "candidate_merge_observed",
        "candidate_merge_observed_with_gate_failure", "checks_reviews_and_run_final", "draft_or_hold",
        "external_merge_observed", "natural_post_merge_push_run_observed", "required_gate_failure",
    })

    def __init__(self, db: sqlite3.Connection, *, clock=time.time, enabled=False, aging_seconds=3600, supervisor_engine=None,
                 poll_interval_seconds=300, stale_seconds=900, timeout_seconds=7200,
                 fallback_seconds=300, sleep=time.sleep, evidence_boundary=None):
        if type(aging_seconds) is not int or aging_seconds < 1:
            raise ValueError("aging_seconds must be a positive integer")
        if any(type(v) is not int or v < 1 for v in (poll_interval_seconds, stale_seconds, timeout_seconds)) or not poll_interval_seconds <= stale_seconds <= timeout_seconds:
            raise ValueError("release polling thresholds must be positive and ordered: poll <= stale <= timeout")
        if type(fallback_seconds) is not int or fallback_seconds < 1:
            raise ValueError("fallback_seconds must be a positive integer")
        if db.in_transaction:
            raise ValueError("ReleaseCoordinator requires a SQLite connection with no open transaction")
        self.db, self.clock, self.enabled, self.aging_seconds = db, clock, bool(enabled), aging_seconds
        self.poll_interval_seconds, self.stale_seconds, self.timeout_seconds = poll_interval_seconds, stale_seconds, timeout_seconds
        self.fallback_seconds = fallback_seconds
        self.sleep = sleep
        self.supervisor_engine = supervisor_engine
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.evidence_ledger = ReleaseEvidenceLedger(self.db, clock=self.clock, evidence_boundary=evidence_boundary)
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS release_items(
          id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, payload TEXT NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('queued','held','intent','accepted','failed','cancelled','needs_review')),
          priority INTEGER NOT NULL, admission_priority INTEGER, created REAL NOT NULL, updated REAL NOT NULL,
          generation INTEGER NOT NULL DEFAULT 1, owner TEXT, intent_at REAL,
          hold_reason TEXT, dependencies TEXT NOT NULL DEFAULT '[]', result TEXT,
          release_fence INTEGER NOT NULL DEFAULT 0, pr_identity TEXT,
          policy_version TEXT NOT NULL DEFAULT '', policy_domains TEXT NOT NULL DEFAULT '[]',
          policy_requirements TEXT NOT NULL DEFAULT '{"required_acceptance":["healthy"],"required_approvals":1,"required_checks":["ci"]}',
          heartbeat REAL, attempt INTEGER NOT NULL DEFAULT 0,
          admission_hold_reason TEXT, admission_identity_known INTEGER NOT NULL DEFAULT 0 CHECK(admission_identity_known IN (0,1)));
        CREATE TABLE IF NOT EXISTS release_identity_members(
          item_id TEXT NOT NULL REFERENCES release_items(id), ordinal INTEGER NOT NULL,
          member_type TEXT NOT NULL CHECK(member_type IN ('pull_request','commit')),
          identity TEXT NOT NULL, authorization TEXT, identity_sha256 TEXT NOT NULL, head_sha TEXT,
          PRIMARY KEY(item_id,ordinal));
        CREATE TABLE IF NOT EXISTS release_schedule_candidates(
          item_id TEXT NOT NULL REFERENCES release_items(id), attempt INTEGER NOT NULL,
          generation INTEGER NOT NULL, policy_version TEXT NOT NULL, identity_sha256 TEXT NOT NULL,
          created REAL NOT NULL, PRIMARY KEY(item_id,attempt));
        CREATE TABLE IF NOT EXISTS release_schedule_cause_receipts(
          item_id TEXT NOT NULL, attempt INTEGER NOT NULL,
          cause_type TEXT NOT NULL CHECK(cause_type IN ('threshold','daily','manual')),
          cause_id TEXT NOT NULL, generation INTEGER NOT NULL, policy_version TEXT NOT NULL,
          identity_sha256 TEXT NOT NULL, receipt_sha256 TEXT NOT NULL, result TEXT NOT NULL,
          created REAL NOT NULL, PRIMARY KEY(item_id,attempt,cause_type,cause_id),
          FOREIGN KEY(item_id,attempt) REFERENCES release_schedule_candidates(item_id,attempt));
        CREATE TABLE IF NOT EXISTS release_verification_snapshots(
          snapshot_id TEXT PRIMARY KEY, item_id TEXT NOT NULL REFERENCES release_items(id),
          attempt INTEGER NOT NULL, owner TEXT NOT NULL, generation INTEGER NOT NULL,
          verification_sha TEXT NOT NULL, provenance_sha256 TEXT NOT NULL,
          artifact_sha256 TEXT NOT NULL, checkpoint_sha TEXT NOT NULL,
          checkpoint_evidence TEXT NOT NULL, ancestry_evidence TEXT NOT NULL,
          evidence_sha256 TEXT NOT NULL, created REAL NOT NULL,
          UNIQUE(item_id,attempt,verification_sha));
        -- Verification work has its own durable attempts and leases. It does not
        -- reserve activation domains or mutate release_items.state/attempt.
        CREATE TABLE IF NOT EXISTS release_verification_attempts(
          verification_id TEXT PRIMARY KEY, item_id TEXT NOT NULL REFERENCES release_items(id),
          verification_attempt INTEGER NOT NULL, owner TEXT NOT NULL, generation INTEGER NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('verifying','verified','failed','needs_review')),
          created REAL NOT NULL, heartbeat REAL NOT NULL, base_sha TEXT NOT NULL,
          policy_version TEXT NOT NULL, identity_sha256 TEXT NOT NULL,
          artifact_sha256 TEXT, evidence_json TEXT, evidence_sha256 TEXT,
          UNIQUE(item_id,verification_attempt));
        CREATE UNIQUE INDEX IF NOT EXISTS release_one_live_verification
          ON release_verification_attempts(item_id) WHERE state='verifying';
        CREATE INDEX IF NOT EXISTS release_verification_queue
          ON release_verification_attempts(state,created);
        CREATE TRIGGER IF NOT EXISTS release_verification_frozen_update
          BEFORE UPDATE ON release_verification_attempts WHEN OLD.state='verified'
          BEGIN SELECT RAISE(ABORT,'verified candidate evidence is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_verification_frozen_delete
          BEFORE DELETE ON release_verification_attempts WHEN OLD.state='verified'
          BEGIN SELECT RAISE(ABORT,'verified candidate evidence is append-only'); END;
        CREATE INDEX IF NOT EXISTS release_queue_order ON release_items(state,priority,created);
        CREATE TABLE IF NOT EXISTS release_locks(
          domain TEXT NOT NULL, item_id TEXT NOT NULL REFERENCES release_items(id),
          owner TEXT NOT NULL, generation INTEGER NOT NULL, acquired REAL NOT NULL,
          PRIMARY KEY(domain,item_id));
        CREATE TABLE IF NOT EXISTS release_audit(
          id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, action TEXT NOT NULL,
          item_id TEXT, details TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS release_external_intents(
          id TEXT PRIMARY KEY, item_id TEXT NOT NULL REFERENCES release_items(id),
          owner TEXT NOT NULL, generation INTEGER NOT NULL, attempt INTEGER NOT NULL DEFAULT 1,
          operation TEXT NOT NULL, exact_request TEXT NOT NULL, request_sha256 TEXT NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('intent','observed','needs_review')),
          created REAL NOT NULL, UNIQUE(item_id,attempt,operation,request_sha256));
        CREATE TABLE IF NOT EXISTS release_operation_outcomes(
          intent_id TEXT PRIMARY KEY REFERENCES release_external_intents(id), item_id TEXT NOT NULL REFERENCES release_items(id),
          attempt INTEGER NOT NULL, owner TEXT NOT NULL, generation INTEGER NOT NULL,
          outcome TEXT NOT NULL CHECK(outcome IN ('accepted','failed','ambiguous','cancelled')),
          evidence_id TEXT NOT NULL, recorded REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS release_evidence(
          id TEXT PRIMARY KEY, item_id TEXT NOT NULL REFERENCES release_items(id),
          intent_id TEXT, attempt INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL, issuer TEXT NOT NULL,
          observed REAL NOT NULL, exact_sha TEXT NOT NULL, policy_version TEXT NOT NULL,
          body TEXT NOT NULL, body_sha256 TEXT NOT NULL, immutable INTEGER NOT NULL DEFAULT 1 CHECK(immutable=1));
        CREATE TABLE IF NOT EXISTS release_project_policies(
          project_id TEXT PRIMARY KEY, version TEXT NOT NULL, domains TEXT NOT NULL,
          requirements TEXT NOT NULL DEFAULT '{"required_acceptance":["healthy"],"required_approvals":1,"required_checks":["ci"]}', updated REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS release_scan_state(
          singleton INTEGER PRIMARY KEY CHECK(singleton=1), created REAL NOT NULL, item_id TEXT NOT NULL,
          enqueue_order INTEGER NOT NULL DEFAULT 0);
        INSERT OR IGNORE INTO release_scan_state(singleton,created,item_id) VALUES(1,0,'');
        CREATE TABLE IF NOT EXISTS release_tick_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1), enqueue_order INTEGER NOT NULL DEFAULT 0);
        INSERT OR IGNORE INTO release_tick_state(singleton,enqueue_order) VALUES(1,0);
        CREATE TABLE IF NOT EXISTS release_schedule_runs(
          trigger_type TEXT NOT NULL CHECK(trigger_type IN ('manual','event','poll')),
          trigger_id TEXT NOT NULL, planned_ticks INTEGER NOT NULL, scan_limit INTEGER NOT NULL DEFAULT 100,
          fallback_seconds INTEGER NOT NULL DEFAULT 300, completed_ticks INTEGER NOT NULL DEFAULT 0,
          progress TEXT NOT NULL DEFAULT '[]', result TEXT, created REAL NOT NULL, updated REAL NOT NULL,
          PRIMARY KEY(trigger_type,trigger_id));
        CREATE TABLE IF NOT EXISTS release_schedule_tick_receipts(
          trigger_type TEXT NOT NULL, trigger_id TEXT NOT NULL, tick_index INTEGER NOT NULL,
          result TEXT NOT NULL, created REAL NOT NULL,
          PRIMARY KEY(trigger_type,trigger_id,tick_index),
          FOREIGN KEY(trigger_type,trigger_id) REFERENCES release_schedule_runs(trigger_type,trigger_id));
        CREATE TABLE IF NOT EXISTS release_observation_schedule_runs(
          schedule_id TEXT PRIMARY KEY, expected_sha256 TEXT NOT NULL, planned_ticks INTEGER NOT NULL,
          scan_limit INTEGER NOT NULL, fallback_seconds INTEGER NOT NULL, completed_ticks INTEGER NOT NULL DEFAULT 0,
          progress TEXT NOT NULL DEFAULT '[]', result TEXT, created REAL NOT NULL, updated REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS release_observation_schedule_receipts(
          schedule_id TEXT NOT NULL REFERENCES release_observation_schedule_runs(schedule_id),
          tick_index INTEGER NOT NULL, capture_id TEXT NOT NULL, result TEXT NOT NULL, created REAL NOT NULL,
          PRIMARY KEY(schedule_id,tick_index));
        CREATE TABLE IF NOT EXISTS release_observation_schedule_claims(
          schedule_id TEXT NOT NULL REFERENCES release_observation_schedule_runs(schedule_id),
          tick_index INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('claimed','receipted')),
          capture_id TEXT, timer_result TEXT, claimed REAL NOT NULL,
          PRIMARY KEY(schedule_id,tick_index));
        CREATE TABLE IF NOT EXISTS release_synthetic_stages(
          item_id TEXT NOT NULL REFERENCES release_items(id), attempt INTEGER NOT NULL,
          stage TEXT NOT NULL CHECK(stage IN ('merge','deploy','acceptance')),
          intent_id TEXT NOT NULL UNIQUE, input_sha TEXT NOT NULL, output_sha TEXT,
          outcome TEXT CHECK(outcome IN ('accepted','failed','ambiguous')),
          evidence_id TEXT, PRIMARY KEY(item_id,attempt,stage));
        CREATE TABLE IF NOT EXISTS release_synthetic_effects(
          intent_id TEXT PRIMARY KEY, item_id TEXT NOT NULL, attempt INTEGER NOT NULL,
          stage TEXT NOT NULL, output_sha TEXT NOT NULL, outcome TEXT NOT NULL,
          created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS release_event_sources(
          source_id TEXT PRIMARY KEY, project_id TEXT NOT NULL, token_sha256 TEXT NOT NULL,
          created REAL NOT NULL, actor TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS release_events(
          source_id TEXT NOT NULL REFERENCES release_event_sources(source_id), event_id TEXT NOT NULL,
          item_id TEXT NOT NULL REFERENCES release_items(id), attempt INTEGER NOT NULL, generation INTEGER NOT NULL,
          project_id TEXT NOT NULL, policy_version TEXT NOT NULL, exact_sha TEXT NOT NULL,
          stage TEXT NOT NULL, sequence INTEGER NOT NULL, payload TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
          envelope_sha256 TEXT NOT NULL, signature_sha256 TEXT NOT NULL, received REAL NOT NULL,
          PRIMARY KEY(source_id,event_id), UNIQUE(source_id,item_id,attempt,stage,sequence));
        CREATE TABLE IF NOT EXISTS release_poll_observations(
          source_id TEXT NOT NULL, item_id TEXT NOT NULL, attempt INTEGER NOT NULL, generation INTEGER NOT NULL,
          project_id TEXT NOT NULL, policy_version TEXT NOT NULL, exact_sha TEXT NOT NULL, stage TEXT NOT NULL,
          sequence INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','success','failure')),
          payload TEXT NOT NULL, payload_sha256 TEXT NOT NULL, observed REAL NOT NULL,
          PRIMARY KEY(source_id,item_id,attempt,stage,sequence));
        CREATE TABLE IF NOT EXISTS release_poll_processing(
          source_id TEXT NOT NULL, item_id TEXT NOT NULL, attempt INTEGER NOT NULL,
          stage TEXT NOT NULL, sequence INTEGER NOT NULL, processed_at REAL NOT NULL,
          result TEXT NOT NULL, PRIMARY KEY(source_id,item_id,attempt,stage,sequence),
          FOREIGN KEY(source_id,item_id,attempt,stage,sequence) REFERENCES release_poll_observations(source_id,item_id,attempt,stage,sequence));
        CREATE TABLE IF NOT EXISTS release_event_processing(
          source_id TEXT NOT NULL, event_id TEXT NOT NULL, processed_at REAL NOT NULL,
          result TEXT NOT NULL, PRIMARY KEY(source_id,event_id),
          FOREIGN KEY(source_id,event_id) REFERENCES release_events(source_id,event_id));
        CREATE TABLE IF NOT EXISTS release_quarantine(
          id INTEGER PRIMARY KEY AUTOINCREMENT, source_id TEXT NOT NULL, item_id TEXT,
          event_id TEXT, channel TEXT NOT NULL CHECK(channel IN ('event','poll')),
          envelope_sha256 TEXT NOT NULL, reason TEXT NOT NULL, envelope TEXT NOT NULL,
          received REAL NOT NULL, UNIQUE(source_id,channel,envelope_sha256));
        CREATE TABLE IF NOT EXISTS release_observation_captures(
          capture_id TEXT PRIMARY KEY, source TEXT NOT NULL, observer TEXT NOT NULL,
          captured_at TEXT NOT NULL, authentication TEXT NOT NULL,
          input_sha256 TEXT NOT NULL, classification TEXT NOT NULL,
          pagination_complete INTEGER, result TEXT NOT NULL, recorded REAL NOT NULL);
        CREATE TRIGGER IF NOT EXISTS release_events_no_update BEFORE UPDATE ON release_events BEGIN SELECT RAISE(ABORT,'release events are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_events_no_delete BEFORE DELETE ON release_events BEGIN SELECT RAISE(ABORT,'release events are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_event_sources_no_update BEFORE UPDATE ON release_event_sources BEGIN SELECT RAISE(ABORT,'release event source identity is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_event_sources_no_delete BEFORE DELETE ON release_event_sources BEGIN SELECT RAISE(ABORT,'release event source identity is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_poll_observations_no_update BEFORE UPDATE ON release_poll_observations BEGIN SELECT RAISE(ABORT,'poll observations are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_poll_observations_no_delete BEFORE DELETE ON release_poll_observations BEGIN SELECT RAISE(ABORT,'poll observations are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_poll_processing_no_update BEFORE UPDATE ON release_poll_processing BEGIN SELECT RAISE(ABORT,'poll processing is append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_poll_processing_no_delete BEFORE DELETE ON release_poll_processing BEGIN SELECT RAISE(ABORT,'poll processing is append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_event_processing_no_update BEFORE UPDATE ON release_event_processing BEGIN SELECT RAISE(ABORT,'event processing is append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_event_processing_no_delete BEFORE DELETE ON release_event_processing BEGIN SELECT RAISE(ABORT,'event processing is append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_schedule_tick_receipts_no_update BEFORE UPDATE ON release_schedule_tick_receipts BEGIN SELECT RAISE(ABORT,'scheduled tick receipts are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_schedule_tick_receipts_no_delete BEFORE DELETE ON release_schedule_tick_receipts BEGIN SELECT RAISE(ABORT,'scheduled tick receipts are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_identity_members_no_update BEFORE UPDATE ON release_identity_members BEGIN SELECT RAISE(ABORT,'release identity membership is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_identity_members_no_delete BEFORE DELETE ON release_identity_members BEGIN SELECT RAISE(ABORT,'release identity membership is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_schedule_candidates_no_update BEFORE UPDATE ON release_schedule_candidates BEGIN SELECT RAISE(ABORT,'schedule candidate identity is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_schedule_candidates_no_delete BEFORE DELETE ON release_schedule_candidates BEGIN SELECT RAISE(ABORT,'schedule candidate identity is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_schedule_cause_receipts_no_update BEFORE UPDATE ON release_schedule_cause_receipts BEGIN SELECT RAISE(ABORT,'schedule cause receipts are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_schedule_cause_receipts_no_delete BEFORE DELETE ON release_schedule_cause_receipts BEGIN SELECT RAISE(ABORT,'schedule cause receipts are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_verification_snapshots_no_update BEFORE UPDATE ON release_verification_snapshots BEGIN SELECT RAISE(ABORT,'verification snapshots are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_verification_snapshots_no_delete BEFORE DELETE ON release_verification_snapshots BEGIN SELECT RAISE(ABORT,'verification snapshots are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_observation_schedule_receipts_no_update BEFORE UPDATE ON release_observation_schedule_receipts BEGIN SELECT RAISE(ABORT,'provider observation receipts are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_observation_schedule_receipts_no_delete BEFORE DELETE ON release_observation_schedule_receipts BEGIN SELECT RAISE(ABORT,'provider observation receipts are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_quarantine_no_update BEFORE UPDATE ON release_quarantine BEGIN SELECT RAISE(ABORT,'release quarantine is append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_quarantine_no_delete BEFORE DELETE ON release_quarantine BEGIN SELECT RAISE(ABORT,'release quarantine is append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_observation_captures_no_update BEFORE UPDATE ON release_observation_captures BEGIN SELECT RAISE(ABORT,'release captures are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_observation_captures_no_delete BEFORE DELETE ON release_observation_captures BEGIN SELECT RAISE(ABORT,'release captures are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_synthetic_stages_no_update BEFORE UPDATE ON release_synthetic_stages BEGIN SELECT RAISE(ABORT,'synthetic stage evidence is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_synthetic_stages_no_delete BEFORE DELETE ON release_synthetic_stages BEGIN SELECT RAISE(ABORT,'synthetic stage evidence is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_synthetic_effects_no_update BEFORE UPDATE ON release_synthetic_effects BEGIN SELECT RAISE(ABORT,'synthetic effects are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_synthetic_effects_no_delete BEFORE DELETE ON release_synthetic_effects BEGIN SELECT RAISE(ABORT,'synthetic effects are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_evidence_no_update BEFORE UPDATE ON release_evidence BEGIN SELECT RAISE(ABORT,'release evidence is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_evidence_no_delete BEFORE DELETE ON release_evidence BEGIN SELECT RAISE(ABORT,'release evidence is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_external_intents_no_update BEFORE UPDATE ON release_external_intents BEGIN SELECT RAISE(ABORT,'external intents are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_external_intents_no_delete BEFORE DELETE ON release_external_intents BEGIN SELECT RAISE(ABORT,'external intents are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_operation_outcomes_no_update BEFORE UPDATE ON release_operation_outcomes BEGIN SELECT RAISE(ABORT,'operation outcomes are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_operation_outcomes_no_delete BEFORE DELETE ON release_operation_outcomes BEGIN SELECT RAISE(ABORT,'operation outcomes are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_item_policy_identity_no_update BEFORE UPDATE OF policy_version,policy_domains ON release_items
          WHEN NEW.policy_version!=OLD.policy_version OR NEW.policy_domains!=OLD.policy_domains
          BEGIN SELECT RAISE(ABORT,'release policy identity is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS release_audit_no_update BEFORE UPDATE ON release_audit BEGIN SELECT RAISE(ABORT,'release audit is append-only'); END;
        CREATE TRIGGER IF NOT EXISTS release_audit_no_delete BEFORE DELETE ON release_audit BEGIN SELECT RAISE(ABORT,'release audit is append-only'); END;
        """)
        self._migrate()

    def _migrate(self):
        """Additive, restartable migration; legacy items remain held for review."""
        migrations = {
            "release_items": [("policy_version", "TEXT NOT NULL DEFAULT ''"), ("policy_domains", "TEXT NOT NULL DEFAULT '[]'"), ("policy_requirements", "TEXT NOT NULL DEFAULT '{\"required_acceptance\":[\"healthy\"],\"required_approvals\":1,\"required_checks\":[\"ci\"]}'"), ("heartbeat", "REAL"), ("attempt", "INTEGER NOT NULL DEFAULT 0"), ("release_fence", "INTEGER NOT NULL DEFAULT 0"), ("pr_identity", "TEXT"), ("enqueue_order", "INTEGER NOT NULL DEFAULT 0"), ("admission_priority", "INTEGER"), ("admission_hold_reason", "TEXT"), ("admission_identity_known", "INTEGER NOT NULL DEFAULT 0")],
            "release_scan_state": [("enqueue_order", "INTEGER NOT NULL DEFAULT 0")],
            "release_project_policies": [("requirements", "TEXT NOT NULL DEFAULT '{\"required_acceptance\":[\"healthy\"],\"required_approvals\":1,\"required_checks\":[\"ci\"]}'")],
            "release_external_intents": [("owner", "TEXT NOT NULL DEFAULT ''"), ("generation", "INTEGER NOT NULL DEFAULT 0"), ("attempt", "INTEGER NOT NULL DEFAULT 1")],
            "release_evidence": [("intent_id", "TEXT"), ("attempt", "INTEGER NOT NULL DEFAULT 0")],
            "release_events": [("envelope_sha256", "TEXT NOT NULL DEFAULT ''"), ("signature_sha256", "TEXT NOT NULL DEFAULT ''")],
        }
        for table, additions in migrations.items():
            cols = {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}
            for name, decl in additions:
                if name not in cols:
                    self.db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
        member_cols = {r[1] for r in self.db.execute("PRAGMA table_info(release_identity_members)")}
        if "head_sha" not in member_cols:
            self.db.execute("ALTER TABLE release_identity_members ADD COLUMN head_sha TEXT")
        # Freeze the priority admitted by older queue schemas once, so a later
        # authorized reprioritization cannot change the idempotency identity.
        self.db.execute("UPDATE release_items SET admission_priority=priority WHERE admission_priority IS NULL")
        self.db.execute("CREATE TRIGGER IF NOT EXISTS release_item_admission_priority_immutable BEFORE UPDATE OF admission_priority ON release_items WHEN NEW.admission_priority IS NOT OLD.admission_priority BEGIN SELECT RAISE(ABORT,'release admission priority is immutable'); END")
        self.db.execute("CREATE TRIGGER IF NOT EXISTS release_item_admission_hold_immutable BEFORE UPDATE OF admission_hold_reason,admission_identity_known ON release_items WHEN NEW.admission_hold_reason IS NOT OLD.admission_hold_reason OR NEW.admission_identity_known IS NOT OLD.admission_identity_known BEGIN SELECT RAISE(ABORT,'release admission hold identity is immutable'); END")
        schedule_cols = {r[1] for r in self.db.execute("PRAGMA table_info(release_schedule_runs)")}
        for name, decl in (("scan_limit", "INTEGER NOT NULL DEFAULT 100"), ("fallback_seconds", "INTEGER NOT NULL DEFAULT 300"), ("progress", "TEXT NOT NULL DEFAULT '[]'")):
            if name not in schedule_cols:
                self.db.execute(f"ALTER TABLE release_schedule_runs ADD COLUMN {name} {decl}")
        # Stable legacy migration: old same-clock rows get a deterministic order
        # by (created, id); new rows receive a monotonic durable sequence.
        self.db.execute("WITH ordered AS (SELECT id,ROW_NUMBER() OVER (ORDER BY created,id) AS n FROM release_items WHERE enqueue_order=0) UPDATE release_items SET enqueue_order=(SELECT n FROM ordered WHERE ordered.id=release_items.id) WHERE enqueue_order=0")
        self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS release_items_enqueue_order ON release_items(enqueue_order)")
        cursor = self.db.execute("SELECT item_id FROM release_scan_state WHERE singleton=1").fetchone()
        if cursor:
            self.db.execute("UPDATE release_scan_state SET enqueue_order=COALESCE((SELECT enqueue_order FROM release_items WHERE id=?),0) WHERE singleton=1", (cursor[0],))
        # Existing queue rows have no trustworthy snapshot: never silently dispatch them.
        self.db.execute("UPDATE release_items SET state='needs_review',hold_reason='legacy policy snapshot unavailable' WHERE policy_version='' AND state IN ('queued','held')")
        self.db.execute("CREATE TRIGGER IF NOT EXISTS release_item_requirements_no_update BEFORE UPDATE OF policy_requirements ON release_items WHEN NEW.policy_requirements!=OLD.policy_requirements BEGIN SELECT RAISE(ABORT,'release requirements identity is immutable'); END")
        # Backfill only the identity already represented by the legacy anchor.
        # Do not infer commits from head/target SHAs or repair conflicting rows.
        for row in self.db.execute("SELECT id,pr_identity FROM release_items WHERE pr_identity IS NOT NULL").fetchall():
            encoded = json.dumps({"type":"pull_request","identity":row["pr_identity"],"authorization":None}, sort_keys=True, separators=(",", ":"))
            self.db.execute("INSERT OR IGNORE INTO release_identity_members(item_id,ordinal,member_type,identity,authorization,identity_sha256) VALUES(?,0,'pull_request',?,NULL,?)",
                            (row["id"], row["pr_identity"], hashlib.sha256(encoded.encode()).hexdigest()))

    @staticmethod
    def _canonical(value):
        if not isinstance(value, str) or ":" not in value:
            raise ValueError("domain must use kind:identity")
        kind, identity = value.split(":", 1)
        if kind not in ReleaseCoordinator.DOMAIN_KINDS or not identity or identity != identity.strip():
            raise ValueError("invalid typed release domain")
        if identity != identity.lower() or "\\" in identity or any(x in {"", ".", ".."} for x in identity.split("/")) or not re.fullmatch(r"[a-z0-9._/-]+", identity):
            raise ValueError("release domain identity must be canonical lowercase path")
        return f"{kind}:{identity}"

    @classmethod
    def _domains(cls, domains):
        if not isinstance(domains, (list, tuple, set)) or not domains:
            raise ValueError("non-empty authoritative domains are required")
        normalized = [cls._canonical(d) for d in domains]
        if len(set(normalized)) != len(normalized):
            raise ValueError("duplicate release domains")
        return sorted(normalized)

    @staticmethod
    def _overlap(a, b):
        ka, ia = a.split(":", 1); kb, ib = b.split(":", 1)
        if ka == "project" or kb == "project": return ka == kb and (ia == ib or ia.startswith(ib + "/") or ib.startswith(ia + "/"))
        if {ka, kb} == {"repository", "branch"}:
            repo, branch = (ia, ib) if ka == "repository" else (ib, ia)
            return branch.startswith(repo + "/")
        if ka != kb: return False
        return ia == ib or ia.startswith(ib + "/") or ib.startswith(ia + "/")

    @classmethod
    def _covers(cls, owner_scope, domains):
        # Each requested resource must be covered from its own kind by an owner scope.
        for domain in domains:
            kind, ident = domain.split(":", 1)
            if not any((s.split(":", 1)[0] == kind and (ident == s.split(":", 1)[1] or ident.startswith(s.split(":", 1)[1] + "/"))) for s in owner_scope):
                return False
        return True

    def _audit(self, action, item_id, details):
        self.db.execute("INSERT INTO release_audit(at,action,item_id,details) VALUES(?,?,?,?)", (self.clock(), action, item_id, json.dumps(details, sort_keys=True)))

    def _assert_not_stopped(self):
        """Read Engine's stop flag inside the caller's write transaction."""
        if self.supervisor_engine is None:
            raise ValueError("release authority requires the Engine supervisor registry")
        row = self.db.execute("SELECT value FROM control WHERE key='emergency_stop'").fetchone()
        if row is None or row[0] != "0":
            raise ValueError("emergency stop is active or unavailable")

    def set_project_policy(self, project_id, *, version, domains, actor, required_checks=("ci",), required_approvals=1, required_acceptance=("healthy",)):
        if not isinstance(project_id, str) or not project_id.strip() or not isinstance(version, str) or not version.strip() or not isinstance(actor, str) or not actor.strip():
            raise ValueError("project ID, policy version, and actor are required")
        if type(project_id) is not str or type(version) is not str or type(actor) is not str or not project_id.strip() or not version.strip() or not actor.strip():
            raise ValueError("project ID, policy version, and actor are required")
        normalized = self._domains(domains)
        if isinstance(required_checks, (str, bytes)) or isinstance(required_acceptance, (str, bytes)) or type(required_approvals) is not int or required_approvals < 1:
            raise ValueError("policy requires non-empty checks and acceptance criteria and at least one approval")
        checks = sorted(set(required_checks)); acceptance = sorted(set(required_acceptance))
        if not checks or not acceptance or any(type(x) is not str or not x.strip() for x in (*checks, *acceptance)):
            raise ValueError("policy requirements cannot be empty")
        requirements = json.dumps({"required_checks": checks, "required_approvals": required_approvals, "required_acceptance": acceptance}, sort_keys=True, separators=(",", ":"))
        if self.supervisor_engine is not None and not self.db.execute("SELECT 1 FROM projects WHERE id=?", (project_id,)).fetchone():
            raise ValueError("release policy requires an explicitly registered project")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("INSERT INTO release_project_policies(project_id,version,domains,requirements,updated) VALUES(?,?,?,?,?) ON CONFLICT(project_id) DO UPDATE SET version=excluded.version,domains=excluded.domains,requirements=excluded.requirements,updated=excluded.updated", (project_id, version, json.dumps(normalized), requirements, self.clock()))
            self._audit("project_policy_set", None, {"project_id": project_id, "version": version, "domains": normalized, "requirements": json.loads(requirements), "actor": actor})
            self.db.commit()
        except BaseException: self.db.rollback(); raise

    def enqueue(self, idempotency_key, payload, *, priority=0, dependencies=(), hold_reason=None):
        if not isinstance(idempotency_key, str) or not idempotency_key.strip() or len(idempotency_key) > 200: raise ValueError("invalid idempotency key")
        if type(priority) is not int or not self.PRIORITY_MIN <= priority <= self.PRIORITY_MAX: raise ValueError("priority must be an integer from -1000 to 1000")
        if type(payload) is not dict: raise ValueError("payload must be an object")
        project_id = payload.get("project_id")
        if not isinstance(project_id, str) or not project_id.strip(): raise ValueError("project_id is required")
        requested = self._domains(payload.get("domains"))
        pr = payload.get("pr_identity")
        members = payload.get("identity_members")
        if members is None:
            if type(pr) is not str or not re.fullmatch(r"[a-z0-9._-]+/[a-z0-9._-]+#[1-9][0-9]*", pr): raise ValueError("pr_identity must be canonical owner/repository#number")
            normalized_members = [{"type":"pull_request", "identity":pr, "authorization":None, "head_sha":None}]
        else:
            if type(members) is not list or not members: raise ValueError("identity_members must be a non-empty ordered list")
            normalized_members, seen_members = [], set()
            for member in members:
                if type(member) is not dict or type(member.get("type")) is not str or member.get("type") not in {"pull_request", "commit"}:
                    raise ValueError("identity member must be a typed pull_request or commit")
                member_type, identity = member["type"], member.get("identity")
                if member_type == "pull_request":
                    if type(identity) is not str or not re.fullmatch(r"[a-z0-9._-]+/[a-z0-9._-]+#[1-9][0-9]*", identity):
                        raise ValueError("pull request identity must be canonical owner/repository#number")
                    authorization = None
                else:
                    if type(identity) is not str or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", identity):
                        raise ValueError("commit identity must be an exact lowercase SHA")
                    authorization = member.get("authorization")
                    if type(authorization) is not dict or type(authorization.get("type")) is not str or authorization.get("type") not in {"direct_commit", "revert"} or type(authorization.get("reference")) is not str or not authorization["reference"].strip() or authorization["reference"] != authorization["reference"].strip() or len(authorization["reference"]) > 256:
                        raise ValueError("commit members require explicit direct_commit or revert authorization and a stable reference")
                    authorization = {"type":authorization["type"], "reference":authorization["reference"]}
                if (member_type,identity) in seen_members: raise ValueError("duplicate release identity member")
                seen_members.add((member_type,identity))
                head_sha = member.get("head_sha") if member_type == "pull_request" else None
                if head_sha is not None and (type(head_sha) is not str or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}",head_sha)):
                    raise ValueError("PR member head_sha must be an exact lowercase commit SHA")
                normalized_member={"type":member_type,"identity":identity,"authorization":authorization}
                if head_sha is not None:
                    normalized_member["head_sha"]=head_sha
                normalized_members.append(normalized_member)
            prs = [m["identity"] for m in normalized_members if m["type"] == "pull_request"]
            if not prs and not any(m["type"] == "commit" for m in normalized_members):
                raise ValueError("release identity requires at least one PR or authorized commit")
            if prs:
                if pr is None: pr = prs[0]
                if pr != prs[0]: raise ValueError("pr_identity must equal the first ordered pull request member")
            elif pr is not None:
                raise ValueError("commit-only identity cannot declare a PR anchor")
        if len([m for m in normalized_members if m["type"] == "pull_request"]) > 1:
            for member in normalized_members:
                if member["type"] == "pull_request" and member.get("head_sha") is None:
                    raise ValueError("every PR in a multi-member batch requires an exact head_sha")
            first_pr = next(m for m in normalized_members if m["type"] == "pull_request")
            if first_pr["head_sha"] != payload.get("head_sha"):
                raise ValueError("first PR member head_sha must match the candidate head_sha")
        elif len([m for m in normalized_members if m["type"] == "pull_request"]) == 1:
            first_pr = next(m for m in normalized_members if m["type"] == "pull_request")
            if first_pr.get("head_sha") is not None and first_pr["head_sha"] != payload.get("head_sha"):
                raise ValueError("PR member head_sha must match the candidate head_sha")
        for member in normalized_members:
            if member["type"] == "pull_request":
                repo = member["identity"].rsplit("#", 1)[0]
                if not any(d == "repository:" + repo or d.startswith("repository:" + repo + "/") for d in requested):
                    raise ValueError("every PR repository must be covered by the authoritative repository policy")
        identity_keys = [(m["type"],m["identity"]) for m in normalized_members]
        for field in ("head_sha", "target_sha"):
            if type(payload.get(field)) is not str or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", payload[field]): raise ValueError(f"{field} must be an exact lowercase commit SHA")
        if hold_reason is not None and (not isinstance(hold_reason, str) or not hold_reason.strip()): raise ValueError("hold reason is required")
        if isinstance(dependencies, (str, bytes)): raise ValueError("dependencies must be a sequence of item IDs")
        dep_values = list(dependencies)
        deps = sorted(set(dep_values))
        if any(not isinstance(d, str) or not d for d in deps): raise ValueError("invalid dependency")
        if len(deps) != len(dep_values): raise ValueError("duplicate dependencies")
        canonical_payload = {**payload, "domains": requested}
        if "identity_members" in payload:
            canonical_payload["identity_members"] = normalized_members
            if pr is None:
                canonical_payload.pop("pr_identity", None)
            else:
                canonical_payload["pr_identity"] = pr
        encoded = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")); item_id = str(uuid.uuid4())
        self.db.execute("BEGIN IMMEDIATE")
        try:
            existing = self.db.execute("SELECT id,payload,admission_priority,dependencies,admission_hold_reason,admission_identity_known FROM release_items WHERE idempotency_key=?", (idempotency_key,)).fetchone()
            duplicate_prs = self.db.execute("SELECT idempotency_key,payload,admission_priority,dependencies,admission_hold_reason,admission_identity_known,id FROM release_items WHERE pr_identity=? ORDER BY created,id", (pr,)).fetchall() if pr else []
            if len(duplicate_prs) > 1: raise ValueError("PR admission evidence is ambiguous; manual review required")
            if existing:
                if not existing["admission_identity_known"]: raise ValueError("existing admission identity is unknown; manual review required")
                if pr and (not duplicate_prs or duplicate_prs[0]["id"] != existing["id"]): raise ValueError("idempotency and PR admission evidence conflict; manual review required")
                if (existing["payload"], existing["admission_priority"], existing["dependencies"], existing["admission_hold_reason"]) != (encoded, priority, json.dumps(deps), hold_reason): raise ValueError("idempotency key reused with different request")
                stored_members = self.db.execute("SELECT member_type,identity,authorization,head_sha FROM release_identity_members WHERE item_id=? ORDER BY ordinal",(existing["id"],)).fetchall()
                expected_members = [(m["type"],m["identity"],json.dumps(m["authorization"],sort_keys=True,separators=(",",":")) if m["authorization"] else None,m.get("head_sha")) for m in normalized_members]
                if [tuple(row) for row in stored_members] != expected_members:
                    raise ValueError("idempotent replay conflicts with durable identity membership; manual review required")
                for member_type, identity in identity_keys:
                    conflicts = self.db.execute("SELECT DISTINCT item_id FROM release_identity_members WHERE member_type=? AND identity=? AND item_id!=?",(member_type,identity,existing["id"])).fetchall()
                    if conflicts:
                        raise ValueError("release identity member already belongs to different work; manual review required")
                self.db.commit(); return existing["id"]
            duplicate_pr = duplicate_prs[0] if duplicate_prs else None
            if duplicate_pr:
                if not duplicate_pr["admission_identity_known"]: raise ValueError("existing PR admission identity is unknown; manual review required")
                if (duplicate_pr["payload"], duplicate_pr["admission_priority"], duplicate_pr["dependencies"], duplicate_pr["admission_hold_reason"]) == (encoded, priority, json.dumps(deps), hold_reason):
                    self.db.commit(); return duplicate_pr["id"]
                raise ValueError("PR already has release work; idempotency key cannot create another item")
            for member_type, identity in identity_keys:
                conflicts = self.db.execute("SELECT DISTINCT item_id FROM release_identity_members WHERE member_type=? AND identity=?",(member_type,identity)).fetchall()
                if conflicts:
                    raise ValueError("release identity member already belongs to different work; manual review required")
            policy = self.db.execute("SELECT version,domains,requirements FROM release_project_policies WHERE project_id=?", (project_id,)).fetchone()
            if policy is None: raise ValueError("project has no registered release policy")
            authoritative = json.loads(policy["domains"])
            if requested != authoritative: raise ValueError("requested domains must exactly match authoritative project policy")
            queued = self.db.execute("SELECT COUNT(*) FROM release_items WHERE state='queued'").fetchone()[0]
            if not hold_reason and queued >= self.QUEUE_CAPACITY:
                raise ValueError("release queue capacity reached; no work was admitted")
            for dep in deps:
                if self.db.execute("SELECT 1 FROM release_items WHERE id=?", (dep,)).fetchone() is None: raise ValueError("dependency must reference an existing release item")
            now = self.clock(); state = "held" if hold_reason else "queued"
            enqueue_order = self.db.execute("SELECT COALESCE(MAX(enqueue_order),0)+1 FROM release_items").fetchone()[0]
            self.db.execute("INSERT INTO release_items(id,idempotency_key,payload,state,priority,admission_priority,created,updated,hold_reason,dependencies,pr_identity,policy_version,policy_domains,policy_requirements,enqueue_order,admission_hold_reason,admission_identity_known) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (item_id,idempotency_key,encoded,state,priority,priority,now,now,hold_reason,json.dumps(deps),pr,policy["version"],policy["domains"],policy["requirements"],enqueue_order,hold_reason,1))
            for ordinal, member in enumerate(normalized_members):
                member_encoded = json.dumps(member, sort_keys=True, separators=(",", ":"))
                authorization_json = json.dumps(member["authorization"],sort_keys=True,separators=(",",":")) if member["authorization"] else None
                self.db.execute("INSERT INTO release_identity_members(item_id,ordinal,member_type,identity,authorization,identity_sha256,head_sha) VALUES(?,?,?,?,?,?,?)",
                                (item_id, ordinal, member["type"], member["identity"], authorization_json, hashlib.sha256(member_encoded.encode()).hexdigest(),member.get("head_sha")))
            self._audit("enqueued", item_id, {"payload_sha256": hashlib.sha256(encoded.encode()).hexdigest(), "policy_version": policy["version"], "state": state})
            self.db.commit(); return item_id
        except BaseException: self.db.rollback(); raise

    def _transition(self, item_id, state, **details):
        row = self.db.execute("SELECT state FROM release_items WHERE id=?", (item_id,)).fetchone()
        allowed = {"queued": {"held", "intent", "cancelled"}, "held": {"queued", "cancelled"}, "cancelled": {"queued"}, "intent": {"needs_review"}, "needs_review": set()}
        if row is None or state not in allowed.get(row[0], set()): raise ValueError("invalid release state transition")
        self.db.execute("UPDATE release_items SET state=?,updated=?,result=? WHERE id=?", (state, self.clock(), json.dumps(details, sort_keys=True) if details else None, item_id))
        self._audit("state_" + state, item_id, details)

    def _authorized_owner(self, owner, generation, project_id, token):
        if self.supervisor_engine is None or type(token) is not str or not token:
            return False
        row = self.db.execute("SELECT s.*,p.id AS registered_project FROM supervisors s JOIN projects p ON p.id=s.project_id WHERE s.id=?", (owner,)).fetchone()
        now = self.clock()
        if not row or row["registered_project"] != project_id or row["revoked"] is not None or row["lifecycle"] != "active" or type(generation) is not int or row["generation"] != generation:
            return False
        heartbeat = row["heartbeat"] if row["heartbeat"] is not None else row["created"]
        if now - heartbeat >= self.supervisor_engine.supervisor_stale_seconds:
            return False
        return hmac.compare_digest(row["token_hash"], hashlib.sha256(token.encode()).hexdigest())

    def _assert_live_owner(self, item, owner, generation):
        payload = json.loads(item["payload"])
        if self.supervisor_engine is None:
            raise ValueError("release authority requires the Engine supervisor registry")
        row = self.db.execute("SELECT * FROM supervisors WHERE id=?", (owner,)).fetchone()
        now = self.clock()
        heartbeat = (row["heartbeat"] if row and row["heartbeat"] is not None else row["created"] if row else now)
        if (not row or row["project_id"] != payload["project_id"] or row["revoked"] is not None or
                row["lifecycle"] != "active" or type(generation) is not int or row["generation"] != generation or
                now-heartbeat >= self.supervisor_engine.supervisor_stale_seconds):
            raise ValueError("release owner is not in the current active project generation")

    def _assert_policy_and_hold(self, item):
        policy = self.db.execute("SELECT version,domains,requirements FROM release_project_policies WHERE project_id=?", (json.loads(item["payload"])["project_id"],)).fetchone()
        if (not policy or policy["version"] != item["policy_version"] or policy["domains"] != item["policy_domains"]
                or policy["requirements"] != item["policy_requirements"] or item["hold_reason"]):
            raise ValueError("release policy changed or HOLD is active")

    def register_event_source(self, source_id, project_id, secret, *, actor):
        """Explicitly enroll a fixture event source; secret is never persisted."""
        if not self.enabled: raise ValueError("release shadow mode is disabled")
        if not all(type(v) is str and v.strip() for v in (source_id, project_id, secret, actor)):
            raise ValueError("source, project, secret, and trusted-local actor are required")
        if self.supervisor_engine is None or not self.db.execute("SELECT 1 FROM projects WHERE id=?", (project_id,)).fetchone():
            raise ValueError("event source requires an explicitly registered project")
        digest = hashlib.sha256(secret.encode()).hexdigest()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            old = self.db.execute("SELECT project_id,token_sha256 FROM release_event_sources WHERE source_id=?", (source_id,)).fetchone()
            if old and (old["project_id"], old["token_sha256"]) != (project_id, digest):
                raise ValueError("event source identity is already bound")
            self.db.execute("INSERT OR IGNORE INTO release_event_sources VALUES(?,?,?,?,?)", (source_id, project_id, digest, self.clock(), actor))
            self._audit("release_event_source_registered", None, {"source_id": source_id, "project_id": project_id, "actor": actor})
            self.db.commit()
        except BaseException:
            self.db.rollback(); raise

    @staticmethod
    def event_signature(secret, envelope):
        canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
        return hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()

    def _accepted_merge_candidate(self, item_id, attempt):
        row = self.db.execute("SELECT e.body FROM release_external_intents i JOIN release_operation_outcomes o ON o.intent_id=i.id JOIN release_evidence e ON e.id=o.evidence_id WHERE i.item_id=? AND i.attempt=? AND i.operation='fixture_github_merge' AND o.outcome='accepted'", (item_id, attempt)).fetchone()
        if row is None:
            return None
        try:
            body = json.loads(row["body"])
        except (TypeError, json.JSONDecodeError):
            return None
        candidate = body.get("merged_sha")
        return candidate if type(candidate) is str and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", candidate) else None

    def _quarantine(self, source_id, channel, envelope, reason):
        canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":"), default=str)
        digest = hashlib.sha256(canonical.encode()).hexdigest()
        item_id = envelope.get("item_id") if type(envelope) is dict and type(envelope.get("item_id")) is str else None
        event_id = envelope.get("event_id") if type(envelope) is dict and type(envelope.get("event_id")) is str else None
        self.db.execute("INSERT OR IGNORE INTO release_quarantine(source_id,item_id,event_id,channel,envelope_sha256,reason,envelope,received) VALUES(?,?,?,?,?,?,?,?)",
                        (source_id, item_id, event_id, channel, digest, reason, canonical, self.clock()))
        self._audit("release_" + channel + "_quarantined", item_id, {"source_id": source_id, "event_id": event_id, "reason": reason, "envelope_sha256": digest})

    @staticmethod
    def _valid_fixture_ci_event(envelope):
        if type(envelope) is not dict:
            return False
        required = {"source_id", "event_id", "item_id", "attempt", "generation", "project_id", "policy_version", "exact_sha", "stage", "sequence", "payload"}
        if set(envelope) != required or envelope.get("stage") != "ci" or type(envelope.get("payload")) is not dict:
            return False
        if type(envelope["payload"].get("run")) is not dict or set(envelope["payload"]) != {"run"}:
            return False
        run = envelope["payload"]["run"]
        if set(run) - {"head_sha", "status", "final"} or run.get("head_sha") != envelope.get("exact_sha"):
            return False
        if run.get("status") not in {"pending", "queued", "running", "in_progress", "waiting", "success", "failure"}:
            return False
        if "final" in run and type(run["final"]) is not bool:
            return False
        if not all(type(envelope.get(k)) is str and envelope[k].strip() for k in ("source_id", "event_id", "item_id", "project_id", "policy_version", "exact_sha")):
            return False
        if any(type(envelope.get(k)) is not int or envelope[k] < 1 for k in ("attempt", "generation", "sequence")):
            return False
        return bool(re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", envelope["exact_sha"]))

    def ingest_fixture_event(self, source_id, secret, envelope, signature):
        """Persist a signed advisory event. It never changes release state or evidence."""
        if not self.enabled: raise ValueError("release shadow mode is disabled")
        if type(envelope) is not dict or type(signature) is not str or type(source_id) is not str or type(secret) is not str:
            raise ValueError("event envelope and signature are required")
        try:
            canonical=json.dumps(envelope,sort_keys=True,separators=(",",":"))
        except (TypeError, ValueError):
            raise ValueError("event envelope is not canonical JSON")
        if len(canonical) > 65536:
            raise ValueError("event envelope exceeds 64 KiB")
        expected_signature=self.event_signature(secret,envelope)
        if not hmac.compare_digest(expected_signature, signature):
            raise ValueError("event authentication failed")
        envelope_digest=hashlib.sha256(canonical.encode()).hexdigest()
        signature_digest=hashlib.sha256(signature.encode()).hexdigest()
        if envelope.get("source_id") != source_id:
            raise ValueError("event source binding mismatch")
        if not self._valid_fixture_ci_event(envelope):
            self.db.execute("BEGIN IMMEDIATE")
            try:
                source = self.db.execute("SELECT token_sha256 FROM release_event_sources WHERE source_id=?", (source_id,)).fetchone()
                if not source or not hmac.compare_digest(source["token_sha256"], hashlib.sha256(secret.encode()).hexdigest()):
                    raise ValueError("unknown or unauthenticated event source")
                self._quarantine(source_id, "event", envelope, "malformed_fixture_ci_event")
                self.db.commit()
                return {"status": "quarantined", "reason": "malformed_fixture_ci_event"}
            except BaseException:
                self.db.rollback(); raise
        encoded = json.dumps(envelope["payload"], sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(encoded.encode()).hexdigest()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            source = self.db.execute("SELECT * FROM release_event_sources WHERE source_id=?", (source_id,)).fetchone()
            item = self.db.execute("SELECT * FROM release_items WHERE id=?", (envelope["item_id"],)).fetchone()
            if not source or not hmac.compare_digest(source["token_sha256"], hashlib.sha256(secret.encode()).hexdigest()):
                raise ValueError("unknown or unauthenticated event source")
            if not item:
                self._quarantine(source_id,"event",envelope,"event_item_not_found")
                self.db.commit(); return {"status":"quarantined","reason":"event_item_not_found"}
            project = json.loads(item["payload"])["project_id"]
            if (source["project_id"], project, item["attempt"], item["generation"], item["policy_version"]) != (envelope["project_id"], envelope["project_id"], envelope["attempt"], envelope["generation"], envelope["policy_version"]):
                self._quarantine(source_id,"event",envelope,"event_project_attempt_generation_or_policy_mismatch")
                self.db.commit(); return {"status":"quarantined","reason":"event_project_attempt_generation_or_policy_mismatch"}
            candidate = self._accepted_merge_candidate(item["id"], item["attempt"])
            run = envelope["payload"]["run"]
            if envelope["stage"] != "ci" or candidate is None or envelope["exact_sha"] != candidate or run.get("head_sha") != candidate:
                self._quarantine(source_id,"event",envelope,"event_candidate_or_stage_not_authoritatively_admitted")
                self.db.commit(); return {"status":"quarantined","reason":"event_candidate_or_stage_not_authoritatively_admitted"}
            if run.get("status") in {"success", "failure"} and run.get("final") is not True:
                self._quarantine(source_id,"event",envelope,"event_terminal_status_not_final")
                self.db.commit(); return {"status":"quarantined","reason":"event_terminal_status_not_final"}
            if item["state"] not in {"intent", "needs_review", "accepted", "failed", "cancelled"}:
                self._quarantine(source_id, "event", envelope, "event_item_state_not_admitted")
                self.db.commit()
                return {"status": "quarantined", "reason": "event_item_state_not_admitted"}
            existing = self.db.execute("SELECT * FROM release_events WHERE source_id=? AND event_id=?", (source_id, envelope["event_id"])).fetchone()
            if existing:
                if existing["envelope_sha256"] != envelope_digest or existing["signature_sha256"] != signature_digest:
                    self._quarantine(source_id, "event", envelope, "conflicting_event_id_replay")
                    self.db.commit()
                    return {"status": "quarantined", "reason": "conflicting_event_id_replay"}
                self.db.commit(); return {"status": "duplicate", "event_id": envelope["event_id"]}
            prior = self.db.execute("SELECT MAX(sequence) FROM release_events WHERE source_id=? AND item_id=? AND attempt=? AND stage=?", (source_id, envelope["item_id"], envelope["attempt"], envelope["stage"])).fetchone()[0]
            if prior is not None and envelope["sequence"] <= prior:
                self._quarantine(source_id, "event", envelope, "out_of_order_event_sequence")
                self.db.commit()
                return {"status": "quarantined", "reason": "out_of_order_event_sequence"}
            self.db.execute("INSERT INTO release_events(source_id,event_id,item_id,attempt,generation,project_id,policy_version,exact_sha,stage,sequence,payload,payload_sha256,envelope_sha256,signature_sha256,received) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (source_id, envelope["event_id"], envelope["item_id"], envelope["attempt"], envelope["generation"], envelope["project_id"], envelope["policy_version"], envelope["exact_sha"], envelope["stage"], envelope["sequence"], encoded, digest, envelope_digest, signature_digest, self.clock()))
            self._audit("release_event_received", envelope["item_id"], {"source_id": source_id, "event_id": envelope["event_id"], "attempt": envelope["attempt"], "sequence": envelope["sequence"], "advisory": True})
            self.db.commit(); return {"status": "recorded", "event_id": envelope["event_id"]}
        except BaseException:
            self.db.rollback(); raise

    def record_poll_observation(self, source_id, owner, generation, item_id, *, token, stage, sequence, status, exact_sha, payload):
        """Append a monotonic poll observation after owner authentication; no state transition occurs here."""
        if (not self.enabled or type(sequence) is not int or sequence < 1 or type(status) is not str or
                status not in {"pending", "success", "failure"} or type(payload) is not dict or
                type(exact_sha) is not str or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", exact_sha) or
                type(stage) is not str or stage != "ci"):
            raise ValueError("invalid or disabled poll observation")
        if payload.get("status") != status or payload.get("head_sha") != exact_sha or set(payload) - {"head_sha", "status", "final"} or ("final" in payload and type(payload["final"]) is not bool):
            raise ValueError("poll status must match the supplied observation data")
        if status in {"success", "failure"} and payload.get("final") is not True:
            raise ValueError("terminal CI poll status requires explicit final=true")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            item = self.db.execute("SELECT * FROM release_items WHERE id=?", (item_id,)).fetchone()
            if not item or item["state"] != "intent" or (item["owner"], item["generation"]) != (owner, generation):
                raise ValueError("poll requires exact active owner attempt")
            project = json.loads(item["payload"])["project_id"]
            self._assert_not_stopped()
            if not self._authorized_owner(owner, generation, project, token):
                raise ValueError("poll requires authenticated current supervisor generation")
            self._assert_live_owner(item, owner, generation); self._assert_policy_and_hold(item)
            if item["intent_at"] is not None and self.clock()-item["intent_at"] >= self.timeout_seconds:
                raise ValueError("poll attempt exceeded its absolute timeout")
            source = self.db.execute("SELECT project_id FROM release_event_sources WHERE source_id=?", (source_id,)).fetchone()
            if not source or source[0] != project:
                raise ValueError("poll source is not registered for exact project")
            candidate = self._accepted_merge_candidate(item_id, item["attempt"])
            if stage != "ci" or candidate is None or exact_sha != candidate or payload.get("head_sha") != candidate:
                envelope={"source_id":source_id,"item_id":item_id,"attempt":item["attempt"],"generation":generation,"project_id":project,"policy_version":item["policy_version"],"exact_sha":exact_sha,"stage":stage,"sequence":sequence,"status":status,"payload":payload}
                self._quarantine(source_id,"poll",envelope,"poll_candidate_or_stage_not_authoritatively_admitted")
                self.db.commit(); return {"status":"quarantined","reason":"poll_candidate_or_stage_not_authoritatively_admitted"}
            encoded=json.dumps(payload,sort_keys=True,separators=(",", ":"),allow_nan=False); digest=hashlib.sha256(encoded.encode()).hexdigest()
            if len(encoded) > 65536:
                raise ValueError("poll fixture payload exceeds 64 KiB")
            prior_rows=self.db.execute("SELECT * FROM release_poll_observations WHERE source_id=? AND item_id=? AND attempt=? AND stage=? ORDER BY sequence DESC",(source_id,item_id,item["attempt"],stage)).fetchall()
            prior=None
            for prior_row in prior_rows:
                prior_payload=json.loads(prior_row["payload"])
                valid_prior=(prior_row["generation"]==generation and prior_row["project_id"]==project and
                    prior_row["policy_version"]==item["policy_version"] and prior_row["stage"]=="ci" and
                    prior_row["exact_sha"]==candidate and prior_payload.get("head_sha")==candidate and
                    prior_payload.get("status")==prior_row["status"] and
                    (prior_row["status"]=="pending" or prior_payload.get("final") is True))
                if valid_prior:
                    prior=prior_row
                    break
                invalid_envelope={"source_id":source_id,"item_id":item_id,"attempt":prior_row["attempt"],"generation":prior_row["generation"],
                    "project_id":prior_row["project_id"],"policy_version":prior_row["policy_version"],"exact_sha":prior_row["exact_sha"],
                    "stage":prior_row["stage"],"sequence":prior_row["sequence"],"status":prior_row["status"],"payload":prior_payload}
                reason="poll_candidate_or_stage_not_authoritatively_admitted"
                self._quarantine(source_id,"poll",invalid_envelope,reason)
                self.db.execute("INSERT OR IGNORE INTO release_poll_processing VALUES(?,?,?,?,?,?,?)",
                    (source_id,item_id,prior_row["attempt"],prior_row["stage"],prior_row["sequence"],self.clock(),json.dumps({"status":"quarantined","reason":reason},sort_keys=True,separators=(",",":"))))
            if prior is not None:
                same_row=self.db.execute("SELECT * FROM release_poll_observations WHERE source_id=? AND item_id=? AND attempt=? AND stage=? AND sequence=?",(source_id,item_id,item["attempt"],stage,sequence)).fetchone()
                if same_row:
                    same=(same_row["generation"],same_row["project_id"],same_row["policy_version"],same_row["exact_sha"],same_row["status"],same_row["payload_sha256"]) == (generation,project,item["policy_version"],exact_sha,status,digest)
                    if same: self.db.commit(); return {"status":"duplicate","sequence":sequence}
                    envelope={"source_id":source_id,"item_id":item_id,"attempt":item["attempt"],"generation":generation,"project_id":project,"policy_version":item["policy_version"],"exact_sha":exact_sha,"stage":stage,"sequence":sequence,"status":status,"payload":payload}
                    self._quarantine(source_id,"poll",envelope,"conflicting_poll_sequence")
                    self.db.commit(); return {"status":"quarantined","reason":"conflicting_poll_sequence"}
                if sequence < prior["sequence"]:
                    envelope={"source_id":source_id,"item_id":item_id,"attempt":item["attempt"],"generation":generation,"project_id":project,"policy_version":item["policy_version"],"exact_sha":exact_sha,"stage":stage,"sequence":sequence,"status":status,"payload":payload}
                    self._quarantine(source_id,"poll",envelope,"out_of_order_poll_sequence")
                    self.db.commit(); return {"status":"quarantined","reason":"out_of_order_poll_sequence"}
                if sequence == prior["sequence"]:
                    envelope={"source_id":source_id,"item_id":item_id,"attempt":item["attempt"],"generation":generation,"project_id":project,"policy_version":item["policy_version"],"exact_sha":exact_sha,"stage":stage,"sequence":sequence,"status":status,"payload":payload}
                    self._quarantine(source_id,"poll",envelope,"conflicting_poll_sequence")
                    self.db.commit(); return {"status":"quarantined","reason":"conflicting_poll_sequence"}
                if prior["status"] in {"success","failure"} and (status != prior["status"] or digest != prior["payload_sha256"]):
                    envelope={"source_id":source_id,"item_id":item_id,"attempt":item["attempt"],"generation":generation,"project_id":project,"policy_version":item["policy_version"],"exact_sha":exact_sha,"stage":stage,"sequence":sequence,"status":status,"payload":payload}
                    self._quarantine(source_id,"poll",envelope,"terminal_poll_replay_conflict")
                    self.db.commit(); return {"status":"quarantined","reason":"terminal_poll_replay_conflict"}
            bound_shas={json.loads(item["payload"])["head_sha"],json.loads(item["payload"])["target_sha"]}
            for ir in self.db.execute("SELECT exact_request FROM release_external_intents WHERE item_id=? AND attempt=?",(item_id,item["attempt"])):
                bound_shas.update(v for k,v in json.loads(ir[0]).items() if k.endswith("sha") and type(v) is str)
            if exact_sha not in bound_shas:
                raise ValueError("poll SHA mismatch")
            self.db.execute("INSERT INTO release_poll_observations VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",(source_id,item_id,item["attempt"],generation,project,item["policy_version"],exact_sha,stage,sequence,status,encoded,digest,self.clock()))
            self._audit("release_poll_observed",item_id,{"source_id":source_id,"attempt":item["attempt"],"sequence":sequence,"status":status,"advisory":True})
            self.db.commit(); return {"status":"recorded","sequence":sequence}
        except BaseException:
            self.db.rollback(); raise

    def reconcile_fixture_event(self, source_id, event_id, owner, generation, *, token):
        """Apply one signed fixture CI observation through the independently authenticated owner path."""
        if not self.enabled: raise ValueError("release shadow mode is disabled")
        event=self.db.execute("SELECT * FROM release_events WHERE source_id=? AND event_id=?",(source_id,event_id)).fetchone()
        if not event: raise ValueError("unknown fixture event")
        item=self.db.execute("SELECT * FROM release_items WHERE id=?",(event["item_id"],)).fetchone()
        if not item: raise ValueError("event item is unavailable")
        project=json.loads(item["payload"])["project_id"]
        if event["stage"]!="ci" or (event["attempt"],event["generation"],event["project_id"],event["policy_version"])!=(item["attempt"],generation,project,item["policy_version"]):
            raise ValueError("event does not bind current CI attempt, generation, project, and policy")
        if item["owner"]!=owner or item["generation"]!=generation or not self._authorized_owner(owner,generation,project,token):
            raise ValueError("event reconciliation requires the exact authenticated owner generation")
        if item["state"]!="intent":
            # A terminal/review state may be a restart after the operation committed.
            previous=self.db.execute("SELECT result FROM release_event_processing WHERE source_id=? AND event_id=?",(source_id,event_id)).fetchone()
            if previous: return {"status":"duplicate","result":json.loads(previous[0])}
            stored=self.db.execute("SELECT o.outcome,o.evidence_id,e.exact_sha,e.body FROM release_external_intents i JOIN release_operation_outcomes o ON o.intent_id=i.id JOIN release_evidence e ON e.id=o.evidence_id WHERE i.item_id=? AND i.attempt=? AND i.operation='fixture_ci_observation'",(event["item_id"],event["attempt"])).fetchone()
            if stored:
                run=json.loads(event["payload"]).get("run")
                evidence_body=json.loads(stored["body"])
                if (stored["exact_sha"] != event["exact_sha"] or evidence_body.get("run") != run or
                        (run or {}).get("head_sha") != event["exact_sha"]):
                    self.db.execute("BEGIN IMMEDIATE")
                    try:
                        self._quarantine(source_id,"event",dict(event),"event_outcome_mismatch_after_restart")
                        self.db.execute("INSERT OR IGNORE INTO release_event_processing VALUES(?,?,?,?)",
                            (source_id,event_id,self.clock(),json.dumps({"status":"quarantined","reason":"event_outcome_mismatch_after_restart"},sort_keys=True,separators=(",",":"))))
                        self.db.commit()
                    except BaseException:
                        self.db.rollback(); raise
                    return {"status":"quarantined","reason":"event_outcome_mismatch_after_restart"}
                recovered={"outcome":stored["outcome"],"evidence_id":stored["evidence_id"],"item_state":item["state"],"recovered_after_restart":True}
                self.db.execute("INSERT OR IGNORE INTO release_event_processing VALUES(?,?,?,?)",(source_id,event_id,self.clock(),json.dumps(recovered,sort_keys=True,separators=(",",":"))))
                return {"status":"recovered","result":recovered}
            raise ValueError("event reconciliation requires exact active owner")
        existing=self.db.execute("SELECT result FROM release_event_processing WHERE source_id=? AND event_id=?",(source_id,event_id)).fetchone()
        if existing: return {"status":"duplicate","result":json.loads(existing[0])}
        earlier=self.db.execute("SELECT e.event_id FROM release_events e LEFT JOIN release_event_processing p ON p.source_id=e.source_id AND p.event_id=e.event_id WHERE e.source_id=? AND e.item_id=? AND e.attempt=? AND e.stage=? AND e.sequence<? AND p.event_id IS NULL LIMIT 1",(source_id,event["item_id"],event["attempt"],event["stage"],event["sequence"])).fetchone()
        if earlier: raise ValueError("fixture events must reconcile in source sequence order")
        payload=json.loads(event["payload"])
        if type(payload.get("run")) is not dict:
            raise ValueError("CI event payload must contain a run observation")
        merge=self.db.execute("SELECT e.body FROM release_external_intents i JOIN release_operation_outcomes o ON o.intent_id=i.id JOIN release_evidence e ON e.id=o.evidence_id WHERE i.item_id=? AND i.attempt=? AND i.operation='fixture_github_merge'",(event["item_id"],event["attempt"])).fetchone()
        merged_sha=json.loads(merge["body"]).get("merged_sha") if merge and merge["body"] else None
        if not merged_sha or merged_sha != event["exact_sha"]:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                result={"status":"quarantined","reason":"ci_event_has_no_matching_accepted_merge"}
                self._quarantine(source_id,"event",dict(event),result["reason"])
                self.db.execute("INSERT OR IGNORE INTO release_event_processing VALUES(?,?,?,?)",(source_id,event_id,self.clock(),json.dumps(result,sort_keys=True,separators=(",",":"))))
                self.db.commit()
            except BaseException:
                self.db.rollback(); raise
            return result
        prior_outcome=self.db.execute("SELECT e.exact_sha,e.body FROM release_external_intents i JOIN release_operation_outcomes o ON o.intent_id=i.id JOIN release_evidence e ON e.id=o.evidence_id WHERE i.item_id=? AND i.attempt=? AND i.operation='fixture_ci_observation'",(event["item_id"],event["attempt"])).fetchone()
        if prior_outcome and (prior_outcome["exact_sha"] != event["exact_sha"] or json.loads(prior_outcome["body"]).get("run") != payload["run"]):
            self.db.execute("BEGIN IMMEDIATE")
            try:
                result={"status":"quarantined","reason":"event_conflicts_with_durable_ci_outcome"}
                self._quarantine(source_id,"event",dict(event),result["reason"])
                self.db.execute("INSERT OR IGNORE INTO release_event_processing VALUES(?,?,?,?)",(source_id,event_id,self.clock(),json.dumps(result,sort_keys=True,separators=(",",":"))))
                self.db.commit()
            except BaseException:
                self.db.rollback(); raise
            return result
        result=self.record_fixture_ci_observation(event["item_id"],owner,generation,token=token,run=payload["run"],candidate_sha=event["exact_sha"])
        serialized=json.dumps(result,sort_keys=True,separators=(",",":"))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("INSERT OR IGNORE INTO release_event_processing VALUES(?,?,?,?)",(source_id,event_id,self.clock(),serialized))
            self._audit("release_event_reconciled",event["item_id"],{"source_id":source_id,"event_id":event_id,"advisory_only":True})
            self.db.commit()
        except BaseException:
            self.db.rollback(); raise
        return {"status":"processed","result":result}

    def reconcile_latest_poll(self, source_id, item_id, owner, generation, *, token, stage="ci"):
        """Recover and process durable observations in admitted sequence order."""
        rows=self.db.execute("SELECT o.* FROM release_poll_observations o LEFT JOIN release_poll_processing p USING(source_id,item_id,attempt,stage,sequence) WHERE o.source_id=? AND o.item_id=? AND o.stage=? AND p.source_id IS NULL ORDER BY o.attempt,o.sequence LIMIT 100",(source_id,item_id,stage)).fetchall()
        if not rows:
            processed=self.db.execute("SELECT result FROM release_poll_processing WHERE source_id=? AND item_id=? AND stage=? ORDER BY attempt DESC,sequence DESC LIMIT 1",(source_id,item_id,stage)).fetchone()
            return json.loads(processed[0]) if processed else {"status":"no_pending_observations"}
        results=[]
        for row in rows:
            item=self.db.execute("SELECT * FROM release_items WHERE id=?",(item_id,)).fetchone()
            payload=json.loads(row["payload"])
            result=None
            if item and (row["attempt"],row["generation"],row["project_id"],row["policy_version"]) == (item["attempt"],generation,json.loads(item["payload"])["project_id"],item["policy_version"]):
                candidate=self._accepted_merge_candidate(item_id,row["attempt"])
                if candidate != row["exact_sha"] or payload.get("head_sha") != candidate:
                    result={"status":"quarantined","reason":"poll_candidate_changed_before_reconciliation"}
                elif item["state"] == "intent" and (item["owner"] == owner and item["generation"] == generation):
                    result=self.record_fixture_ci_observation(item_id,owner,generation,token=token,run=payload,candidate_sha=candidate)
                else:
                    # A terminal CI failure may commit its evidence and resolution
                    # before the processing marker. Recover the marker from that exact
                    # immutable outcome; never repeat an owner action.
                    prior=self.db.execute("SELECT e.body,o.outcome FROM release_external_intents i JOIN release_operation_outcomes o ON o.intent_id=i.id JOIN release_evidence e ON e.id=o.evidence_id WHERE i.item_id=? AND i.attempt=? AND i.operation='fixture_ci_observation'",(item_id,row["attempt"])).fetchone()
                    if prior and json.loads(prior["body"]).get("run") == payload and prior["outcome"] == "failed":
                        result={"outcome":"failed","reason":"recovered_durable_ci_failure","item_state":item["state"]}
                    else:
                        result={"status":"fenced","reason":"poll_attempt_no_longer_active","item_state":item["state"]}
            else:
                result={"status":"fenced","reason":"poll_observation_belongs_to_old_attempt"}
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("INSERT OR IGNORE INTO release_poll_processing VALUES(?,?,?,?,?,?,?)",(source_id,item_id,row["attempt"],stage,row["sequence"],self.clock(),json.dumps(result,sort_keys=True,separators=(",",":"))))
                self.db.commit()
            except BaseException:
                self.db.rollback(); raise
            results.append(result)
        return results[-1] if len(results)==1 else {"status":"processed_batch","results":results}

    def _assert_synthetic_terminal(self, item, state, evidence_id):
        """Only a complete typed lifecycle can release a claimed resource lock."""
        if state in {"accepted", "failed"} and self._fixture_provider_terminal(item, evidence_id, state):
            return
        stages = self.db.execute("SELECT stage,outcome,evidence_id FROM release_synthetic_stages WHERE item_id=? AND attempt=?", (item["id"],item["attempt"])).fetchall()
        by_stage = {r["stage"]:r for r in stages}
        if not by_stage:
            raise ValueError("terminal release outcome requires merge, deployment, and acceptance stages")
        if state == "failed" and self._fixture_provider_terminal(item, evidence_id, state):
            return
        if state == "failed" and by_stage.get("deploy") is not None and by_stage["deploy"]["outcome"] == "failed":
            if set(by_stage) != {"merge", "deploy"} or by_stage["merge"]["outcome"] != "accepted" or by_stage["deploy"]["evidence_id"] != evidence_id:
                raise ValueError("failed deployment requires accepted merge and exact deployment failure evidence")
            return
        if set(by_stage) != {"merge","deploy","acceptance"}:
            raise ValueError("terminal release outcome requires merge, deployment, and acceptance stages")
        if any(by_stage[s]["outcome"] != "accepted" for s in ("merge","deploy")):
            raise ValueError("merge and deployment must both be accepted")
        final = by_stage["acceptance"]
        if final["outcome"] != state or final["evidence_id"] != evidence_id:
            raise ValueError("terminal outcome must match exact acceptance-stage evidence")

    def _fixture_provider_terminal(self, item, evidence_id, terminal_state="accepted"):
        rows=self.db.execute("SELECT i.operation,i.exact_request,i.created,o.outcome,o.evidence_id,o.recorded,e.exact_sha,e.policy_version,e.body FROM release_external_intents i LEFT JOIN release_operation_outcomes o ON o.intent_id=i.id LEFT JOIN release_evidence e ON e.id=o.evidence_id WHERE i.item_id=? AND i.attempt=?",(item["id"],item["attempt"])).fetchall()
        operations={r["operation"] for r in rows}
        required={"fixture_github_readiness","fixture_github_merge","fixture_ci_observation","fixture_production_acceptance"}
        ci_failure = terminal_state == "failed" and operations == required - {"fixture_production_acceptance"}
        if (operations != required and not ci_failure) or len(rows) != len(operations):
            # A final authenticated no-effect merge rejection is terminal without
            # CI/deployment stages; non-final negatives remain reviewable only.
            if terminal_state == "failed" and operations == {"fixture_github_readiness", "fixture_github_merge"} and len(rows) == 2:
                by_op = {r["operation"]: r for r in rows}
                try:
                    merge_body = json.loads(by_op["fixture_github_merge"]["body"])
                    readiness_body = json.loads(by_op["fixture_github_readiness"]["body"])
                    return (by_op["fixture_github_merge"]["outcome"] == "failed" and
                            by_op["fixture_github_merge"]["evidence_id"] == evidence_id and
                            readiness_body.get("outcome") == "accepted" and
                            merge_body.get("reason") == "not_merged" and
                            merge_body.get("observation", {}).get("final") is True and
                            merge_body.get("observation", {}).get("no_effect") is True)
                except (KeyError, TypeError, json.JSONDecodeError):
                    return False
            return False
        by_op={r["operation"]:r for r in rows}
        if any(not r["evidence_id"] or r["policy_version"] != item["policy_version"] for r in rows):
            return False
        requests={op:json.loads(row["exact_request"]) for op,row in by_op.items()}
        payload=json.loads(item["payload"])
        requirements=json.loads(item["policy_requirements"])
        candidate=requests["fixture_github_merge"].get("candidate_sha")
        if (not candidate or requests["fixture_github_readiness"].get("head_sha") != payload["head_sha"] or
                requests["fixture_github_readiness"].get("base_sha") != payload["target_sha"] or
                requests["fixture_github_readiness"].get("policy_version") != item["policy_version"] or
                requests["fixture_github_readiness"].get("required_checks") != requirements["required_checks"] or
                requests["fixture_github_readiness"].get("required_approvals") != requirements["required_approvals"] or
                requests["fixture_github_merge"].get("expected_head_sha") != payload["head_sha"] or
                requests["fixture_github_merge"].get("base_sha") != payload["target_sha"] or
                requests["fixture_github_merge"].get("policy_version") != item["policy_version"]):
            return False
        for operation in ("fixture_ci_observation",):
            request=requests[operation]
            if (request.get("head_sha"),request.get("base_sha"),request.get("release_sha"),request.get("policy_version")) != (payload["head_sha"],payload["target_sha"],candidate,item["policy_version"]):
                return False
        readiness_body=json.loads(by_op["fixture_github_readiness"]["body"])
        merge_body=json.loads(by_op["fixture_github_merge"]["body"])
        ci_body=json.loads(by_op["fixture_ci_observation"]["body"])
        if readiness_body.get("outcome") != "accepted":
            return False
        pr_members=self.db.execute("SELECT identity,head_sha FROM release_identity_members WHERE item_id=? AND member_type='pull_request' ORDER BY ordinal",(item["id"],)).fetchall()
        recorded_members=requests["fixture_github_readiness"].get("member_readiness")
        if len(pr_members)>1:
            expected_members=[{"pr_identity":r["identity"],"head_sha":r["head_sha"],"snapshot_sha256":None} for r in pr_members]
            if type(recorded_members) is not list or len(recorded_members)!=len(expected_members):
                return False
            if any(type(got) is not dict or (got.get("pr_identity"),got.get("head_sha"))!=(want["pr_identity"],want["head_sha"])
                   or type(got.get("snapshot_sha256")) is not str or not re.fullmatch(r"[0-9a-f]{64}",got["snapshot_sha256"])
                   for got,want in zip(recorded_members,expected_members)):
                return False
        elif recorded_members is not None and (type(recorded_members) is not list or len(recorded_members)!=1 or
                (recorded_members[0].get("pr_identity"),recorded_members[0].get("head_sha"))!=(pr_members[0]["identity"],payload["head_sha"])):
            return False
        if terminal_state == "failed":
            # A known failed CI or production check is terminal only when all
            # preceding required stages succeeded and the failed result is exact.
            failure = ("fixture_ci_observation" if by_op["fixture_ci_observation"]["outcome"] == "failed"
                       else "fixture_production_acceptance" if "fixture_production_acceptance" in by_op and by_op["fixture_production_acceptance"]["outcome"] == "failed" else None)
            if not failure or by_op["fixture_github_merge"]["outcome"] != "accepted":
                return False
            failed_body = json.loads(by_op[failure]["body"])
            if failed_body.get("outcome") != "failed":
                return False
            if failure == "fixture_ci_observation":
                return (by_op[failure]["evidence_id"] == evidence_id and
                        failed_body.get("head_sha") == candidate and
                        json.loads(by_op["fixture_github_merge"]["body"]).get("merged_sha") == candidate)
            return (by_op[failure]["evidence_id"] == evidence_id and
                    failed_body.get("release_sha") == candidate and
                    json.loads(by_op["fixture_ci_observation"]["body"]).get("outcome") == "accepted")
        if terminal_state != "accepted" or any(r["outcome"] != "accepted" for r in rows):
            return False
        production_request=requests["fixture_production_acceptance"]
        if (production_request.get("head_sha"),production_request.get("base_sha"),production_request.get("release_sha"),production_request.get("policy_version")) != (payload["head_sha"],payload["target_sha"],candidate,item["policy_version"]):
            return False
        production_body=json.loads(by_op["fixture_production_acceptance"]["body"])
        if (readiness_body.get("outcome") != "accepted" or
                readiness_body.get("checks") != requests["fixture_github_readiness"].get("required_checks") or
                readiness_body.get("approvals") != requests["fixture_github_readiness"].get("required_approvals") or
                requests["fixture_github_merge"].get("required_checks") != requirements["required_checks"] or
                requests["fixture_github_merge"].get("required_approvals") != requirements["required_approvals"] or
                merge_body.get("outcome") != "accepted" or merge_body.get("merged_sha") != candidate or
                merge_body.get("observation",{}).get("head_sha") != payload["head_sha"] or
                merge_body.get("observation",{}).get("base_sha") != payload["target_sha"] or
                ci_body.get("outcome") != "accepted" or ci_body.get("head_sha") != candidate or
                production_body.get("outcome") != "accepted" or production_body.get("release_sha") != candidate or
                requests["fixture_production_acceptance"].get("required_acceptance") != requirements["required_acceptance"] or
                any(production_body.get("acceptance",{}).get(name) is not True for name in requirements["required_acceptance"])):
            return False
        if not (by_op["fixture_github_readiness"]["recorded"] <= by_op["fixture_github_merge"]["created"] <= by_op["fixture_github_merge"]["recorded"] <= by_op["fixture_ci_observation"]["created"] <= by_op["fixture_ci_observation"]["recorded"] <= by_op["fixture_production_acceptance"]["created"] <= by_op["fixture_production_acceptance"]["recorded"]):
            return False
        acceptance=by_op["fixture_production_acceptance"]
        if acceptance["evidence_id"] != evidence_id or acceptance["exact_sha"] != candidate:
            return False
        return True

    def _verification_identity(self, item):
        """Digest the immutable candidate and policy identity a verifier must bind."""
        members = self.db.execute(
            "SELECT ordinal,member_type,identity,authorization,identity_sha256,head_sha FROM release_identity_members WHERE item_id=? ORDER BY ordinal",
            (item["id"],),
        ).fetchall()
        if not members or [m["ordinal"] for m in members] != list(range(len(members))):
            raise ValueError("candidate identity membership is incomplete; manual review required")
        identity = {"item_id": item["id"], "payload_sha256": hashlib.sha256(item["payload"].encode()).hexdigest(),
            "policy_version": item["policy_version"], "policy_domains": item["policy_domains"],
            "policy_requirements": item["policy_requirements"], "members": [dict(m) for m in members]}
        return hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def verification_eligibility(self, item_id):
        """Report explicit eligibility/dependency state without changing the queue."""
        item = self.db.execute("SELECT * FROM release_items WHERE id=?", (item_id,)).fetchone()
        if item is None:
            return {"item_id": item_id, "state": "unavailable", "reason": "unknown_item"}
        if item["hold_reason"]:
            return {"item_id": item_id, "state": "held", "reason": "hold_active"}
        if item["state"] != "queued":
            return {"item_id": item_id, "state": "ineligible", "reason": "release_state_" + item["state"]}
        policy = self.db.execute("SELECT version,domains,requirements FROM release_project_policies WHERE project_id=?",
                                 (json.loads(item["payload"]).get("project_id"),)).fetchone()
        if (policy is None or (policy["version"], policy["domains"], policy["requirements"]) !=
                (item["policy_version"], item["policy_domains"], item["policy_requirements"])):
            return {"item_id": item_id, "state": "blocked", "reason": "policy_changed"}
        deps = json.loads(item["dependencies"])
        def reaches(start, target, visiting):
            if start == target:
                return True
            if start in visiting:
                return False
            visiting = visiting | {start}
            node = self.db.execute("SELECT dependencies FROM release_items WHERE id=?", (start,)).fetchone()
            if node is None:
                return False
            try:
                children = json.loads(node["dependencies"])
                if type(children) is not list or any(type(child) is not str for child in children):
                    return True
            except (TypeError, json.JSONDecodeError):
                return True
            return any(reaches(child, target, visiting) for child in children)
        if any(reaches(dep, item_id, set()) for dep in deps):
            return {"item_id": item_id, "state": "blocked", "reason": "dependency_cycle"}
        states = []
        for dep_id in deps:
            dep = self.db.execute("SELECT state,dependencies FROM release_items WHERE id=?", (dep_id,)).fetchone()
            if dep is None:
                return {"item_id": item_id, "state": "blocked", "reason": "dependency_missing", "dependency_id": dep_id}
            if dep["state"] in {"failed", "cancelled", "needs_review"}:
                return {"item_id": item_id, "state": "blocked", "reason": "dependency_unavailable", "dependency_id": dep_id}
            states.append(dep["state"])
        if any(state != "accepted" for state in states):
            return {"item_id": item_id, "state": "waiting", "reason": "dependencies_pending"}
        if self.db.execute("SELECT 1 FROM release_verification_attempts WHERE item_id=? AND state='verifying'", (item_id,)).fetchone():
            return {"item_id": item_id, "state": "verifying", "reason": "verification_lease_active"}
        latest = self.db.execute("SELECT state FROM release_verification_attempts WHERE item_id=? ORDER BY verification_attempt DESC LIMIT 1", (item_id,)).fetchone()
        if latest and latest["state"] in {"failed", "needs_review"}:
            return {"item_id": item_id, "state": "blocked", "reason": "prior_verification_" + latest["state"]}
        if latest and latest["state"] == "verified":
            return {"item_id": item_id, "state": "verified", "reason": "verification_evidence_frozen"}
        return {"item_id": item_id, "state": "eligible", "reason": "ready"}

    def claim_verifications(self, owner, *, generation=1, token=None, limit=1):
        """Atomically lease up to ``limit`` independent verification jobs.

        Verification leases never acquire release_locks and are never reclaimed
        based on age. An interrupted attempt requires explicit review.
        """
        if not self.enabled:
            raise ValueError("release shadow mode is disabled")
        if type(owner) is not str or not owner.strip() or type(generation) is not int or generation < 1:
            raise ValueError("owner and positive integer generation required")
        if type(limit) is not int or not 1 <= limit <= 20:
            raise ValueError("verification capacity must be an integer from 1 to 20")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._assert_not_stopped()
            if self.supervisor_engine is None:
                raise ValueError("verification authority requires the Engine supervisor registry")
            auth = self.db.execute("SELECT project_id FROM supervisors WHERE id=?", (owner,)).fetchone()
            if not auth or not self._authorized_owner(owner, generation, auth["project_id"], token):
                raise ValueError("verification claim requires the current authenticated supervisor generation")
            now = self.clock()
            active = self.db.execute("SELECT COUNT(*) FROM release_verification_attempts WHERE owner=? AND generation=? AND state='verifying'", (owner,generation)).fetchone()[0]
            available = max(0, limit-active)
            if not available:
                self.db.commit()
                return []
            rows = self.db.execute("SELECT * FROM release_items WHERE state='queued' ORDER BY enqueue_order").fetchall()
            rows = sorted(rows, key=lambda r: (-(r["priority"] + min(self.MAX_AGING_STEPS,
                int(max(0, now-r["created"])/self.aging_seconds))), r["enqueue_order"]))
            selected = []
            for row in rows:
                payload = json.loads(row["payload"])
                if payload.get("project_id") != auth["project_id"] or not self._authorized_owner(owner, generation, payload["project_id"], token):
                    continue
                eligibility = self.verification_eligibility(row["id"])
                if eligibility["state"] != "eligible":
                    continue
                attempt = self.db.execute("SELECT COALESCE(MAX(verification_attempt),0)+1 FROM release_verification_attempts WHERE item_id=?", (row["id"],)).fetchone()[0]
                verification_id = str(uuid.uuid4())
                identity_sha = self._verification_identity(row)
                self.db.execute("INSERT INTO release_verification_attempts(verification_id,item_id,verification_attempt,owner,generation,state,created,heartbeat,base_sha,policy_version,identity_sha256) VALUES(?,?,?,?,?,'verifying',?,?,?,?,?)",
                    (verification_id,row["id"],attempt,owner,generation,now,now,payload["target_sha"],row["policy_version"],identity_sha))
                self._audit("verification_leased", row["id"], {"verification_id":verification_id,"verification_attempt":attempt,
                    "owner":owner,"generation":generation,"base_sha":payload["target_sha"],"policy_version":row["policy_version"],
                    "activation_lock_acquired":False})
                selected.append({"verification_id":verification_id,"item_id":row["id"],"verification_attempt":attempt,
                    "owner":owner,"generation":generation,"base_sha":payload["target_sha"],
                    "policy_version":row["policy_version"],"identity_sha256":identity_sha,
                    "activation_lock_acquired":False})
                if len(selected) >= available:
                    break
            self.db.commit()
            return selected
        except BaseException:
            self.db.rollback()
            raise

    def heartbeat_verification(self, verification_id, owner, generation, *, token=None):
        if not self.enabled:
            raise ValueError("release shadow mode is disabled")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._assert_not_stopped()
            row = self.db.execute("SELECT v.*,i.payload FROM release_verification_attempts v JOIN release_items i ON i.id=v.item_id WHERE v.verification_id=?", (verification_id,)).fetchone()
            if row is None or (row["state"],row["owner"],row["generation"]) != ("verifying",owner,generation):
                raise ValueError("stale or mismatched verification owner")
            project = json.loads(row["payload"])["project_id"]
            if not self._authorized_owner(owner,generation,project,token):
                raise ValueError("verification heartbeat requires the current authenticated supervisor generation")
            self.db.execute("UPDATE release_verification_attempts SET heartbeat=? WHERE verification_id=? AND state='verifying'", (self.clock(),verification_id))
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def review_verification(self, verification_id, *, actor, reason):
        """Fence an interrupted verification as ambiguous; never make it claimable again."""
        if not self.enabled:
            raise ValueError("release shadow mode is disabled")
        if type(actor) is not str or not actor.strip() or type(reason) is not str or not reason.strip():
            raise ValueError("trusted-local actor and explicit review reason are required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("SELECT item_id,verification_attempt,state,owner,generation FROM release_verification_attempts WHERE verification_id=?",(verification_id,)).fetchone()
            if row is None or row["state"] != "verifying":
                raise ValueError("exact active verification attempt is required for review")
            self.db.execute("UPDATE release_verification_attempts SET state='needs_review' WHERE verification_id=? AND state='verifying'",(verification_id,))
            self._audit("verification_needs_review",row["item_id"],{"verification_id":verification_id,
                "verification_attempt":row["verification_attempt"],"owner":row["owner"],"generation":row["generation"],
                "actor":actor,"reason":reason,"replayed":False})
            self.db.commit()
            return {"verification_id":verification_id,"item_id":row["item_id"],"state":"needs_review","replay_permitted":False}
        except BaseException:
            self.db.rollback()
            raise

    def complete_verification(self, verification_id, owner, generation, *, token, evidence):
        """Freeze caller supplied compatibility/CI evidence bound to this exact lease.

        The result is advisory local evidence; this method grants no activation,
        provider, merge, deployment, or acceptance authority.
        """
        sha_re = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
        digest_re = re.compile(r"[0-9a-f]{64}\Z")
        required_fields={"candidate_sha","candidate_tree_sha","candidate_binding","base_sha","policy_version","identity_sha256","artifact_sha256","compatibility","checks","inventory_sha256","environment_sha256","config_sha256","dependency_sha256","test_inventory"}
        if not self.enabled or type(evidence) is not dict or set(evidence) != required_fields:
            raise ValueError("enabled shadow mode and exact verification evidence fields are required")
        if any(type(evidence.get(key)) is not str or not re.fullmatch(r"[0-9a-f]{64}",evidence[key]) for key in ("inventory_sha256","environment_sha256","config_sha256","dependency_sha256")):
            raise ValueError("verification suite inventory and environment/config/dependency bindings must be exact SHA-256 values")
        inventory=evidence["test_inventory"]
        if type(inventory) is not list or not inventory:
            raise ValueError("verification requires a non-empty exact test-case inventory")
        names=[]
        for case in inventory:
            if type(case) is not dict or set(case)!={"name","result"} or type(case["name"]) is not str or not case["name"].strip() or case["result"]!="PASS":
                raise ValueError("every frozen expected test case must have an exact name and PASS result")
            names.append(case["name"])
        if len(set(names))!=len(names): raise ValueError("frozen expected test-case inventory has duplicates")
        inv_digest=hashlib.sha256(json.dumps(inventory,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
        if inv_digest!=evidence["inventory_sha256"]: raise ValueError("test inventory digest does not bind the exact frozen test-case inventory")
        if any(type(evidence.get(key)) is not str for key in ("candidate_sha","candidate_tree_sha","base_sha","policy_version","identity_sha256","artifact_sha256")):
            raise ValueError("verification evidence identity fields must be strings")
        if not sha_re.fullmatch(evidence["candidate_sha"]) or not sha_re.fullmatch(evidence["candidate_tree_sha"]) or not sha_re.fullmatch(evidence["base_sha"]) or not digest_re.fullmatch(evidence["identity_sha256"]) or not digest_re.fullmatch(evidence["artifact_sha256"]):
            raise ValueError("verification evidence requires exact lowercase candidate, tree, base, identity, and artifact SHA values")
        binding=evidence["candidate_binding"]
        if (type(binding) is not dict or set(binding)!={"source","evidence_id","candidate_sha","tree_sha"}
                or any(type(binding.get(k)) is not str or not binding[k].strip() for k in ("source","evidence_id"))
                or (binding.get("candidate_sha"),binding.get("tree_sha"))!=(evidence["candidate_sha"],evidence["candidate_tree_sha"])):
            raise ValueError("candidate binding must explicitly bind the exact candidate commit and tree")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT v.*,i.* FROM release_verification_attempts v JOIN release_items i ON i.id=v.item_id WHERE v.verification_id=?", (verification_id,)).fetchone()
            if row is None or (row["state"],row["owner"],row["generation"]) != ("verifying",owner,generation):
                raise ValueError("stale or mismatched verification attempt")
            payload = json.loads(row["payload"])
            if not self._authorized_owner(owner,generation,payload["project_id"],token):
                raise ValueError("verification completion requires current authenticated supervisor generation")
            self._assert_policy_and_hold(row)
            identity_sha = self._verification_identity(row)
            if (evidence["base_sha"],evidence["policy_version"],evidence["identity_sha256"]) != (row["base_sha"],row["policy_version"],identity_sha):
                raise ValueError("verification evidence is stale or bound to a changed base, policy, or candidate")
            compatibility = evidence["compatibility"]
            if type(compatibility) is not dict or set(compatibility) != {"state","source","evidence_id"} or compatibility.get("state") != "compatible" or any(type(compatibility.get(k)) is not str or not compatibility[k].strip() for k in ("source","evidence_id")):
                raise ValueError("compatibility evidence must be explicit and sourced")
            requirements = json.loads(row["policy_requirements"])
            checks = evidence["checks"]
            if type(checks) is not list:
                raise ValueError("mandatory CI checks must be an ordered list")
            by_name = {}
            for check in checks:
                if type(check) is not dict or set(check) != {"name","status","source","run_id","candidate_sha","base_sha"}:
                    raise ValueError("each CI check requires exact name, result, source, run, candidate, and base fields")
                name = check["name"]
                if type(name) is not str or name in by_name or check["status"] != "success" or any(type(check[k]) is not str or not check[k].strip() for k in ("source","run_id")) or (check["candidate_sha"],check["base_sha"]) != (evidence["candidate_sha"],evidence["base_sha"]):
                    raise ValueError("mandatory CI check is failed, duplicate, unsourced, or stale")
                by_name[name] = check
            if set(by_name) != set(requirements["required_checks"]):
                raise ValueError("verification must include exactly every policy-mandated CI check")
            encoded = json.dumps(evidence,sort_keys=True,separators=(",",":"))
            digest = hashlib.sha256(encoded.encode()).hexdigest()
            self.db.execute("UPDATE release_verification_attempts SET state='verified',artifact_sha256=?,evidence_json=?,evidence_sha256=? WHERE verification_id=? AND state='verifying'",
                (evidence["artifact_sha256"],encoded,digest,verification_id))
            self._audit("verification_completed",row["id"],{"verification_id":verification_id,"verification_attempt":row["verification_attempt"],
                "candidate_sha":evidence["candidate_sha"],"base_sha":evidence["base_sha"],"policy_version":row["policy_version"],
                "evidence_sha256":digest,"activation_lock_acquired":False,"activation_authorized":False})
            self.db.commit()
            return {"verification_id":verification_id,"item_id":row["id"],"state":"verified","evidence_sha256":digest,
                "activation_lock_acquired":False,"activation_authorized":False,"provider_authority":False}
        except BaseException:
            self.db.rollback()
            raise

    def claim(self, owner, domains, *, generation=1, token=None, _require_verified_candidate=False):
        if not self.enabled: return None
        if type(owner) is not str or not owner.strip() or type(generation) is not int or generation < 1: raise ValueError("owner and positive integer generation required")
        scope = self._domains(domains); self.db.execute("BEGIN IMMEDIATE")
        try:
            self._assert_not_stopped()
            now = self.clock(); locks = [r[0] for r in self.db.execute("SELECT DISTINCT domain FROM release_locks")]
            if self.supervisor_engine is None:
                raise ValueError("release authority requires the Engine supervisor registry")
            auth = self.db.execute("SELECT project_id FROM supervisors WHERE id=?", (owner,)).fetchone()
            if not auth or not self._authorized_owner(owner, generation, auth["project_id"], token):
                raise ValueError("release claim requires the current authenticated supervisor generation")
            queued_count = self.db.execute("SELECT COUNT(*) FROM release_items WHERE state='queued'").fetchone()[0]
            if queued_count > self.QUEUE_CAPACITY:
                raise ValueError("legacy queue exceeds safe claim capacity; operator review required")
            # Admission enforces QUEUE_CAPACITY, so scanning and sorting every queued
            # candidate gives a true global effective-priority ordering at bounded cost.
            # Priority admissions are bounded to +/-1000. Capping promotion at
            # the 2000-point full range lets every old item tie a newly admitted
            # maximum-priority item; durable FIFO then guarantees eventual service.
            rows = self.db.execute("SELECT * FROM release_items WHERE state='queued' ORDER BY enqueue_order").fetchall()
            rows = sorted(rows, key=lambda r: (-(r["priority"] + min(self.MAX_AGING_STEPS, int(max(0, now-r["created"])/self.aging_seconds))), r["enqueue_order"]))
            selected = None
            for row in rows:
                if not self._authorized_owner(owner, generation, json.loads(row["payload"])["project_id"], token):
                    continue
                policy = self.db.execute("SELECT version,domains,requirements FROM release_project_policies WHERE project_id=?", (json.loads(row["payload"])["project_id"],)).fetchone()
                if policy is None or policy["version"] != row["policy_version"] or policy["domains"] != row["policy_domains"] or policy["requirements"] != row["policy_requirements"] or json.loads(row["payload"])["domains"] != json.loads(policy["domains"]):
                    self._transition(row["id"], "held", reason="policy snapshot changed; explicit review required"); continue
                candidate = json.loads(row["policy_domains"])
                project_id = json.loads(row["payload"])["project_id"]
                evidence_policy = self.db.execute("SELECT version,policy_sha256 FROM release_evidence_gate_policy WHERE project_id=?", (project_id,)).fetchone()
                # A frozen verification row contains claimant-supplied
                # observations. It can be useful for review, but cannot by
                # itself authorize activation. The explicit verified-candidate
                # path always requires a configured evidence policy and its
                # independently injected evidence boundary to pass below.
                if _require_verified_candidate and evidence_policy is None:
                    continue
                # Once explicitly enabled for a project, the legacy claim path
                # cannot acquire activation locks for that project's candidates.
                if evidence_policy and not _require_verified_candidate:
                    continue
                if evidence_policy and evidence_policy["version"] != row["policy_version"]:
                    continue
                if not self._covers(scope, candidate): continue
                deps = [self.db.execute("SELECT state FROM release_items WHERE id=?", (d,)).fetchone() for d in json.loads(row["dependencies"])]
                if any(d is None or d[0] in {"failed", "cancelled", "needs_review"} for d in deps):
                    self._transition(row["id"], "held", reason="dependency unavailable"); continue
                if any(d[0] != "accepted" for d in deps): continue
                # The verified-candidate mode is explicit per invocation. It is
                # fail-closed and never adopts legacy active ownership.
                if _require_verified_candidate:
                    verification=self.db.execute("SELECT verification_attempt,generation,state,base_sha,policy_version,identity_sha256,evidence_json,evidence_sha256,artifact_sha256 FROM release_verification_attempts WHERE item_id=? ORDER BY verification_attempt DESC LIMIT 1",(row["id"],)).fetchone()
                    identity=self._verification_identity(row)
                    if (verification is None or verification["state"]!="verified" or verification["generation"]!=generation
                            or verification["base_sha"]!=json.loads(row["payload"])["target_sha"]
                            or verification["policy_version"]!=row["policy_version"] or verification["identity_sha256"]!=identity
                            or not verification["artifact_sha256"] or not verification["evidence_json"]):
                        continue
                    frozen=json.loads(verification["evidence_json"])
                    frozen_digest=hashlib.sha256(json.dumps(frozen,sort_keys=True,separators=(",",":")).encode()).hexdigest()
                    if frozen_digest!=verification["evidence_sha256"]:
                        continue
                    if (frozen.get("base_sha"),frozen.get("policy_version"),frozen.get("identity_sha256"))!=(json.loads(row["payload"])["target_sha"],row["policy_version"],identity):
                        continue
                    binding=frozen.get("candidate_binding",{})
                    if (binding.get("candidate_sha"),binding.get("tree_sha"))!=(frozen.get("candidate_sha"),frozen.get("candidate_tree_sha")):
                        continue
                    if evidence_policy:
                        identity_payload=json.loads(row["payload"])
                        pr_identity=identity_payload.get("pr_identity")
                        repositories=[d.split(":",1)[1] for d in json.loads(row["policy_domains"]) if d.startswith("repository:")]
                        repo=pr_identity.rsplit("#",1)[0] if type(pr_identity) is str and "#" in pr_identity else repositories[0] if len(repositories)==1 else None
                        if repo is None or repo not in repositories:
                            continue
                        candidate_identity = {"repository":repo,"project_id":project_id,
                            "head":frozen.get("candidate_sha"),"base":frozen.get("base_sha"),"tree":frozen.get("candidate_tree_sha"),
                            "manifest_sha256":frozen.get("manifest_sha256")}
                        frozen_bindings={k:frozen.get(k) for k in ("inventory_sha256","environment_sha256","config_sha256","dependency_sha256")}
                        frozen_bindings["tests"]=frozen.get("test_inventory")
                        frozen_bindings["artifact_sha256"]=verification["artifact_sha256"]
                        evaluated = self.evidence_ledger.evaluate(item_id=row["id"],attempt=verification["verification_attempt"],generation=generation,
                            candidate=candidate_identity,policy_version=evidence_policy["version"],policy_sha256=evidence_policy["policy_sha256"],
                            frozen_verification=frozen_bindings,activated=False)
                        if evaluated["state"] != "PASS" or not evaluated.get("trusted_execution") or not evaluated.get("promotion_eligible"):
                            continue
                if any(self._overlap(c, lock) for c in candidate for lock in locks): continue
                selected = row; break
            if selected is None: self.db.commit(); return None
            updated = self.db.execute("UPDATE release_items SET state='intent',owner=?,generation=?,intent_at=?,heartbeat=?,updated=?,attempt=attempt+1 WHERE id=? AND state='queued'", (owner,generation,now,now,now,selected["id"]))
            if updated.rowcount != 1: raise ValueError("release claim lost its state fence")
            itemrow = self.db.execute("SELECT attempt FROM release_items WHERE id=?", (selected["id"],)).fetchone()
            for domain in json.loads(selected["policy_domains"]): self.db.execute("INSERT INTO release_locks(domain,item_id,owner,generation,acquired) VALUES(?,?,?,?,?)", (domain,selected["id"],owner,generation,now))
            self._audit("intent_created", selected["id"], {"owner":owner,"generation":generation,"attempt":itemrow[0],"domains":json.loads(selected["policy_domains"]),"policy_version":selected["policy_version"]})
            self.db.commit(); return selected["id"]
        except BaseException: self.db.rollback(); raise

    def heartbeat(self, item_id, owner, generation, *, token=None):
        if not self.enabled: raise ValueError("release shadow mode is disabled")
        if type(generation) is not int or generation < 1 or type(owner) is not str or not owner:
            raise ValueError("owner and positive integer generation required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._assert_not_stopped()
            row = self.db.execute("SELECT state,owner,generation FROM release_items WHERE id=?", (item_id,)).fetchone()
            if row is None or (row["state"],row["owner"],row["generation"]) != ("intent",owner,generation): raise ValueError("stale or mismatched release owner")
            full = self.db.execute("SELECT * FROM release_items WHERE id=?", (item_id,)).fetchone()
            project_id = json.loads(full["payload"])["project_id"]
            if not self._authorized_owner(owner, generation, project_id, token):
                raise ValueError("heartbeat requires the current authenticated supervisor generation")
            self._assert_live_owner(full, owner, generation); self._assert_policy_and_hold(full)
            self.db.execute("UPDATE release_items SET heartbeat=?,updated=? WHERE id=?", (self.clock(),self.clock(),item_id)); self.db.commit()
        except BaseException: self.db.rollback(); raise

    def mark_stale(self, item_id, *, stale_after, actor):
        if type(stale_after) is not int or stale_after < 1 or not isinstance(actor,str) or not actor.strip(): raise ValueError("stale threshold and actor required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT state,heartbeat,intent_at FROM release_items WHERE id=?", (item_id,)).fetchone()
            if row is None or row["state"] != "intent": raise ValueError("item is not an active intent")
            if self.clock() - (row["heartbeat"] or row["intent_at"]) < stale_after: raise ValueError("intent is not stale")
            self._transition(item_id,"needs_review",actor=actor,reason="stale owner; locks retained")
            self.db.commit()
        except BaseException: self.db.rollback(); raise

    def poll_due(self, item_id):
        """Return advisory due/stale/timeout timing without inferring quiescence."""
        row=self.db.execute("SELECT state,heartbeat,intent_at,attempt FROM release_items WHERE id=?",(item_id,)).fetchone()
        if row is None: raise ValueError("unknown release item")
        now=self.clock()
        heartbeat_anchor=row["heartbeat"] if row["heartbeat"] is not None else row["intent_at"]
        heartbeat_age=max(0,now-heartbeat_anchor) if heartbeat_anchor is not None else 0
        elapsed=max(0,now-row["intent_at"]) if row["intent_at"] is not None else 0
        last_poll=self.db.execute("SELECT MAX(observed) FROM release_poll_observations WHERE item_id=? AND attempt=?",(item_id,row["attempt"])).fetchone()[0]
        poll_age=max(0,now-last_poll) if last_poll is not None else elapsed
        return {"state":row["state"],"age_seconds":elapsed,"poll_age_seconds":poll_age,"heartbeat_age_seconds":heartbeat_age,
                "poll_due":row["state"]=="intent" and poll_age>=self.poll_interval_seconds,
                "stale":heartbeat_age>=self.stale_seconds,"timed_out":elapsed>=self.timeout_seconds,
                "quiescent":False}

    def reconcile_timers(self, *, actor="release-timer"):
        """Move overdue active intents to review and retain locks; never infer outcome or quiescence."""
        if type(actor) is not str or not actor.strip(): raise ValueError("timer actor is required")
        changed=[]; now=self.clock()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            rows=self.db.execute("SELECT id,heartbeat,intent_at FROM release_items WHERE state='intent'").fetchall()
            for row in rows:
                heartbeat_anchor=row["heartbeat"] if row["heartbeat"] is not None else row["intent_at"]
                heartbeat_age=max(0,now-heartbeat_anchor) if heartbeat_anchor is not None else 0
                elapsed=max(0,now-row["intent_at"]) if row["intent_at"] is not None else 0
                if heartbeat_age>=self.stale_seconds or elapsed>=self.timeout_seconds:
                    self._transition(row["id"],"needs_review",actor=actor,reason="release owner stale or absolute timeout; no quiescence inferred",heartbeat_age_seconds=heartbeat_age,elapsed_seconds=elapsed,timed_out=elapsed>=self.timeout_seconds)
                    changed.append(row["id"])
            self.db.commit(); return changed
        except BaseException:
            self.db.rollback(); raise

    def claim_verified_candidate(self, owner, domains, *, generation=1, token=None):
        """Atomically activate the next compatible, fully verified candidate.

        This explicit mode uses the established activation locks and ambiguity
        fences. Existing intents are never migrated or adopted.
        """
        return self.claim(owner,domains,generation=generation,token=token,_require_verified_candidate=True)

    def configure_evidence_gate(self, project_id, *, version, requirements):
        if not self.enabled:
            raise ValueError("release shadow mode is disabled")
        if self.supervisor_engine is None or not self.db.execute("SELECT 1 FROM projects WHERE id=?",(project_id,)).fetchone():
            raise ValueError("evidence gate requires an explicitly registered project")
        release_policy=self.db.execute("SELECT version FROM release_project_policies WHERE project_id=?",(project_id,)).fetchone()
        if not release_policy or release_policy["version"]!=version:
            raise ValueError("evidence gate version must equal the exact registered release policy version")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            result=self.evidence_ledger.set_gate_policy(project_id,version=version,requirements=requirements)
            self._audit("release_evidence_gate_configured",None,{"project_id":project_id,"version":version,"policy_sha256":result["policy_sha256"]})
            self.db.commit(); return result
        except BaseException:
            self.db.rollback(); raise

    def record_stage_evidence(self, record):
        if not self.enabled:
            raise ValueError("release shadow mode is disabled")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if record.get("stage")=="production_acceptance":
                item=self.db.execute("SELECT state,attempt FROM release_items WHERE id=?",(record.get("item_id"),)).fetchone()
                if not item or item["attempt"]<1 or item["state"] not in {"intent","accepted","failed"}:
                    raise ValueError("production acceptance cannot be recorded before durable activation")
            result=self.evidence_ledger.record(record)
            self._audit("release_stage_evidence_recorded",record["item_id"],{"record_id":result["record_id"],"stage":record["stage"],"evidence_sha256":result["evidence_sha256"],"duplicate":result["duplicate"]})
            self.db.commit(); return result
        except BaseException:
            self.db.rollback(); raise

    def evaluate_stage_evidence(self, *, item_id, attempt, generation, candidate):
        row=self.db.execute("SELECT version,policy_sha256 FROM release_evidence_gate_policy WHERE project_id=?",(candidate.get("project_id"),)).fetchone()
        if not row:
            return {"state":"BLOCKED","reason":"registered_gate_policy_unavailable","item_id":item_id}
        verification=self.db.execute("SELECT state,verification_attempt,generation,artifact_sha256,evidence_json,evidence_sha256 FROM release_verification_attempts WHERE item_id=? AND verification_attempt=?",(item_id,attempt)).fetchone()
        if not verification or verification["state"]!="verified" or verification["generation"]!=generation or not verification["evidence_json"]:
            return {"state":"BLOCKED","reason":"exact_frozen_verification_unavailable","item_id":item_id}
        try:
            frozen=json.loads(verification["evidence_json"])
            if hashlib.sha256(json.dumps(frozen,sort_keys=True,separators=(",",":")).encode()).hexdigest()!=verification["evidence_sha256"]: raise ValueError()
            itemrow=self.db.execute("SELECT * FROM release_items WHERE id=?",(item_id,)).fetchone()
            if not itemrow: raise ValueError()
            if itemrow["state"] not in {"queued","intent","accepted","failed"}:
                return {"state":"BLOCKED","reason":"candidate_not_activation_eligible","item_id":item_id}
            try:
                self._assert_policy_and_hold(itemrow)
            except ValueError:
                return {"state":"BLOCKED","reason":"release_policy_changed_or_hold_active","item_id":item_id}
            payload=json.loads(itemrow["payload"]); pr=payload.get("pr_identity")
            repositories=[d.split(":",1)[1] for d in json.loads(self.db.execute("SELECT policy_domains FROM release_items WHERE id=?",(item_id,)).fetchone()[0]) if d.startswith("repository:")]
            repo=pr.rsplit("#",1)[0] if type(pr) is str and "#" in pr else repositories[0] if len(repositories)==1 else None
            expected_candidate={"repository":repo,"project_id":payload.get("project_id"),"head":frozen.get("candidate_sha"),"base":frozen.get("base_sha"),"tree":frozen.get("candidate_tree_sha"),"manifest_sha256":frozen.get("manifest_sha256")}
            if candidate!=expected_candidate: raise ValueError()
            bindings={k:frozen.get(k) for k in ("inventory_sha256","environment_sha256","config_sha256","dependency_sha256")}
            bindings["tests"]=frozen.get("test_inventory")
            bindings["artifact_sha256"]=verification["artifact_sha256"]
            item=self.db.execute("SELECT state FROM release_items WHERE id=?",(item_id,)).fetchone()
            activated=bool(item and item["state"] in {"intent","accepted","failed"})
        except (TypeError,ValueError,KeyError):
            return {"state":"BLOCKED","reason":"frozen_verification_bindings_malformed","item_id":item_id}
        return self.evidence_ledger.evaluate(item_id=item_id,attempt=attempt,generation=generation,candidate=candidate,
            policy_version=row["version"],policy_sha256=row["policy_sha256"],frozen_verification=bindings,activated=activated)

    def reconciliation_tick(self, *, limit=100, actor="release-tick", _receipt=None):
        """Run one bounded local timer pass; no provider fetch or outcome inference.

        A caller may invoke this on a 300-second fallback cadence. It reports due
        observations for a separate read-only source and moves only stale or
        timed-out ownership to review, retaining every lock.
        """
        if type(limit) is not int or not 1 <= limit <= 100 or type(actor) is not str or not actor.strip():
            raise ValueError("reconciliation tick requires a limit from 1 to 100 and an actor")
        now = self.clock()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if _receipt is not None:
                old=self.db.execute("SELECT result FROM release_schedule_tick_receipts WHERE trigger_type=? AND trigger_id=? AND tick_index=?",_receipt).fetchone()
                if old:
                    self.db.commit()
                    return json.loads(old[0]) | {"duplicate_tick": True}
            cursor = self.db.execute("SELECT enqueue_order FROM release_tick_state WHERE singleton=1").fetchone()[0]
            rows = self.db.execute("SELECT * FROM release_items WHERE state='intent' AND enqueue_order>? ORDER BY enqueue_order LIMIT ?", (cursor, limit)).fetchall()
            if len(rows) < limit:
                rows += self.db.execute("SELECT * FROM release_items WHERE state='intent' AND enqueue_order<=? ORDER BY enqueue_order LIMIT ?", (cursor, limit-len(rows))).fetchall()
            due=[]; reviewed=[]
            for row in rows:
                anchor = row["heartbeat"] if row["heartbeat"] is not None else row["intent_at"]
                heartbeat_age=max(0,now-anchor) if anchor is not None else 0
                elapsed=max(0,now-row["intent_at"]) if row["intent_at"] is not None else 0
                last_poll=self.db.execute("SELECT MAX(observed) FROM release_poll_observations WHERE item_id=? AND attempt=?", (row["id"],row["attempt"])).fetchone()[0]
                poll_age=max(0,now-last_poll) if last_poll is not None else elapsed
                if heartbeat_age >= self.stale_seconds or elapsed >= self.timeout_seconds:
                    self._transition(row["id"],"needs_review",actor=actor,reason="release owner stale or absolute timeout; no quiescence inferred",heartbeat_age_seconds=heartbeat_age,elapsed_seconds=elapsed,timed_out=elapsed>=self.timeout_seconds)
                    reviewed.append(row["id"])
                elif poll_age >= self.poll_interval_seconds:
                    due.append(row["id"])
            if rows:
                # The scan order is cyclic. Persist its final row, not the maximum
                # enqueue order, or a wrapped short page can repeat forever.
                self.db.execute("UPDATE release_tick_state SET enqueue_order=? WHERE singleton=1", (rows[-1]["enqueue_order"],))
            result={"processed":len(rows),"limit":limit,"due_observations":due,"needs_review":reviewed,
                    "next_fallback_seconds":self.fallback_seconds,"provider_fetch_performed":False,"locks_released":False}
            if _receipt is not None:
                self.db.execute("INSERT INTO release_schedule_tick_receipts VALUES(?,?,?,?,?)",(*_receipt,json.dumps(result,sort_keys=True),self.clock()))
            self.db.commit()
            return result
        except BaseException:
            self.db.rollback(); raise

    def run_dry_run_driver(self, *, passes=1, limit=100, actor="release-driver"):
        """Run a bounded number of autonomous local reconciliation passes.

        This reusable driver performs timer checks and emits due observation IDs.
        It never sleeps, fetches, mutates provider state, resolves outcomes, or
        releases locks; an embedding scheduler controls the configured cadence.
        """
        if type(passes) is not int or not 1 <= passes <= 100:
            raise ValueError("driver passes must be from 1 to 100")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("driver limit must be from 1 to 100")
        results = [self.reconciliation_tick(limit=limit, actor=actor) for _ in range(passes)]
        return {"mode":"dry_run_local_reconciliation", "passes":passes, "limit_per_pass":limit,
                "fallback_seconds":self.fallback_seconds, "provider_fetch_performed":False,
                "provider_writes_performed":False, "locks_released":False, "results":results}

    def run_scheduled_dry_run(self, *, trigger_type, trigger_id, ticks=1, limit=100, actor="release-scheduler"):
        """Run a bounded autonomous fallback with restart-safe trigger dedupe.

        ``sleep`` is injected on construction. A repeated trigger identity
        resumes an interrupted schedule or returns its completed receipt. No
        provider observation is fetched and every pass remains a local dry run.
        """
        if trigger_type not in {"manual", "event", "poll"} or type(trigger_id) is not str or not trigger_id.strip() or len(trigger_id) > 256:
            raise ValueError("a bounded manual, event, or poll trigger identity is required")
        if type(ticks) is not int or not 1 <= ticks <= 100 or type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("scheduled dry run requires 1..100 ticks and a 1..100 scan limit")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT * FROM release_schedule_runs WHERE trigger_type=? AND trigger_id=?", (trigger_type, trigger_id)).fetchone()
            if row is None:
                self.db.execute("INSERT INTO release_schedule_runs(trigger_type,trigger_id,planned_ticks,scan_limit,fallback_seconds,created,updated) VALUES(?,?,?,?,?,?,?)", (trigger_type, trigger_id, ticks, limit, self.fallback_seconds, self.clock(), self.clock()))
                completed, results = 0, []
            else:
                if (row["planned_ticks"], row["scan_limit"], row["fallback_seconds"]) != (ticks, limit, self.fallback_seconds):
                    raise ValueError("duplicate trigger identity conflicts with its original tick budget or cadence")
                if row["result"] is not None:
                    self.db.commit()
                    return json.loads(row["result"]) | {"duplicate": True}
                completed = row["completed_ticks"]
                results = json.loads(row["progress"])
            self.db.commit()
        except BaseException:
            self.db.rollback(); raise
        for index in range(completed, ticks):
            if index:
                self.sleep(self.fallback_seconds)
            result = self.reconciliation_tick(limit=limit, actor=actor, _receipt=(trigger_type,trigger_id,index))
            self.db.execute("BEGIN IMMEDIATE")
            try:
                results.append(result)
                self.db.execute("UPDATE release_schedule_runs SET completed_ticks=?,progress=?,updated=? WHERE trigger_type=? AND trigger_id=?", (index + 1, json.dumps(results, sort_keys=True), self.clock(), trigger_type, trigger_id))
                self.db.commit()
            except BaseException:
                self.db.rollback(); raise
        output = {"mode":"dry_run_local_reconciliation", "trigger_type":trigger_type, "trigger_id":trigger_id,
                  "passes":ticks, "limit_per_pass":limit, "fallback_seconds":self.fallback_seconds,
                  "provider_fetch_performed":False, "provider_writes_performed":False, "locks_released":False, "results":results}
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("UPDATE release_schedule_runs SET result=?,updated=? WHERE trigger_type=? AND trigger_id=?", (json.dumps(output, sort_keys=True), self.clock(), trigger_type, trigger_id))
            self.db.commit()
        except BaseException:
            self.db.rollback(); raise
        return output

    def record_schedule_cause(self, item_id, attempt, generation, *, owner=None, token=None, cause_type, cause_id):
        """Append a durable scheduling cause for one exact offline candidate attempt.

        This records convergence only. It does not claim the item, run provider
        work, authorize a merge, or alter release state.
        """
        if not self.enabled:
            raise ValueError("release shadow mode is disabled; offline cause receipts require explicit shadow enablement")
        if type(item_id) is not str or not item_id or type(attempt) is not int or attempt < 0 or type(generation) is not int or generation < 1:
            raise ValueError("exact candidate item, non-negative attempt, and generation are required")
        if type(cause_type) is not str or cause_type not in {"threshold", "daily", "manual"} or type(cause_id) is not str or not cause_id.strip() or len(cause_id) > 256:
            raise ValueError("cause requires threshold, daily, or manual type and a stable cause ID")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._assert_not_stopped()
            item = self.db.execute("SELECT * FROM release_items WHERE id=?",(item_id,)).fetchone()
            if item is None or item["attempt"] != attempt or item["generation"] != generation:
                raise ValueError("candidate attempt or generation is stale; cause was not recorded")
            if item["state"] not in {"queued","intent"}:
                raise ValueError("held, review, or terminal candidate cannot receive scheduling causes")
            project_id = json.loads(item["payload"]).get("project_id")
            if not self._authorized_owner(owner, generation, project_id, token):
                raise ValueError("schedule cause requires the current authenticated supervisor generation")
            if item["state"] == "intent":
                if (item["owner"], item["generation"]) != (owner, generation):
                    raise ValueError("schedule cause requires exact current item ownership")
                self._assert_live_owner(item, owner, generation)
                self._assert_policy_and_hold(item)
                now = self.clock()
                heartbeat_anchor = item["heartbeat"] if item["heartbeat"] is not None else item["intent_at"]
                heartbeat_age = max(0, now - heartbeat_anchor) if heartbeat_anchor is not None else 0
                elapsed = max(0, now - item["intent_at"]) if item["intent_at"] is not None else 0
                if heartbeat_age >= self.stale_seconds or elapsed >= self.timeout_seconds:
                    raise ValueError("stale or timed-out release attempt cannot receive scheduling causes")
            elif item["owner"] is not None:
                raise ValueError("queued schedule cause candidate has unexpected ownership")
            policy = self.db.execute("SELECT version,domains,requirements FROM release_project_policies WHERE project_id=?",(json.loads(item["payload"]).get("project_id"),)).fetchone()
            if policy is None or policy["version"] != item["policy_version"] or policy["domains"] != item["policy_domains"] or policy["requirements"] != item["policy_requirements"]:
                raise ValueError("candidate policy identity is unavailable or changed")
            members = self.db.execute("SELECT ordinal,member_type,identity,authorization,identity_sha256,head_sha FROM release_identity_members WHERE item_id=? ORDER BY ordinal",(item_id,)).fetchall()
            if not members or [r["ordinal"] for r in members] != list(range(len(members))):
                raise ValueError("candidate identity membership is incomplete; manual review required")
            candidates = self.db.execute("SELECT attempt,generation,policy_version,identity_sha256 FROM release_schedule_candidates WHERE item_id=? ORDER BY attempt,generation",(item_id,)).fetchall()
            if len(candidates) > 1:
                raise ValueError("multiple durable schedule candidates exist for this item and generation; manual review required")
            candidate = candidates[0] if candidates else None
            candidate_attempt = attempt if candidate is None else candidate["attempt"]
            member_identity = []
            for row in members:
                value = dict(row)
                if value.get("head_sha") is None:
                    value.pop("head_sha",None)
                member_identity.append(value)
            identity = {"item_id":item_id,"attempt":candidate_attempt,"generation":generation,"policy_version":item["policy_version"],
                        "policy_domains":item["policy_domains"],"members":member_identity}
            identity_sha = hashlib.sha256(json.dumps(identity,sort_keys=True,separators=(",",":")).encode()).hexdigest()
            candidate_created = candidate is None
            if candidate is None:
                self.db.execute("INSERT INTO release_schedule_candidates VALUES(?,?,?,?,?,?)",(item_id,attempt,generation,item["policy_version"],identity_sha,self.clock()))
            elif (candidate["generation"],candidate["policy_version"],candidate["identity_sha256"]) != (generation,item["policy_version"],identity_sha):
                raise ValueError("candidate receipt identity conflicts with durable candidate; manual review required")
            receipt_body = {**identity,"identity_sha256":identity_sha,"cause_type":cause_type,"cause_id":cause_id}
            receipt_sha = hashlib.sha256(json.dumps(receipt_body,sort_keys=True,separators=(",",":")).encode()).hexdigest()
            old = self.db.execute("SELECT receipt_sha256,result FROM release_schedule_cause_receipts WHERE item_id=? AND attempt=? AND cause_type=? AND cause_id=?",(item_id,candidate_attempt,cause_type,cause_id)).fetchone()
            if old:
                if old["receipt_sha256"] != receipt_sha:
                    raise ValueError("schedule cause identity replay conflicts with its durable receipt")
                self.db.commit()
                return json.loads(old["result"]) | {"duplicate_cause":True,"candidate_created":False,"candidate_attempt_deduplicated":True,"merge_authorized":False}
            result = {"item_id":item_id,"attempt":attempt,"generation":generation,"policy_version":item["policy_version"],
                      "identity_sha256":identity_sha,"cause_type":cause_type,"cause_id":cause_id,
                      "candidate_created":candidate_created,"candidate_attempt_deduplicated":not candidate_created,
                      "offline_receipt_only":True,"merge_authorized":False}
            encoded_result = json.dumps(result,sort_keys=True,separators=(",",":"))
            self.db.execute("INSERT INTO release_schedule_cause_receipts VALUES(?,?,?,?,?,?,?,?,?,?)",
                            (item_id,candidate_attempt,cause_type,cause_id,generation,item["policy_version"],identity_sha,receipt_sha,encoded_result,self.clock()))
            self.db.commit()
            return result
        except BaseException:
            self.db.rollback(); raise

    def record_verification_snapshot(self, item_id, owner, generation, *, token, snapshot, artifact_sha256):
        """Record an immutable, offline verification snapshot without a merge intent.

        The supplied checkpoint and ancestry statements are durable caller evidence,
        not provider-authenticated facts. This path never changes release state.
        """
        sha_re = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
        digest_re = re.compile(r"[0-9a-f]{64}\Z")
        if not self.enabled:
            raise ValueError("release shadow mode is disabled; verification snapshots require explicit shadow enablement")
        if type(item_id) is not str or not item_id or type(owner) is not str or not owner or type(generation) is not int or generation < 1:
            raise ValueError("exact item, owner, and generation are required")
        if type(artifact_sha256) is not str or not digest_re.fullmatch(artifact_sha256):
            raise ValueError("uploaded artifact requires its exact lowercase SHA-256 digest")
        if type(snapshot) is not dict or set(snapshot) != {"type", "verification_sha", "original_members", "checkpoint", "ancestry"}:
            raise ValueError("verification snapshot requires the exact typed snapshot fields")
        if snapshot.get("type") != "frozen_verification_snapshot" or type(snapshot.get("verification_sha")) is not str or not sha_re.fullmatch(snapshot["verification_sha"]):
            raise ValueError("verification snapshot requires a frozen_verification_snapshot type and exact verification SHA")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._assert_not_stopped()
            item = self.db.execute("SELECT * FROM release_items WHERE id=?", (item_id,)).fetchone()
            if item is None or item["state"] != "intent" or item["generation"] != generation or item["owner"] != owner:
                raise ValueError("verification snapshot requires the exact active item attempt and owner generation")
            payload = json.loads(item["payload"])
            if not self._authorized_owner(owner, generation, payload["project_id"], token):
                raise ValueError("verification snapshot requires the authenticated active owner generation")
            self._assert_live_owner(item, owner, generation)
            self._assert_policy_and_hold(item)
            members = self.db.execute("SELECT ordinal,member_type,identity,head_sha FROM release_identity_members WHERE item_id=? ORDER BY ordinal", (item_id,)).fetchall()
            if not members or [row["ordinal"] for row in members] != list(range(len(members))):
                raise ValueError("original release provenance is incomplete; manual review required")
            expected_members = []
            for member in members:
                if member["member_type"] == "pull_request":
                    source_sha = member["head_sha"]
                    if source_sha is None:
                        raise ValueError("original PR head is unknown; verification provenance cannot be inferred")
                else:
                    source_sha = member["identity"]
                expected_members.append({"type": member["member_type"], "identity": member["identity"], "source_sha": source_sha})
            originals = snapshot.get("original_members")
            if type(originals) is not list or originals != expected_members:
                raise ValueError("snapshot must preserve the exact ordered original PR/commit provenance")
            checkpoint = snapshot.get("checkpoint")
            ancestry = snapshot.get("ancestry")
            if type(checkpoint) is not dict or set(checkpoint) != {"status", "checkpoint_sha", "evidence_id", "included_members"}:
                raise ValueError("accepted checkpoint evidence is incomplete or ambiguous")
            checkpoint_sha = checkpoint.get("checkpoint_sha")
            if (checkpoint.get("status") != "accepted" or type(checkpoint_sha) is not str or not sha_re.fullmatch(checkpoint_sha)
                    or type(checkpoint.get("evidence_id")) is not str or not checkpoint["evidence_id"].strip()
                    or checkpoint.get("included_members") != expected_members):
                raise ValueError("checkpoint must be explicitly accepted and cover every original identity in order")
            if type(ancestry) is not dict or set(ancestry) != {"status", "evidence_id", "ancestor_sha", "descendant_sha", "relation"}:
                raise ValueError("verified snapshot ancestry evidence is incomplete or ambiguous")
            if (ancestry.get("status") != "verified" or type(ancestry.get("evidence_id")) is not str or not ancestry["evidence_id"].strip()
                    or ancestry.get("ancestor_sha") != checkpoint_sha or ancestry.get("descendant_sha") != snapshot["verification_sha"]
                    or ancestry.get("relation") != "ancestor"):
                raise ValueError("ancestry evidence must verify accepted checkpoint ancestry to the frozen snapshot")
            provenance_sha = hashlib.sha256(json.dumps(expected_members, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            checkpoint_json = json.dumps(checkpoint, sort_keys=True, separators=(",", ":"))
            ancestry_json = json.dumps(ancestry, sort_keys=True, separators=(",", ":"))
            evidence_body = {"item_id": item_id, "attempt": item["attempt"], "owner": owner, "generation": generation,
                "verification_sha": snapshot["verification_sha"], "provenance_sha256": provenance_sha,
                "artifact_sha256": artifact_sha256, "checkpoint": checkpoint, "ancestry": ancestry}
            evidence_sha = hashlib.sha256(json.dumps(evidence_body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            old = self.db.execute("SELECT snapshot_id,evidence_sha256 FROM release_verification_snapshots WHERE item_id=? AND attempt=? AND verification_sha=?",
                                  (item_id, item["attempt"], snapshot["verification_sha"])).fetchone()
            if old:
                if old["evidence_sha256"] != evidence_sha:
                    raise ValueError("verification snapshot replay conflicts with durable evidence; manual review required")
                self.db.commit()
                return {"snapshot_id": old["snapshot_id"], "duplicate": True, "verification_only": True,
                        "provider_authority": False, "merge_authorized": False, "deploy_authorized": False}
            snapshot_id = str(uuid.uuid4())
            self.db.execute("INSERT INTO release_verification_snapshots VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (snapshot_id, item_id, item["attempt"], owner, generation, snapshot["verification_sha"], provenance_sha,
                 artifact_sha256, checkpoint_sha, checkpoint_json, ancestry_json, evidence_sha, self.clock()))
            self.db.commit()
            return {"snapshot_id": snapshot_id, "duplicate": False, "verification_only": True,
                    "provider_authority": False, "merge_authorized": False, "deploy_authorized": False}
        except BaseException:
            self.db.rollback(); raise

    def _finalize_observation_tick(self, schedule_id, index):
        """Idempotently commit receipt and progress while holding a write transaction."""
        claim = self.db.execute(
            "SELECT capture_id,timer_result,state FROM release_observation_schedule_claims WHERE schedule_id=? AND tick_index=?",
            (schedule_id, index),
        ).fetchone()
        if claim is None or not claim[0] or not claim[1] or claim[2] not in ("claimed", "receipted"):
            raise ValueError("observation claim is incomplete or inconsistent; tick remains ambiguous")
        capture = self.db.execute(
            "SELECT classification,pagination_complete FROM release_observation_captures WHERE capture_id=?", (claim[0],)
        ).fetchone()
        if capture is None:
            raise ValueError("claimed observation capture is missing; tick remains ambiguous and must not be replayed")
        step = {"tick_index": index, "timer": json.loads(claim[1]), "capture_id": claim[0],
                "classification": capture[0], "pagination_complete": None if capture[1] is None else bool(capture[1]),
                "provider_fetch_performed": True, "provider_writes_performed": False,
                "authoritative_acceptance": False, "locks_released": False}
        encoded = json.dumps(step, sort_keys=True)
        existing = self.db.execute(
            "SELECT capture_id,result FROM release_observation_schedule_receipts WHERE schedule_id=? AND tick_index=?",
            (schedule_id, index),
        ).fetchone()
        if existing is not None and (existing[0] != claim[0] or json.loads(existing[1]) != step):
            raise ValueError("observation receipt conflicts with its durable claim or capture")
        run = self.db.execute("SELECT completed_ticks,progress FROM release_observation_schedule_runs WHERE schedule_id=?", (schedule_id,)).fetchone()
        if run is None:
            raise ValueError("observation schedule run is missing")
        progress = json.loads(run[1])
        if not isinstance(progress, list) or run[0] not in (index, index + 1) or len(progress) != run[0]:
            raise ValueError("observation schedule progress conflicts with its receipt")
        if run[0] == index:
            progress.append(step)
            self.db.execute("UPDATE release_observation_schedule_runs SET completed_ticks=?,progress=?,updated=? WHERE schedule_id=?",
                            (index + 1, json.dumps(progress, sort_keys=True), self.clock(), schedule_id))
        elif progress[index] != step:
            raise ValueError("observation schedule progress conflicts with its receipt")
        if existing is None:
            self.db.execute("INSERT INTO release_observation_schedule_receipts VALUES(?,?,?,?,?)",
                            (schedule_id, index, claim[0], encoded, self.clock()))
        self.db.execute("UPDATE release_observation_schedule_claims SET state='receipted' WHERE schedule_id=? AND tick_index=?", (schedule_id, index))
        return step

    def run_scheduled_live_observations(self, *, schedule_id, expected_sha256, observe, capture, ticks=1, limit=100, actor="release-observer"):
        """Run a bounded opt-in provider observer on the configured fallback cadence.

        Timer reconciliation remains local and read-only. Provider fetch and capture
        callbacks are supplied by the explicitly opted-in CLI; each completed
        observation is durably receipted so a restart skips completed ticks.
        """
        if not self.enabled:
            raise ValueError("provider observation schedule requires --enable-shadow for durable captures")
        if (type(schedule_id) is not str or not schedule_id.strip() or len(schedule_id) > 128
                or type(expected_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256)
                or not callable(observe) or not callable(capture)):
            raise ValueError("schedule identity, exact expected-identity digest, and observer callbacks are required")
        if type(ticks) is not int or not 1 <= ticks <= 100 or type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("provider observation schedule requires 1..100 ticks and a 1..100 scan limit")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT * FROM release_observation_schedule_runs WHERE schedule_id=?", (schedule_id,)).fetchone()
            if row is None:
                self.db.execute("INSERT INTO release_observation_schedule_runs(schedule_id,expected_sha256,planned_ticks,scan_limit,fallback_seconds,created,updated) VALUES(?,?,?,?,?,?,?)",
                                (schedule_id, expected_sha256, ticks, limit, self.fallback_seconds, self.clock(), self.clock()))
                completed, progress = 0, []
            else:
                if (row["expected_sha256"], row["planned_ticks"], row["scan_limit"], row["fallback_seconds"]) != (expected_sha256, ticks, limit, self.fallback_seconds):
                    raise ValueError("schedule ID conflicts with its original identities, tick budget, scan limit, or cadence")
                if row["result"] is not None:
                    self.db.commit()
                    return json.loads(row["result"]) | {"duplicate": True}
                completed, progress = row["completed_ticks"], json.loads(row["progress"])
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise
        for index in range(completed, ticks):
            if index:
                self.sleep(self.fallback_seconds)
            # The durable per-tick claim is the fence. Never hold a SQLite write
            # transaction over provider I/O; a competing process sees the claim.
            self.db.execute("BEGIN IMMEDIATE")
            try:
                receipt = self.db.execute("SELECT result FROM release_observation_schedule_receipts WHERE schedule_id=? AND tick_index=?", (schedule_id,index)).fetchone()
                claim = self.db.execute("SELECT * FROM release_observation_schedule_claims WHERE schedule_id=? AND tick_index=?", (schedule_id,index)).fetchone()
                if receipt is not None:
                    step=self._finalize_observation_tick(schedule_id,index)
                    progress=json.loads(self.db.execute("SELECT progress FROM release_observation_schedule_runs WHERE schedule_id=?",(schedule_id,)).fetchone()[0])
                    self.db.commit()
                elif claim is not None:
                    # A process died after claiming. If it got as far as storing
                    # the capture ID, finish receipt/progress without another GET.
                    if claim["capture_id"] and claim["timer_result"]:
                        step=self._finalize_observation_tick(schedule_id,index)
                        progress=json.loads(self.db.execute("SELECT progress FROM release_observation_schedule_runs WHERE schedule_id=?",(schedule_id,)).fetchone()[0])
                        self.db.commit()
                    else:
                        self.db.commit()
                        raise ValueError("observation tick has an unresolved in-flight claim; do not replay it; start a new schedule ID after operator review")
                else:
                    self.db.execute("INSERT INTO release_observation_schedule_claims(schedule_id,tick_index,state,claimed) VALUES(?,?,'claimed',?)",(schedule_id,index,self.clock()))
                    self.db.commit()
                    timer=self.reconciliation_tick(limit=limit,actor=actor)
                    self.db.execute("BEGIN IMMEDIATE")
                    self.db.execute("UPDATE release_observation_schedule_claims SET timer_result=? WHERE schedule_id=? AND tick_index=? AND state='claimed'",(json.dumps(timer,sort_keys=True),schedule_id,index))
                    self.db.commit()
                    observation=observe()
                    capture_result=capture(observation,index)
                    if type(capture_result) is not dict or type(capture_result.get("capture_id")) is not str:
                        raise ValueError("scheduled observation capture did not return a durable capture identity; tick remains claimed")
                    self.db.execute("BEGIN IMMEDIATE")
                    self.db.execute("UPDATE release_observation_schedule_claims SET capture_id=? WHERE schedule_id=? AND tick_index=? AND state='claimed'",(capture_result["capture_id"],schedule_id,index))
                    self.db.commit()
                    step={"tick_index":index,"timer":timer,"capture_id":capture_result["capture_id"],"classification":capture_result.get("classification"),
                          "pagination_complete":capture_result.get("pagination_complete"),"provider_fetch_performed":True,"provider_writes_performed":False,
                          "authoritative_acceptance":False,"locks_released":False}
                    self.db.execute("BEGIN IMMEDIATE")
                    step=self._finalize_observation_tick(schedule_id,index)
                    progress=json.loads(self.db.execute("SELECT progress FROM release_observation_schedule_runs WHERE schedule_id=?",(schedule_id,)).fetchone()[0])
                    self.db.commit()
            except BaseException:
                if self.db.in_transaction: self.db.rollback()
                raise
            if receipt is not None:
                if index >= len(progress): progress.append(step)
        output = {"mode": "scheduled_read_only_provider_observation", "schedule_id": schedule_id,
                  "expected_identity_sha256": expected_sha256, "passes": ticks, "limit_per_pass": limit,
                  "fallback_seconds": self.fallback_seconds, "provider_fetch_performed": True,
                  "provider_writes_performed": False, "authoritative_acceptance": False,
                  "locks_released": False, "results": progress}
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("UPDATE release_observation_schedule_runs SET result=?,updated=? WHERE schedule_id=?",
                            (json.dumps(output, sort_keys=True), self.clock(), schedule_id))
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise
        return output


    def run_fixture_poll_batch(self, source_id, owner, generation, *, token, observations, limit=20):
        """Process a bounded list of caller-supplied fixture snapshots; no fetch/network occurs."""
        if not self.enabled or type(limit) is not int or not 1 <= limit <= 100 or type(observations) is not list or len(observations) > limit:
            raise ValueError("fixture poll batch requires enabled shadow mode and at most 100 supplied observations")
        try:
            encoded_batch=json.dumps(observations,sort_keys=True,separators=(",", ":"),allow_nan=False)
        except (TypeError, ValueError):
            raise ValueError("fixture poll batch must be canonical JSON data")
        if len(encoded_batch) > 65536:
            raise ValueError("fixture poll batch exceeds 64 KiB")
        if any(type(fixture) is not dict or set(fixture) != {"item_id","sequence","status","exact_sha","payload"} or type(fixture.get("item_id")) is not str for fixture in observations):
            raise ValueError("each fixture poll observation needs item_id, sequence, status, exact_sha, and payload")
        if len({fixture["item_id"] for fixture in observations}) != len(observations):
            raise ValueError("fixture poll batch requires one observation per item")
        source=self.db.execute("SELECT project_id FROM release_event_sources WHERE source_id=?",(source_id,)).fetchone()
        self._assert_not_stopped()
        if not source or not self._authorized_owner(owner,generation,source["project_id"],token):
            raise ValueError("fixture poll batch requires an authenticated current owner scoped to its source project")
        results=[]
        for fixture in observations:
            item=self.db.execute("SELECT * FROM release_items WHERE id=?",(fixture["item_id"],)).fetchone()
            if (not item or item["state"]!="intent" or (item["owner"],item["generation"])!=(owner,generation) or
                    json.loads(item["payload"])["project_id"]!=source["project_id"]):
                raise ValueError("fixture poll batch item is outside the exact active owner and source scope")
            timing=self.poll_due(fixture["item_id"])
            if timing["stale"] or timing["timed_out"]:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    current=self.db.execute("SELECT heartbeat,intent_at,state FROM release_items WHERE id=?",(fixture["item_id"],)).fetchone()
                    if current and current["state"]=="intent":
                        now=self.clock()
                        heartbeat_anchor=current["heartbeat"] if current["heartbeat"] is not None else current["intent_at"]
                        heartbeat_age=max(0,now-heartbeat_anchor) if heartbeat_anchor is not None else 0
                        elapsed=max(0,now-current["intent_at"]) if current["intent_at"] is not None else 0
                        if heartbeat_age>=self.stale_seconds or elapsed>=self.timeout_seconds:
                            self._transition(fixture["item_id"],"needs_review",actor="release-fixture-poll",reason="release owner stale or absolute timeout; no quiescence inferred",heartbeat_age_seconds=heartbeat_age,elapsed_seconds=elapsed,timed_out=elapsed>=self.timeout_seconds)
                    self.db.commit()
                except BaseException:
                    self.db.rollback(); raise
                results.append({"item_id":fixture["item_id"],"status":"needs_review","reason":"stale_or_timed_out","timing":timing})
                continue
            recovered=self.reconcile_latest_poll(source_id,fixture["item_id"],owner,generation,token=token)
            if not timing["poll_due"]:
                results.append({"item_id":fixture["item_id"],"status":"not_due","timing":timing})
                continue
            recorded=self.record_poll_observation(source_id,owner,generation,fixture["item_id"],token=token,stage="ci",
                sequence=fixture["sequence"],status=fixture["status"],exact_sha=fixture["exact_sha"],payload=fixture["payload"])
            if recorded["status"] in {"recorded", "duplicate"}:
                reconciled=self.reconcile_latest_poll(source_id,fixture["item_id"],owner,generation,token=token)
            else:
                reconciled=None
            results.append({"item_id":fixture["item_id"],"recovered_before_poll":recovered,"poll":recorded,"reconciliation":reconciled})
        return {"fixture_only":True,"processed":len(results),"results":results}

    def metrics(self):
        states={row["state"]:row["n"] for row in self.db.execute("SELECT state,COUNT(*) AS n FROM release_items GROUP BY state")}
        active=[row[0] for row in self.db.execute("SELECT id FROM release_items WHERE state='intent' ORDER BY created,id LIMIT 5000")]
        timing=[self.poll_due(item_id) for item_id in active]
        complete_capture_classes=tuple(sorted(self.COMPLETE_CAPTURE_CLASSIFICATIONS))
        placeholders=",".join("?" for _ in complete_capture_classes)
        captures=self.db.execute(f"""SELECT COUNT(*) AS total,
            SUM(CASE WHEN classification='missing_data' THEN 1 ELSE 0 END) AS missing,
            SUM(CASE WHEN pagination_complete IS NOT 1 OR classification NOT IN ({placeholders}) THEN 1 ELSE 0 END) AS incomplete
            FROM release_observation_captures""",complete_capture_classes).fetchone()
        latest=self.db.execute("SELECT source,captured_at,authentication,classification,pagination_complete,input_sha256,result FROM release_observation_captures ORDER BY captured_at DESC,capture_id DESC LIMIT 1").fetchone()
        enforcement_rows=[]
        for row in self.db.execute("SELECT result FROM release_observation_captures ORDER BY captured_at DESC,capture_id DESC LIMIT ?",(self.CAPTURE_CAPACITY,)):
            try:
                value=json.loads(row[0])
            except (TypeError, ValueError):
                value={}
            enforcement_rows.append(value)
        enforcement_captures=[row.get("enforcement") for row in enforcement_rows if type(row) is dict and type(row.get("enforcement")) is dict]
        return {"schema_version":1,"mode":"local_fixture_shadow","enabled":self.enabled,"states":states,
                "active_scanned":len(active),"scan_limit":5000,
                "poll_due":sum(bool(x["poll_due"]) for x in timing),"stale":sum(bool(x["stale"]) for x in timing),
                "timed_out":sum(bool(x["timed_out"]) for x in timing),
                "quarantined_events":self.db.execute("SELECT COUNT(*) FROM release_quarantine WHERE channel='event'").fetchone()[0],
                "quarantined_polls":self.db.execute("SELECT COUNT(*) FROM release_quarantine WHERE channel='poll'").fetchone()[0],
                "locks":self.db.execute("SELECT COUNT(*) FROM release_locks").fetchone()[0],
                "schedule_triggers":self.db.execute("SELECT COUNT(*) FROM release_schedule_runs").fetchone()[0],
                "schedule_tick_receipts":self.db.execute("SELECT COUNT(*) FROM release_schedule_tick_receipts").fetchone()[0],
                "observation_captures":captures["total"],"missing_observation_captures":captures["missing"] or 0,
                "incomplete_observation_captures":captures["incomplete"] or 0,
                "enforcement_observation_captures":len(enforcement_captures),
                "unknown_enforcement_captures":sum(row.get("state") != "observed_inventory" for row in enforcement_captures),
                "observation_capture_capacity":self.CAPTURE_CAPACITY,
                "latest_observation":({k:latest[k] for k in ("source","captured_at","authentication","classification","pagination_complete","input_sha256")} | {"summary":json.loads(latest["result"])}) if latest else None,
                "observation_data_state":"observed" if latest else "not_observed",
                "provider_fetch_performed":False,"provider_writes_performed":False,"authoritative_acceptance":False}

    def record_observation_capture(self, result, *, source, observer, captured_at, authentication, input_sha256):
        """Persist bounded advisory result metadata; raw connector capture is never stored."""
        if not self.enabled:
            raise ValueError("release shadow mode is disabled")
        if (type(result) is not dict or not all(type(v) is str and v.strip() for v in (source, observer, captured_at, authentication))
                or len(source) > 128 or len(observer) > 128 or len(captured_at) > 64
                or authentication not in {"operator_asserted_read_only", "fixture", "inaccessible", "unknown"}
                or type(input_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", input_sha256)):
            raise ValueError("capture provenance is incomplete or malformed")
        try:
            stamp=datetime.fromisoformat(captured_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("capture time must be timezone-qualified ISO-8601") from exc
        if stamp.tzinfo is None or stamp.utcoffset() is None:
            raise ValueError("capture time must be timezone-qualified ISO-8601")
        normalized=stamp.astimezone(timezone.utc).isoformat().replace("+00:00","Z")
        classification=result.get("classification")
        if type(classification) is not str or classification not in self.CAPTURE_CLASSIFICATIONS:
            classification="malformed_data"
        pagination=result.get("pagination_complete")
        if type(pagination) is not bool:
            pagination=None
        sanitized={"schema_version":1,"classification":classification,
                   "authority":"advisory_shadow_only","advisory_only":True,
                   "authoritative_acceptance":False,"provider_write_authorized":False,
                   "locks_may_be_released":False,"pagination_complete":pagination}
        provenance=result.get("provenance") if type(result.get("provenance")) is dict else {}
        for key in ("transport", "source"):
            value=provenance.get(key)
            if type(value) is str and len(value) <= 128:
                sanitized.setdefault("provenance", {})[key]=value
        digest=result.get("snapshot_sha256")
        if type(digest) is str and re.fullmatch(r"[0-9a-f]{64}",digest):
            sanitized["snapshot_sha256"]=digest
        enforcement=result.get("enforcement")
        if type(enforcement) is dict:
            branch=enforcement.get("branch_protection") if type(enforcement.get("branch_protection")) is dict else {}
            effective=enforcement.get("effective_branch_rules") if type(enforcement.get("effective_branch_rules")) is dict else {}
            rulesets=enforcement.get("rulesets") if type(enforcement.get("rulesets")) is dict else {}
            items=rulesets.get("items") if type(rulesets.get("items")) is list else []
            enforcement_state=enforcement.get("state")
            branch_state=branch.get("state")
            rulesets_state=rulesets.get("state")
            sanitized["enforcement"]={"state":enforcement_state if type(enforcement_state) is str and enforcement_state in {"observed_inventory","incomplete_unknown"} else "unknown",
                "branch_protection_state":branch_state if type(branch_state) is str and branch_state in {"observed","unknown"} else "unknown",
                "branch_protection_reason":self._capture_observation_reason(branch.get("reason")),
                "effective_branch_rules_state":effective.get("state") if effective.get("state") in {"observed","unknown"} else "unknown",
                "effective_branch_rules_reason":self._capture_observation_reason(effective.get("reason")),
                "effective_branch_rule_count":min(len(effective.get("items", [])) if type(effective.get("items")) is list else 0,self.CAPTURE_CAPACITY),
                "rulesets_state":rulesets_state if type(rulesets_state) is str and rulesets_state in {"observed","unknown"} else "unknown",
                "rulesets_reason":self._capture_observation_reason(rulesets.get("reason")),
                "ruleset_count":min(len(items),self.CAPTURE_CAPACITY),
                "applicable_ruleset_count":sum(type(row) is dict and row.get("applicability")=="applies" for row in items),
                "non_applicable_ruleset_count":sum(type(row) is dict and row.get("applicability")=="does_not_apply" for row in items),
                "unknown_ruleset_applicability_count":sum(type(row) is not dict or type(row.get("applicability")) is not str or row.get("applicability") not in {"applies","does_not_apply"} for row in items),
                "policy_compliance_inferred":False}
        eligibility=result.get("merge_queue_eligibility")
        compatibility=result.get("workflow_merge_group_compatibility")
        readiness=result.get("merge_group_readiness")
        allowed={"eligible","ineligible","unknown"}
        compatibility_allowed={"supported","unsupported","unknown"}
        if type(eligibility) is dict or type(compatibility) is dict or type(readiness) is dict:
            sanitized["merge_group_assessment"]={
                "repository_eligibility":eligibility.get("state") if type(eligibility) is dict and eligibility.get("state") in allowed else "unknown",
                "workflow_compatibility":compatibility.get("state") if type(compatibility) is dict and compatibility.get("state") in compatibility_allowed else "unknown",
                "readiness":readiness.get("state") if type(readiness) is dict and readiness.get("state") in allowed else "unknown",
                "provider_write_authorized":False,
                "strict_freshness_relaxed":False}
        encoded=json.dumps(sanitized,sort_keys=True,separators=(",",":"))
        if len(encoded.encode()) > 65536:
            raise ValueError("observation result exceeds 64 KiB")
        capture_id=hashlib.sha256("\n".join((source,observer,normalized,authentication,input_sha256)).encode()).hexdigest()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            existing=self.db.execute("SELECT classification,pagination_complete,result FROM release_observation_captures WHERE capture_id=?",(capture_id,)).fetchone()
            if existing is not None and (existing[0] != classification or existing[1] != (1 if pagination is True else 0 if pagination is False else None) or existing[2] != encoded):
                raise ValueError("capture replay conflicts with the previously recorded advisory result")
            if existing is None:
                count=self.db.execute("SELECT COUNT(*) FROM release_observation_captures").fetchone()[0]
                if count >= self.CAPTURE_CAPACITY:
                    raise ValueError("observation capture capacity reached; no capture was stored")
                self.db.execute("INSERT INTO release_observation_captures VALUES(?,?,?,?,?,?,?,?,?,?)",
                                (capture_id,source,observer,normalized,authentication,input_sha256,
                                 classification,
                                 1 if pagination is True else 0 if pagination is False else None,
                                 encoded,self.clock()))
            self.db.commit()
        except BaseException:
            self.db.rollback(); raise
        return {"capture_id":capture_id,"source":source,"observer":observer,"captured_at":normalized,
                "authentication":authentication,"input_sha256":input_sha256,
                "classification":classification,
                "pagination_complete":pagination,"advisory_only":True,"summary":sanitized,
                "authoritative_acceptance":False,"provider_write_authorized":False,"locks_may_be_released":False}

    @classmethod
    def _capture_observation_reason(cls, value):
        """Keep only bounded adapter classification codes in public captures."""
        return value if type(value) is str and value in cls.CAPTURE_CLASSIFICATIONS else "unknown"

    def recover(self, item_id, *, actor, reason, quiescent=False, outcome=None, evidence_id=None):
        if not isinstance(actor,str) or not actor.strip() or not isinstance(reason,str) or not reason.strip() or not quiescent or outcome not in {"accepted","failed"} or not evidence_id:
            raise ValueError("recovery requires actor, reason, authoritative quiescence, established outcome, and bound evidence")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("SELECT * FROM release_items WHERE id=?",(item_id,)).fetchone()
            if row is None or row["state"] not in {"intent","needs_review"}: raise ValueError("item is not recoverable")
            evidence=self.db.execute("SELECT * FROM release_evidence WHERE id=? AND item_id=? AND attempt=? AND policy_version=?",(evidence_id,item_id,row["attempt"],row["policy_version"])).fetchone()
            if evidence is None: raise ValueError("recovery evidence does not bind exact item attempt and policy")
            self._assert_synthetic_terminal(row,outcome,evidence_id)
            intent=self.db.execute("SELECT * FROM release_external_intents WHERE id=? AND item_id=? AND owner=? AND generation=? AND attempt=?",(evidence["intent_id"],item_id,row["owner"],row["generation"],row["attempt"])).fetchone()
            if intent is None: raise ValueError("recovery evidence does not bind exact external intent owner")
            unresolved = self.db.execute("SELECT COUNT(*) FROM release_external_intents i LEFT JOIN release_operation_outcomes o ON o.intent_id=i.id WHERE i.item_id=? AND i.attempt=? AND (o.intent_id IS NULL OR o.owner!=? OR o.generation!=? OR o.outcome IN ('ambiguous','cancelled'))", (item_id,row["attempt"],row["owner"],row["generation"])).fetchone()[0]
            if unresolved: raise ValueError("recovery requires matching established outcomes for every operation intent")
            request=json.loads(intent["exact_request"]); payload=json.loads(row["payload"])
            if request.get("head_sha") != payload["head_sha"] or request.get("base_sha",request.get("target_sha")) != payload["target_sha"] or evidence["exact_sha"] not in {request.get("head_sha"),request.get("base_sha"),request.get("target_sha"),request.get("merge_sha"),request.get("release_sha")} or json.loads(evidence["body"]).get("outcome") != outcome:
                raise ValueError("recovery evidence does not prove exact target and outcome")
            if row["state"] == "intent": self._transition(item_id,"needs_review",actor=actor,reason=reason,outcome=outcome)
            self.db.execute("UPDATE release_items SET release_fence=release_fence+1 WHERE id=?",(item_id,))
            self.db.execute("UPDATE release_items SET state=?,updated=?,result=? WHERE id=? AND state='needs_review'",(outcome,self.clock(),json.dumps({"actor":actor,"reason":reason,"evidence_id":evidence_id,"quiescent":True},sort_keys=True),item_id))
            self._audit("state_"+outcome,item_id,{"actor":actor,"reason":reason,"evidence_id":evidence_id,"quiescent":True})
            self.db.execute("DELETE FROM release_locks WHERE item_id=? AND owner=? AND generation=?",(item_id,row["owner"],row["generation"]))
            self._audit("recovery_fenced",item_id,{"owner":row["owner"],"generation":row["generation"],"fence":row["release_fence"]+1,"outcome":outcome})
            self.db.commit(); return item_id
        except BaseException: self.db.rollback(); raise

    def resolve(self,item_id,owner,generation,state,*,evidence_id=None,token=None):
        if not self.enabled: raise ValueError("release shadow mode is disabled")
        if state not in {"accepted","failed","needs_review"} or type(generation) is not int or generation < 1: raise ValueError("invalid resolution")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._assert_not_stopped()
            row=self.db.execute("SELECT * FROM release_items WHERE id=?",(item_id,)).fetchone()
            if row is None or (row["state"],row["owner"],row["generation"]) != ("intent",owner,generation): raise ValueError("stale or mismatched release generation")
            project_id = json.loads(row["payload"])["project_id"]
            if not self._authorized_owner(owner, generation, project_id, token):
                raise ValueError("resolution requires the current authenticated supervisor generation")
            self._assert_live_owner(row, owner, generation); self._assert_policy_and_hold(row)
            if state in {"accepted","failed"}:
                self._assert_synthetic_terminal(row,state,evidence_id)
                if not evidence_id: raise ValueError("terminal outcome requires exact bound evidence")
                evidence=self.db.execute("SELECT * FROM release_evidence WHERE id=? AND item_id=? AND attempt=? AND policy_version=?",(evidence_id,item_id,row["attempt"],row["policy_version"])).fetchone()
                if evidence is None: raise ValueError("evidence does not bind exact item attempt and policy")
                intent=self.db.execute("SELECT * FROM release_external_intents WHERE id=? AND item_id=? AND owner=? AND generation=? AND attempt=?",(evidence["intent_id"],item_id,owner,generation,row["attempt"])).fetchone()
                if intent is None: raise ValueError("outcome evidence must bind a durable external intent")
                unresolved = self.db.execute("SELECT COUNT(*) FROM release_external_intents i LEFT JOIN release_operation_outcomes o ON o.intent_id=i.id WHERE i.item_id=? AND i.attempt=? AND (o.intent_id IS NULL OR o.owner!=? OR o.generation!=? OR o.outcome IN ('ambiguous','cancelled'))", (item_id,row["attempt"],owner,generation)).fetchone()[0]
                if unresolved: raise ValueError("every operation intent for this attempt must have a resolved outcome")
                request=json.loads(intent["exact_request"]); payload=json.loads(row["payload"])
                if request.get("head_sha") != payload["head_sha"] or request.get("base_sha", request.get("target_sha")) != payload["target_sha"]:
                    raise ValueError("external intent must preserve exact queued head and base SHA")
                if json.loads(evidence["body"]).get("outcome") != state: raise ValueError("evidence outcome does not match requested terminal state")
            if state == "needs_review":
                self._transition(item_id,state,reason="ambiguous outcome; locks retained")
            else:
                self.db.execute("UPDATE release_items SET state=?,updated=?,result=? WHERE id=?",(state,self.clock(),json.dumps({"evidence_id":evidence_id},sort_keys=True),item_id))
                self._audit("state_"+state,item_id,{"evidence_id":evidence_id})
                self.db.execute("DELETE FROM release_locks WHERE item_id=? AND owner=? AND generation=?",(item_id,owner,generation))
            self.db.commit()
        except BaseException: self.db.rollback(); raise

    def set_hold(self,item_id,*,actor,reason=None):
        if not isinstance(actor,str) or not actor.strip(): raise ValueError("hold actor is required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("SELECT state FROM release_items WHERE id=?",(item_id,)).fetchone()
            if row is None: raise ValueError("unknown release item")
            if reason:
                if row[0]!="queued": raise ValueError("only queued items can be held")
                self._transition(item_id,"held",reason=reason,actor=actor); self.db.execute("UPDATE release_items SET hold_reason=? WHERE id=?",(reason,item_id))
            else:
                if row[0]!="held": raise ValueError("only held items can be released")
                queued = self.db.execute("SELECT COUNT(*) FROM release_items WHERE state='queued'").fetchone()[0]
                if queued >= self.QUEUE_CAPACITY: raise ValueError("release queue capacity reached; hold remains in place")
                self.db.execute("UPDATE release_items SET state='queued',hold_reason=NULL,updated=? WHERE id=?",(self.clock(),item_id)); self._audit("state_queued",item_id,{"actor":actor,"reason":"hold released"})
            self.db.commit()
        except BaseException: self.db.rollback(); raise

    def prioritize(self,item_id,priority,*,actor):
        if type(priority) is not int or not self.PRIORITY_MIN <= priority <= self.PRIORITY_MAX or not isinstance(actor,str) or not actor.strip():
            raise ValueError("priority must be -1000..1000 and actor is required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("SELECT state,attempt FROM release_items WHERE id=?",(item_id,)).fetchone()
            if row is None or row["state"] not in {"queued","held"} or row["attempt"] != 0:
                raise ValueError("priority changes are limited to never-attempted queued or held items")
            self.db.execute("UPDATE release_items SET priority=?,updated=? WHERE id=?",(priority,self.clock(),item_id))
            self._audit("priority_changed",item_id,{"priority":priority,"actor":actor})
            self.db.commit()
        except BaseException:
            self.db.rollback(); raise

    def cancel(self,item_id,*,actor,reason):
        if not isinstance(actor,str) or not actor.strip() or not isinstance(reason,str) or not reason.strip():
            raise ValueError("cancel requires actor and reason")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("SELECT state,attempt FROM release_items WHERE id=?",(item_id,)).fetchone()
            if row is None or row["state"] not in {"queued","held"} or row["attempt"] != 0:
                raise ValueError("cancel is refused for attempted, active, terminal, or ambiguous work")
            self._transition(item_id,"cancelled",actor=actor,reason=reason)
            self.db.commit()
        except BaseException:
            self.db.rollback(); raise

    def retry(self,item_id,*,actor,reason):
        if not isinstance(actor,str) or not actor.strip() or not isinstance(reason,str) or not reason.strip():
            raise ValueError("retry requires actor and reason")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("SELECT state,attempt FROM release_items WHERE id=?",(item_id,)).fetchone()
            intents=self.db.execute("SELECT COUNT(*) FROM release_external_intents WHERE item_id=?",(item_id,)).fetchone()[0]
            if row is None or (row["state"],row["attempt"],intents) != ("cancelled",0,0):
                raise ValueError("retry is allowed only for cancelled work with zero attempts and no operation intents")
            if self.db.execute("SELECT COUNT(*) FROM release_items WHERE state='queued'").fetchone()[0] >= self.QUEUE_CAPACITY:
                raise ValueError("release queue capacity reached; cancellation remains terminal")
            self._transition(item_id,"queued",actor=actor,reason="explicit retry of never-attempted cancellation: "+reason)
            self.db.commit()
        except BaseException:
            self.db.rollback(); raise

    def history(self,item_id):
        if not self.db.execute("SELECT 1 FROM release_items WHERE id=?",(item_id,)).fetchone():
            raise ValueError("unknown release item")
        return [dict(r) for r in self.db.execute("SELECT id,at,action,item_id,details FROM release_audit WHERE item_id=? ORDER BY id",(item_id,))]

    def create_external_intent(self,item_id,owner,generation,operation,request,*,token=None):
        return self._create_external_intent(item_id,owner,generation,operation,request,token=token,fixture_stage=False)

    def _create_external_intent(self,item_id,owner,generation,operation,request,*,token=None,fixture_stage=False):
        if not self.enabled:
            raise ValueError("release shadow mode is disabled")
        if not isinstance(operation,str) or not operation.strip() or not isinstance(request,dict) or not isinstance(owner,str) or not owner.strip() or type(generation) is not int or generation < 1: raise ValueError("owner, positive generation, operation, and exact request object required")
        if operation.startswith("fixture_") and not fixture_stage:
            raise ValueError("fixture stage operation names are reserved for typed fixture boundaries")
        exact=json.dumps(request,sort_keys=True,separators=(",",":")); digest=hashlib.sha256(exact.encode()).hexdigest(); intent_id=str(uuid.uuid4())
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._assert_not_stopped()
            row=self.db.execute("SELECT state,owner,generation,attempt FROM release_items WHERE id=?",(item_id,)).fetchone()
            if row is None or (row["state"],row["owner"],row["generation"]) != ("intent",owner,generation): raise ValueError("external intent requires exact active ownership")
            full = self.db.execute("SELECT * FROM release_items WHERE id=?", (item_id,)).fetchone()
            project_id = json.loads(full["payload"])["project_id"]
            if not self._authorized_owner(owner, generation, project_id, token):
                raise ValueError("external intent requires the current authenticated supervisor generation")
            self._assert_live_owner(full, owner, generation); self._assert_policy_and_hold(full)
            if full["intent_at"] is not None and self.clock()-full["intent_at"] >= self.timeout_seconds:
                raise ValueError("release attempt exceeded its absolute timeout")
            payload = json.loads(full["payload"])
            existing_ops={r[0] for r in self.db.execute("SELECT operation FROM release_external_intents WHERE item_id=? AND attempt=?",(item_id,row["attempt"]))}
            if fixture_stage:
                if any(not op.startswith("fixture_") for op in existing_ops):
                    raise ValueError("provider-shaped and generic or synthetic paths cannot be mixed")
            elif operation.startswith("synthetic_"):
                if any(not op.startswith("synthetic_") for op in existing_ops):
                    raise ValueError("provider-shaped and synthetic paths cannot be mixed")
            elif operation.startswith("fixture_") or any(op.startswith(("fixture_","synthetic_")) for op in existing_ops):
                raise ValueError("provider-shaped and generic paths cannot be mixed")
            if type(request.get("head_sha")) is not str or request["head_sha"] != payload["head_sha"] or type(request.get("base_sha", request.get("target_sha"))) is not str or request.get("base_sha", request.get("target_sha")) != payload["target_sha"]:
                raise ValueError("operation request must bind exact head and target SHA separately")
            if operation in {"deploy", "deployment"} and (type(request.get("release_sha")) is not str or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", request["release_sha"])):
                raise ValueError("deployment intent must bind an exact release SHA")
            duplicate = self.db.execute("SELECT id,exact_request,request_sha256 FROM release_external_intents WHERE item_id=? AND attempt=? AND operation=?", (item_id,row["attempt"],operation)).fetchone()
            if duplicate:
                if duplicate["request_sha256"] != digest or duplicate["exact_request"] != exact:
                    raise ValueError("operation already has a conflicting durable intent for this attempt")
                self.db.commit(); return duplicate["id"]
            self.db.execute("INSERT INTO release_external_intents(id,item_id,owner,generation,attempt,operation,exact_request,request_sha256,state,created) VALUES(?,?,?,?,?,?,?,?,'intent',?)",(intent_id,item_id,owner,generation,row["attempt"],operation,exact,digest,self.clock()))
            self._audit("external_operation_intent",item_id,{"intent_id":intent_id,"operation":operation,"request_sha256":digest,"attempt":row["attempt"]}); self.db.commit(); return intent_id
        except BaseException: self.db.rollback(); raise

    def record_evidence(self,item_id,*,kind,issuer,exact_sha,policy_version,body,intent_id=None,owner=None,generation=None,token=None):
        """Record generic evidence only for generic operations.

        Provider-shaped and deterministic fixture stages have fixed provenance and
        can only be written by their typed methods below.
        """
        if intent_id:
            row = self.db.execute("SELECT operation FROM release_external_intents WHERE id=? AND item_id=?", (intent_id,item_id)).fetchone()
            if row and (row["operation"].startswith("fixture_") or row["operation"].startswith("synthetic_")):
                raise ValueError("typed fixture and synthetic outcomes cannot use generic evidence recording")
        return self._record_evidence(item_id,kind=kind,issuer=issuer,exact_sha=exact_sha,
            policy_version=policy_version,body=body,intent_id=intent_id,owner=owner,generation=generation,token=token)

    def _record_evidence(self,item_id,*,kind,issuer,exact_sha,policy_version,body,intent_id=None,owner=None,generation=None,token=None):
        if not self.enabled: raise ValueError("release shadow mode is disabled")
        if not all(isinstance(x,str) and x.strip() for x in (kind,issuer,policy_version)) or not isinstance(exact_sha,str) or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})",exact_sha) or not isinstance(body,dict): raise ValueError("typed issuer-bound exact SHA evidence required")
        encoded=json.dumps(body,sort_keys=True,separators=(",",":")); eid=str(uuid.uuid4())
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._assert_not_stopped()
            row=self.db.execute("SELECT state,attempt,policy_version,payload FROM release_items WHERE id=?",(item_id,)).fetchone()
            if row is None or row["state"] not in {"intent","needs_review"} or row["policy_version"] != policy_version: raise ValueError("evidence must bind active or review item and exact policy")
            item = self.db.execute("SELECT * FROM release_items WHERE id=?", (item_id,)).fetchone()
            if owner != item["owner"] or generation != item["generation"] or not self._authorized_owner(owner, generation, json.loads(item["payload"])["project_id"], token):
                raise ValueError("evidence requires the exact authenticated release owner generation")
            if row["state"] == "intent":
                self._assert_live_owner(item, item["owner"], item["generation"]); self._assert_policy_and_hold(item)
            payload=json.loads(row["payload"])
            if not intent_id: raise ValueError("outcome evidence must bind a durable external intent")
            intent=self.db.execute("SELECT id,exact_request,owner,generation FROM release_external_intents WHERE id=? AND item_id=? AND attempt=?",(intent_id,item_id,row["attempt"])).fetchone()
            if intent is None: raise ValueError("evidence intent does not bind exact item attempt")
            if (intent["owner"], intent["generation"]) != (owner, generation): raise ValueError("evidence intent owner mismatch")
            request = json.loads(intent["exact_request"])
            if exact_sha not in {request.get("head_sha"), request.get("base_sha"), request.get("target_sha"), request.get("merge_sha"), request.get("release_sha")}:
                raise ValueError("evidence SHA has no exact provenance in the external intent")
            if type(body.get("outcome")) is not str or body["outcome"] not in {"accepted", "failed", "ambiguous", "cancelled"}:
                raise ValueError("evidence requires a typed operation outcome")
            body_digest = hashlib.sha256(encoded.encode()).hexdigest()
            duplicate = self.db.execute("SELECT id FROM release_evidence WHERE item_id=? AND intent_id=? AND attempt=? AND kind=? AND issuer=? AND exact_sha=? AND policy_version=? AND body_sha256=?", (item_id,intent_id,row["attempt"],kind,issuer,exact_sha,policy_version,body_digest)).fetchone()
            if duplicate:
                self.db.commit(); return duplicate["id"]
            prior_outcome = self.db.execute("SELECT evidence_id,outcome FROM release_operation_outcomes WHERE intent_id=?", (intent_id,)).fetchone()
            if prior_outcome:
                raise ValueError("operation intent already has immutable outcome evidence")
            self.db.execute("INSERT INTO release_evidence(id,item_id,intent_id,attempt,kind,issuer,observed,exact_sha,policy_version,body,body_sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(eid,item_id,intent_id,row["attempt"],kind,issuer,self.clock(),exact_sha,policy_version,encoded,body_digest))
            owned = self.db.execute("SELECT owner,generation FROM release_external_intents WHERE id=?", (intent_id,)).fetchone()
            self.db.execute("INSERT INTO release_operation_outcomes VALUES(?,?,?,?,?,?,?,?)", (intent_id,item_id,row["attempt"],owned["owner"],owned["generation"],body["outcome"],eid,self.clock()))
            self.db.commit(); return eid
        except BaseException: self.db.rollback(); raise

    def create_fixture_merge_intent(self, item_id, owner, generation, *, token, snapshot, candidate_sha, required_checks=None, required_approvals=None):
        """Persist readiness evidence and an exact expected-head merge intent.

        This method only records fixture observations. It does not perform a merge.
        """
        from .provider_contract import ReleaseExpectation, FixtureGitHubAdapter
        item = self.db.execute("SELECT * FROM release_items WHERE id=?", (item_id,)).fetchone()
        if item is None:
            raise ValueError("unknown release item")
        if self.db.execute("SELECT 1 FROM release_external_intents WHERE item_id=? AND attempt=? AND operation LIKE 'synthetic_%' LIMIT 1",(item_id,item["attempt"])).fetchone():
            raise ValueError("provider-shaped and synthetic paths cannot be mixed")
        payload = json.loads(item["payload"])
        members = self.db.execute("SELECT ordinal,member_type,identity,head_sha FROM release_identity_members WHERE item_id=? ORDER BY ordinal",(item_id,)).fetchall()
        pr_members = [r for r in members if r["member_type"] == "pull_request"]
        if not pr_members:
            raise ValueError("commit-only offline admission has no PR merge-readiness path")
        if isinstance(required_checks, (str, bytes)):
            raise ValueError("required checks must be a sequence of names")
        policy = json.loads(item["policy_requirements"])
        if type(snapshot) is dict and snapshot.get("type") == "frozen_verification_snapshot":
            raise ValueError("verification-only snapshot cannot enter the PR merge-readiness path")
        if type(snapshot) is not dict or snapshot.get("pr_identity") != payload.get("pr_identity"):
            raise ValueError("provider snapshot must bind the exact admitted PR identity")
        if required_checks is not None and tuple(sorted(required_checks)) != tuple(policy["required_checks"]):
            raise ValueError("readiness requirements are fixed by the captured project policy")
        if required_approvals is not None and required_approvals != policy["required_approvals"]:
            raise ValueError("readiness requirements are fixed by the captured project policy")
        required_checks, required_approvals = tuple(policy["required_checks"]), policy["required_approvals"]
        readiness_records = []
        if len(pr_members) == 1:
            member_head = pr_members[0]["head_sha"]
            if member_head is not None and member_head != payload["head_sha"]:
                raise ValueError("admitted PR member head conflicts with the candidate head")
            readiness_inputs = [(pr_members[0]["identity"], member_head or payload["head_sha"], snapshot)]
        else:
            supplied = snapshot.get("member_snapshots")
            if type(supplied) is not list or len(supplied) != len(pr_members):
                raise ValueError("multi-PR batch requires one readiness snapshot per exact PR member")
            readiness_inputs = []
            for member, supplied_member in zip(pr_members, supplied):
                if (type(supplied_member) is not dict or supplied_member.get("pr_identity") != member["identity"] or
                    type(supplied_member.get("snapshot")) is not dict):
                    raise ValueError("multi-PR readiness snapshots must preserve ordered exact PR identities")
                readiness_inputs.append((member["identity"],member["head_sha"],supplied_member["snapshot"]))
        for pr_identity, head_sha, member_snapshot in readiness_inputs:
            if member_snapshot.get("pr_identity") != pr_identity:
                raise ValueError("readiness snapshot does not bind its exact PR member")
            expectation_member = ReleaseExpectation(head_sha or payload["head_sha"], payload["target_sha"], item["policy_version"], candidate_sha,
                                                    required_checks, required_approvals, tuple(policy["required_acceptance"]))
            readiness = FixtureGitHubAdapter.readiness(member_snapshot, expectation_member)
            if not readiness["ready"]:
                raise ValueError("merge readiness is not established for " + pr_identity + ": " + readiness["reason"])
            readiness_records.append({"pr_identity":pr_identity,"head_sha":expectation_member.head_sha,
                                      "snapshot_sha256":hashlib.sha256(json.dumps(member_snapshot,sort_keys=True,separators=(",",":")).encode()).hexdigest()})
        expectation = ReleaseExpectation(payload["head_sha"], payload["target_sha"], item["policy_version"], candidate_sha,
                                         required_checks, required_approvals, tuple(policy["required_acceptance"]))
        request = FixtureGitHubAdapter.merge_request(snapshot if len(pr_members)==1 else readiness_inputs[0][2], expectation)
        readiness_request = {"stage":"readiness", "head_sha":payload["head_sha"], "base_sha":payload["target_sha"],
                             "policy_version":item["policy_version"], "snapshot_sha256":request["snapshot_sha256"],
                             "member_readiness":readiness_records,
                             "required_checks":list(required_checks), "required_approvals":required_approvals}
        readiness_id = self._create_external_intent(item_id,owner,generation,"fixture_github_readiness",readiness_request,token=token,fixture_stage=True)
        self._record_evidence(item_id,kind="required-check-and-review-readiness",issuer="fixture-github-contract",
                             exact_sha=payload["head_sha"],policy_version=item["policy_version"],
                             body={"outcome":"accepted","checks":list(required_checks),"approvals":required_approvals,
                                   "snapshot_sha256":request["snapshot_sha256"]},intent_id=readiness_id,
                             owner=owner,generation=generation,token=token)
        merge_request = {"stage":"merge", "head_sha":request["expected_head_sha"], "expected_head_sha":request["expected_head_sha"],
                         "base_sha":request["expected_base_sha"], "policy_version":request["policy_version"],
                         "candidate_sha":request["candidate_sha"], "snapshot_sha256":request["snapshot_sha256"],
                         "required_checks":list(required_checks), "required_approvals":required_approvals}
        return self._create_external_intent(item_id,owner,generation,"fixture_github_merge",merge_request,token=token,fixture_stage=True)

    def observe_fixture_merge(self, item_id, owner, generation, *, token, intent_id, observation):
        """Record an observation against its exact merge intent without retrying it."""
        from .provider_contract import ReleaseExpectation, FixtureGitHubAdapter
        item = self.db.execute("SELECT * FROM release_items WHERE id=?", (item_id,)).fetchone()
        intent = self.db.execute("SELECT * FROM release_external_intents WHERE id=? AND item_id=?", (intent_id,item_id)).fetchone()
        if item is None or intent is None or intent["operation"] != "fixture_github_merge":
            raise ValueError("merge observation requires the exact durable fixture merge intent")
        request = json.loads(intent["exact_request"])
        readiness = self.db.execute("SELECT outcome FROM release_operation_outcomes WHERE item_id=? AND attempt=? AND intent_id IN (SELECT id FROM release_external_intents WHERE item_id=? AND attempt=? AND operation='fixture_github_readiness')", (item_id,item["attempt"],item_id,item["attempt"])).fetchone()
        if readiness is None or readiness[0] != "accepted":
            raise ValueError("merge observation requires accepted readiness evidence")
        expected = ReleaseExpectation(request["expected_head_sha"],request["base_sha"],request["policy_version"],request["candidate_sha"])
        result = FixtureGitHubAdapter.observe_merge(observation,expected)
        if result["outcome"] == "ambiguous" and result["reason"] not in {"not_merged_not_final", "merge_outcome_unknown"} and item["state"] == "intent":
            self.resolve(item_id,owner,generation,"needs_review",token=token)
        if result["outcome"] == "ambiguous" and result["reason"] in {"not_merged_not_final", "merge_outcome_unknown"}:
            return {**result,"evidence_id":None,"item_state":self.db.execute("SELECT state FROM release_items WHERE id=?",(item_id,)).fetchone()[0]}
        evidence_id = self._record_evidence(item_id,kind="merge-observation",issuer="fixture-github-contract",
                                           exact_sha=request["expected_head_sha"],policy_version=request["policy_version"],
                                           body={**result,"observation":observation},intent_id=intent_id,
                                           owner=owner,generation=generation,token=token)
        if result["outcome"] == "failed":
            self.resolve(item_id,owner,generation,"failed",evidence_id=evidence_id,token=token)
        return {**result,"evidence_id":evidence_id,"item_state":self.db.execute("SELECT state FROM release_items WHERE id=?",(item_id,)).fetchone()[0]}

    def record_fixture_ci_observation(self, item_id, owner, generation, *, token, run, candidate_sha):
        """Persist one naturally produced CI result bound to the release candidate."""
        from .provider_contract import ReleaseExpectation, FixtureCIBoundary
        item = self.db.execute("SELECT * FROM release_items WHERE id=?", (item_id,)).fetchone()
        if item is None:
            raise ValueError("unknown release item")
        payload = json.loads(item["payload"])
        merge = self.db.execute("SELECT o.outcome,e.body FROM release_external_intents i JOIN release_operation_outcomes o ON o.intent_id=i.id JOIN release_evidence e ON e.id=o.evidence_id WHERE i.item_id=? AND i.attempt=? AND i.operation='fixture_github_merge'", (item_id,item["attempt"])).fetchone()
        if merge is None or merge["outcome"] != "accepted" or json.loads(merge["body"]).get("merged_sha") != candidate_sha:
            raise ValueError("CI observation requires the exact accepted merge candidate")
        expected = ReleaseExpectation(payload["head_sha"],payload["target_sha"],item["policy_version"],candidate_sha)
        result = FixtureCIBoundary.observe(run,expected,expected_sha=candidate_sha)
        request = {"stage":"ci", "head_sha":payload["head_sha"], "base_sha":payload["target_sha"],
                   "release_sha":candidate_sha, "policy_version":item["policy_version"]}
        intent = self._create_external_intent(item_id,owner,generation,"fixture_ci_observation",request,token=token,fixture_stage=True)
        if result["outcome"] == "ambiguous" and result["reason"] not in {"ci_pending", "ci_result_not_final"} and item["state"] == "intent":
            self.resolve(item_id,owner,generation,"needs_review",token=token)
        if result["outcome"] == "ambiguous":
            return {**result,"intent_id":intent,"evidence_id":None,
                    "item_state":self.db.execute("SELECT state FROM release_items WHERE id=?",(item_id,)).fetchone()[0]}
        evidence = self._record_evidence(item_id,kind="ci-result",issuer="fixture-ci-contract",exact_sha=candidate_sha,
                                        policy_version=item["policy_version"],body={**result,"run":run},intent_id=intent,
                                        owner=owner,generation=generation,token=token)
        if result["outcome"] == "failed":
            self.resolve(item_id,owner,generation,"failed",evidence_id=evidence,token=token)
        return {**result,"intent_id":intent,"evidence_id":evidence,
                "item_state":self.db.execute("SELECT state FROM release_items WHERE id=?",(item_id,)).fetchone()[0]}

    def record_fixture_production_acceptance(self, item_id, owner, generation, *, token, deployment, evidence,
                                             candidate_sha, required_acceptance=None):
        """Persist fixture deployment and configurable production acceptance evidence."""
        from .provider_contract import ReleaseExpectation, FixtureProductionAcceptanceBoundary
        item = self.db.execute("SELECT * FROM release_items WHERE id=?", (item_id,)).fetchone()
        if item is None:
            raise ValueError("unknown release item")
        if isinstance(required_acceptance,(str,bytes)):
            raise ValueError("required acceptance evidence must be a sequence of names")
        payload=json.loads(item["payload"])
        policy=json.loads(item["policy_requirements"])
        if required_acceptance is not None and tuple(sorted(required_acceptance)) != tuple(policy["required_acceptance"]):
            raise ValueError("production acceptance requirements are fixed by the captured project policy")
        required_acceptance=tuple(policy["required_acceptance"])
        ci=self.db.execute("SELECT o.outcome,e.body FROM release_external_intents i JOIN release_operation_outcomes o ON o.intent_id=i.id JOIN release_evidence e ON e.id=o.evidence_id WHERE i.item_id=? AND i.attempt=? AND i.operation='fixture_ci_observation'", (item_id,item["attempt"])).fetchone()
        merge=self.db.execute("SELECT o.outcome,e.body FROM release_external_intents i JOIN release_operation_outcomes o ON o.intent_id=i.id JOIN release_evidence e ON e.id=o.evidence_id WHERE i.item_id=? AND i.attempt=? AND i.operation='fixture_github_merge'", (item_id,item["attempt"])).fetchone()
        if ci is None or ci["outcome"] != "accepted" or json.loads(ci["body"]).get("head_sha") != candidate_sha or merge is None or json.loads(merge["body"]).get("merged_sha") != candidate_sha:
            raise ValueError("production acceptance requires accepted CI evidence")
        expected=ReleaseExpectation(payload["head_sha"],payload["target_sha"],item["policy_version"],candidate_sha,
                                    required_acceptance=required_acceptance)
        result=FixtureProductionAcceptanceBoundary.observe(deployment,evidence,expected)
        result={**result,"release_sha":candidate_sha}
        request={"stage":"production_acceptance","head_sha":payload["head_sha"],"base_sha":payload["target_sha"],
                 "release_sha":candidate_sha,"policy_version":item["policy_version"],
                 "required_acceptance":list(required_acceptance)}
        intent=self._create_external_intent(item_id,owner,generation,"fixture_production_acceptance",request,token=token,fixture_stage=True)
        if result["outcome"] == "ambiguous" and result["reason"] not in {"required_acceptance_pending", "deployment_pending"} and item["state"] == "intent":
            self.resolve(item_id,owner,generation,"needs_review",token=token)
        if result["outcome"] == "ambiguous":
            return {**result,"intent_id":intent,"evidence_id":None,
                    "item_state":self.db.execute("SELECT state FROM release_items WHERE id=?",(item_id,)).fetchone()[0]}
        evidence_id=self._record_evidence(item_id,kind="production-acceptance",issuer="fixture-production-contract",
                                         exact_sha=candidate_sha,policy_version=item["policy_version"],
                                         body={**result,"deployment":deployment,"acceptance":evidence},intent_id=intent,
                                         owner=owner,generation=generation,token=token)
        if result["outcome"] == "failed":
            self.resolve(item_id,owner,generation,"failed",evidence_id=evidence_id,token=token)
        return {**result,"intent_id":intent,"evidence_id":evidence_id,
                "item_state":self.db.execute("SELECT state FROM release_items WHERE id=?",(item_id,)).fetchone()[0]}

    def run_synthetic_lifecycle(self, item_id, owner, generation, *, token, crash_at=None,
                                external_merge=False, fail_acceptance=False, fail_deployment=False,
                                ambiguous_deployment=False):
        """Run only deterministic local release stages; never invokes Git or a provider.

        crash_at is a bounded fault-injection point used by disposable tests. Persisted
        intents/effects let a later invocation reconcile exactly the same stage.
        """
        if not self.enabled: raise ValueError("synthetic lifecycle requires explicit shadow enablement")
        points = {None, "before_merge", "after_merge", "during_deployment", "after_deployment", "after_acceptance"}
        if crash_at not in points: raise ValueError("unsupported synthetic crash point")
        if type(generation) is not int or generation < 1: raise ValueError("positive generation required")
        item = self.db.execute("SELECT * FROM release_items WHERE id=?", (item_id,)).fetchone()
        if item is None or item["state"] not in {"intent", "needs_review"} or item["owner"] != owner or item["generation"] != generation:
            raise ValueError("synthetic lifecycle requires exact active item ownership")
        self._assert_live_owner(item, owner, generation)
        self._assert_policy_and_hold(item)
        if self.db.execute("SELECT 1 FROM release_external_intents WHERE item_id=? AND attempt=? AND operation LIKE 'fixture_%' LIMIT 1",(item_id,item["attempt"])).fetchone():
            raise ValueError("provider-shaped and synthetic paths cannot be mixed")
        if not self._authorized_owner(owner,generation,json.loads(item["payload"])["project_id"],token): raise ValueError("current supervisor authority required")
        payload = json.loads(item["payload"]); attempt = item["attempt"]
        # A synthetic external merge is deliberately ambiguous and never guessed/replayed.
        prior = self.db.execute("SELECT * FROM release_synthetic_stages WHERE item_id=? AND attempt=? ORDER BY CASE stage WHEN 'merge' THEN 1 WHEN 'deploy' THEN 2 ELSE 3 END", (item_id,attempt)).fetchall()
        ambiguous = next((r for r in prior if r["outcome"] == "ambiguous"), None)
        if ambiguous: return {"state":"needs_review","stage":ambiguous["stage"]}
        values = {r["stage"]:dict(r) for r in prior}
        current_sha = payload["target_sha"]
        for stage in ("merge","deploy","acceptance"):
            if stage in values:
                row = values[stage]
                if row["outcome"] == "failed":
                    self.resolve(item_id,owner,generation,"failed",evidence_id=row["evidence_id"],token=token)
                    return {"state":"failed","stage":stage,"sha":row["output_sha"]}
                if row["outcome"] == "accepted": current_sha = row["output_sha"] or current_sha; continue
            if stage == "deploy" and "merge" not in values or stage == "acceptance" and "deploy" not in values:
                raise ValueError("synthetic stage precondition is not satisfied")
            request = {"stage":stage,"head_sha":payload["head_sha"],"base_sha":payload["target_sha"],"target_sha":payload["target_sha"]}
            request["execution"] = "external-observation" if stage == "merge" and external_merge else "local-synthetic"
            if stage == "acceptance": request["expected_result"] = "failed" if fail_acceptance else "accepted"
            if stage == "deploy": request["expected_result"] = "ambiguous" if ambiguous_deployment else "failed" if fail_deployment else "accepted"
            merge_sha = hashlib.sha256(("lido-synthetic-v1:merge:"+item_id+":"+str(attempt)+":"+payload["head_sha"]+":"+payload["target_sha"]).encode()).hexdigest()[:40]
            if stage == "merge": request["merge_sha"] = merge_sha
            if stage in {"deploy","acceptance"}: request["release_sha"] = current_sha
            operation = "synthetic_" + stage
            prior_intent = self.db.execute("SELECT exact_request FROM release_external_intents WHERE item_id=? AND attempt=? AND operation=?",(item_id,attempt,operation)).fetchone()
            if prior_intent and prior_intent["exact_request"] != json.dumps(request,sort_keys=True,separators=(",",":")):
                raise ValueError("synthetic stage parameters differ from its durable intent")
            iid = self.create_external_intent(item_id,owner,generation,operation,request,token=token)
            digest = hashlib.sha256(("lido-synthetic-v1:"+stage+":"+item_id+":"+str(attempt)+":"+payload["head_sha"]+":"+payload["target_sha"]+":"+current_sha).encode()).hexdigest()
            output_sha = merge_sha if stage == "merge" else digest[:40]
            if stage == "merge" and crash_at == "before_merge": raise RuntimeError("synthetic crash before merge effect")
            self.db.execute("BEGIN IMMEDIATE")
            try:
                fenced = self.db.execute("SELECT * FROM release_items WHERE id=?",(item_id,)).fetchone()
                self._assert_not_stopped()
                self._assert_live_owner(fenced,owner,generation); self._assert_policy_and_hold(fenced)
                if (fenced["state"],fenced["owner"],fenced["generation"],fenced["attempt"]) != ("intent",owner,generation,attempt) or not self._authorized_owner(owner,generation,payload["project_id"],token):
                    raise ValueError("synthetic effect lost its exact current authority fence")
                effect = self.db.execute("SELECT * FROM release_synthetic_effects WHERE intent_id=?", (iid,)).fetchone()
                if effect is None:
                    outcome = "ambiguous" if (stage == "merge" and external_merge) or (stage == "deploy" and ambiguous_deployment) else "failed" if (stage == "acceptance" and fail_acceptance) or (stage == "deploy" and fail_deployment) else "accepted"
                    self.db.execute("INSERT INTO release_synthetic_effects VALUES(?,?,?,?,?,?,?)",(iid,item_id,attempt,stage,output_sha,outcome,self.clock()))
                    effect = self.db.execute("SELECT * FROM release_synthetic_effects WHERE intent_id=?", (iid,)).fetchone()
                self.db.commit()
            except BaseException: self.db.rollback(); raise
            if stage == "merge" and crash_at == "after_merge": raise RuntimeError("synthetic crash after merge effect")
            if stage == "deploy" and crash_at == "during_deployment": raise RuntimeError("synthetic crash during deployment")
            if effect["outcome"] == "ambiguous":
                self.db.execute("INSERT OR IGNORE INTO release_synthetic_stages VALUES(?,?,?,?,?,?,?,?)",(item_id,attempt,stage,iid,payload["head_sha"],effect["output_sha"],"ambiguous",None))
                self.db.execute("UPDATE release_items SET state='needs_review',updated=? WHERE id=? AND state='intent'",(self.clock(),item_id)); self._audit("synthetic_ambiguous",item_id,{"stage":stage,"intent_id":iid}); self.db.commit()
                return {"state":"needs_review","stage":stage}
            sha = effect["output_sha"] if stage == "merge" else current_sha
            body = {"outcome":effect["outcome"],"stage":stage,"synthetic":True,"input_sha":current_sha,"output_sha":sha}
            evidence = self._record_evidence(item_id,kind="synthetic-"+stage,issuer="lido-synthetic-v1",exact_sha=sha,policy_version=item["policy_version"],body=body,intent_id=iid,owner=owner,generation=generation,token=token)
            self.db.execute("INSERT OR IGNORE INTO release_synthetic_stages VALUES(?,?,?,?,?,?,?,?)",(item_id,attempt,stage,iid,payload["head_sha"],sha,effect["outcome"],evidence))
            self.db.commit()
            values[stage] = {"outcome":effect["outcome"],"output_sha":sha,"evidence_id":evidence}
            if stage == "deploy" and crash_at == "after_deployment": raise RuntimeError("synthetic crash after deployment")
            if stage == "acceptance" and crash_at == "after_acceptance": raise RuntimeError("synthetic crash after acceptance evidence")
            if effect["outcome"] == "failed":
                self.resolve(item_id,owner,generation,"failed",evidence_id=evidence,token=token)
                return {"state":"failed","stage":stage,"sha":sha}
            current_sha = sha
        self.resolve(item_id,owner,generation,"accepted",evidence_id=values["acceptance"]["evidence_id"],token=token)
        return {"state":"accepted","release_sha":current_sha,"stages":["merge","deploy","acceptance"]}

    def list(self): return [dict(r) for r in self.db.execute("SELECT * FROM release_items ORDER BY created,id")]
