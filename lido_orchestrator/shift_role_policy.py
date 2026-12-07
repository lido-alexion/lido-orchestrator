"""Standalone local authorization and candidate gate for stateless shifts.

Integrators supply trusted adapters that authenticate each exact execution
handle, verify candidate provenance, and attest a completed activation from
authoritative task/artifact/operation records. Those adapters must read from the same SQLite connection so every
gate uses one transaction. Checkpoint text and worker labels are never proof.
This module records policy decisions and exclusive reservations only; it has
no dispatch, network, provider, or production side effects.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import json
import re
import sqlite3
from typing import Callable


class GateDenied(ValueError):
    """An exact authority or independent-review gate did not pass."""


@dataclass(frozen=True)
class VerifiedInvocation:
    identity: str
    invocation: str
    project: str
    role: str
    work_key: str


@dataclass(frozen=True)
class CandidateProvenance:
    candidate_id: str
    project: str
    work_key: str
    artifact_sha256: str
    task_id: str
    attempt: int
    generation: int
    origin_identity: str
    origin_invocation: str
    writer_identity: str
    writer_invocation: str


def _nonempty(value: str) -> bool:
    return isinstance(value, str) and bool(value) and value.strip() == value and len(value) <= 256


def _validate_candidate(candidate: CandidateProvenance) -> None:
    if not isinstance(candidate, CandidateProvenance):
        raise GateDenied("candidate provenance is required")
    values = (candidate.candidate_id, candidate.project, candidate.work_key,
              candidate.task_id, candidate.origin_identity, candidate.origin_invocation,
              candidate.writer_identity, candidate.writer_invocation)
    if not all(_nonempty(v) for v in values):
        raise GateDenied("candidate provenance is incomplete")
    if not re.fullmatch(r"[0-9a-f]{64}", candidate.artifact_sha256):
        raise GateDenied("candidate artifact digest is invalid")
    if type(candidate.attempt) is not int or candidate.attempt < 1 or type(candidate.generation) is not int or candidate.generation < 1:
        raise GateDenied("candidate attempt and generation must be exact positive integers")


class ShiftRolePolicy:
    """Opt-in ledger. Config methods are trusted-local integration entrypoints.

    ``authenticate(handle)`` must validate token, current fence, lease, budget,
    revocation and emergency stop on every call. ``verify_candidate`` must
    compare every provenance field with authoritative source records. Both
    callbacks run inside this module's immediate SQLite transaction. A third
    callback attests the exact activation outcome before its lock is freed. No caller
    may pass prompt/checkpoint content as a verified invocation or source.
    """

    ROLES = frozenset({"supervisor", "qa", "release"})

    def __init__(self, db: sqlite3.Connection, *, authenticate: Callable[[object], VerifiedInvocation],
                 verify_candidate: Callable[[CandidateProvenance], bool],
                 verify_activation_outcome: Callable[[str, CandidateProvenance, str], bool],
                 verify_release_absence: Callable[[str, CandidateProvenance], bool] | None = None):
        if db.in_transaction:
            raise ValueError("connection must have no open transaction")
        if not all(callable(v) for v in (authenticate, verify_candidate, verify_activation_outcome)):
            raise ValueError("trusted authentication, provenance, and outcome adapters are required")
        self.db, self.authenticate, self.verify_candidate = db, authenticate, verify_candidate
        self.verify_activation_outcome = verify_activation_outcome
        self.verify_release_absence = verify_release_absence
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript("""
        CREATE TABLE IF NOT EXISTS shift_role_grants(
          identity TEXT NOT NULL, project TEXT NOT NULL, work_key TEXT NOT NULL,
          role TEXT NOT NULL CHECK(role IN ('supervisor','qa','release')),
          PRIMARY KEY(identity,project,work_key,role));
        CREATE TABLE IF NOT EXISTS shift_project_gate_policy(
          project TEXT PRIMARY KEY, version TEXT NOT NULL,
          qa_to_release INTEGER NOT NULL CHECK(qa_to_release IN (0,1)),
          same_invocation_qa_to_release INTEGER NOT NULL DEFAULT 0 CHECK(same_invocation_qa_to_release IN (0,1)),
          revision INTEGER NOT NULL CHECK(revision > 0));
        CREATE TABLE IF NOT EXISTS shift_gate_candidates(
          candidate_id TEXT PRIMARY KEY, project TEXT NOT NULL, work_key TEXT NOT NULL,
          task_id TEXT NOT NULL, attempt INTEGER NOT NULL, generation INTEGER NOT NULL,
          artifact_sha256 TEXT NOT NULL,
          provenance TEXT NOT NULL);
        CREATE UNIQUE INDEX IF NOT EXISTS shift_gate_unique_source
          ON shift_gate_candidates(project,work_key,task_id,attempt,generation,artifact_sha256);
        CREATE TABLE IF NOT EXISTS shift_gate_qa(
          candidate_id TEXT PRIMARY KEY REFERENCES shift_gate_candidates(candidate_id),
          identity TEXT NOT NULL, invocation TEXT NOT NULL,
          outcome TEXT NOT NULL CHECK(outcome IN ('passed','failed')),
          policy_revision INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS shift_gate_release(
          candidate_id TEXT PRIMARY KEY REFERENCES shift_gate_candidates(candidate_id),
          identity TEXT NOT NULL, invocation TEXT NOT NULL,
          policy_revision INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS shift_gate_activations(
          activation_id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL REFERENCES shift_gate_candidates(candidate_id),
          project TEXT NOT NULL, identity TEXT NOT NULL, invocation TEXT NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('active','completed','needs_review','withdrawn')),
          outcome TEXT CHECK(outcome IN ('succeeded','failed')));
        CREATE UNIQUE INDEX IF NOT EXISTS shift_gate_exclusive_production
          ON shift_gate_activations((1)) WHERE state IN ('active','needs_review');
        CREATE UNIQUE INDEX IF NOT EXISTS shift_gate_one_activation_per_candidate
          ON shift_gate_activations(candidate_id);
        """)
        # The role gate is additive. Preserve candidate/review/reservation rows
        # written by the earlier local candidate when adding these gates.
        columns = {row[1] for row in db.execute("PRAGMA table_info(shift_project_gate_policy)")}
        if "same_invocation_qa_to_release" not in columns:
            db.execute("ALTER TABLE shift_project_gate_policy ADD COLUMN same_invocation_qa_to_release "
                       "INTEGER NOT NULL DEFAULT 0 CHECK(same_invocation_qa_to_release IN (0,1))")
        activation_sql = db.execute("SELECT sql FROM sqlite_master WHERE type='table' "
                                    "AND name='shift_gate_activations'").fetchone()[0]
        if "'withdrawn'" not in activation_sql:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("ALTER TABLE shift_gate_activations RENAME TO shift_gate_activations_prior")
                db.execute("""CREATE TABLE shift_gate_activations(
                  activation_id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL REFERENCES shift_gate_candidates(candidate_id),
                  project TEXT NOT NULL, identity TEXT NOT NULL, invocation TEXT NOT NULL,
                  state TEXT NOT NULL CHECK(state IN ('active','completed','needs_review','withdrawn')),
                  outcome TEXT CHECK(outcome IN ('succeeded','failed')))""")
                db.execute("INSERT INTO shift_gate_activations SELECT * FROM shift_gate_activations_prior")
                db.execute("DROP TABLE shift_gate_activations_prior")
                db.execute("CREATE UNIQUE INDEX shift_gate_exclusive_production "
                           "ON shift_gate_activations((1)) WHERE state IN ('active','needs_review')")
                db.execute("CREATE UNIQUE INDEX shift_gate_one_activation_per_candidate "
                           "ON shift_gate_activations(candidate_id)")
                db.commit()
            except BaseException:
                db.rollback()
                raise

    @contextmanager
    def _transaction(self):
        if self.db.in_transaction:
            raise GateDenied("a separate transaction is required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.rollback()
            raise
        else:
            self.db.commit()

    def grant(self, *, identity: str, project: str, work_key: str, role: str, trusted_local: bool = False) -> None:
        if not trusted_local or not all(_nonempty(v) for v in (identity, project, work_key)) or role not in self.ROLES:
            raise GateDenied("trusted-local exact grant required")
        with self._transaction():
            self.db.execute("INSERT OR IGNORE INTO shift_role_grants VALUES(?,?,?,?)", (identity, project, work_key, role))

    def revoke(self, *, identity: str, project: str, work_key: str, role: str, trusted_local: bool = False) -> None:
        if not trusted_local or not all(_nonempty(v) for v in (identity, project, work_key)) or role not in self.ROLES:
            raise GateDenied("trusted-local exact revocation required")
        with self._transaction():
            self.db.execute("DELETE FROM shift_role_grants WHERE identity=? AND project=? AND work_key=? AND role=?",
                            (identity, project, work_key, role))

    def set_project_policy(self, *, project: str, version: str, qa_to_release: bool,
                           same_invocation_qa_to_release: bool = False,
                           trusted_local: bool = False) -> None:
        if (not trusted_local or not _nonempty(project) or not _nonempty(version)
            or type(qa_to_release) is not bool or type(same_invocation_qa_to_release) is not bool):
            raise GateDenied("trusted-local exact project policy required")
        with self._transaction():
            old = self.db.execute("SELECT * FROM shift_project_gate_policy WHERE project=?", (project,)).fetchone()
            if old is None:
                self.db.execute("INSERT INTO shift_project_gate_policy"
                                "(project,version,qa_to_release,same_invocation_qa_to_release,revision) VALUES(?,?,?,?,1)",
                                (project, version, int(qa_to_release), int(same_invocation_qa_to_release)))
            elif (old["version"] != version or old["qa_to_release"] != int(qa_to_release)
                  or old["same_invocation_qa_to_release"] != int(same_invocation_qa_to_release)):
                self.db.execute("UPDATE shift_project_gate_policy SET version=?,qa_to_release=?,same_invocation_qa_to_release=?,revision=revision+1 WHERE project=?",
                                (version, int(qa_to_release), int(same_invocation_qa_to_release), project))

    def _actor(self, handle: object, role: str, project: str, work_key: str) -> VerifiedInvocation:
        actor = self.authenticate(handle)
        if not isinstance(actor, VerifiedInvocation) or not all(_nonempty(v) for v in
            (actor.identity, actor.invocation, actor.project, actor.role, actor.work_key)):
            raise GateDenied("unverified invocation")
        if actor.role != role or actor.project != project or actor.work_key != work_key:
            raise GateDenied("invocation role, project, or work differs")
        row = self.db.execute("SELECT 1 FROM shift_role_grants WHERE identity=? AND project=? AND work_key=? AND role=?",
                              (actor.identity, project, work_key, role)).fetchone()
        if row is None:
            raise GateDenied("exact role/project/work grant is absent")
        return actor

    def _candidate(self, candidate: CandidateProvenance) -> None:
        _validate_candidate(candidate)
        row = self.db.execute("SELECT provenance FROM shift_gate_candidates WHERE candidate_id=?",
                              (candidate.candidate_id,)).fetchone()
        if row is None or json.loads(row["provenance"]) != candidate.__dict__:
            raise GateDenied("candidate provenance differs from the registered exact candidate")
        if self.verify_candidate(candidate) is not True:
            raise GateDenied("candidate source is not authoritative or current")

    @staticmethod
    def _independent(actor: VerifiedInvocation, candidate: CandidateProvenance) -> None:
        if actor.identity in (candidate.origin_identity, candidate.writer_identity) or actor.invocation in (candidate.origin_invocation, candidate.writer_invocation):
            raise GateDenied("originating or writing actor cannot review this candidate")

    def register_candidate(self, handle: object, candidate: CandidateProvenance) -> None:
        _validate_candidate(candidate)
        with self._transaction():
            actor = self._actor(handle, "supervisor", candidate.project, candidate.work_key)
            if actor.identity != candidate.origin_identity or actor.invocation != candidate.origin_invocation:
                raise GateDenied("originating invocation does not match provenance")
            if self.verify_candidate(candidate) is not True:
                raise GateDenied("candidate source is not authoritative or current")
            try:
                self.db.execute("INSERT INTO shift_gate_candidates VALUES(?,?,?,?,?,?,?,?)",
                    (candidate.candidate_id, candidate.project, candidate.work_key,
                     candidate.task_id, candidate.attempt, candidate.generation, candidate.artifact_sha256,
                     json.dumps(candidate.__dict__, sort_keys=True, separators=(",", ":"))))
            except sqlite3.IntegrityError as exc:
                raise GateDenied("candidate ID already registered") from exc

    def record_qa(self, handle: object, candidate: CandidateProvenance, *, outcome: str) -> None:
        if outcome not in ("passed", "failed"):
            raise GateDenied("QA outcome must be passed or failed")
        with self._transaction():
            self._candidate(candidate)
            actor = self._actor(handle, "qa", candidate.project, candidate.work_key)
            self._independent(actor, candidate)
            policy = self.db.execute("SELECT revision FROM shift_project_gate_policy WHERE project=?", (candidate.project,)).fetchone()
            if policy is None:
                raise GateDenied("project policy is absent")
            try:
                self.db.execute("INSERT INTO shift_gate_qa VALUES(?,?,?,?,?)",
                                (candidate.candidate_id, actor.identity, actor.invocation, outcome, policy["revision"]))
            except sqlite3.IntegrityError as exc:
                raise GateDenied("QA outcome is terminal for this candidate") from exc

    def record_release_approval(self, handle: object, candidate: CandidateProvenance) -> None:
        with self._transaction():
            self._candidate(candidate)
            actor = self._actor(handle, "release", candidate.project, candidate.work_key)
            self._independent(actor, candidate)
            policy = self.db.execute("SELECT revision,qa_to_release,same_invocation_qa_to_release FROM shift_project_gate_policy WHERE project=?", (candidate.project,)).fetchone()
            if policy is None or policy["qa_to_release"] != 1:
                raise GateDenied("project policy does not permit QA-to-release")
            qa = self.db.execute("SELECT * FROM shift_gate_qa WHERE candidate_id=?", (candidate.candidate_id,)).fetchone()
            if qa is None or qa["outcome"] != "passed" or qa["policy_revision"] != policy["revision"]:
                raise GateDenied("exact candidate lacks passing QA under current policy")
            if self.db.execute("SELECT 1 FROM shift_role_grants WHERE identity=? AND project=? AND work_key=? AND role='qa'",
                               (qa["identity"], candidate.project, candidate.work_key)).fetchone() is None:
                raise GateDenied("QA reviewer is no longer authorized")
            if actor.identity == qa["identity"] or (actor.invocation == qa["invocation"] and not policy["same_invocation_qa_to_release"]):
                raise GateDenied("release approval requires distinct identities and an allowed invocation transition")
            try:
                self.db.execute("INSERT INTO shift_gate_release VALUES(?,?,?,?)",
                                (candidate.candidate_id, actor.identity, actor.invocation, policy["revision"]))
            except sqlite3.IntegrityError as exc:
                raise GateDenied("release approval already recorded") from exc

    def claim_activation(self, handle: object, candidate: CandidateProvenance, *, activation_id: str) -> None:
        if not _nonempty(activation_id):
            raise GateDenied("stable activation ID is required")
        with self._transaction():
            self._candidate(candidate)
            actor = self._actor(handle, "release", candidate.project, candidate.work_key)
            self._independent(actor, candidate)
            policy = self.db.execute("SELECT revision,qa_to_release,same_invocation_qa_to_release FROM shift_project_gate_policy WHERE project=?", (candidate.project,)).fetchone()
            qa = self.db.execute("SELECT * FROM shift_gate_qa WHERE candidate_id=?", (candidate.candidate_id,)).fetchone()
            release = self.db.execute("SELECT * FROM shift_gate_release WHERE candidate_id=?", (candidate.candidate_id,)).fetchone()
            if (policy is None or policy["qa_to_release"] != 1 or qa is None or qa["outcome"] != "passed"
                or qa["policy_revision"] != policy["revision"] or release is None or release["policy_revision"] != policy["revision"]
                or release["identity"] != actor.identity
                or actor.identity == qa["identity"]
                or (release["invocation"] == qa["invocation"] and not policy["same_invocation_qa_to_release"])):
                raise GateDenied("current independent QA and release approval are required")
            if self.db.execute("SELECT 1 FROM shift_role_grants WHERE identity=? AND project=? AND work_key=? AND role='qa'",
                               (qa["identity"], candidate.project, candidate.work_key)).fetchone() is None:
                raise GateDenied("QA reviewer is no longer authorized")
            try:
                self.db.execute("INSERT INTO shift_gate_activations VALUES(?,?,?,?,?,'active',NULL)",
                                (activation_id, candidate.candidate_id, candidate.project, actor.identity, actor.invocation))
            except sqlite3.IntegrityError as exc:
                raise GateDenied("production activation is already reserved or attempted") from exc

    def complete_activation(self, handle: object, candidate: CandidateProvenance, *, activation_id: str,
                            outcome: str) -> None:
        if outcome not in ("succeeded", "failed"):
            raise GateDenied("factual activation outcome required")
        with self._transaction():
            self._candidate(candidate)
            actor = self._actor(handle, "release", candidate.project, candidate.work_key)
            row = self.db.execute("SELECT * FROM shift_gate_activations WHERE activation_id=?", (activation_id,)).fetchone()
            if (row is None or row["candidate_id"] != candidate.candidate_id or row["state"] != "active"
                or row["identity"] != actor.identity or row["invocation"] != actor.invocation):
                raise GateDenied("exact active production reservation is required")
            if self.verify_activation_outcome(activation_id, candidate, outcome) is not True:
                raise GateDenied("authoritative exact activation outcome is absent")
            self.db.execute("UPDATE shift_gate_activations SET state='completed',outcome=? WHERE activation_id=?",
                            (outcome, activation_id))

    def hold_activation_for_review(self, *, activation_id: str, trusted_local: bool = False) -> None:
        """Fence uncertain work; this never makes it replayable."""
        if not trusted_local or not _nonempty(activation_id):
            raise GateDenied("trusted-local exact activation ID required")
        with self._transaction():
            changed = self.db.execute("UPDATE shift_gate_activations SET state='needs_review' WHERE activation_id=? AND state='active'",
                                      (activation_id,)).rowcount
            if changed != 1:
                raise GateDenied("exact active reservation is required")

    def withdraw_activation(self, handle: object, candidate: CandidateProvenance, *,
                            activation_id: str, trusted_local: bool = False) -> None:
        """Release an unstarted reservation only after exact authoritative absence proof.

        The proof adapter must reject active or ambiguous release operations,
        workers, and dispatch attempts for this activation and candidate. A
        withdrawn candidate remains terminal and cannot be activated again.
        """
        if not trusted_local or not _nonempty(activation_id) or self.verify_release_absence is None:
            raise GateDenied("explicit withdrawal and absence verifier required")
        with self._transaction():
            self._candidate(candidate)
            actor = self._actor(handle, "release", candidate.project, candidate.work_key)
            row = self.db.execute("SELECT * FROM shift_gate_activations WHERE activation_id=?", (activation_id,)).fetchone()
            if (row is None or row["candidate_id"] != candidate.candidate_id or row["state"] != "active"
                    or row["identity"] != actor.identity or row["invocation"] != actor.invocation):
                raise GateDenied("exact active reservation is required")
            if self.verify_release_absence(activation_id, candidate) is not True:
                raise GateDenied("active or ambiguous release absence is unverified")
            self.db.execute("UPDATE shift_gate_activations SET state='withdrawn' WHERE activation_id=? AND state='active'",
                            (activation_id,))
