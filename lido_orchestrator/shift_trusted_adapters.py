"""Trusted-local evidence boundaries for stateless shift integration.

The Engine has no artifact provenance ledger. Candidate verification therefore
requires an independent, immutable artifact reader supplied by the integrator.
For ``ShiftWorkflow(..., verify_source=...)``, bind that reader as
``lambda db, candidate: verify_candidate_source(
    db, candidate, read_immutable_artifact=reader)``.
``verify_activation_outcome`` matches that workflow's outcome callback
signature and rejects every outcome until an authoritative provider operation
adapter exists.
The built-in release capture ledger is read-only advisory evidence and cannot
attest an activation outcome. This module never contacts a provider or returns
release authority from a capture.
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Callable, Mapping
from typing import Any

from . import stateless_shift
from .shift_role_policy import CandidateProvenance
from .shift_workflow import ShiftHandle


_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_PROVENANCE_FIELDS = (
    "candidate_id", "project", "work_key", "artifact_sha256", "task_id",
    "attempt", "generation", "origin_identity", "origin_invocation",
    "writer_identity", "writer_invocation",
)


def verify_candidate_source(
    db: sqlite3.Connection, candidate: CandidateProvenance, *,
    read_immutable_artifact: Callable[[str, int, int], Mapping[str, Any] | None],
) -> bool:
    """Check exact Engine state and independent immutable artifact provenance.

    The reader must query a trusted artifact store by task, attempt, generation
    within the caller's gate transaction. A record copied from a checkpoint,
    candidate argument, task text, or shift gate table is not a source.
    """
    if not isinstance(candidate, CandidateProvenance) or not callable(read_immutable_artifact) or not db.in_transaction:
        return False
    if (not isinstance(candidate.artifact_sha256, str) or not _SHA256.fullmatch(candidate.artifact_sha256)
            or type(candidate.attempt) is not int or candidate.attempt < 1
            or type(candidate.generation) is not int or candidate.generation < 1
            or any(not isinstance(getattr(candidate, field), str) or not getattr(candidate, field)
                   for field in _PROVENANCE_FIELDS
                   if field not in {"attempt", "generation"})):
        return False
    try:
        rows = db.execute("""SELECT t.project_id,t.status,t.attempts,t.approval_required,
             t.supervisor_generation,d.state AS dispatch_state
             FROM tasks t LEFT JOIN dispatch_intents d ON d.task_id=t.id WHERE t.id=?""",
             (candidate.task_id,)).fetchall()
        if len(rows) != 1:
            return False
        row = rows[0]
        if (row["project_id"] != candidate.project or row["status"] != "succeeded"
                or row["attempts"] != candidate.attempt or row["approval_required"] != 0
                or row["supervisor_generation"] != candidate.generation
                or row["dispatch_state"] != "delivered"):
            return False
        for identity, execution in ((candidate.origin_identity, candidate.origin_invocation),
                                    (candidate.writer_identity, candidate.writer_invocation)):
            run = db.execute("""SELECT i.project_id,r.effective_role,r.work_key
                 FROM stateless_shift_runs r JOIN stateless_shift_identities i
                   ON i.identity_id=r.identity_id
                 WHERE r.execution_id=? AND r.identity_id=?""", (execution, identity)).fetchone()
            if (run is None or run["project_id"] != candidate.project
                    or run["effective_role"] != "supervisor"
                    or run["work_key"] not in (None, candidate.work_key)):
                return False
            scope = db.execute("""SELECT 1 FROM stateless_shift_scopes
                 WHERE identity_id=? AND project_id=? AND work_key=?""",
                 (identity, candidate.project, candidate.work_key)).fetchone()
            if scope is None:
                return False
        record = read_immutable_artifact(candidate.task_id, candidate.attempt, candidate.generation)
        if not isinstance(record, Mapping) or record.get("immutable") is not True:
            return False
        if any(record.get(field) != getattr(candidate, field) for field in _PROVENANCE_FIELDS):
            return False
        # A source may supply extra fields, but none of them is authority.
        return True
    except Exception:
        return False


def release_capture_advisory(
    db: sqlite3.Connection, handle: ShiftHandle, capture_id: str, *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    """Read a capture only for an authenticated exact release invocation."""
    unavailable = {"available": False, "advisory_only": True,
                   "authoritative_acceptance": False, "provider_write_authorized": False}
    if not db.in_transaction or not isinstance(handle, ShiftHandle) or not callable(clock):
        return unavailable
    stateless_shift.verify_invocation(
        db, handle.invocation.identity_id, handle.token, handle.invocation,
        handle.work_key, clock=clock)
    if handle.invocation.role != "release" or not isinstance(capture_id, str) or not _SHA256.fullmatch(capture_id):
        return unavailable
    try:
        rows = db.execute("""SELECT source,authentication,input_sha256,classification,
             pagination_complete,result FROM release_observation_captures WHERE capture_id=?""",
             (capture_id,)).fetchall()
        if len(rows) != 1:
            return unavailable
        row = rows[0]
        if (not isinstance(row["result"], str) or len(row["result"].encode()) > 65536
                or row["authentication"] not in {"operator_asserted_read_only", "fixture", "inaccessible", "unknown"}
                or not isinstance(row["source"], str) or not row["source"]
                or not isinstance(row["input_sha256"], str) or not _SHA256.fullmatch(row["input_sha256"])):
            return unavailable
        result = json.loads(row["result"])
        if (not isinstance(result, dict) or result.get("authority") != "advisory_shadow_only"
                or result.get("advisory_only") is not True
                or result.get("authoritative_acceptance") is not False
                or result.get("provider_write_authorized") is not False
                or result.get("classification") != row["classification"]
                or result.get("pagination_complete") !=
                    (None if row["pagination_complete"] is None else bool(row["pagination_complete"]))):
            return unavailable
        return {**unavailable, "available": True, "capture_id": capture_id,
                "source": row["source"],
                "authentication": row["authentication"], "input_sha256": row["input_sha256"],
                "classification": row["classification"],
                "pagination_complete": result["pagination_complete"]}
    except (sqlite3.Error, ValueError, TypeError, KeyError):
        return unavailable


def verify_activation_outcome(
    db: sqlite3.Connection, activation_id: str, candidate: CandidateProvenance,
    outcome: str,
) -> bool:
    """Fail closed: supported capture evidence cannot attest an external effect.

    A future provider operation adapter must bind the exact activation, candidate
    artifact, attempt, policy, operation intent, and immutable terminal receipt.
    The current package supports advisory GET captures and synthetic fixture
    operations only; neither can release a real activation lock.
    """
    return False
