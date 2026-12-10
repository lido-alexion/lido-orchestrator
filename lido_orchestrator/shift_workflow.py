"""Opt-in, local wiring for a fenced stateless shift and candidate gate.

The two source verifiers are trusted in-process integrations. Neither a CLI
argument nor checkpoint text can attest an artifact or an activation outcome.
This module never approves an Engine task or dispatches a worker.
"""
from __future__ import annotations

from dataclasses import dataclass
import sqlite3
from collections.abc import Mapping
from typing import Any, Callable

from . import stateless_shift
from .shift_role_policy import (CandidateProvenance, GateDenied, ShiftRolePolicy,
                                VerifiedInvocation)


@dataclass(frozen=True)
class ShiftHandle:
    invocation: stateless_shift.Invocation
    token: str
    work_key: str | None


class ShiftWorkflow:
    """Connect existing coordination and role gates on one Engine connection.

    ``verify_source(db, candidate)`` must independently bind the artifact
    digest, origin and writer to the exact Engine task attempt. The built-in
    task check is necessary but cannot establish those facts by itself.
    ``verify_outcome(db, activation_id, candidate, outcome)`` must independently
    confirm an exact completed operation. No default or caller assertion exists.
    """

    def __init__(self, db: sqlite3.Connection, *, clock: Callable[[], float],
                 verify_source: Callable[[sqlite3.Connection, CandidateProvenance], bool],
                 verify_outcome: Callable[[sqlite3.Connection, str, CandidateProvenance, str], bool],
                 activation_enabled: bool = True):
        if not callable(clock) or not callable(verify_source) or not callable(verify_outcome):
            raise ValueError("trusted clock and source/outcome verifiers are required")
        self.db, self.clock = db, clock
        self.verify_source, self.verify_outcome = verify_source, verify_outcome
        self.activation_enabled = activation_enabled
        self.gate = ShiftRolePolicy(db, authenticate=self._authenticate,
                                    verify_candidate=self._verify_candidate,
                                    verify_activation_outcome=self._verify_outcome)

    @classmethod
    def observational(cls, db: sqlite3.Connection, *, clock: Callable[[], float],
                      read_immutable_artifact: Callable[[str, int, int], Mapping[str, Any] | None]):
        """Wire supported Engine/artifact evidence with release activation closed."""
        from .shift_trusted_adapters import verify_candidate_source, verify_activation_outcome
        if not callable(read_immutable_artifact):
            raise ValueError("trusted immutable artifact reader is required")
        return cls(db, clock=clock,
                   verify_source=lambda connection, candidate: verify_candidate_source(
                       connection, candidate, read_immutable_artifact=read_immutable_artifact),
                   verify_outcome=verify_activation_outcome, activation_enabled=False)

    def begin(self, identity: str, token: str, work_key: str, *,
              lease_seconds: int = 300, budget_seconds: int = 300,
              role: str | None = None) -> ShiftHandle:
        run = stateless_shift.begin(self.db, identity, token, lease_seconds=lease_seconds,
                                    budget_seconds=budget_seconds, work_key=work_key,
                                    role=role,
                                    clock=self.clock)
        return ShiftHandle(run, token, work_key)

    def begin_observation(self, identity: str, token: str, *,
                          lease_seconds: int = 300, budget_seconds: int = 300) -> ShiftHandle:
        """Start an unbound supervisor invocation for a reviewed portfolio read."""
        run = stateless_shift.begin(self.db, identity, token, lease_seconds=lease_seconds,
                                    budget_seconds=budget_seconds, purpose="observation",
                                    clock=self.clock)
        return ShiftHandle(run, token, None)

    def attach(self, invocation: stateless_shift.Invocation, token: str, work_key: str) -> ShiftHandle:
        """Attach an existing exact invocation; the handle is verified on use."""
        return ShiftHandle(invocation, token, work_key)

    def _authenticate(self, handle: object) -> VerifiedInvocation:
        if not isinstance(handle, ShiftHandle):
            raise GateDenied("exact stateless shift handle required")
        run = handle.invocation
        stateless_shift.verify_invocation(self.db, run.identity_id, handle.token, run,
                                          handle.work_key, clock=self.clock)
        return VerifiedInvocation(run.identity_id, run.execution_id, run.project_id,
                                  run.role, handle.work_key)

    def _verify_candidate(self, candidate: CandidateProvenance) -> bool:
        # Engine remains authoritative for task state, attempts, generation and
        # dispatch ambiguity. An injected trusted source must additionally bind
        # the artifact and actor provenance; Engine has no artifact ledger.
        row = self.db.execute("""SELECT t.project_id,t.status,t.attempts,t.approval_required,
                              t.supervisor_generation,d.state AS dispatch_state
                              FROM tasks t LEFT JOIN dispatch_intents d ON d.task_id=t.id
                              WHERE t.id=?""", (candidate.task_id,)).fetchone()
        if (row is None or row["project_id"] != candidate.project or row["status"] != "succeeded"
                or row["attempts"] != candidate.attempt or row["approval_required"] != 0
                or row["supervisor_generation"] != candidate.generation
                or row["dispatch_state"] != "delivered"):
            return False
        return self.verify_source(self.db, candidate) is True

    def _verify_outcome(self, activation_id: str, candidate: CandidateProvenance,
                        outcome: str) -> bool:
        return self.verify_outcome(self.db, activation_id, candidate, outcome) is True

    def read_checkpoint(self, handle: ShiftHandle):
        run = handle.invocation
        return stateless_shift.read_checkpoint(self.db, run.identity_id, handle.token, run,
                                                handle.work_key, clock=self.clock)

    def read_canonical_checkpoint(self, handle: ShiftHandle):
        """Compatibility alias for the same canonical read used by the CLI."""
        return self.read_checkpoint(handle)

    def discover(self, read_only_db: sqlite3.Connection, handle: ShiftHandle, *,
                 work_policies: Mapping[str, Mapping[str, Any]],
                 project_policy: Mapping[str, Any],
                 verify_project_policy: Callable[[Mapping[str, Any]], bool],
                 verify_work_policy: Callable[[Mapping[str, Any]], bool]):
        """Read the complete exact stateless scope through the query-only bridge."""
        from .neutral_inventory_bridge import bridge_stateless_portfolio
        if not isinstance(handle, ShiftHandle):
            raise GateDenied("exact stateless shift handle required")
        return bridge_stateless_portfolio(read_only_db, invocation=handle.invocation,
            token=handle.token, work_policies=work_policies, project_policy=project_policy,
            verify_project_policy=verify_project_policy, verify_work_policy=verify_work_policy,
            clock=self.clock)

    def discover_observation(self, read_only_db: sqlite3.Connection, handle: ShiftHandle, *,
                             work_policies: Mapping[str, Mapping[str, Any]],
                             project_policies: Mapping[str, Mapping[str, Any]],
                             expected_scope_sha256: str,
                             verify_project_policy: Callable[[Mapping[str, Any]], bool],
                             verify_work_policy: Callable[[Mapping[str, Any]], bool]):
        """Read only the exact cross-project observation grant, with no action scope."""
        from .neutral_inventory_bridge import bridge_stateless_portfolio
        if not isinstance(handle, ShiftHandle) or handle.work_key is not None:
            raise GateDenied("unbound observation handle required")
        return bridge_stateless_portfolio(read_only_db, invocation=handle.invocation,
            token=handle.token, work_policies=work_policies, project_policies=project_policies,
            observation=True, expected_scope_sha256=expected_scope_sha256,
            verify_project_policy=verify_project_policy,
            verify_work_policy=verify_work_policy, clock=self.clock)

    def release_advisory(self, handle: ShiftHandle, capture_id: str):
        """Read a sanitized release capture; no capture grants activation authority."""
        from .shift_trusted_adapters import release_capture_advisory
        if self.db.in_transaction:
            raise GateDenied("a separate transaction is required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            result = release_capture_advisory(self.db, handle, capture_id, clock=self.clock)
            self.db.commit()
            return result
        except BaseException:
            self.db.rollback()
            raise

    def checkpoint(self, handle: ShiftHandle, expected_revision: int | None,
                   value: dict, summary: str):
        run = handle.invocation
        return stateless_shift.checkpoint(self.db, run.identity_id, handle.token, run,
                                          handle.work_key, expected_revision, value, summary,
                                          clock=self.clock)

    def claim_action(self, handle: ShiftHandle, stable_id: str):
        run = handle.invocation
        action_key = f"{handle.work_key}::action:{run.role}:{stable_id}"
        return stateless_shift.claim_action(self.db, run.identity_id, handle.token, run,
                                            handle.work_key, action_key, clock=self.clock)

    def release_action(self, handle: ShiftHandle, stable_id: str, result: dict):
        run = handle.invocation
        action_key = f"{handle.work_key}::action:{run.role}:{stable_id}"
        return stateless_shift.release_action(self.db, run.identity_id, handle.token, run,
                                              handle.work_key, action_key, result, clock=self.clock)

    def register_candidate(self, handle: ShiftHandle, candidate: CandidateProvenance):
        self.gate.register_candidate(handle, candidate)

    def record_qa(self, handle: ShiftHandle, candidate: CandidateProvenance, *, outcome: str):
        self.gate.record_qa(handle, candidate, outcome=outcome)

    def record_release_approval(self, handle: ShiftHandle, candidate: CandidateProvenance):
        self.gate.record_release_approval(handle, candidate)

    def claim_activation(self, handle: ShiftHandle, candidate: CandidateProvenance, *, activation_id: str):
        if not self.activation_enabled:
            raise GateDenied("provider release outcome authority is unavailable")
        self.gate.claim_activation(handle, candidate, activation_id=activation_id)

    def complete_activation(self, handle: ShiftHandle, candidate: CandidateProvenance, *,
                            activation_id: str, outcome: str):
        if not self.activation_enabled:
            raise GateDenied("provider release outcome authority is unavailable")
        self.gate.complete_activation(handle, candidate, activation_id=activation_id, outcome=outcome)
