"""Deterministic provider-shaped contracts for isolated release fixtures.

These adapters consume supplied snapshots only. They have no network, Git, or
credential support and are not production integrations.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re


SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


@dataclass(frozen=True)
class ReleaseExpectation:
    head_sha: str
    base_sha: str
    policy_version: str
    candidate_sha: str
    required_checks: tuple[str, ...] = ()
    required_approvals: int = 1
    required_acceptance: tuple[str, ...] = ()

    def __post_init__(self):
        if any(not isinstance(x, str) or not SHA.fullmatch(x) for x in (self.head_sha, self.base_sha, self.candidate_sha)):
            raise ValueError("expectation requires exact lowercase head, base, and candidate SHAs")
        if not isinstance(self.policy_version, str) or not self.policy_version.strip():
            raise ValueError("policy version is required")
        if type(self.required_approvals) is not int or self.required_approvals < 0:
            raise ValueError("required approvals must be a non-negative integer")
        if any(type(x) is not str or not x.strip() for x in (*self.required_checks, *self.required_acceptance)):
            raise ValueError("required evidence names must be non-empty strings")
        if len(set(self.required_checks)) != len(self.required_checks) or len(set(self.required_acceptance)) != len(self.required_acceptance):
            raise ValueError("required evidence names must be unique")


class FixtureGitHubAdapter:
    """Validate a supplied PR snapshot and classify merge observations."""

    @staticmethod
    def readiness(snapshot: dict, expected: ReleaseExpectation) -> dict:
        if type(snapshot) is not dict:
            raise ValueError("fixture snapshot must be an object")
        if (snapshot.get("head_sha"), snapshot.get("base_sha"), snapshot.get("policy_version")) != (expected.head_sha, expected.base_sha, expected.policy_version):
            return {"ready": False, "reason": "head_base_or_policy_drift"}
        # These are provider readiness states, not caller-selected policy knobs.
        # Drafts and explicit holds can never become merge-ready.
        if snapshot.get("draft") is not False or snapshot.get("hold") is not False:
            return {"ready": False, "reason": "draft_or_hold"}
        checks = snapshot.get("checks")
        if type(checks) is not dict or any(checks.get(name) != "success" for name in expected.required_checks):
            return {"ready": False, "reason": "required_checks_missing_or_failed"}
        approvals = snapshot.get("approvals")
        if type(approvals) is not int or approvals < expected.required_approvals:
            return {"ready": False, "reason": "required_reviews_missing"}
        return {"ready": True, "reason": "ready"}

    @staticmethod
    def merge_request(snapshot: dict, expected: ReleaseExpectation) -> dict:
        readiness = FixtureGitHubAdapter.readiness(snapshot, expected)
        if not readiness["ready"]:
            raise ValueError("merge readiness is not established: " + readiness["reason"])
        return {"stage": "merge", "expected_head_sha": expected.head_sha,
                "expected_base_sha": expected.base_sha, "policy_version": expected.policy_version,
                "candidate_sha": expected.candidate_sha,
                "snapshot_sha256": hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}

    @staticmethod
    def observe_merge(observation: dict, expected: ReleaseExpectation) -> dict:
        if type(observation) is not dict:
            return {"outcome": "ambiguous", "reason": "malformed_observation"}
        if set(observation) - {"head_sha", "base_sha", "policy_version", "competing_actor", "merged", "merged_sha", "final", "no_effect"}:
            return {"outcome": "ambiguous", "reason": "unexpected_observation_field"}
        # Model the merge boundary as one atomic compare-and-apply over the
        # complete captured identity. Missing values are unknown, never equal.
        if (observation.get("head_sha"), observation.get("base_sha"), observation.get("policy_version")) != (
            expected.head_sha, expected.base_sha, expected.policy_version
        ):
            return {"outcome": "ambiguous", "reason": "head_base_or_policy_drift"}
        if "competing_actor" in observation and observation["competing_actor"] is not False:
            reason = "competing_actor" if observation["competing_actor"] is True else "malformed_competing_actor"
            return {"outcome": "ambiguous", "reason": reason}
        merged = observation.get("merged")
        final = observation.get("final")
        no_effect = observation.get("no_effect")
        merged_sha = observation.get("merged_sha")
        if type(merged) is not bool:
            return {"outcome": "ambiguous", "reason": "malformed_merged"}
        if "final" in observation and type(final) is not bool:
            return {"outcome": "ambiguous", "reason": "malformed_final"}
        if "no_effect" in observation and type(no_effect) is not bool:
            return {"outcome": "ambiguous", "reason": "malformed_no_effect"}
        if "merged_sha" in observation and (type(merged_sha) is not str or not SHA.fullmatch(merged_sha)):
            return {"outcome": "ambiguous", "reason": "malformed_merged_sha"}
        if merged:
            # A positive result is terminal only when no supplied field
            # contradicts the exact candidate merge.
            if final is False or no_effect is True:
                return {"outcome": "ambiguous", "reason": "contradictory_merge_result"}
            if merged_sha == expected.candidate_sha:
                return {"outcome": "accepted", "reason": "exact_expected_merge", "merged_sha": merged_sha}
            return {"outcome": "ambiguous", "reason": "external_or_unexpected_merge"}
        if merged_sha is not None:
            return {"outcome": "ambiguous", "reason": "contradictory_merge_result"}
        if final is False and no_effect is True:
            return {"outcome": "ambiguous", "reason": "contradictory_merge_result"}
        if final is True and no_effect is True:
            return {"outcome": "failed", "reason": "not_merged"}
        if final is True or no_effect is True:
            return {"outcome": "ambiguous", "reason": "incomplete_no_effect_proof"}
        return {"outcome": "ambiguous", "reason": "not_merged_not_final"}


class FixtureCIBoundary:
    @staticmethod
    def observe(run: dict, expected: ReleaseExpectation, *, expected_sha: str | None = None) -> dict:
        bound_sha = expected_sha or expected.head_sha
        if not isinstance(bound_sha, str) or not SHA.fullmatch(bound_sha) or type(run) is not dict or run.get("head_sha") != bound_sha:
            return {"outcome": "ambiguous", "reason": "ci_head_drift", "head_sha": bound_sha}
        status = run.get("status")
        if status in {"pending", "queued", "running", "in_progress", "waiting"}:
            return {"outcome": "ambiguous", "reason": "ci_pending", "head_sha": bound_sha}
        if status == "success" and run.get("final") is True:
            return {"outcome": "accepted", "reason": "ci_success_final", "head_sha": bound_sha}
        if status == "failure" and run.get("final") is True:
            return {"outcome": "failed", "reason": "ci_failure_final", "head_sha": bound_sha}
        return {"outcome": "ambiguous", "reason": "ci_result_not_final", "head_sha": bound_sha}


class FixtureProductionAcceptanceBoundary:
    @staticmethod
    def observe(deployment: dict, evidence: dict, expected: ReleaseExpectation) -> dict:
        if type(deployment) is not dict or deployment.get("release_sha") != expected.candidate_sha:
            return {"outcome": "ambiguous", "reason": "deployment_release_drift"}
        if deployment.get("status") != "succeeded":
            if deployment.get("status") in {"pending", "queued", "running", "in_progress", "waiting"}:
                return {"outcome": "ambiguous", "reason": "deployment_pending"}
            final_failure = deployment.get("status") == "failed" and deployment.get("final") is True
            return {"outcome": "failed" if final_failure else "ambiguous", "reason": "deployment_" + str(deployment.get("status"))}
        if type(evidence) is not dict or evidence.get("release_sha") != expected.candidate_sha:
            return {"outcome": "ambiguous", "reason": "acceptance_release_drift"}
        if evidence.get("final") is True and any(name in evidence and evidence[name] is False for name in expected.required_acceptance):
            return {"outcome": "failed", "reason": "required_acceptance_missing"}
        if any(evidence.get(name) is not True for name in expected.required_acceptance):
            return {"outcome": "ambiguous", "reason": "required_acceptance_pending"}
        return {"outcome": "accepted", "reason": "release_acceptance_satisfied", "release_sha": expected.candidate_sha}
