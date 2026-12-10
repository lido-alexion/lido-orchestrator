"""Identity-neutral, policy-verified portfolio inventory.

Integration contract
--------------------
`inventory_portfolio` accepts the full canonical key set, one candidate
metadata record per key, policy snapshots indexed by project ID, and
integration-owned `policy_verifier` and `record_verifier` callbacks. This
package contains no live policy source and cannot authenticate evidence by
itself: callbacks must verify trusted policy provenance and each candidate's
eligibility/confidentiality evidence. The inventory module also checks the
policy content digest and each work record's exact binding to that policy.

The caller must discover keys without actor/owner/last-actor filters and must
provide its complete canonical key set. The module ignores
attribution and arbitrary content fields, returns only the work key, safe
ranking metadata, and machine-readable skip reasons, and never grants action
authority. Existing authorization, approval, project policy, stop, workflow
budget, task/attempt, and dispatch fences remain with the integration caller.
No database, filesystem, provider, or network access occurs here.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .neutral_ranking import rank_inventory


# The supplied Epic 26 fixture contains 27 keys. This is a coverage target for
# that fixture, not a runtime portfolio size or authorization rule.
PORTFOLIO_KEY_COUNT = 27
MAX_PORTFOLIO_KEYS = 10_000
SHAREABLE_CLASSIFICATIONS = frozenset({"public", "internal"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_KEY_LENGTH = 512


def policy_content_digest(policy: Mapping[str, Any]) -> str:
    """Hash canonical policy content, excluding its digest and signature.

    The digest detects content mismatch; it does not authenticate policy
    origin. A caller-supplied verifier is required for that purpose.
    """
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    content = {key: value for key, value in policy.items()
               if key not in {"sha256", "signature"}}
    try:
        encoded = json.dumps(content, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("policy content must be finite canonical JSON data") from exc
    return hashlib.sha256(encoded).hexdigest()


def _valid_identifier(value: Any) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= _MAX_KEY_LENGTH


def _policy_shape(policy: Any, project_id: str) -> tuple[bool, str | None]:
    if not isinstance(policy, Mapping):
        return False, "policy_missing"
    if (policy.get("project_id") != project_id
            or not _valid_identifier(policy.get("policy_id"))
            or not _valid_identifier(policy.get("version"))):
        return False, "policy_invalid"
    digest = policy.get("sha256")
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        return False, "policy_invalid"
    try:
        actual_digest = policy_content_digest(policy)
    except ValueError:
        return False, "policy_invalid"
    if actual_digest != digest:
        return False, "policy_digest_mismatch"
    classifications = policy.get("allowed_classifications")
    if (not isinstance(classifications, (list, tuple))
            or any(not isinstance(item, str)
                   or item not in {"public", "internal", "restricted"} for item in classifications)
            or len(set(classifications)) != len(classifications)):
        return False, "policy_invalid"
    if type(policy.get("neutral_inventory_allowed")) is not bool:
        return False, "policy_invalid"
    return True, None


def inventory_portfolio(
    work_keys: Iterable[str],
    records: Iterable[Mapping[str, Any]],
    policies: Mapping[str, Mapping[str, Any]],
    *,
    policy_verifier: Callable[[Mapping[str, Any]], bool],
    record_verifier: Callable[[Mapping[str, Any], Mapping[str, Any]], bool],
    starvation_seconds: int = 7 * 24 * 60 * 60,
    observation_only: bool = False,
) -> dict[str, Any]:
    """Build a complete supplied-key neutral inventory and deterministic ranking.

    Policy format: each `policies[project_id]` mapping contains `project_id`,
    `policy_id`, `version`, `neutral_inventory_allowed` (exact bool),
    `allowed_classifications` (unique values from public/internal/restricted),
    `sha256`, and a caller-verifiable `signature`. The SHA-256 digest covers
    all policy fields except `sha256` and `signature`.

    Candidate format requires `work_key`, `project_id`, `policy_id`,
    `policy_sha256`, `classification`, and `eligible`, plus the ranking fields
    documented by `neutral_ranking.rank_inventory`. Only public/internal
    classification can enter ranked metadata. Candidate attribution and
    arbitrary content fields are ignored and never returned.

    Policy and record failures are skipped per key so the coverage report
    still accounts for every supplied key. A missing record, duplicate record, or
    invalid ranking metadata is also fail-closed by the ranking layer. Only an
    explicit observation-only call ranks verified records with execution
    blockers; policy and source verification rules are identical.
    `policy_verifier` must authenticate policy provenance using the caller's
    trusted source. `record_verifier` receives only the candidate's key,
    project/policy binding, classification, eligibility, ranking fields,
    blockers, and source-attestation field plus the verified policy; it must
    authenticate all selection fields against the caller's
    trusted source. Neither callback receives task text, prompts, messages,
    credentials, attribution, or arbitrary candidate fields. Exceptions and
    any return other than exact `True` fail closed (`policy_unverified` or
    `record_unverified`).
    """
    if not callable(policy_verifier):
        raise ValueError("policy_verifier callback is required")
    if not callable(record_verifier):
        raise ValueError("record_verifier callback is required")
    if not isinstance(policies, Mapping):
        raise ValueError("policies must be a mapping keyed by project ID")

    keys = list(work_keys)
    if not 1 <= len(keys) <= MAX_PORTFOLIO_KEYS:
        raise ValueError("neutral portfolio requires 1 to 10000 work keys")
    if any(not _valid_identifier(key) for key in keys) or len(set(keys)) != len(keys):
        raise ValueError("work keys must be unique non-empty strings of at most 512 characters")
    key_set = set(keys)

    records_by_key: dict[str, list[Mapping[str, Any]]] = {}
    for record in records:
        if not isinstance(record, Mapping):
            continue
        key = record.get("work_key")
        if isinstance(key, str) and key in key_set:
            records_by_key.setdefault(key, []).append(record)

    policy_status: dict[str, tuple[Mapping[str, Any] | None, str | None]] = {}
    sanitized: list[dict[str, Any]] = []
    pre_skipped: list[dict[str, str]] = []

    for key in keys:
        matches = records_by_key.get(key, [])
        if not matches:
            pre_skipped.append({"work_key": key, "skip_reason": "no_eligible_record"})
            continue
        if len(matches) != 1:
            pre_skipped.append({"work_key": key, "skip_reason": "duplicate_records"})
            continue
        record = matches[0]
        project_id = record.get("project_id")
        policy_id = record.get("policy_id")
        record_digest = record.get("policy_sha256")
        classification = record.get("classification")
        if not _valid_identifier(project_id):
            pre_skipped.append({"work_key": key, "skip_reason": "policy_invalid"})
            continue

        if project_id not in policy_status:
            policy = policies.get(project_id)
            shape_ok, reason = _policy_shape(policy, project_id)
            if shape_ok:
                try:
                    verified = policy_verifier(copy.deepcopy(dict(policy))) is True
                except Exception:
                    verified = False
                if not verified:
                    reason = "policy_unverified"
                else:
                    reason = None
            policy_status[project_id] = (policy if shape_ok else None, reason)

        policy, reason = policy_status[project_id]
        if reason:
            pre_skipped.append({"work_key": key, "skip_reason": reason})
            continue
        assert policy is not None
        if (policy_id != policy.get("policy_id")
                or record_digest != policy.get("sha256")):
            pre_skipped.append({"work_key": key, "skip_reason": "policy_binding_mismatch"})
            continue

        attestation = {
            "work_key": key,
            "project_id": project_id,
            "policy_id": policy_id,
            "policy_sha256": record_digest,
            "classification": classification,
            "eligible": record.get("eligible"),
            "phase": record.get("phase"),
            "priority": record.get("priority"),
            "readiness": record.get("readiness"),
            "impact": record.get("impact"),
            "wait_seconds": record.get("wait_seconds"),
            "blockers": record.get("blockers"),
            "source_attestation": record.get("source_attestation"),
        }
        try:
            verified_record = record_verifier(copy.deepcopy(attestation), copy.deepcopy(dict(policy))) is True
        except Exception:
            verified_record = False
        if not verified_record:
            pre_skipped.append({"work_key": key, "skip_reason": "record_unverified"})
            continue
        if (not isinstance(classification, str)
                or classification not in SHAREABLE_CLASSIFICATIONS):
            pre_skipped.append({"work_key": key, "skip_reason": "confidentiality_restricted"})
            continue
        if classification not in policy["allowed_classifications"]:
            pre_skipped.append({"work_key": key, "skip_reason": "policy_denied"})
            continue
        if policy.get("neutral_inventory_allowed") is not True:
            pre_skipped.append({"work_key": key, "skip_reason": "policy_denied"})
            continue

        # Pass only the allowlisted ranking inputs into the ranking layer.
        sanitized.append({
            "work_key": key,
            "eligible": record.get("eligible"),
            "phase": record.get("phase"),
            "priority": record.get("priority"),
            "readiness": record.get("readiness"),
            "impact": record.get("impact"),
            "wait_seconds": record.get("wait_seconds"),
            "blockers": record.get("blockers"),
        })

    ranked_result = rank_inventory(
        [item["work_key"] for item in sanitized], sanitized,
        starvation_seconds=starvation_seconds,
        observation_only=observation_only,
    )
    skipped = pre_skipped + ranked_result["skipped"]
    skipped.sort(key=lambda item: (item["work_key"], item["skip_reason"]))
    ranked = ranked_result["ranked"]
    return {
        "ranked": ranked,
        "skipped": skipped,
        "coverage": {
            "total_keys": len(keys),
            "ranked_keys": len(ranked),
            "skipped_keys": len(skipped),
            "accounted_keys": len(ranked) + len(skipped),
            "skip_counts": dict(sorted(Counter(item["skip_reason"] for item in skipped).items())),
            "starvation_risk_keys": [item["work_key"] for item in ranked if item["starvation_risk"]],
            "blocked_starvation_risk_keys": ranked_result["coverage"]["blocked_starvation_risk_keys"],
        },
    }
