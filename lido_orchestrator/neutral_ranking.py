"""Pure, neutral portfolio inventory and deterministic QA-first ranking.

Integration contract
--------------------
The later caller supplies the complete canonical work-key inventory (including
keys with no currently eligible task) and one sanitized metadata record per
key. Discovery is deliberately upstream-neutral: creator, owner, last actor,
supervisor identity, project registration order, and history are never inputs
to selection or ordering. The caller must enforce its existing authorization,
approval, project-policy, stop, workflow-budget, task/attempt, and dispatch
fences before acting; this module grants no authority and performs no I/O.

Records may contain additional source fields, but output is an allowlist and
never includes task text, prompts, messages, credentials, or arbitrary input
fields. Eligibility is fail-closed (`eligible is True`); blocked work is
reported in `skipped` with machine-readable blocker codes, and never ranked.
The returned `coverage` accounts for every supplied key exactly once.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any


PHASE_ORDER = (
    "incident_ambiguity",
    "independent_qa_code_review",
    "release",
    "completed_worker_dependencies",
    "existing_new_implementation",
    "monitoring",
)
_PHASE_RANK = {phase: rank for rank, phase in enumerate(PHASE_ORDER)}
_BLOCKER_CODES = frozenset({
    "approval_required", "policy_blocked", "emergency_stop", "budget_exhausted",
    "attempted", "ambiguous", "needs_review", "dependency_blocked",
    "missing_evidence", "not_ready", "confidentiality_restricted", "owner_unavailable",
})
_MAX_KEYS = 10_000
_MAX_KEY_LENGTH = 512
DEFAULT_STARVATION_SECONDS = 7 * 24 * 60 * 60


def _key(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > _MAX_KEY_LENGTH:
        raise ValueError("work keys must be non-empty strings of at most 512 characters")
    return value


def _score(value: Any, name: str) -> int:
    if type(value) is not int or not 0 <= value <= 100:
        raise ValueError(f"{name} must be an integer from 0 to 100")
    return value


def _wait(value: Any) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("wait_seconds must be a non-negative integer")
    return value


def _blockers(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, Mapping)) or not isinstance(value, Iterable):
        raise ValueError("blockers must be a sequence of documented blocker codes")
    values = list(value)
    if any(not isinstance(item, str) or item not in _BLOCKER_CODES for item in values):
        raise ValueError("blockers contain an undocumented code")
    return tuple(sorted(set(values)))


def rank_inventory(
    work_keys: Iterable[str],
    records: Iterable[Mapping[str, Any]],
    *,
    starvation_seconds: int = DEFAULT_STARVATION_SECONDS,
    observation_only: bool = False,
) -> dict[str, Any]:
    """Return deterministic ranked/skipped inventory for the complete key set.

    Each record requires `work_key`, `eligible`, `phase`, `priority`,
    `readiness`, `impact`, and `wait_seconds`. `blockers` is an optional
    sequence of machine-readable reasons; any blocker normally causes a skip.
    The explicit observation-only lane ranks blocked records with sanitized
    blocker and unknown fields and fixed-false execution authority. Missing or
    duplicate metadata fails closed into a skip entry. The function does not
    inspect or return attribution, identity, or free-form content fields.
    """
    if type(observation_only) is not bool:
        raise ValueError("observation_only must be a boolean")
    if type(starvation_seconds) is not int or starvation_seconds < 0:
        raise ValueError("starvation_seconds must be a non-negative integer")

    keys = [_key(item) for item in work_keys]
    if len(keys) > _MAX_KEYS:
        raise ValueError("portfolio exceeds the 10000-key bound")
    if len(set(keys)) != len(keys):
        raise ValueError("work_keys must be unique")
    key_set = set(keys)

    grouped: dict[str, list[Mapping[str, Any]]] = {}
    for record in records:
        if not isinstance(record, Mapping):
            raise ValueError("records must be mappings")
        key = _key(record.get("work_key"))
        if key in key_set:
            grouped.setdefault(key, []).append(record)

    ranked: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    blocked_starvation_risk_keys: list[str] = []
    for key in keys:
        matches = grouped.get(key, [])
        if not matches:
            skipped.append({"work_key": key, "skip_reason": "no_eligible_record"})
            continue
        if len(matches) != 1:
            skipped.append({"work_key": key, "skip_reason": "duplicate_records"})
            continue

        record = matches[0]
        if record.get("eligible") is not True:
            skipped.append({"work_key": key, "skip_reason": "ineligible"})
            continue
        phase = record.get("phase")
        if not isinstance(phase, str) or phase not in _PHASE_RANK:
            skipped.append({"work_key": key, "skip_reason": "invalid_phase"})
            continue
        try:
            blockers = _blockers(record.get("blockers"))
        except ValueError:
            skipped.append({"work_key": key, "skip_reason": "invalid_blocker_metadata"})
            continue
        if blockers and not observation_only:
            skipped.append({"work_key": key, "skip_reason": "blocked", "blockers": list(blockers)})
            try:
                if _wait(record.get("wait_seconds")) >= starvation_seconds:
                    blocked_starvation_risk_keys.append(key)
            except ValueError:
                pass
            continue
        try:
            priority = _score(record.get("priority"), "priority")
            readiness = _score(record.get("readiness"), "readiness")
            impact = _score(record.get("impact"), "impact")
            wait_seconds = _wait(record.get("wait_seconds"))
        except ValueError:
            skipped.append({"work_key": key, "skip_reason": "invalid_ranking_metadata"})
            continue

        item = {
            "work_key": key,
            "phase": phase,
            "priority": priority,
            "readiness": readiness,
            "impact": impact,
            "wait_seconds": wait_seconds,
            "starvation_risk": wait_seconds >= starvation_seconds,
            "reason": (
                f"phase={phase}; priority={priority}; readiness={readiness}; "
                f"impact={impact}; wait_seconds={wait_seconds}"
            ),
        }
        if observation_only:
            # Ranking is a sanitized observation, including work whose task
            # evidence is absent. These fields never supply execution authority.
            item.update({
                "execution_blockers": list(blockers),
                "execution_unknowns": ["missing_evidence"] if "missing_evidence" in blockers else [],
                "execution_authorized": False,
            })
        ranked.append(item)

    ranked.sort(key=lambda item: (
        _PHASE_RANK[item["phase"]], -item["priority"], -item["readiness"],
        -item["impact"], -item["wait_seconds"], item["work_key"],
    ))
    skipped.sort(key=lambda item: item["work_key"])
    skip_counts = dict(sorted(Counter(item["skip_reason"] for item in skipped).items()))
    return {
        "ranked": ranked,
        "skipped": skipped,
        "coverage": {
            "total_keys": len(keys),
            "ranked_keys": len(ranked),
            "skipped_keys": len(skipped),
            "accounted_keys": len(ranked) + len(skipped),
            "skip_counts": skip_counts,
            "starvation_risk_keys": [item["work_key"] for item in ranked if item["starvation_risk"]],
            "blocked_starvation_risk_keys": sorted(blocked_starvation_risk_keys),
        },
    }
