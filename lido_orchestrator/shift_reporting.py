"""Pure, identity-neutral portfolio reporting for a verified inventory.

``summarize_portfolio`` accepts the result of ``inventory_portfolio`` and an
optional authoritative key-to-project map. It reports counts and concentration
only. It never reads checkpoints, grants authority, or changes ranking.
Callers must obtain the inventory and project map through their trusted source
bridge; this function does not authenticate caller-supplied data.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from typing import Any

from .neutral_ranking import PHASE_ORDER


def _distribution(counts: Counter[str], total: int) -> list[dict[str, Any]]:
    return [
        {"name": name, "keys": count, "share": round(count / total, 4)}
        for name, count in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))
    ] if total else []


def summarize_portfolio(
    report: Mapping[str, Any], *, project_by_key: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Summarize coverage, QA-first queue, starvation, and concentration.

    ``project_by_key`` must cover every ranked and skipped key exactly when
    supplied. Project names are emitted only from this trusted mapping. Counts
    never imply that a skipped item is safe to act on.
    """
    if not isinstance(report, Mapping):
        raise ValueError("verified inventory report is required")
    ranked, skipped, coverage = report.get("ranked"), report.get("skipped"), report.get("coverage")
    if not isinstance(ranked, list) or not isinstance(skipped, list) or not isinstance(coverage, Mapping):
        raise ValueError("inventory report shape is invalid")
    if any(not isinstance(item, Mapping) for item in ranked + skipped):
        raise ValueError("inventory report entries are invalid")
    ranked_keys = [item.get("work_key") for item in ranked]
    skipped_keys = [item.get("work_key") for item in skipped]
    keys = ranked_keys + skipped_keys
    if (any(not isinstance(key, str) or not key for key in keys)
            or len(set(keys)) != len(keys)
            or coverage.get("total_keys") != len(keys)
            or coverage.get("accounted_keys") != len(keys)
            or coverage.get("ranked_keys") != len(ranked)
            or coverage.get("skipped_keys") != len(skipped)):
        raise ValueError("inventory coverage is inconsistent")
    if any(item.get("phase") not in PHASE_ORDER or type(item.get("starvation_risk")) is not bool
           for item in ranked):
        raise ValueError("ranked phase or starvation evidence is invalid")
    if any(not isinstance(item.get("skip_reason"), str) or not item["skip_reason"] for item in skipped):
        raise ValueError("skip reason is invalid")
    if project_by_key is not None:
        if (not isinstance(project_by_key, Mapping) or set(project_by_key) != set(keys)
                or any(not isinstance(value, str) or not value or len(value) > 512
                       for value in project_by_key.values())):
            raise ValueError("trusted project map must exactly cover the inventory")
    blocked_starved = coverage.get("blocked_starvation_risk_keys", [])
    blocked_keys = {item["work_key"] for item in skipped if item["skip_reason"] == "blocked"}
    if (not isinstance(blocked_starved, list)
            or any(not isinstance(key, str) for key in blocked_starved)
            or len(set(blocked_starved)) != len(blocked_starved)
            or not set(blocked_starved) <= blocked_keys):
        raise ValueError("blocked starvation evidence is inconsistent")

    phase_counts = Counter(item["phase"] for item in ranked)
    skip_counts = Counter(item["skip_reason"] for item in skipped)
    starved = [item for item in ranked if item["starvation_risk"]]
    project_counts = Counter(project_by_key[key] for key in keys) if project_by_key is not None else Counter()
    ranked_projects = Counter(project_by_key[key] for key in ranked_keys) if project_by_key is not None else Counter()
    starved_projects = Counter(project_by_key[item["work_key"]] for item in starved) if project_by_key is not None else Counter()
    return {
        "total_keys": len(keys),
        "ranked_keys": len(ranked),
        "skipped_keys": len(skipped),
        "next_phase": ranked[0]["phase"] if ranked else None,
        "next_work_key": ranked[0]["work_key"] if ranked else None,
        "phase_distribution": _distribution(phase_counts, len(ranked)),
        "skip_distribution": _distribution(skip_counts, len(skipped)),
        "starvation": {
            "risk_keys": [item["work_key"] for item in starved],
            "count": len(starved),
            "blocked_risk_keys": list(blocked_starved),
            "blocked_count": len(blocked_starved),
            "by_phase": _distribution(Counter(item["phase"] for item in starved), len(starved)),
            "by_project": _distribution(starved_projects, len(starved)) if project_by_key is not None else None,
        },
        "concentration": {
            "by_phase": _distribution(phase_counts, len(ranked)),
            "by_project": _distribution(project_counts, len(keys)) if project_by_key is not None else None,
            "ranked_by_project": _distribution(ranked_projects, len(ranked)) if project_by_key is not None else None,
        },
    }
