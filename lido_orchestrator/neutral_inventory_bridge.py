"""Read-only bridge from the trusted registry to the neutral portfolio report.

Parent wiring supplies a SQLite connection with ``PRAGMA query_only=ON``, the
complete independently discovered ``work_keys`` catalog, matching work policy
map, project policy evidence, and three trusted
checks: ``authorize`` for the authenticated actor's current execution lease,
``verify_project_policy`` for project policy provenance, and
``verify_work_policy`` for every ranking and confidentiality field. The bridge
reads authoritative registry, project, task, workflow, approval, stop, and
dispatch rows. It never reads checkpoint payloads or uses creator, owner, or
last-actor attribution as a ranking signal. The private checkpoint inventory
is neither an input nor an authority source.

The project policy evidence must contain ``engine_policy_sha256`` matching the
exact stored ``projects.policy`` JSON. Work policy evidence must bind that
project policy's ``sha256`` and carry the neutral ranking fields documented by
``neutral_inventory.inventory_portfolio``. Missing source evidence or failed
authorization rejects the whole report. Verified but blocked work appears in
the report with a machine-readable reason. No mutation or dispatch occurs.

Stable integration call: ``bridge_portfolio(conn, actor_id=...,
actor_generation=..., work_keys=..., work_policies=..., project_policies=...,
authorize=..., verify_project_policy=..., verify_work_policy=..., now=...)``.
``authorize(actor_id, actor_generation, work_key, owner_id,
owner_generation, project_id)`` must return exact ``True`` only after checking
the caller's authenticated current lease. The bridge independently checks
current registry identity and exact ownership or pool grant for each key.
Both policy verifiers must return exact ``True`` for trusted source evidence.
The result contains ``report``, ``summary``, ``provenance``, and ``metrics``.
No result is action authority; the action path must recheck all fences.

Stateless integration call: ``bridge_stateless_portfolio(conn,
invocation=Invocation(...), token=..., work_policies=...,
project_policy=..., verify_project_policy=..., verify_work_policy=...,
clock=...)``. The idle connection must be query-only. The complete catalog is
discovered from the exact provisioned stateless identity/project scopes, and
the caller's work policy map must cover that catalog exactly. No legacy owner,
generation, heartbeat, or execution lease is consulted on this path.
For the separately reviewed seven-project observation grant, pass
``observation=True`` and ``project_policies={project_id: evidence}`` instead
of ``project_policy``. This path returns only a complete 27-key ranking.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import sqlite3
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .neutral_inventory import MAX_PORTFOLIO_KEYS, inventory_portfolio
from .shift_reporting import summarize_portfolio
from . import stateless_shift


_WORK_FIELDS = (
    "work_key", "project_id", "policy_id", "policy_sha256", "classification",
    "eligible", "phase", "priority", "readiness", "impact", "wait_seconds",
    "blockers", "source_attestation",
)
_MAX_TASKS_PER_KEY = 100


def _rows(conn: sqlite3.Connection, query: str, values: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    cursor = conn.execute(query, values)
    names = [column[0] for column in cursor.description]
    return [dict(zip(names, row)) for row in cursor.fetchall()]


def _candidate_rows(conn: sqlite3.Connection, key: str) -> list[dict[str, Any]]:
    rows = _rows(conn, """
        SELECT a.task_id,a.supervisor_id AS attested_owner,a.generation AS attested_generation,
          a.source,t.project_id AS task_project,t.status,t.approval_required,t.read_only,
          t.attempts,t.available_at,t.supervisor_id AS task_supervisor,t.parent_task_id,
          l.task_id AS linked_task,d.state AS dispatch_state,
          w.project_id AS workflow_project,w.state AS workflow_state,w.deadline,
          w.max_tasks,w.dispatch_count,wa.expires AS write_expires,
          parent.status AS parent_status
        FROM task_work_submission_attestations a
        LEFT JOIN tasks t ON t.id=a.task_id
        LEFT JOIN supervisor_task_work_links l ON l.task_id=a.task_id
        LEFT JOIN dispatch_intents d ON d.task_id=a.task_id
        LEFT JOIN workflows w ON w.id=t.workflow_id
        LEFT JOIN project_write_authorizations wa ON wa.project_id=t.project_id
        LEFT JOIN tasks parent ON parent.id=t.parent_task_id
        WHERE a.work_key=? ORDER BY t.created,t.id LIMIT ?
    """, (key, _MAX_TASKS_PER_KEY + 1))
    if len(rows) > _MAX_TASKS_PER_KEY:
        raise ValueError("candidate inventory exceeds per-key scan bound")
    return rows


def _candidate_blockers(rows: list[dict[str, Any]], owner: Mapping[str, Any],
                        *, now: float, stopped: bool, project_read_only: bool) -> list[str]:
    if stopped:
        return ["emergency_stop"]
    if (owner["declared_generation"] != owner["owner_generation"]
            or owner["current_generation"] != owner["owner_generation"]
            or owner["lifecycle"] != "active" or owner["revoked"] is not None
            or type(owner["heartbeat"]) not in (int, float)
            or not math.isfinite(owner["heartbeat"]) or owner["heartbeat"] > now
            or now - owner["heartbeat"] >= owner["stale_seconds"]):
        return ["owner_unavailable"]
    if not rows:
        return ["missing_evidence"]
    if any(row["status"] == "needs_review" or row["dispatch_state"] == "ambiguous"
           for row in rows):
        return ["ambiguous"]
    if any(row["status"] == "ready" and type(row["attempts"]) is int
           and row["attempts"] > 0 for row in rows):
        return ["attempted"]

    reasons: set[str] = set()
    for row in rows:
        if (row["source"] != "trusted_local_submit"
                or row["attested_owner"] != owner["owner_id"]
                or row["attested_generation"] != owner["owner_generation"]
                or row["task_project"] != owner["project_id"]):
            reasons.add("missing_evidence")
        elif row["status"] == "awaiting_approval" or row["approval_required"] != 0:
            reasons.add("approval_required")
        elif row["status"] != "ready" or row["task_supervisor"] is not None or row["linked_task"] is not None:
            reasons.add("not_ready")
        elif type(row["attempts"]) is not int or row["attempts"] != 0 or row["dispatch_state"] is not None:
            reasons.add("attempted")
        elif (type(row["available_at"]) not in (int, float)
              or not math.isfinite(row["available_at"]) or row["available_at"] > now):
            reasons.add("not_ready")
        elif (row["workflow_project"] != owner["project_id"]
                or row["workflow_state"] != "active"
                or type(row["deadline"]) not in (int, float)
                or not math.isfinite(row["deadline"]) or row["deadline"] <= now
                or type(row["max_tasks"]) is not int or type(row["dispatch_count"]) is not int
                or row["dispatch_count"] >= row["max_tasks"]):
            reasons.add("budget_exhausted")
        elif row["parent_task_id"] is not None and row["parent_status"] != "succeeded":
            reasons.add("dependency_blocked")
        elif row["read_only"] not in (0, 1) or (project_read_only and row["read_only"] != 1):
            reasons.add("policy_blocked")
        elif row["read_only"] == 0 and (type(row["write_expires"]) not in (int, float)
                                              or not math.isfinite(row["write_expires"])
                                              or row["write_expires"] <= now):
            reasons.add("policy_blocked")
        else:
            return []
    return sorted(reasons) if reasons else ["not_ready"]


def bridge_portfolio(
    conn: sqlite3.Connection,
    *,
    actor_id: str,
    actor_generation: int,
    work_keys: Iterable[str],
    work_policies: Mapping[str, Mapping[str, Any]],
    project_policies: Mapping[str, Mapping[str, Any]],
    authorize: Callable[[str, int, str, str, int, str], bool],
    verify_project_policy: Callable[[Mapping[str, Any]], bool],
    verify_work_policy: Callable[[Mapping[str, Any]], bool],
    now: float,
    stale_seconds: int = 10_800,
    starvation_seconds: int = 7 * 24 * 60 * 60,
) -> dict[str, Any]:
    """Return ``report``, source ``provenance``, and aggregate ``metrics``.

    All three callbacks must be supplied by the trusted parent. ``authorize``
    must authenticate the actor's exact current execution lease; the bridge
    independently checks the actor's current registry generation and each
    exact owner/grant scope. ``work_keys`` is the independently discovered,
    complete trusted catalog; its set must match ``work_policies`` exactly.
    Every supplied key is checked before returning any
    report, so a denied key cannot leak through a partial portfolio result.
    ``verify_work_policy`` receives only the fields in ``_WORK_FIELDS``.
    """
    if (not isinstance(conn, sqlite3.Connection)
            or not isinstance(work_policies, Mapping)
            or not isinstance(project_policies, Mapping)
            or not callable(authorize) or not callable(verify_project_policy)
            or not callable(verify_work_policy)):
        raise ValueError("read-only registry, policy sources, and trusted checks are required")
    if type(now) not in (int, float) or not math.isfinite(now):
        raise ValueError("now must be a finite timestamp")
    if type(stale_seconds) is not int or not 1 <= stale_seconds <= 31_536_000:
        raise ValueError("stale_seconds must be a positive bounded integer")
    if (not isinstance(actor_id, str) or not actor_id or len(actor_id) > 128
            or type(actor_generation) is not int or actor_generation < 1):
        raise ValueError("current actor identity and generation are required")
    try:
        keys = list(work_keys)
    except TypeError as exc:
        raise ValueError("trusted work key catalog is required") from exc
    if (not 1 <= len(keys) <= MAX_PORTFOLIO_KEYS
            or any(not isinstance(key, str) or not key or len(key) > 512 for key in keys)):
        raise ValueError("trusted work policy source requires 1 to 10000 canonical keys")
    if len(set(keys)) != len(keys) or set(keys) != set(work_policies):
        raise ValueError("trusted work policies must exactly cover unique discovered work keys")

    owns_transaction = False
    try:
        if conn.execute("PRAGMA query_only").fetchone()[0] != 1:
            raise ValueError("neutral bridge requires a query-only SQLite connection")
        owns_transaction = not conn.in_transaction
        if owns_transaction:
            conn.execute("BEGIN")
        owners = []
        for offset in range(0, len(keys), 500):
            batch = keys[offset:offset + 500]
            placeholders = ",".join("?" for _ in batch)
            owners.extend(_rows(conn, f"""
                SELECT o.work_key,o.supervisor_id AS owner_id,o.generation AS owner_generation,
                  r.generation AS declared_generation,s.generation AS current_generation,
                  s.project_id,s.lifecycle,s.revoked,COALESCE(s.heartbeat,s.created) AS heartbeat,
                  p.policy AS engine_policy
                FROM responsibility_owners o
                LEFT JOIN responsibilities r ON r.work_key=o.work_key
                  AND r.supervisor_id=o.supervisor_id AND r.generation=o.generation
                LEFT JOIN supervisors s ON s.id=o.supervisor_id
                LEFT JOIN projects p ON p.id=s.project_id
                WHERE o.work_key IN ({placeholders}) ORDER BY o.work_key
            """, tuple(batch)))
        owners.sort(key=lambda owner: owner["work_key"])
        if len(owners) != len(keys):
            raise ValueError("trusted registry does not cover the complete portfolio")
        control = _rows(conn, "SELECT value FROM control WHERE key='emergency_stop'")
        if len(control) != 1 or control[0]["value"] not in ("0", "1"):
            raise ValueError("emergency stop state is unavailable")
        stopped = control[0]["value"] == "1"

        actors = _rows(conn, """SELECT generation,lifecycle,revoked,
          COALESCE(heartbeat,created) AS heartbeat FROM supervisors WHERE id=?""", (actor_id,))
        if (len(actors) != 1 or actors[0]["generation"] != actor_generation
                or actors[0]["lifecycle"] != "active" or actors[0]["revoked"] is not None
                or type(actors[0]["heartbeat"]) not in (int, float)
                or not math.isfinite(actors[0]["heartbeat"])
                or actors[0]["heartbeat"] > now
                or now - actors[0]["heartbeat"] >= stale_seconds):
            raise PermissionError("neutral portfolio actor is not current and active")

        # Authorization is a separate gate and has no effect on rank scores.
        for owner in owners:
            if (not isinstance(owner["owner_id"], str)
                    or type(owner["owner_generation"]) is not int
                    or not isinstance(owner["project_id"], str)):
                raise ValueError("trusted ownership metadata is incomplete")
            if (owner["declared_generation"] != owner["owner_generation"]
                    or owner["current_generation"] != owner["owner_generation"]
                    or owner["lifecycle"] != "active" or owner["revoked"] is not None
                    or type(owner["heartbeat"]) not in (int, float)
                    or not math.isfinite(owner["heartbeat"])
                    or owner["heartbeat"] > now
                    or now - owner["heartbeat"] >= stale_seconds):
                raise PermissionError("neutral portfolio owner scope is not current")
            scoped = actor_id == owner["owner_id"] and actor_generation == owner["owner_generation"]
            if not scoped:
                grants = _rows(conn, """SELECT 1 AS granted FROM supervisor_pool_grants
                  WHERE work_key=? AND owner_id=? AND owner_generation=?
                    AND delegate_id=? AND delegate_generation=? AND state='active' LIMIT 1""",
                    (owner["work_key"], owner["owner_id"], owner["owner_generation"],
                     actor_id, actor_generation))
                scoped = len(grants) == 1
            if not scoped:
                raise PermissionError("neutral portfolio exact work scope is absent")
            try:
                authorized = authorize(actor_id, actor_generation, owner["work_key"],
                                       owner["owner_id"], owner["owner_generation"],
                                       owner["project_id"]) is True
            except Exception:
                authorized = False
            if not authorized:
                raise PermissionError("neutral portfolio authorization rejected")

        policies: dict[str, Mapping[str, Any]] = {}
        records: list[dict[str, Any]] = []
        verified_work: set[str] = set()
        expected_records: dict[str, dict[str, Any]] = {}
        ready_candidates = 0
        for owner in owners:
            key, project_id = owner["work_key"], owner["project_id"]
            raw_policy = owner["engine_policy"]
            if not isinstance(raw_policy, str):
                raise ValueError("trusted project policy is unavailable")
            try:
                engine_policy = json.loads(raw_policy)
            except (TypeError, ValueError) as exc:
                raise ValueError("trusted project policy is malformed") from exc
            if not isinstance(engine_policy, dict) or type(engine_policy.get("read_only")) is not bool:
                raise ValueError("trusted project policy lacks an exact read_only decision")
            project_evidence = project_policies.get(project_id)
            if (not isinstance(project_evidence, Mapping)
                    or project_evidence.get("engine_policy_sha256")
                    != hashlib.sha256(raw_policy.encode("utf-8")).hexdigest()):
                raise ValueError("project policy evidence is absent or does not match the registry")
            if project_id in policies and dict(policies[project_id]) != dict(project_evidence):
                raise ValueError("project policy evidence is inconsistent")
            policies[project_id] = project_evidence

            work = work_policies[key]
            if (not isinstance(work, Mapping) or work.get("work_key") != key
                    or work.get("project_id") != project_id):
                raise ValueError("trusted work policy metadata is absent or mismatched")
            source_record = {field: work.get(field) for field in _WORK_FIELDS}
            source_record["work_key"] = key
            try:
                verified = verify_work_policy(copy.deepcopy(source_record)) is True
            except Exception:
                verified = False
            if verified:
                verified_work.add(key)

            owner["stale_seconds"] = stale_seconds
            blockers = _candidate_blockers(_candidate_rows(conn, key), owner, now=now,
                                           stopped=stopped,
                                           project_read_only=engine_policy["read_only"])
            if not blockers:
                ready_candidates += 1
            source_blockers = source_record["blockers"]
            if source_blockers is None:
                combined_blockers = blockers
            elif isinstance(source_blockers, (list, tuple)):
                combined_blockers = list(source_blockers) + blockers
            else:
                combined_blockers = source_blockers
            record = dict(source_record)
            record["blockers"] = combined_blockers
            records.append(record)
            expected_records[key] = dict(record)

        def verify_record(record: Mapping[str, Any], _policy: Mapping[str, Any]) -> bool:
            key = record.get("work_key")
            return key in verified_work and dict(record) == expected_records.get(key)

        report = inventory_portfolio(
            keys, records, policies, policy_verifier=verify_project_policy,
            record_verifier=verify_record, starvation_seconds=starvation_seconds,
        )
        summary = summarize_portfolio(
            report, project_by_key={owner["work_key"]: owner["project_id"] for owner in owners},
        )
        return {
            "report": report,
            "summary": summary,
            "provenance": {
                "registry": "responsibility_owners+responsibilities+supervisors",
                "project_policy": "projects.policy+bound_policy_evidence",
                "readiness": "tasks+submission_attestations+workflows+dispatch_intents+control",
                "selection": "work_policy_evidence+neutral_ranking",
                "snapshot_at": now,
            },
            "metrics": {
                "discovered_keys": len(keys),
                "authorized_keys": len(owners),
                "project_policies_bound": len(policies),
                "work_policies_verified": len(verified_work),
                "ready_candidates": ready_candidates,
                "ranked_keys": report["coverage"]["ranked_keys"],
                "blocked_or_skipped_keys": report["coverage"]["skipped_keys"],
                "starvation_risk_keys": len(report["coverage"]["starvation_risk_keys"]),
            },
        }
    except sqlite3.Error as exc:
        raise ValueError("trusted registry schema or read is unavailable") from exc
    finally:
        if owns_transaction and conn.in_transaction:
            conn.execute("ROLLBACK")


def bridge_stateless_portfolio(
    conn: sqlite3.Connection, *, invocation: stateless_shift.Invocation, token: str,
    work_policies: Mapping[str, Mapping[str, Any]],
    project_policy: Mapping[str, Any] | None = None,
    project_policies: Mapping[str, Mapping[str, Any]] | None = None,
    observation: bool = False,
    expected_scope_sha256: str | None = None,
    verify_project_policy: Callable[[Mapping[str, Any]], bool],
    verify_work_policy: Callable[[Mapping[str, Any]], bool],
    clock: Callable[[], float], starvation_seconds: int = 7 * 24 * 60 * 60,
) -> dict[str, Any]:
    """Inventory every key in an authenticated stateless identity's project scope.

    The scope table is the discovered catalog. It is provisioned by a trusted
    local operator, not inferred from a checkpoint, task text, or legacy owner.
    This read grants no task, claim, or release authority. Source verifiers must
    independently authenticate the supplied policy evidence.
    """
    if (not isinstance(conn, sqlite3.Connection) or not isinstance(invocation, stateless_shift.Invocation)
            or invocation.role != "supervisor" or type(work_policies) is not dict
            or type(observation) is not bool
            or (observation and (project_policy is not None or type(project_policies) is not dict
                                 or not isinstance(expected_scope_sha256, str)
                                 or len(expected_scope_sha256) != 64))
            or (not observation and (type(project_policy) is not dict or project_policies is not None
                                     or expected_scope_sha256 is not None))
            or not callable(verify_project_policy)
            or not callable(verify_work_policy) or not callable(clock)):
        raise ValueError("stateless handle and trusted policy sources are required")
    if conn.in_transaction or conn.execute("PRAGMA query_only").fetchone()[0] != 1:
        raise ValueError("stateless inventory requires an idle query-only SQLite connection")
    prior_row_factory = conn.row_factory
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN")
        if observation:
            stateless_shift.verify_observation_invocation(conn, invocation, token, clock=clock)
            scope_rows = _rows(conn, "SELECT work_key,project_id FROM stateless_observation_keys WHERE identity_id=? ORDER BY work_key",
                               (invocation.identity_id,))
            project_by_key = {row["work_key"]: row["project_id"] for row in scope_rows}
            if (len(scope_rows) != 27 or len(project_by_key) != 27
                    or len(set(project_by_key.values())) != 7):
                raise ValueError("observation grant is incomplete")
            stored_scope = _rows(conn, "SELECT scope_sha256 FROM stateless_observation_grants WHERE identity_id=?",
                                 (invocation.identity_id,))
            scope_digest = stateless_shift.observation_scope_sha256(project_by_key)
            if (len(stored_scope) != 1 or stored_scope[0]["scope_sha256"] != scope_digest
                    or expected_scope_sha256 != scope_digest):
                raise ValueError("observation grant differs from reviewed portfolio")
        else:
            scope_rows = _rows(conn, "SELECT work_key FROM stateless_shift_scopes WHERE identity_id=? AND project_id=? ORDER BY work_key",
                               (invocation.identity_id, invocation.project_id))
            project_by_key = {row["work_key"]: invocation.project_id for row in scope_rows}
        keys = list(project_by_key)
        if not 1 <= len(keys) <= MAX_PORTFOLIO_KEYS or set(keys) != set(work_policies):
            raise ValueError("work policies must exactly cover the provisioned stateless scope")
        if not observation:
            for key in keys:
                stateless_shift.verify_invocation(conn, invocation.identity_id, token, invocation, key, clock=clock)
        control = _rows(conn, "SELECT value FROM control WHERE key='emergency_stop'")
        if len(control) != 1 or control[0]["value"] != "0":
            raise PermissionError("emergency stop is enabled or unavailable")
        supplied_projects = project_policies if observation else {invocation.project_id: project_policy}
        if set(supplied_projects) != set(project_by_key.values()):
            raise ValueError("project policies must exactly cover the observation scope")
        safe_projects = {}
        engine_policies = {}
        for project_id in sorted(set(project_by_key.values())):
            projects = _rows(conn, "SELECT policy FROM projects WHERE id=?", (project_id,))
            if len(projects) != 1 or not isinstance(projects[0]["policy"], str):
                raise ValueError("authoritative project policy is unavailable")
            raw_policy = projects[0]["policy"]
            try:
                engine_policy = json.loads(raw_policy)
            except (TypeError, ValueError) as exc:
                raise ValueError("authoritative project policy is malformed") from exc
            if not isinstance(engine_policy, dict) or type(engine_policy.get("read_only")) is not bool:
                raise ValueError("authoritative project policy lacks read_only")
            safe_project = _plain_policy_json(supplied_projects[project_id])
            if (safe_project.get("project_id") != project_id
                    or safe_project.get("engine_policy_sha256") != hashlib.sha256(raw_policy.encode()).hexdigest()
                    or verify_project_policy(copy.deepcopy(safe_project)) is not True):
                raise ValueError("trusted project policy evidence is unavailable")
            safe_projects[project_id] = safe_project
            engine_policies[project_id] = engine_policy
        records = []
        ready_candidates = 0
        for key in keys:
            project_id = project_by_key[key]
            work = _plain_policy_json(work_policies[key])
            source = {field: copy.deepcopy(work.get(field)) for field in _WORK_FIELDS}
            if (source["work_key"] != key or source["project_id"] != project_id
                    or (observation and (source["policy_id"] != safe_projects[project_id].get("policy_id")
                                         or source["policy_sha256"] != safe_projects[project_id].get("sha256")))
                    or verify_work_policy(copy.deepcopy(source)) is not True):
                raise ValueError("trusted work policy evidence is unavailable")
            rows = _candidate_rows(conn, key)
            blockers = _stateless_candidate_blockers(rows, project_id,
                now=float(clock()), project_read_only=engine_policies[project_id]["read_only"])
            prior = source["blockers"]
            source["blockers"] = list(prior) + blockers if isinstance(prior, (list, tuple)) else blockers if prior is None else prior
            if not blockers and (not observation or not source["blockers"]):
                ready_candidates += 1
            records.append(source)
        expected = {row["work_key"]: row for row in records}
        report = inventory_portfolio(keys, records, safe_projects,
            policy_verifier=lambda policy: policy == safe_projects.get(policy.get("project_id")),
            record_verifier=lambda record, _policy: record == expected.get(record.get("work_key")),
            starvation_seconds=starvation_seconds, observation_only=observation)
        if observation and (report["coverage"]["ranked_keys"] != 27
                            or report["coverage"]["skipped_keys"] != 0):
            raise ValueError("observation portfolio ranking is incomplete")
        # A verifier can allow a WAL writer to commit while the inventory
        # transaction still sees its original snapshot. End that snapshot
        # before final authorization and Engine policy checks. No report
        # escapes until all checks in the fresh snapshot succeed.
        conn.execute("ROLLBACK")
        conn.execute("BEGIN")
        if observation:
            stateless_shift.verify_observation_invocation(conn, invocation, token, clock=clock)
            fresh_scope = _rows(conn, "SELECT work_key,project_id FROM stateless_observation_keys WHERE identity_id=? ORDER BY work_key",
                                (invocation.identity_id,))
            if {row["work_key"]: row["project_id"] for row in fresh_scope} != project_by_key or len(fresh_scope) != len(keys):
                raise ValueError("observation grant changed during inventory read")
            fresh_grant = _rows(conn, "SELECT scope_sha256 FROM stateless_observation_grants WHERE identity_id=?",
                                (invocation.identity_id,))
            if len(fresh_grant) != 1 or fresh_grant[0]["scope_sha256"] != scope_digest:
                raise ValueError("observation grant changed during inventory read")
        else:
            fresh_scope = _rows(conn, "SELECT work_key FROM stateless_shift_scopes WHERE identity_id=? AND project_id=? ORDER BY work_key",
                                (invocation.identity_id, invocation.project_id))
            if [row["work_key"] for row in fresh_scope] != keys:
                raise ValueError("stateless scope changed during inventory read")
            for key in keys:
                stateless_shift.verify_invocation(conn, invocation.identity_id, token, invocation, key, clock=clock)
        for project_id in safe_projects:
            current = _rows(conn, "SELECT policy FROM projects WHERE id=?", (project_id,))
            if (len(current) != 1 or not isinstance(current[0]["policy"], str)
                    or hashlib.sha256(current[0]["policy"].encode()).hexdigest()
                    != safe_projects[project_id]["engine_policy_sha256"]):
                raise ValueError("project policy changed during inventory read")
        return {"report": report,
                "summary": summarize_portfolio(report, project_by_key=project_by_key),
                "provenance": {"registry": "stateless_observation_keys" if observation else "stateless_shift_scopes", "project_policy": "projects.policy+bound_policy_evidence",
                               "readiness": "tasks+submission_attestations+workflows+dispatch_intents+control",
                               "selection": "work_policy_evidence+neutral_ranking", "execution_id": invocation.execution_id,
                               "fencing_token": invocation.fencing_token,
                               **({"scope_sha256": scope_digest} if observation else {})},
                "metrics": {"discovered_keys": len(keys), "authorized_keys": len(keys),
                            "project_policies_bound": len(safe_projects), "work_policies_verified": len(keys),
                            "ready_candidates": ready_candidates, "ranked_keys": report["coverage"]["ranked_keys"],
                            "blocked_or_skipped_keys": report["coverage"]["skipped_keys"] +
                                (sum(bool(row["execution_blockers"]) for row in report["ranked"])
                                 if observation else 0),
                            "starvation_risk_keys": len(report["coverage"]["starvation_risk_keys"])}}
    except sqlite3.Error as exc:
        raise ValueError("stateless registry schema or read is unavailable") from exc
    finally:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        conn.row_factory = prior_row_factory


def _stateless_candidate_blockers(rows: list[dict[str, Any]], project_id: str, *,
                                  now: float, project_read_only: bool) -> list[str]:
    """Inspect Engine readiness without requiring a legacy owner or generation."""
    if not rows:
        return ["missing_evidence"]
    if any(row["status"] == "needs_review" or row["dispatch_state"] == "ambiguous" for row in rows):
        return ["ambiguous"]
    if any(type(row["attempts"]) is not int or row["attempts"] > 0 or row["dispatch_state"] is not None
           for row in rows):
        return ["attempted"]
    reasons: set[str] = set()
    for row in rows:
        if row["source"] != "trusted_local_submit" or row["task_project"] != project_id:
            reasons.add("missing_evidence")
        elif row["status"] == "awaiting_approval" or row["approval_required"] != 0:
            reasons.add("approval_required")
        elif row["status"] != "ready" or row["task_supervisor"] is not None or row["linked_task"] is not None:
            reasons.add("not_ready")
        elif type(row["available_at"]) not in (int, float) or not math.isfinite(row["available_at"]) or row["available_at"] > now:
            reasons.add("not_ready")
        elif (row["workflow_project"] != project_id or row["workflow_state"] != "active"
              or type(row["deadline"]) not in (int, float) or not math.isfinite(row["deadline"])
              or row["deadline"] <= now or type(row["max_tasks"]) is not int
              or type(row["dispatch_count"]) is not int or row["dispatch_count"] >= row["max_tasks"]):
            reasons.add("budget_exhausted")
        elif row["parent_task_id"] is not None and row["parent_status"] != "succeeded":
            reasons.add("dependency_blocked")
        elif (row["read_only"] not in (0, 1) or (project_read_only and row["read_only"] != 1)
              or (row["read_only"] == 0 and (type(row["write_expires"]) not in (int, float)
                  or not math.isfinite(row["write_expires"]) or row["write_expires"] <= now))):
            reasons.add("policy_blocked")
        else:
            return []
    return sorted(reasons) if reasons else ["not_ready"]


def _plain_policy_json(value: Any) -> dict[str, Any]:
    """Accept bounded plain JSON policy data, never executable Python objects."""
    nodes = 0
    def plain(item: Any, depth: int) -> bool:
        nonlocal nodes
        nodes += 1
        if depth > 32 or nodes > 8192:
            return False
        if item is None or type(item) in (str, int, bool):
            return True
        if type(item) is float:
            return math.isfinite(item)
        if type(item) is list:
            return all(plain(child, depth + 1) for child in item)
        if type(item) is dict:
            return all(type(key) is str and plain(child, depth + 1)
                       for key, child in item.items())
        return False
    if type(value) is not dict or not plain(value, 0):
        raise ValueError("trusted policy evidence must be a bounded plain JSON object")
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if len(raw.encode("utf-8")) > 65536:
            raise ValueError("trusted policy evidence exceeds the size bound")
        return json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("trusted policy evidence is not bounded plain JSON") from exc
