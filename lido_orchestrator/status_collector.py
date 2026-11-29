"""Bounded, read-only, sanitized operational status snapshot.

Runtime service, boot, and reconciliation observations are caller supplied. This
module never invokes host commands and SQLite activity is never health evidence.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from pathlib import Path
from urllib.parse import quote

SCHEMA_VERSION = 3
SERVICE_STATES = {"active", "inactive", "failed", "unknown"}
PENDING_TASK_STATES = ("ready", "awaiting_approval", "needs_review")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}\Z")
MAX_SUPERVISORS = 500
MAX_WORK = 2000


def _cols(db, table):
    try:
        return {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
    except sqlite3.Error:
        return set()


def _safe_id(value):
    return value if isinstance(value, str) and IDENTIFIER.fullmatch(value) else None


def _observation(value, current, max_age, errors, prefix):
    fields = {"state": "unknown", "observed_at": None, "age_seconds": None, "freshness": "unknown"}
    if not isinstance(value, dict):
        errors.append(prefix + "_missing")
        return fields
    state, stamp = value.get("state"), value.get("observed_at")
    if not isinstance(state, str) or state not in {"healthy", "active", "inactive", "failed", "unknown"} or isinstance(stamp, bool) or not isinstance(stamp, (int, float)):
        errors.append(prefix + "_invalid")
        return fields
    age = current - stamp
    fields.update(state=state, observed_at=stamp, age_seconds=max(0, int(age)) if age >= 0 else None,
                  freshness="fresh" if 0 <= age <= max_age else "stale")
    if fields["freshness"] == "stale": errors.append(prefix + "_stale")
    return fields


def collect_status(database, service_observation=None, *, reconciliation_observation=None,
                   boot_observation=None, now=None, stale_after_seconds=3600,
                   lease_stale_after_seconds=10800, lease_inactive_after_seconds=21600,
                   lease_orphan_after_seconds=86400):
    current = time.time() if now is None else float(now)
    errors = []
    service = _observation(service_observation, current, stale_after_seconds, errors, "service")
    service["boot_enabled"] = None
    service["restart_count"] = None
    if isinstance(service_observation, dict) and isinstance(service_observation.get("boot_enabled"), bool):
        service["boot_enabled"] = service_observation["boot_enabled"]
    elif isinstance(service_observation, dict): errors.append("service_boot_invalid")
    if isinstance(service_observation, dict):
        restart_count = service_observation.get("restart_count")
        if isinstance(restart_count, int) and not isinstance(restart_count, bool) and restart_count >= 0:
            service["restart_count"] = restart_count
        elif restart_count is not None:
            errors.append("service_restart_count_invalid")
    boot = _observation(boot_observation, current, stale_after_seconds, errors, "boot_observation")
    boot["enabled"] = boot_observation.get("enabled") if isinstance(boot_observation, dict) and isinstance(boot_observation.get("enabled"), bool) else None
    if isinstance(boot_observation, dict) and boot["enabled"] is None: errors.append("boot_observation_invalid")
    reconciliation = _observation(reconciliation_observation, current, stale_after_seconds, errors, "reconciliation")
    reconciliation.update(last_success_at=None, cycle_count=None, version=None)
    if isinstance(reconciliation_observation, dict):
        stamp = reconciliation_observation.get("last_success_at")
        count = reconciliation_observation.get("cycle_count")
        version = reconciliation_observation.get("version")
        if isinstance(stamp, (int, float)) and not isinstance(stamp, bool) and stamp <= current: reconciliation["last_success_at"] = stamp
        elif stamp is not None: errors.append("reconciliation_success_invalid")
        if isinstance(count, int) and not isinstance(count, bool) and count >= 0: reconciliation["cycle_count"] = count
        if _safe_id(version): reconciliation["version"] = version
        if reconciliation["state"] in {"healthy", "active"}:
            success = reconciliation["last_success_at"]
            if success is None:
                reconciliation["state"] = "unknown"
                errors.append("reconciliation_success_missing")
            elif current - success > stale_after_seconds:
                reconciliation["state"] = "unknown"
                reconciliation["freshness"] = "stale"
                errors.append("reconciliation_success_stale")
    result = {"schema_version": SCHEMA_VERSION, "observed_at": current,
              "service": service, "boot": boot, "reconciliation": reconciliation,
              "database": {"last_mutation_at": None, "last_mutation_age_seconds": None},
              "pending_counts": {}, "supervisors": [], "event_integration": "unknown", "errors": errors}
    try:
        uri = "file:" + quote(str(Path(database).absolute()), safe="/") + "?mode=ro"
        db = sqlite3.connect(uri, uri=True, timeout=1)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
    except (OSError, sqlite3.Error, ValueError):
        errors.append("database_unavailable"); return result
    try:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"tasks", "supervisors"} <= tables or not {"id", "status"} <= _cols(db, "tasks") or "id" not in _cols(db, "supervisors"):
            errors.append("database_schema_unsupported"); return result
        tc, sc = _cols(db, "tasks"), _cols(db, "supervisors")
        for row in db.execute("SELECT status,count(*) AS n FROM tasks GROUP BY status"):
            if _safe_id(row["status"]): result["pending_counts"][row["status"]] = row["n"]
        # DB mutation is activity only; it says nothing about service or loop health.
        stamps = []
        for table, col in (("tasks", "updated"), ("events", "received")):
            if table in tables and col in _cols(db, table):
                v = db.execute(f"SELECT max({col}) FROM {table}").fetchone()[0]
                if isinstance(v, (int, float)): stamps.append(v)
        if stamps:
            result["database"].update(last_mutation_at=max(stamps), last_mutation_age_seconds=max(0, int(current-max(stamps))))
        legacy = {}
        legacy_available = "responsibility_legacy" in tables and {"supervisor_id", "inventory_state"} <= _cols(db, "responsibility_legacy")
        if legacy_available:
            legacy = {r["supervisor_id"]: r["inventory_state"] for r in db.execute("SELECT supervisor_id,inventory_state FROM responsibility_legacy")}
        else:
            errors.append("responsibility_registry_unavailable")
        registered_projects = set()
        if "projects" in tables and "id" in _cols(db, "projects"):
            registered_projects = {r[0] for r in db.execute("SELECT id FROM projects") if _safe_id(r[0])}
        owners = {}
        owner_rows = 0
        if "responsibility_owners" in tables and {"work_key", "supervisor_id", "generation"} <= _cols(db, "responsibility_owners"):
            for row in db.execute("SELECT work_key,supervisor_id,generation FROM responsibility_owners LIMIT ?", (MAX_WORK,)):
                owner_rows += 1
                owners.setdefault(row["supervisor_id"], []).append(row)
            if db.execute("SELECT 1 FROM responsibility_owners LIMIT 1 OFFSET ?", (MAX_WORK,)).fetchone():
                owner_rows += 1
        if owner_rows > MAX_WORK: errors.append("responsibility_inventory_truncated")
        supervisors = db.execute("SELECT * FROM supervisors ORDER BY id LIMIT ?", (MAX_SUPERVISORS+1,)).fetchall()
        if len(supervisors) > MAX_SUPERVISORS: errors.append("supervisor_inventory_truncated")
        ids = [r["id"] for r in supervisors[:MAX_SUPERVISORS]]
        responsibility_cols = _cols(db, "responsibilities") if "responsibilities" in tables else set()
        for sr in supervisors[:MAX_SUPERVISORS]:
            s = dict(sr); sid = _safe_id(s.get("id"))
            if sid is None: errors.append("supervisor_identifier_invalid"); continue
            generation = s.get("generation") if isinstance(s.get("generation"), int) else None
            hb = s.get("heartbeat") if isinstance(s.get("heartbeat"), (int,float)) else s.get("created") if isinstance(s.get("created"),(int,float)) else None
            age = max(0, int(current-hb)) if hb is not None and current >= hb else None
            life = s.get("lifecycle") if s.get("lifecycle") in {"active","stale","inactive","orphaned","suspended","completed","deboarded"} else "unknown"
            if s.get("revoked") is not None: life = "deboarded"
            elif life in {"active", "stale", "inactive", "orphaned"}:
                if age is None: life = "unknown"
                else: life = "orphaned" if age >= lease_orphan_after_seconds else "inactive" if age >= lease_inactive_after_seconds else "stale" if age >= lease_stale_after_seconds else "active"
            works=[]
            for item in owners.get(s["id"], []):
                key=item["work_key"]
                conflict = False
                if {"work_key", "supervisor_id"} <= responsibility_cols:
                    conflict = db.execute("SELECT count(DISTINCT supervisor_id)>1 FROM responsibilities WHERE work_key=?", (key,)).fetchone()[0] == 1
                # Engine issue claims have a distinct canonical form. Expose only
                # validated host/path/number, never the description or raw key.
                issue = re.fullmatch(r"repo:([a-z0-9.-]+(?::[0-9]{1,5})?)/([a-z0-9._/-]+)#issue:([1-9][0-9]{0,17})", key) if isinstance(key,str) else None
                if issue and generation is not None and item["generation"] == generation and not any(part in (".", "..") for part in issue.group(2).split("/")):
                    works.append({"kind":"issue","repository":issue.group(1)+"/"+issue.group(2),"issue":int(issue.group(3)),"generation":item["generation"],"conflict":conflict})
                    continue
                # Project is part of the explicit normalized declaration, not
                # necessarily the supervisor's home project. Resolve against
                # registered project IDs and withhold ambiguous colon prefixes.
                matches = []
                if isinstance(key, str) and key.startswith("work:") and generation is not None and item["generation"] == generation:
                    for project_id in registered_projects:
                        prefix = "work:" + project_id.casefold() + ":"
                        work_id = key[len(prefix):] if key.startswith(prefix) else None
                        if work_id and _safe_id(work_id): matches.append((project_id, work_id))
                if len(matches) == 1:
                    project, work_id = matches[0]
                    works.append({"kind":"work","project":project,"work_id":work_id,"generation":item["generation"],"conflict":conflict})
                else: errors.append("responsibility_identifier_unmapped")
            current_tasks = {"running": None, "attempted": None, "dispatch_intents": None,
                             "pending_counts": None, "process_liveness": "unknown"}
            if {"supervisor_id","supervisor_generation","status"} <= tc and generation is not None:
                fence=(s["id"],generation)
                current_tasks["running"]=db.execute("SELECT count(*) FROM tasks WHERE supervisor_id=? AND supervisor_generation=? AND status='running'",fence).fetchone()[0]
                current_tasks["pending_counts"] = {state: db.execute(
                    "SELECT count(*) FROM tasks WHERE supervisor_id=? AND supervisor_generation=? AND status=?",
                    (*fence, state)).fetchone()[0] for state in PENDING_TASK_STATES}
                if "attempts" in tc: current_tasks["attempted"]=db.execute("SELECT count(*) FROM tasks WHERE supervisor_id=? AND supervisor_generation=? AND attempts>0",fence).fetchone()[0]
                if "dispatch_intents" in tables and "id" in tc:
                    current_tasks["dispatch_intents"]=db.execute("SELECT count(*) FROM dispatch_intents d JOIN tasks t ON t.id=d.task_id WHERE t.supervisor_id=? AND t.supervisor_generation=?",fence).fetchone()[0]
            else: errors.append("task_generation_fence_unavailable")
            legacy_state = legacy.get(s["id"]) if legacy_available else "unavailable"
            if legacy_available and legacy_state is None:
                legacy_state = "declared"
            elif legacy_available and legacy_state not in {"unmapped", "reviewed"}:
                legacy_state = "unknown"
                errors.append("responsibility_registry_invalid")
            result["supervisors"].append({"supervisor_id":sid,"project":_safe_id(s.get("project_id")),"generation":generation,
                "lifecycle":life,"heartbeat_age_seconds":age,"legacy_unmapped":legacy_state == "unmapped" if legacy_available else None,
                "legacy_inventory":legacy_state,
                "responsibilities":works,"task_evidence":current_tasks})
        # Native provider/event integrations do not exist in this package. A
        # configured recipient is not evidence of a native integration.
        result["event_integration"] = "not_implemented"
    except sqlite3.Error:
        errors.append("database_read_failed")
    finally: db.close()
    return result


def main():
    import argparse, sys
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db",required=True)
    parser.add_argument("--observation-stdin", "--service-observation-stdin", dest="observation_stdin", action="store_true", required=True,
                        help="read JSON {service,reconciliation,boot} observations from stdin (legacy service-only object also accepted)")
    parser.add_argument("--publish-directory", help="opt in to atomic schema-v3 publication in this fixed, owned directory")
    args=parser.parse_args()
    try: observation=json.load(sys.stdin)
    except Exception: observation=None
    if isinstance(observation, dict) and any(key in observation for key in ("service", "reconciliation", "boot")):
        service, reconciliation, boot = observation.get("service"), observation.get("reconciliation"), observation.get("boot")
    else:
        service, reconciliation, boot = observation, None, None
    snapshot = collect_status(args.db, service, reconciliation_observation=reconciliation,
                              boot_observation=boot)
    if args.publish_directory is not None:
        from .status_publisher import SnapshotDurabilityUncertain, SnapshotPublicationError, publish_snapshot
        try:
            publish_snapshot(snapshot, args.publish_directory)
        except SnapshotDurabilityUncertain:
            print("status snapshot commit or durability is uncertain; inspect it before retrying", file=sys.stderr)
            raise SystemExit(3)
        except (SnapshotPublicationError, OSError):
            parser.error("status snapshot was not replaced; publication refused")
    print(json.dumps(snapshot, sort_keys=True))


if __name__ == "__main__": main()
