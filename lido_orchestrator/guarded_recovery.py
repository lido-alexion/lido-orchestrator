"""One-target trusted-local release QA credential recovery.

The receipt is the durable forward-repair source. A caller must retain it and
inspect the exact database/file binding after an uncertain filesystem or commit
result; this module never restores a previous token or invents a new one on retry.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import stat
import time
import uuid
from pathlib import Path

TARGET = "lido-release-qa-supervisor"
SOURCE_GENERATION = 2
DEST_GENERATION = 3
TOKEN_NAME = "lido-release-qa-supervisor.token"
CORE_WORK_KEY = "repo:github.com/lido-alexion/lido-orchestrator#issue:26"
CORE_OWNER = "lido-core-delivery"
CORE_GRANT = {"work_key": CORE_WORK_KEY, "owner_id": CORE_OWNER, "owner_generation": 4}
BASELINE_EXCLUDED = frozenset({"guarded_recovery", "guarded_recovery_release_reviews", "guarded_recovery_owner_approvals", "sqlite_sequence"})
MAX_BASELINE_ROWS = 50_000
MAX_BASELINE_BYTES = 16 * 1024 * 1024

QUARANTINE_COLUMNS = (
    ("action_key", "TEXT", 0, 1), ("work_key", "TEXT", 1, 0),
    ("owner_id", "TEXT", 1, 0), ("owner_generation", "INTEGER", 1, 0),
    ("resolver_id", "TEXT", 1, 0), ("resolver_generation", "INTEGER", 1, 0),
    ("resolver_execution_fence", "TEXT", 1, 0), ("original_json", "TEXT", 1, 0),
    ("original_sha256", "TEXT", 1, 0), ("authorization_ref", "TEXT", 1, 0),
    ("authorization_reason", "TEXT", 1, 0), ("reason_code", "TEXT", 1, 0),
    ("quarantined_at", "REAL", 1, 0), ("manifest_sha256", "TEXT", 1, 0),
)
QUARANTINE_TRIGGERS = {
    "supervisor_pool_action_quarantine_no_delete": "CREATE TRIGGER supervisor_pool_action_quarantine_no_delete BEFORE DELETE ON supervisor_pool_action_quarantine BEGIN SELECT RAISE(ABORT,'action quarantine is append-only'); END",
    "supervisor_pool_action_quarantine_no_replace": "CREATE TRIGGER supervisor_pool_action_quarantine_no_replace BEFORE INSERT ON supervisor_pool_action_quarantine WHEN EXISTS(SELECT 1 FROM supervisor_pool_action_quarantine WHERE action_key=NEW.action_key) BEGIN SELECT RAISE(ABORT,'action quarantine key already exists'); END",
    "supervisor_pool_action_quarantine_no_update": "CREATE TRIGGER supervisor_pool_action_quarantine_no_update BEFORE UPDATE ON supervisor_pool_action_quarantine BEGIN SELECT RAISE(ABORT,'action quarantine is append-only'); END",
}


def _verify_quarantine_schema(conn: sqlite3.Connection) -> None:
    columns = tuple((row[1], row[2], row[3], row[5]) for row in
                    conn.execute("PRAGMA table_info(supervisor_pool_action_quarantine)"))
    if columns != QUARANTINE_COLUMNS:
        raise ValueError("actual action quarantine table schema differs")
    triggers = dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger' AND tbl_name='supervisor_pool_action_quarantine'"))
    normalize = lambda sql: " ".join(sql.split())
    if (set(triggers) != set(QUARANTINE_TRIGGERS)
            or any(normalize(triggers[name]) != normalize(expected)
                   for name, expected in QUARANTINE_TRIGGERS.items())):
        raise ValueError("actual action quarantine append-only triggers differ")


def snapshot_baseline(conn: sqlite3.Connection, *, core_grant: dict,
                      operator_state_dir: str | Path, evidence_dir: str | Path) -> dict:
    """Hash complete real-schema table contents for an independently approved preimage."""
    tables = {}
    definitions = [row for row in conn.execute("SELECT name,sql FROM sqlite_master WHERE type='table' ORDER BY name")
                   if row[0] not in BASELINE_EXCLUDED and not row[0].startswith("sqlite_")]
    if len(definitions) > 128:
        raise ValueError("frozen database baseline exceeds table budget")
    total_rows = total_bytes = 0
    for name, definition in definitions:
        # Names come only from sqlite_master; quote embedded double quotes.
        quoted = '"' + name.replace('"', '""') + '"'
        records = []
        for row in conn.execute(f"SELECT * FROM {quoted}"):
            record = json.dumps(dict(row), sort_keys=True, separators=(",", ":"),
                                default=lambda value: {"blob_hex": value.hex()} if isinstance(value, bytes) else str(value))
            total_rows += 1
            total_bytes += len(record.encode())
            if total_rows > MAX_BASELINE_ROWS or total_bytes > MAX_BASELINE_BYTES:
                raise ValueError("frozen database baseline exceeds row or byte budget")
            records.append(record)
        records.sort()
        tables[name] = {"rows": len(records),
                        "schema_sha256": hashlib.sha256((definition or "").encode()).hexdigest(),
                        "sha256": hashlib.sha256(("\n".join(records) + "\n").encode()).hexdigest()}
    return {"schema": 1, "tables": tables, "core_grant": core_grant,
            "operator_state_dir": str(Path(operator_state_dir).absolute()),
            "evidence_dir": str(Path(evidence_dir).absolute())}


def _verify_baseline(conn: sqlite3.Connection, baseline: dict) -> None:
    if (not isinstance(baseline, dict) or set(baseline) != {"schema", "tables", "core_grant", "operator_state_dir", "evidence_dir"}
            or baseline["schema"] != 1 or baseline["core_grant"] != CORE_GRANT
            or not isinstance(baseline["operator_state_dir"], str)
            or not isinstance(baseline["evidence_dir"], str)
            or not Path(baseline["operator_state_dir"]).is_absolute()
            or not Path(baseline["evidence_dir"]).is_absolute()):
        raise ValueError("approved frozen baseline required")
    if snapshot_baseline(conn, core_grant=baseline["core_grant"],
                         operator_state_dir=baseline["operator_state_dir"],
                         evidence_dir=baseline["evidence_dir"]) != baseline:
        raise ValueError("approved frozen database baseline differs")


def initialize(conn: sqlite3.Connection) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS guarded_recovery(
      supervisor_id TEXT PRIMARY KEY REFERENCES supervisors(id),
      generation INTEGER NOT NULL, receipt_id TEXT NOT NULL UNIQUE,
      token_hash TEXT NOT NULL, credential_path TEXT NOT NULL,
      preimage_sha256 TEXT NOT NULL,
      core_work_key TEXT NOT NULL, core_owner_id TEXT NOT NULL,
      core_owner_generation INTEGER NOT NULL,
      state TEXT NOT NULL CHECK(state IN ('active','released')),
      actor TEXT NOT NULL, created REAL NOT NULL,
      released REAL, reviewer TEXT, release_reason TEXT);
    CREATE TABLE IF NOT EXISTS guarded_recovery_release_reviews(
      receipt_id TEXT PRIMARY KEY, supervisor_id TEXT NOT NULL REFERENCES supervisors(id),
      generation INTEGER NOT NULL, token_hash TEXT NOT NULL,
      reviewer TEXT NOT NULL, reason TEXT NOT NULL, reviewed REAL NOT NULL,
      work_key TEXT NOT NULL, owner_id TEXT NOT NULL, owner_generation INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS guarded_recovery_owner_approvals(
      receipt_id TEXT PRIMARY KEY, supervisor_id TEXT NOT NULL REFERENCES supervisors(id),
      generation INTEGER NOT NULL, token_hash TEXT NOT NULL,
      work_key TEXT NOT NULL, owner_id TEXT NOT NULL, owner_generation INTEGER NOT NULL,
      reviewed REAL NOT NULL, approved REAL NOT NULL,
      approval_reference TEXT NOT NULL, reason TEXT NOT NULL);
    CREATE TRIGGER IF NOT EXISTS guarded_recovery_supervisor_update
    BEFORE UPDATE ON supervisors
    WHEN OLD.id='lido-release-qa-supervisor'
      AND EXISTS (SELECT 1 FROM guarded_recovery g WHERE g.supervisor_id=OLD.id AND g.state='active')
      AND (NEW.id IS NOT OLD.id OR NEW.project_id IS NOT OLD.project_id
        OR NEW.worker_id IS NOT OLD.worker_id OR NEW.token_hash IS NOT OLD.token_hash
        OR NEW.generation IS NOT OLD.generation OR NEW.lifecycle IS NOT OLD.lifecycle
        OR NEW.revoked IS NOT OLD.revoked OR NEW.created IS NOT OLD.created)
    BEGIN SELECT RAISE(ABORT,'guarded release QA lifecycle is protected'); END;
    CREATE TRIGGER IF NOT EXISTS guarded_recovery_supervisor_delete
    BEFORE DELETE ON supervisors
    WHEN OLD.id='lido-release-qa-supervisor'
      AND EXISTS (SELECT 1 FROM guarded_recovery g WHERE g.supervisor_id=OLD.id AND g.state='active')
    BEGIN SELECT RAISE(ABORT,'guarded release QA deletion is protected'); END;
    CREATE TRIGGER IF NOT EXISTS guarded_recovery_owner_change
    BEFORE UPDATE ON responsibility_owners
    WHEN OLD.supervisor_id='lido-release-qa-supervisor'
      AND EXISTS (SELECT 1 FROM guarded_recovery g WHERE g.supervisor_id=OLD.supervisor_id AND g.state='active')
    BEGIN SELECT RAISE(ABORT,'guarded release QA ownership is protected'); END;
    CREATE TRIGGER IF NOT EXISTS guarded_recovery_owner_delete
    BEFORE DELETE ON responsibility_owners
    WHEN OLD.supervisor_id='lido-release-qa-supervisor'
      AND EXISTS (SELECT 1 FROM guarded_recovery g WHERE g.supervisor_id=OLD.supervisor_id AND g.state='active')
    BEGIN SELECT RAISE(ABORT,'guarded release QA ownership is protected'); END;
    """)


def _directory(path: str | Path) -> tuple[int, Path]:
    directory = Path(path).absolute()
    if directory.resolve(strict=True) != directory:
        raise ValueError("credential directory path must contain no symlinks")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    mode = os.fstat(fd)
    if mode.st_uid != os.getuid() or stat.S_IMODE(mode.st_mode) != 0o700:
        os.close(fd)
        raise ValueError("credential directory must be current-user owned and mode 0700")
    return fd, directory


def _write_new(dirfd: int, name: str, contents: bytes) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dirfd)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(contents)
            stream.flush()
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(dirfd)


def _read_private(dirfd: int, name: str, *, limit: int) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dirfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > limit:
            raise ValueError("credential file protection or size rejected")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read(limit + 1)
    finally:
        os.close(fd)


def _fsync_private(dirfd: int, name: str, expected: bytes) -> None:
    if _read_private(dirfd, name, limit=len(expected)) != expected:
        raise ValueError("retained private evidence binding differs")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dirfd)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(dirfd)


def _receipt(dirfd: int, receipt_id: str) -> dict:
    if not isinstance(receipt_id, str) or len(receipt_id) != 32 or any(c not in "0123456789abcdef" for c in receipt_id):
        raise ValueError("invalid receipt id")
    data = json.loads(_read_private(dirfd, f"receipt-{receipt_id}.json", limit=2048))
    if (not isinstance(data, dict) or set(data) != {"receipt_id", "supervisor_id", "source_generation", "source_token_hash", "baseline_sha256", "token", "token_hash"}
            or data["receipt_id"] != receipt_id or data["supervisor_id"] != TARGET
            or data["source_generation"] != SOURCE_GENERATION
            or not isinstance(data["token"], str) or not 32 <= len(data["token"]) <= 1024
            or hashlib.sha256(data["token"].encode()).hexdigest() != data["token_hash"]):
        raise ValueError("staged receipt binding rejected")
    return data


def _token_binding(dirfd: int, name: str, digest: str) -> bool:
    try:
        current = _read_private(dirfd, name, limit=1025)
    except FileNotFoundError:
        return False
    return (current.endswith(b"\n") and current.count(b"\n") == 1
            and hashlib.sha256(current[:-1]).hexdigest() == digest)


def recover(engine, *, credential_dir: str | Path, evidence_dir: str | Path, baseline: dict,
            old_runtime_stopped_reviewed: bool, actor: str, repair_approval: dict | None = None,
            receipt_id: str | None = None, deadline_seconds: int = 30,
            monotonic=time.monotonic, fault_hook=None) -> dict:
    if not isinstance(actor, str) or not actor.strip() or len(actor) > 200:
        raise ValueError("trusted-local actor required")
    if old_runtime_stopped_reviewed is not True:
        raise ValueError("reviewed stop of every legacy reaper and writer is required")
    if type(deadline_seconds) is not int or not 1 <= deadline_seconds <= 60:
        raise ValueError("recovery deadline must be 1..60 seconds")
    deadline = monotonic() + deadline_seconds
    baseline_hash = hashlib.sha256(json.dumps(baseline, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    dirfd, directory = _directory(credential_dir)
    if directory.name != "operator-state":
        os.close(dirfd)
        raise ValueError("canonical operator-state directory required")
    try:
        evidence_fd, evidence_directory = _directory(evidence_dir)
    except BaseException:
        os.close(dirfd)
        raise
    try:
        if evidence_directory == directory:
            raise ValueError("independently controlled evidence directory required")
        if (baseline.get("operator_state_dir") != str(directory)
                or baseline.get("evidence_dir") != str(evidence_directory)):
            raise ValueError("credential and evidence paths differ from approved preimage")
        own_stat, evidence_stat = os.fstat(dirfd), os.fstat(evidence_fd)
        if (own_stat.st_dev, own_stat.st_ino) == (evidence_stat.st_dev, evidence_stat.st_ino):
            raise ValueError("evidence directory must be distinct from operator state")
        new_receipt = receipt_id is None
        if new_receipt:
            if repair_approval is not None:
                raise ValueError("fresh recovery cannot use a repair authorization")
            receipt_id = uuid.uuid4().hex
            token = secrets.token_urlsafe(48)
            receipt = {"receipt_id": receipt_id, "supervisor_id": TARGET,
                       "source_generation": SOURCE_GENERATION, "token": token,
                       "token_hash": hashlib.sha256(token.encode()).hexdigest(),
                       "baseline_sha256": baseline_hash,
                       "source_token_hash": ""}
        else:
            receipt = _receipt(evidence_fd, receipt_id)
            if receipt["baseline_sha256"] != baseline_hash:
                raise ValueError("retained receipt baseline binding differs")
            if (not isinstance(repair_approval, dict)
                    or set(repair_approval) != {"decision", "receipt_id", "source_token_hash",
                                               "token_hash", "baseline_sha256", "owner_approval_reference"}
                    or repair_approval["decision"] != "forward_repair"
                    or any(repair_approval[key] != receipt[key] for key in
                           ("receipt_id", "source_token_hash", "token_hash", "baseline_sha256"))
                    or not isinstance(repair_approval["owner_approval_reference"], str)
                    or not 1 <= len(repair_approval["owner_approval_reference"].strip()) <= 200):
                raise ValueError("separate owner-authorized exact-receipt forward repair required")
            _fsync_private(evidence_fd, f"receipt-{receipt_id}.json",
                           json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode())
        path = str(directory / TOKEN_NAME)
        conn = engine.db
        # SQLite's lock wait is kept within the operation's wall-clock budget.
        conn.execute(f"PRAGMA busy_timeout={min(30000, deadline_seconds * 1000)}")
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                if monotonic() >= deadline:
                    raise TimeoutError("recovery deadline expired after writer lock")
                row = conn.execute("SELECT * FROM supervisors WHERE id=?", (TARGET,)).fetchone()
                guard = conn.execute("SELECT * FROM guarded_recovery WHERE supervisor_id=?", (TARGET,)).fetchone()
                if guard is not None:
                    if (guard["state"] == "active" and guard["generation"] == DEST_GENERATION
                            and guard["receipt_id"] == receipt_id and guard["token_hash"] == receipt["token_hash"]
                            and guard["credential_path"] == path and row is not None
                            and row["generation"] == DEST_GENERATION and row["token_hash"] == receipt["token_hash"]
                            and _token_binding(dirfd, TOKEN_NAME, receipt["token_hash"])):
                        conn.execute("ROLLBACK")
                        return {"state": "bound", "receipt_id": receipt_id, "supervisor_id": TARGET,
                                "generation": DEST_GENERATION, "credential_path": path}
                    raise ValueError("recovery guard or credential binding differs; inspect retained receipt")
                now = engine.clock()
                _verify_baseline(conn, baseline)
                _verify_quarantine_schema(conn)
                if conn.execute("SELECT 1 FROM tasks WHERE status IS NULL OR status NOT IN ('succeeded','dry_run','cancelled') LIMIT 1").fetchone():
                    raise ValueError("nonterminal task blocks guarded recovery even with approved preimage")
                checkpoint = conn.execute("SELECT revision FROM supervisor_pool_checkpoints WHERE work_key=?",
                                          (CORE_WORK_KEY,)).fetchone()
                # Preserve the entire approved table preimage, but classify only
                # unquarantined active claims. Canonical owner and acting identity
                # are separate; a legacy fence is execution-id:monotonic-token.
                claim_shapes = [tuple(item) for item in conn.execute("""
                    SELECT a.work_key,a.owner_id,a.owner_generation,a.supervisor_id,
                           a.generation,r.fencing_token,
                           a.expires<=? AND r.lease_until<=?
                    FROM supervisor_pool_action_claims a
                    LEFT JOIN execution_lease_runs r
                      ON a.execution_fence=r.execution_id||':'||CAST(r.fencing_token AS TEXT)
                     AND a.supervisor_id=r.supervisor_id
                     AND a.generation=r.supervisor_generation
                    WHERE a.state='active' AND NOT EXISTS (
                      SELECT 1 FROM supervisor_pool_action_quarantine q
                      WHERE q.action_key=a.action_key)
                    ORDER BY a.action_key""", (now, now))]
                expected_shapes = sorted([
                    (CORE_WORK_KEY, CORE_OWNER, 3, CORE_OWNER, 3, 61, 1),
                    (CORE_WORK_KEY, CORE_OWNER, 3, TARGET, 2, 62, 1),
                    (CORE_WORK_KEY, CORE_OWNER, 3, TARGET, 2, 97, 1)])
                # NULL lease joins must reject rather than raise during sorting.
                exact_claims = (len(claim_shapes) == 3
                    and all(None not in shape for shape in claim_shapes)
                    and sorted(claim_shapes) == expected_shapes)
                core_owner = conn.execute("SELECT supervisor_id,generation FROM responsibility_owners WHERE work_key=?",
                                          (CORE_WORK_KEY,)).fetchone()
                core_registration = conn.execute("SELECT generation FROM supervisors WHERE id=?",
                                                 (CORE_OWNER,)).fetchone()
                if (conn.execute("SELECT COUNT(*) FROM supervisor_pool_action_quarantine").fetchone()[0] != 36
                        or conn.execute("SELECT COUNT(*) FROM supervisor_pool_checkpoints").fetchone()[0] != 27
                        or checkpoint is None or checkpoint[0] != 27
                        or not exact_claims
                        or core_owner is None or tuple(core_owner) != (CORE_OWNER, CORE_GRANT["owner_generation"])
                        or core_registration is None or core_registration["generation"] != CORE_GRANT["owner_generation"]):
                    raise ValueError("exact Epic 26 owner, claims, quarantine, and checkpoint preimage required")
                stop = conn.execute("SELECT value FROM control WHERE key='emergency_stop'").fetchone()
                if stop is None or stop[0] != '0':
                    raise ValueError("approved emergency-stop-off baseline rejected")
                source_lifecycle = row["lifecycle"] if row is not None else None
                source_age = (now - (row["heartbeat"] if row["heartbeat"] is not None else row["created"])
                              if row is not None else None)
                source_age_threshold = (engine.supervisor_inactive_seconds if source_lifecycle == "inactive"
                                        else engine.supervisor_orphan_seconds if source_lifecycle == "orphaned"
                                        else None)
                if (row is None or row["generation"] != SOURCE_GENERATION or row["revoked"] is not None
                        or source_age_threshold is None or source_age < source_age_threshold):
                    raise ValueError("exact generation-2 inactive or orphaned target predicate rejected")
                if new_receipt:
                    receipt["source_token_hash"] = row["token_hash"]
                elif receipt["source_token_hash"] != row["token_hash"]:
                    raise ValueError("retained receipt source binding differs")
                if (conn.execute("SELECT 1 FROM execution_lease_heads WHERE lease_until>? LIMIT 1", (now,)).fetchone()
                        or conn.execute("SELECT 1 FROM execution_lease_runs WHERE state='active' AND lease_until>? LIMIT 1", (now,)).fetchone()):
                    raise ValueError("global execution lease remains live")
                if new_receipt and any(name.startswith("receipt-") for name in os.listdir(evidence_fd)):
                    raise ValueError("retained receipt requires binding-based review; fresh recovery rejected")
                if not _token_binding(evidence_fd, "old-credential.token", row["token_hash"]):
                    raise ValueError("independent old credential backup does not bind exact source")
                old_stat = os.stat("old-credential.token", dir_fd=evidence_fd, follow_symlinks=False)
                try:
                    current_stat = os.stat(TOKEN_NAME, dir_fd=dirfd, follow_symlinks=False)
                except FileNotFoundError:
                    current_stat = None
                if current_stat is not None and (old_stat.st_dev, old_stat.st_ino) == (current_stat.st_dev, current_stat.st_ino):
                    raise ValueError("old credential backup must be independently retained")
                if new_receipt and (directory / TOKEN_NAME).exists() and not _token_binding(dirfd, TOKEN_NAME, row["token_hash"]):
                    raise ValueError("installed credential is not bound to exact source")
                if not new_receipt and (directory / TOKEN_NAME).exists() and not (
                        _token_binding(dirfd, TOKEN_NAME, row["token_hash"])
                        or _token_binding(dirfd, TOKEN_NAME, receipt["token_hash"])):
                    raise ValueError("installed credential differs from source and retained receipt")
                if new_receipt:
                    _write_new(evidence_fd, f"receipt-{receipt_id}.json",
                               json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode())
                    if fault_hook: fault_hook("staged")
                # No database mutation precedes the exact predicate. A precommit
                # file replacement is repairable only from this retained receipt.
                if not _token_binding(dirfd, TOKEN_NAME, receipt["token_hash"]):
                    if fault_hook: fault_hook("pre_rename")
                    temp_name = f"token-{receipt_id}.tmp"
                    try:
                        _write_new(dirfd, temp_name, (receipt["token"] + "\n").encode())
                    except FileExistsError:
                        _fsync_private(dirfd, temp_name, (receipt["token"] + "\n").encode())
                    os.replace(temp_name, TOKEN_NAME, src_dir_fd=dirfd, dst_dir_fd=dirfd)
                    os.fsync(dirfd)
                    if fault_hook: fault_hook("post_rename")
                else:
                    # A prior rename can succeed while its directory fsync fails.
                    # Forward repair must durably bind the installed name too.
                    os.fsync(dirfd)
                if not _token_binding(dirfd, TOKEN_NAME, receipt["token_hash"]):
                    raise ValueError("installed credential binding rejected")
                if monotonic() >= deadline:
                    raise TimeoutError("recovery deadline expired before database mutation")
                changed = conn.execute("""UPDATE supervisors SET generation=?,token_hash=?,heartbeat=?,lifecycle='active',lifecycle_since=?
                    WHERE id=? AND generation=? AND lifecycle=? AND revoked IS NULL
                      AND token_hash=? AND COALESCE(heartbeat,created)<=?""",
                    (DEST_GENERATION, receipt["token_hash"], now, now, TARGET, SOURCE_GENERATION,
                     source_lifecycle, row["token_hash"], now - source_age_threshold))
                if changed.rowcount != 1:
                    raise ValueError("exact target compare-and-set rejected")
                owned = conn.execute("SELECT work_key,description FROM responsibilities WHERE supervisor_id=? AND generation=?",
                                     (TARGET, SOURCE_GENERATION)).fetchall()
                owner_keys = {r[0] for r in conn.execute(
                    "SELECT work_key FROM responsibility_owners WHERE supervisor_id=? AND generation=?",
                    (TARGET, SOURCE_GENERATION))}
                if not owned or owner_keys != {item["work_key"] for item in owned}:
                    raise ValueError("exact target responsibility ownership baseline rejected")
                updated_claims = conn.execute("UPDATE responsibilities SET generation=?,updated=? WHERE supervisor_id=? AND generation=?",
                                              (DEST_GENERATION, now, TARGET, SOURCE_GENERATION))
                updated_owners = conn.execute("UPDATE responsibility_owners SET generation=?,assigned=? WHERE supervisor_id=? AND generation=?",
                                              (DEST_GENERATION, now, TARGET, SOURCE_GENERATION))
                if updated_claims.rowcount != len(owned) or updated_owners.rowcount != len(owned):
                    raise ValueError("exact responsibility rollover compare-and-set rejected")
                for item in owned:
                    conn.execute("INSERT INTO responsibility_history(work_key,supervisor_id,generation,action,description,actor,at) VALUES(?,?,?,'generation_rollover',?,?,?)",
                                 (item["work_key"], TARGET, DEST_GENERATION, item["description"], actor, now))
                core_grant = baseline["core_grant"]
                conn.execute("""INSERT INTO guarded_recovery(
                    supervisor_id,generation,receipt_id,token_hash,credential_path,preimage_sha256,
                    core_work_key,core_owner_id,core_owner_generation,state,actor,created)
                    VALUES(?,?,?,?,?,?,?,?,?,'active',?,?)""",
                    (TARGET, DEST_GENERATION, receipt_id, receipt["token_hash"], path, baseline_hash,
                     core_grant["work_key"], core_grant["owner_id"], core_grant["owner_generation"], actor, now))
                engine._audit("guarded_recovery", TARGET,
                              {"actor": actor, "receipt_id": receipt_id, "generation": DEST_GENERATION,
                               "repair_approval_reference": repair_approval["owner_approval_reference"] if repair_approval else None})
                if fault_hook: fault_hook("pre_commit")
                if monotonic() >= deadline:
                    raise TimeoutError("recovery deadline expired before commit")
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction: conn.execute("ROLLBACK")
                raise
        finally:
            conn.execute("PRAGMA busy_timeout=30000")
        if fault_hook: fault_hook("post_commit")
        if monotonic() >= deadline:
            raise TimeoutError("recovery committed but response deadline expired; inspect retained receipt binding")
        return {"state": "bound", "receipt_id": receipt_id, "supervisor_id": TARGET,
                "generation": DEST_GENERATION, "credential_path": path}
    finally:
        os.close(evidence_fd)
        os.close(dirfd)


def _installed_guard_binding(guard) -> None:
    path = Path(guard["credential_path"])
    if path.name != TOKEN_NAME or path.parent.name != "operator-state":
        raise ValueError("guard does not name canonical installed credential")
    fd, _ = _directory(path.parent)
    try:
        if not _token_binding(fd, TOKEN_NAME, guard["token_hash"]):
            raise ValueError("installed credential does not bind active guard")
    finally:
        os.close(fd)


def _effective_core_grant(engine, work_key: str, core_id: str, core_generation: int):
    from . import supervisor_pool
    owner, grant = supervisor_pool._actor_scope(
        engine.db, TARGET, DEST_GENERATION, work_key,
        now=engine.clock(), stale_seconds=engine.supervisor_stale_seconds)
    if (owner is None or grant is None or owner["owner_id"] != core_id
            or owner["owner_generation"] != core_generation
            or grant["delegate_id"] != TARGET or grant["delegate_generation"] != DEST_GENERATION):
        raise ValueError("exact effective Core grant to QA generation 3 required")
    return owner


def review_release(engine, *, receipt_id: str, reviewer: str, reason: str,
                   token: str, work_key: str, core_id: str, core_generation: int) -> dict:
    if (not reviewer or not reviewer.strip() or not reason or not reason.strip()
            or max(len(reviewer), len(reason)) > 1000):
        raise ValueError("trusted-local reviewer and reason required")
    conn = engine.db
    conn.execute("BEGIN IMMEDIATE")
    try:
        guard = conn.execute("SELECT * FROM guarded_recovery WHERE supervisor_id=? AND state='active'", (TARGET,)).fetchone()
        row = conn.execute("SELECT generation,token_hash FROM supervisors WHERE id=?", (TARGET,)).fetchone()
        if (guard is None or guard["receipt_id"] != receipt_id or row is None
                or row["generation"] != guard["generation"] or row["token_hash"] != guard["token_hash"]):
            raise ValueError("exact active guard binding required for review")
        if (work_key != guard["core_work_key"] or core_id != guard["core_owner_id"]
                or core_generation != guard["core_owner_generation"]):
            raise ValueError("reviewed grant differs from approved recovery guard")
        _installed_guard_binding(guard)
        if (guard["generation"] != DEST_GENERATION or not isinstance(token, str)
                or not hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), guard["token_hash"])):
            raise ValueError("fresh authenticated QA generation-3 credential required")
        _effective_core_grant(engine, work_key, core_id, core_generation)
        now = engine.clock()
        conn.execute("DELETE FROM guarded_recovery_owner_approvals WHERE receipt_id=?", (receipt_id,))
        conn.execute("""INSERT OR REPLACE INTO guarded_recovery_release_reviews
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (receipt_id, TARGET, guard["generation"], guard["token_hash"], reviewer.strip(),
             reason.strip(), now, work_key, core_id, core_generation))
        engine._audit("guarded_recovery_release_reviewed", TARGET,
                      {"receipt_id": receipt_id, "reviewer": reviewer.strip(), "reason": reason.strip(),
                       "authenticated_generation": DEST_GENERATION, "work_key": work_key,
                       "core_id": core_id, "core_generation": core_generation})
        conn.execute("COMMIT")
        return {"state": "reviewed", "receipt_id": receipt_id, "supervisor_id": TARGET}
    except BaseException:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def approve_release(engine, *, receipt_id: str, core_token: str, owner_approval: dict) -> dict:
    if (not isinstance(owner_approval, dict)
            or set(owner_approval) != {"decision", "receipt_id", "preimage_sha256", "qa_token_hash",
                                        "work_key", "core_id", "core_generation", "reviewed_at",
                                        "reviewer", "review_reason", "approval_reference", "reason"}
            or owner_approval["decision"] != "release_guard"
            or any(not isinstance(owner_approval[key], str) or not owner_approval[key].strip()
                   or len(owner_approval[key]) > 1000
                   for key in ("approval_reference", "reason"))):
        raise ValueError("separate exact owner release approval record required")
    conn = engine.db
    conn.execute("BEGIN IMMEDIATE")
    try:
        guard = conn.execute("SELECT * FROM guarded_recovery WHERE supervisor_id=? AND state='active'", (TARGET,)).fetchone()
        review = conn.execute("SELECT * FROM guarded_recovery_release_reviews WHERE receipt_id=?", (receipt_id,)).fetchone()
        target = conn.execute("SELECT generation,token_hash,revoked FROM supervisors WHERE id=?", (TARGET,)).fetchone()
        if (guard is None or guard["receipt_id"] != receipt_id or review is None
                or target is None or target["generation"] != guard["generation"]
                or target["token_hash"] != guard["token_hash"] or target["revoked"] is not None
                or review["supervisor_id"] != TARGET or review["generation"] != guard["generation"]
                or review["token_hash"] != guard["token_hash"]
                or review["work_key"] != guard["core_work_key"]
                or review["owner_id"] != guard["core_owner_id"]
                or review["owner_generation"] != guard["core_owner_generation"]):
            raise ValueError("exact reviewed active guard required for owner approval")
        expected = {"decision": "release_guard", "receipt_id": receipt_id,
                    "preimage_sha256": guard["preimage_sha256"], "qa_token_hash": guard["token_hash"],
                    "work_key": review["work_key"], "core_id": review["owner_id"],
                    "core_generation": review["owner_generation"], "reviewed_at": review["reviewed"],
                    "reviewer": review["reviewer"], "review_reason": review["reason"]}
        if any(owner_approval[key] != value for key, value in expected.items()):
            raise ValueError("owner release approval differs from exact reviewed preimage")
        _installed_guard_binding(guard)
        owner = _effective_core_grant(engine, review["work_key"], review["owner_id"], review["owner_generation"])
        if (not isinstance(core_token, str) or not hmac.compare_digest(
                hashlib.sha256(core_token.encode()).hexdigest(),
                conn.execute("SELECT token_hash FROM supervisors WHERE id=?", (owner["owner_id"],)).fetchone()[0])):
            raise ValueError("Core credential authentication rejected")
        now = engine.clock()
        if now - review["reviewed"] >= engine.supervisor_stale_seconds:
            raise ValueError("independent QA review evidence is stale")
        conn.execute("""INSERT OR REPLACE INTO guarded_recovery_owner_approvals
            VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (receipt_id, TARGET, DEST_GENERATION, guard["token_hash"], review["work_key"],
             owner["owner_id"], owner["owner_generation"], review["reviewed"], now,
             owner_approval["approval_reference"].strip(), owner_approval["reason"].strip()))
        engine._audit("guarded_recovery_owner_approved", TARGET,
                      {"receipt_id": receipt_id, "owner_id": owner["owner_id"],
                       "owner_generation": owner["owner_generation"], "work_key": review["work_key"],
                       "approval_reference": owner_approval["approval_reference"].strip()})
        conn.execute("COMMIT")
        return {"state": "approved", "receipt_id": receipt_id, "supervisor_id": TARGET}
    except BaseException:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def release(engine, *, receipt_id: str, actor: str) -> dict:
    if not actor or not actor.strip() or len(actor) > 1000:
        raise ValueError("trusted-local executor required")
    conn = engine.db
    conn.execute("BEGIN IMMEDIATE")
    try:
        guard = conn.execute("SELECT * FROM guarded_recovery WHERE supervisor_id=? AND state='active'", (TARGET,)).fetchone()
        row = conn.execute("SELECT generation,token_hash FROM supervisors WHERE id=?", (TARGET,)).fetchone()
        review = conn.execute("SELECT * FROM guarded_recovery_release_reviews WHERE receipt_id=?", (receipt_id,)).fetchone()
        approval = conn.execute("SELECT * FROM guarded_recovery_owner_approvals WHERE receipt_id=?", (receipt_id,)).fetchone()
        if (guard is None or guard["receipt_id"] != receipt_id or row is None
                or row["generation"] != guard["generation"] or row["token_hash"] != guard["token_hash"]
                or review is None or review["supervisor_id"] != TARGET
                or review["generation"] != guard["generation"] or review["token_hash"] != guard["token_hash"]
                or approval is None or approval["supervisor_id"] != TARGET
                or approval["generation"] != guard["generation"] or approval["token_hash"] != guard["token_hash"]
                or approval["reviewed"] != review["reviewed"]
                or approval["work_key"] != review["work_key"]
                or approval["owner_id"] != review["owner_id"]
                or approval["owner_generation"] != review["owner_generation"]
                or review["work_key"] != guard["core_work_key"]
                or review["owner_id"] != guard["core_owner_id"]
                or review["owner_generation"] != guard["core_owner_generation"]):
            raise ValueError("exact reviewed and owner-approved guard binding required")
        _installed_guard_binding(guard)
        _effective_core_grant(engine, review["work_key"], review["owner_id"], review["owner_generation"])
        now = engine.clock()
        if (now - review["reviewed"] >= engine.supervisor_stale_seconds
                or now - approval["approved"] >= engine.supervisor_stale_seconds):
            raise ValueError("fresh review and owner approval required")
        conn.execute("UPDATE guarded_recovery SET state='released',released=?,reviewer=?,release_reason=? WHERE supervisor_id=? AND state='active'",
                     (now, review["reviewer"], review["reason"], TARGET))
        engine._audit("guarded_recovery_released", TARGET,
                      {"receipt_id": receipt_id, "actor": actor.strip(), "reviewer": review["reviewer"], "reason": review["reason"]})
        conn.execute("COMMIT")
        return {"state": "released", "receipt_id": receipt_id, "supervisor_id": TARGET}
    except BaseException:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise
