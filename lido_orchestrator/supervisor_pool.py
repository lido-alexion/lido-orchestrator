"""Small authenticated coordination pool over existing responsibility keys.

The pool records scoped grants, factual checkpoints, and action claims. Tasks,
approvals, attempts, dispatch, and canonical responsibility ownership remain
in Engine.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from typing import Any, Callable

from . import supervisor_memory

MAX_POOL_ITEMS = 2000
MAX_ELIGIBLE_TASKS = 50
MAX_CHECKPOINT_BYTES = 16 * 1024
MAX_SUMMARY_CHARS = 4000
ACTION_CLAIM_TTL = 30 * 60
MAX_ACTION_CLAIMS = 2000
MAX_ACTION_RESULT_BYTES = 16 * 1024


def initialize(conn: sqlite3.Connection) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS supervisor_pool_grants(
      work_key TEXT NOT NULL, owner_id TEXT NOT NULL REFERENCES supervisors(id),
      owner_generation INTEGER NOT NULL, delegate_id TEXT NOT NULL REFERENCES supervisors(id),
      delegate_generation INTEGER NOT NULL, created REAL NOT NULL,
      state TEXT NOT NULL CHECK(state IN ('active','revoked')),
      revoked REAL, actor TEXT,
      PRIMARY KEY(work_key,owner_id,owner_generation,delegate_id,delegate_generation));
    CREATE INDEX IF NOT EXISTS supervisor_pool_grant_actor
      ON supervisor_pool_grants(delegate_id,delegate_generation,state,created);
    CREATE TABLE IF NOT EXISTS supervisor_pool_checkpoints(
      work_key TEXT PRIMARY KEY,
      revision INTEGER NOT NULL CHECK(revision > 0), checkpoint_json TEXT NOT NULL,
      checkpoint_sha256 TEXT NOT NULL, summary TEXT NOT NULL,
      writer_id TEXT NOT NULL REFERENCES supervisors(id), writer_generation INTEGER NOT NULL,
      execution_fence TEXT NOT NULL, updated REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS supervisor_pool_action_claims(
      action_key TEXT PRIMARY KEY, work_key TEXT NOT NULL,
      owner_id TEXT NOT NULL REFERENCES supervisors(id), owner_generation INTEGER NOT NULL,
      supervisor_id TEXT NOT NULL REFERENCES supervisors(id), generation INTEGER NOT NULL,
      state TEXT NOT NULL CHECK(state IN ('active','needs_review','released')),
      started REAL NOT NULL, last_activity REAL NOT NULL, expires REAL NOT NULL,
      execution_fence TEXT NOT NULL, result_json TEXT, released REAL);
    CREATE INDEX IF NOT EXISTS supervisor_pool_action_work
      ON supervisor_pool_action_claims(work_key,started,action_key);
    """)


def _validate_action_key(work_key: str, action_key: str) -> None:
    if (not isinstance(work_key, str) or not 1 <= len(work_key) <= 512
            or not isinstance(action_key, str) or len(action_key) > 768
            or not action_key.startswith(work_key + "::action:")
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}",
                                action_key[len(work_key + "::action:"):])):
        raise ValueError("action key must be the canonical work-key::action:<stable-id> form")


def _action_json(result: dict[str, Any]) -> str:
    if (not isinstance(result, dict) or not isinstance(result.get("outcome"), str)
            or result["outcome"] not in ("completed", "not_started", "failed")):
        raise ValueError("action result must be an object with a verified completed, not_started, or failed outcome")
    raw = json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    if len(raw) > MAX_ACTION_RESULT_BYTES:
        raise ValueError("action result exceeds size limit")
    return raw.decode()


def _authorized_action_scope(conn, actor_id, generation, work_key, *, now, stale_seconds):
    owner, _grant = _actor_scope(conn, actor_id, generation, work_key,
                                  now=now, stale_seconds=stale_seconds)
    if owner is None:
        raise ValueError("action work key is not actively owned or explicitly delegated to this supervisor generation")
    return owner


def _expire_action_claim(conn, row, *, now):
    if row["state"] == "active" and row["expires"] <= now:
        conn.execute("UPDATE supervisor_pool_action_claims SET state='needs_review' WHERE action_key=? AND state='active'",
                     (row["action_key"],))
        conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                     (now,"supervisor_pool_action_expired",row["action_key"],json.dumps({
                      "work_key":row["work_key"],"supervisor":row["supervisor_id"],
                      "generation":row["generation"],"started":row["started"],
                      "last_activity":row["last_activity"],"expired_at":row["expires"]},sort_keys=True)))
        return "needs_review"
    return row["state"]


def action_list(conn: sqlite3.Connection, actor_id: str, generation: int, token: str,
                work_key: str, *, lease, limit: int = 50,
                clock: Callable[[], float] | None = None, stale_seconds: int = 10_800) -> dict[str, Any]:
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("action list limit must be between 1 and 100")
    conn.execute("BEGIN IMMEDIATE")
    try:
        now=time.time() if clock is None else clock()
        supervisor_memory._authorize(conn,actor_id,generation,token,now,stale_seconds)
        supervisor_memory._fence(conn,actor_id,generation,token,lease,now,stale_seconds)
        owner=_authorized_action_scope(conn,actor_id,generation,work_key,now=now,stale_seconds=stale_seconds)
        rows=conn.execute("SELECT * FROM supervisor_pool_action_claims WHERE work_key=? ORDER BY started,action_key LIMIT ?",
                          (work_key,limit+1)).fetchall()
        items=[]
        for row in rows[:limit]:
            state=_expire_action_claim(conn,row,now=now)
            items.append({"action_key":row["action_key"],"work_key":row["work_key"],
                "owner":row["owner_id"],"owner_generation":row["owner_generation"],
                "supervisor":row["supervisor_id"],"generation":row["generation"],"state":state,
                "started":row["started"],"last_activity":row["last_activity"],"expires":row["expires"],
                "result":json.loads(row["result_json"]) if row["result_json"] else None})
        supervisor_memory._recheck(conn,actor_id,generation,token,lease,now=now,clock=clock,stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return {"work_key":work_key,"owner":owner["owner_id"],"items":items,"truncated":len(rows)>limit}
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def action_claim(conn: sqlite3.Connection, actor_id: str, generation: int, token: str,
                 work_key: str, action_key: str, *, lease,
                 clock: Callable[[], float] | None = None, stale_seconds: int = 10_800) -> dict[str, Any]:
    _validate_action_key(work_key,action_key)
    conn.execute("BEGIN IMMEDIATE")
    try:
        now=time.time() if clock is None else clock()
        supervisor_memory._authorize(conn,actor_id,generation,token,now,stale_seconds)
        fence=supervisor_memory._fence(conn,actor_id,generation,token,lease,now,stale_seconds)
        owner=_authorized_action_scope(conn,actor_id,generation,work_key,now=now,stale_seconds=stale_seconds)
        row=conn.execute("SELECT * FROM supervisor_pool_action_claims WHERE action_key=?",(action_key,)).fetchone()
        if row is not None:
            state=_expire_action_claim(conn,row,now=now)
            supervisor_memory._recheck(conn,actor_id,generation,token,lease,now=now,clock=clock,stale_seconds=stale_seconds)
            conn.execute("COMMIT")
            return {"action_key":action_key,"claimed":False,"state":state,
                    "supervisor":row["supervisor_id"],"generation":row["generation"],"expires":row["expires"]}
        if conn.execute("SELECT count(*) FROM supervisor_pool_action_claims").fetchone()[0] >= MAX_ACTION_CLAIMS:
            raise ValueError("action claim capacity reached; preserve records and review")
        expires=now+ACTION_CLAIM_TTL
        conn.execute("""INSERT INTO supervisor_pool_action_claims
          (action_key,work_key,owner_id,owner_generation,supervisor_id,generation,state,
           started,last_activity,expires,execution_fence,result_json,released)
          VALUES(?,?,?,?,?,?,'active',?,?,?,?,NULL,NULL)""",
          (action_key,work_key,owner["owner_id"],owner["owner_generation"],actor_id,generation,
           now,now,expires,fence))
        conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                     (now,"supervisor_pool_action_claimed",action_key,json.dumps({"work_key":work_key,
                      "owner":owner["owner_id"],"owner_generation":owner["owner_generation"],
                      "supervisor":actor_id,"generation":generation,"expires":expires,
                      "execution_fence":fence},sort_keys=True)))
        supervisor_memory._recheck(conn,actor_id,generation,token,lease,now=now,clock=clock,stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return {"action_key":action_key,"claimed":True,"state":"active","expires":expires}
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def action_renew(conn: sqlite3.Connection, actor_id: str, generation: int, token: str,
                 work_key: str, action_key: str, *, lease,
                 clock: Callable[[], float] | None = None, stale_seconds: int = 10_800) -> dict[str, Any]:
    _validate_action_key(work_key,action_key)
    conn.execute("BEGIN IMMEDIATE")
    try:
        now=time.time() if clock is None else clock()
        supervisor_memory._authorize(conn,actor_id,generation,token,now,stale_seconds)
        fence=supervisor_memory._fence(conn,actor_id,generation,token,lease,now,stale_seconds)
        _authorized_action_scope(conn,actor_id,generation,work_key,now=now,stale_seconds=stale_seconds)
        row=conn.execute("SELECT * FROM supervisor_pool_action_claims WHERE action_key=?",(action_key,)).fetchone()
        if row is None or row["work_key"] != work_key:
            raise ValueError("action claim does not exist")
        state=_expire_action_claim(conn,row,now=now)
        if state != "active" or row["supervisor_id"] != actor_id or row["generation"] != generation:
            supervisor_memory._recheck(conn,actor_id,generation,token,lease,now=now,clock=clock,stale_seconds=stale_seconds)
            conn.execute("COMMIT")
            return {"action_key":action_key,"renewed":False,"state":state,
                    "supervisor":row["supervisor_id"],"generation":row["generation"],"expires":row["expires"]}
        expires=now+ACTION_CLAIM_TTL
        conn.execute("UPDATE supervisor_pool_action_claims SET last_activity=?,expires=?,execution_fence=? WHERE action_key=? AND state='active' AND supervisor_id=? AND generation=?",
                     (now,expires,fence,action_key,actor_id,generation))
        conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                     (now,"supervisor_pool_action_renewed",action_key,json.dumps({"work_key":work_key,
                      "supervisor":actor_id,"generation":generation,"expires":expires,
                      "execution_fence":fence},sort_keys=True)))
        supervisor_memory._recheck(conn,actor_id,generation,token,lease,now=now,clock=clock,stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return {"action_key":action_key,"renewed":True,"state":"active","expires":expires}
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def action_release(conn: sqlite3.Connection, actor_id: str, generation: int, token: str,
                   work_key: str, action_key: str, result: dict[str, Any], *, lease,
                   clock: Callable[[], float] | None = None, stale_seconds: int = 10_800) -> dict[str, Any]:
    result_json=_action_json(result)
    _validate_action_key(work_key,action_key)
    conn.execute("BEGIN IMMEDIATE")
    try:
        now=time.time() if clock is None else clock()
        supervisor_memory._authorize(conn,actor_id,generation,token,now,stale_seconds)
        fence=supervisor_memory._fence(conn,actor_id,generation,token,lease,now,stale_seconds)
        _authorized_action_scope(conn,actor_id,generation,work_key,now=now,stale_seconds=stale_seconds)
        row=conn.execute("SELECT * FROM supervisor_pool_action_claims WHERE action_key=?",(action_key,)).fetchone()
        if row is None or row["work_key"] != work_key:
            raise ValueError("action claim does not exist")
        state=_expire_action_claim(conn,row,now=now)
        if state != "active" or row["supervisor_id"] != actor_id or row["generation"] != generation:
            supervisor_memory._recheck(conn,actor_id,generation,token,lease,now=now,clock=clock,stale_seconds=stale_seconds)
            conn.execute("COMMIT")
            return {"action_key":action_key,"released":False,"state":state,
                    "supervisor":row["supervisor_id"],"generation":row["generation"]}
        conn.execute("""UPDATE supervisor_pool_action_claims SET state='released',last_activity=?,
          execution_fence=?,result_json=?,released=? WHERE action_key=? AND state='active'
          AND supervisor_id=? AND generation=?""",
          (now,fence,result_json,now,action_key,actor_id,generation))
        conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                     (now,"supervisor_pool_action_released",action_key,json.dumps({"work_key":work_key,
                      "supervisor":actor_id,"generation":generation,"result":json.loads(result_json),
                      "execution_fence":fence},sort_keys=True)))
        supervisor_memory._recheck(conn,actor_id,generation,token,lease,now=now,clock=clock,stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return {"action_key":action_key,"released":True,"state":"released","result":json.loads(result_json)}
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def _json(value: dict[str, Any]) -> tuple[str, bytes]:
    if not isinstance(value, dict):
        raise ValueError("pool checkpoint must be an object")
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    if len(raw) > MAX_CHECKPOINT_BYTES:
        raise ValueError("pool checkpoint exceeds size limit")
    return raw.decode(), raw


def _current_owner(conn, work_key, *, now, stale_seconds):
    row = conn.execute("""SELECT o.supervisor_id AS owner_id,o.generation AS owner_generation,
        s.project_id,s.generation AS current_generation,s.lifecycle,s.revoked,
        COALESCE(s.heartbeat,s.created) AS heartbeat
        FROM responsibility_owners o JOIN responsibilities r ON r.work_key=o.work_key
          AND r.supervisor_id=o.supervisor_id AND r.generation=o.generation
        JOIN supervisors s ON s.id=o.supervisor_id WHERE o.work_key=?""", (work_key,)).fetchone()
    if (row is None or row["current_generation"] != row["owner_generation"]
            or row["lifecycle"] != "active" or row["revoked"] is not None
            or now - row["heartbeat"] >= stale_seconds):
        return None
    return row


def _active_grants(conn, work_key, owner, *, now, stale_seconds):
    rows = conn.execute("""SELECT g.*,s.generation AS current_generation,s.lifecycle,
        s.revoked AS supervisor_revoked,COALESCE(s.heartbeat,s.created) AS heartbeat
        FROM supervisor_pool_grants g JOIN supervisors s ON s.id=g.delegate_id
        WHERE g.work_key=? AND g.owner_id=? AND g.owner_generation=? AND g.state='active'
        ORDER BY g.created,g.delegate_id,g.delegate_generation""",
        (work_key,owner["owner_id"],owner["owner_generation"])).fetchall()
    return [row for row in rows if row["current_generation"] == row["delegate_generation"]
            and row["lifecycle"] == "active" and row["supervisor_revoked"] is None
            and now - row["heartbeat"] < stale_seconds]


def _actor_scope(conn, actor_id, generation, work_key, *, now, stale_seconds):
    owner = _current_owner(conn, work_key, now=now, stale_seconds=stale_seconds)
    if owner is None:
        return None, None
    if actor_id == owner["owner_id"] and generation == owner["owner_generation"]:
        return owner, None
    grant = next((row for row in _active_grants(conn, work_key, owner,
                  now=now, stale_seconds=stale_seconds)
                  if row["delegate_id"] == actor_id and row["delegate_generation"] == generation), None)
    return (owner, grant) if grant is not None else (None, None)


def delegate(conn: sqlite3.Connection, owner_id: str, owner_generation: int, token: str,
             work_key: str, delegate_id: str, delegate_generation: int, *, lease,
             clock: Callable[[], float] | None = None, stale_seconds: int = 10_800) -> dict[str, Any]:
    if (not isinstance(work_key, str) or not 1 <= len(work_key) <= 512
            or not isinstance(delegate_id, str) or not delegate_id or len(delegate_id) > 128
            or type(delegate_generation) is not int or delegate_generation < 1
            or delegate_id == owner_id):
        raise ValueError("invalid scoped delegation")
    conn.execute("BEGIN IMMEDIATE")
    try:
        now = time.time() if clock is None else clock()
        supervisor_memory._authorize(conn, owner_id, owner_generation, token, now, stale_seconds)
        fence = supervisor_memory._fence(conn, owner_id, owner_generation, token, lease, now, stale_seconds)
        owner = _current_owner(conn, work_key, now=now, stale_seconds=stale_seconds)
        delegate_row = conn.execute("SELECT generation,lifecycle,revoked,heartbeat,created FROM supervisors WHERE id=?",
                                    (delegate_id,)).fetchone()
        if (owner is None or owner["owner_id"] != owner_id
                or owner["owner_generation"] != owner_generation or delegate_row is None
                or delegate_row["generation"] != delegate_generation
                or delegate_row["lifecycle"] != "active" or delegate_row["revoked"] is not None
                or now - (delegate_row["heartbeat"] if delegate_row["heartbeat"] is not None else delegate_row["created"]) >= stale_seconds):
            raise ValueError("delegation ownership or target supervisor rejected")
        existing = conn.execute("""SELECT state FROM supervisor_pool_grants
          WHERE work_key=? AND owner_id=? AND owner_generation=?
            AND delegate_id=? AND delegate_generation=?""",
          (work_key,owner_id,owner_generation,delegate_id,delegate_generation)).fetchone()
        if existing:
            if existing["state"] == "active":
                supervisor_memory._recheck(conn,owner_id,owner_generation,token,lease,now=now,clock=clock,stale_seconds=stale_seconds)
                conn.execute("COMMIT")
                return {"work_key":work_key,"delegated_to":delegate_id,"idempotent":True}
            conn.execute("""UPDATE supervisor_pool_grants SET owner_id=?,owner_generation=?,created=?,
              state='active',revoked=NULL,actor=NULL WHERE work_key=? AND owner_id=? AND owner_generation=?
              AND delegate_id=? AND delegate_generation=?""",
              (owner_id,owner_generation,now,work_key,owner_id,owner_generation,delegate_id,delegate_generation))
            action = "supervisor_pool_redelegated"
        else:
            if conn.execute("SELECT count(*) FROM supervisor_pool_grants").fetchone()[0] >= MAX_POOL_ITEMS:
                raise ValueError("pool capacity reached")
            conn.execute("""INSERT INTO supervisor_pool_grants
              (work_key,owner_id,owner_generation,delegate_id,delegate_generation,created,state,revoked,actor)
              VALUES(?,?,?,?,?,?,'active',NULL,NULL)""",
              (work_key,owner_id,owner_generation,delegate_id,delegate_generation,now))
            action = "supervisor_pool_delegated"
        conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                     (now,action,work_key,json.dumps({"owner":owner_id,"owner_generation":owner_generation,
                      "delegate":delegate_id,"delegate_generation":delegate_generation,
                      "execution_fence":fence},sort_keys=True)))
        supervisor_memory._recheck(conn,owner_id,owner_generation,token,lease,now=now,clock=clock,stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return {"work_key":work_key,"owner":owner_id,"owner_generation":owner_generation,
                "delegated_to":delegate_id,"delegate_generation":delegate_generation,"idempotent":False}
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def pool(conn: sqlite3.Connection, actor_id: str, generation: int, token: str, *, lease,
         limit: int = 20, clock: Callable[[], float] | None = None,
         stale_seconds: int = 10_800) -> dict[str, Any]:
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("pool limit must be between 1 and 100")
    conn.execute("BEGIN IMMEDIATE")
    try:
        now = time.time() if clock is None else clock()
        supervisor_memory._authorize(conn, actor_id, generation, token, now, stale_seconds)
        supervisor_memory._fence(conn, actor_id, generation, token, lease, now, stale_seconds)
        rows = conn.execute("""SELECT work_key FROM responsibility_owners
          WHERE supervisor_id=? AND generation=?
          UNION SELECT work_key FROM supervisor_pool_grants
          WHERE delegate_id=? AND delegate_generation=? AND state='active'
          ORDER BY work_key LIMIT ?""",
          (actor_id,generation,actor_id,generation,limit+1)).fetchall()
        items=[]
        owner_scopes=[]
        for row in rows[:limit]:
            work_key=row["work_key"]
            owner, grant = _actor_scope(conn,actor_id,generation,work_key,
                                        now=now,stale_seconds=stale_seconds)
            if owner is None:
                continue
            active_grants=_active_grants(conn,work_key,owner,now=now,stale_seconds=stale_seconds)
            checkpoint=conn.execute("SELECT * FROM supervisor_pool_checkpoints WHERE work_key=?",(work_key,)).fetchone()
            item={"work_key":work_key,"owner":owner["owner_id"],"owner_generation":owner["owner_generation"],
                  "delegate":grant["delegate_id"] if grant else None,
                  "delegate_generation":grant["delegate_generation"] if grant else None,
                  "delegates":[{"id":g["delegate_id"],"generation":g["delegate_generation"]} for g in active_grants],
                  "role":"owner" if grant is None else "delegate",
                  "eligible":True,"checkpoint":None}
            owner_scopes.append((work_key,owner["owner_id"],owner["owner_generation"]))
            if checkpoint:
                raw=checkpoint["checkpoint_json"].encode()
                if hashlib.sha256(raw).hexdigest()!=checkpoint["checkpoint_sha256"]:
                    raise ValueError("pool checkpoint integrity check failed")
                item["checkpoint"]={"revision":checkpoint["revision"],"checkpoint":json.loads(checkpoint["checkpoint_json"]),
                                    "summary":checkpoint["summary"],"writer":checkpoint["writer_id"],"updated":checkpoint["updated"]}
            items.append(item)
        eligible_tasks=[]
        if owner_scopes:
            clauses=" OR ".join("(a.work_key=? AND a.supervisor_id=? AND a.generation=?)" for _ in owner_scopes)
            values=[value for scope in owner_scopes for value in scope]
            candidates=conn.execute(f"""SELECT t.id,a.work_key,a.supervisor_id,a.generation,t.status,t.attempts,
                t.approval_required FROM task_work_submission_attestations a JOIN tasks t ON t.id=a.task_id
                JOIN supervisors s ON s.id=a.supervisor_id AND s.generation=a.generation
                  AND s.lifecycle='active' AND s.revoked IS NULL
                LEFT JOIN supervisor_task_work_links l ON l.task_id=t.id
                WHERE ({clauses}) AND t.project_id=s.project_id AND t.status='ready'
                  AND t.attempts=0 AND t.supervisor_id IS NULL
                  AND l.task_id IS NULL AND NOT EXISTS(SELECT 1 FROM dispatch_intents d WHERE d.task_id=t.id)
                ORDER BY t.created,t.id LIMIT ?""",(*values,MAX_ELIGIBLE_TASKS+1)).fetchall()
            eligible_tasks=[{"task_id":row["id"],"work_key":row["work_key"],
                             "owner":row["supervisor_id"],"owner_generation":row["generation"],
                             "status":row["status"],"attempts":row["attempts"],
                             "approval_required":bool(row["approval_required"])}
                            for row in candidates[:MAX_ELIGIBLE_TASKS]]
        supervisor_memory._recheck(conn,actor_id,generation,token,lease,now=now,clock=clock,stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return {"items":items,"eligible_tasks":eligible_tasks,"truncated":len(rows)>limit,
                "tasks_truncated":len(candidates)>MAX_ELIGIBLE_TASKS if owner_scopes else False}
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def actor_has_scope(conn: sqlite3.Connection, actor_id: str, generation: int,
                    owner_id: str, owner_generation: int, work_key: str, *,
                    now: float, stale_seconds: int) -> bool:
    """Whether actor is the canonical owner or its explicitly scoped delegate."""
    owner, grant = _actor_scope(conn,actor_id,generation,work_key,
                                now=now,stale_seconds=stale_seconds)
    return bool(owner and owner["owner_id"] == owner_id
                and owner["owner_generation"] == owner_generation)


def save_checkpoint(conn: sqlite3.Connection, actor_id: str, generation: int, token: str,
                    work_key: str, checkpoint: dict[str, Any], summary: str, *, lease,
                    expected_revision: int | None, clock: Callable[[], float] | None = None,
                    stale_seconds: int = 10_800) -> dict[str, Any]:
    encoded, raw = _json(checkpoint)
    if not isinstance(summary,str) or not summary.strip() or len(summary)>MAX_SUMMARY_CHARS:
        raise ValueError("pool summary exceeds size limit")
    digest=hashlib.sha256(raw).hexdigest()
    conn.execute("BEGIN IMMEDIATE")
    try:
        now=time.time() if clock is None else clock()
        supervisor_memory._authorize(conn,actor_id,generation,token,now,stale_seconds)
        fence=supervisor_memory._fence(conn,actor_id,generation,token,lease,now,stale_seconds)
        owner, _grant = _actor_scope(conn,actor_id,generation,work_key,
                                     now=now,stale_seconds=stale_seconds)
        if owner is None:
            raise ValueError("work is not actively owned or delegated to this supervisor generation")
        prior=conn.execute("SELECT revision FROM supervisor_pool_checkpoints WHERE work_key=?",(work_key,)).fetchone()
        revision=prior[0] if prior else None
        if revision!=expected_revision:
            raise ValueError("pool checkpoint revision conflict")
        next_revision=(revision or 0)+1
        conn.execute("""INSERT INTO supervisor_pool_checkpoints VALUES(?,?,?,?,?,?,?,?,?)
          ON CONFLICT(work_key) DO UPDATE SET revision=excluded.revision,checkpoint_json=excluded.checkpoint_json,
          checkpoint_sha256=excluded.checkpoint_sha256,summary=excluded.summary,writer_id=excluded.writer_id,
          writer_generation=excluded.writer_generation,execution_fence=excluded.execution_fence,updated=excluded.updated""",
          (work_key,next_revision,encoded,digest,summary,actor_id,generation,fence,now))
        supervisor_memory._recheck(conn,actor_id,generation,token,lease,now=now,clock=clock,stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return {"work_key":work_key,"revision":next_revision,"checkpoint_sha256":digest,"updated":now}
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise


def revoke(conn: sqlite3.Connection, owner_id: str, generation: int, token: str, work_key: str, *,
           lease, actor: str, delegate_id: str | None = None,
           delegate_generation: int | None = None,
           clock: Callable[[], float] | None = None, stale_seconds: int = 10_800) -> dict[str, Any]:
    if not isinstance(actor,str) or not actor.strip() or len(actor)>128:
        raise ValueError("invalid audit actor")
    if ((delegate_id is None) != (delegate_generation is None)
            or (delegate_id is not None and (not isinstance(delegate_id,str) or not delegate_id
                or type(delegate_generation) is not int or delegate_generation < 1))):
        raise ValueError("delegate ID and exact generation must be supplied together")
    conn.execute("BEGIN IMMEDIATE")
    try:
        now=time.time() if clock is None else clock()
        supervisor_memory._authorize(conn,owner_id,generation,token,now,stale_seconds)
        fence=supervisor_memory._fence(conn,owner_id,generation,token,lease,now,stale_seconds)
        key = _current_owner(conn,work_key,now=now,stale_seconds=stale_seconds)
        if key is None or key["owner_id"] != owner_id or key["owner_generation"] != generation:
            raise ValueError("work key is not owned by this current generation")
        sql = "SELECT delegate_id,delegate_generation FROM supervisor_pool_grants WHERE work_key=? AND owner_id=? AND owner_generation=? AND state='active'"
        params = [work_key,owner_id,generation]
        if delegate_id is not None:
            sql += " AND delegate_id=? AND delegate_generation=?"
            params.extend((delegate_id,delegate_generation))
        rows = conn.execute(sql,params).fetchall()
        if not rows: raise ValueError("no matching active delegate grant")
        conn.execute("UPDATE supervisor_pool_grants SET state='revoked',revoked=?,actor=? WHERE work_key=? AND owner_id=? AND owner_generation=? AND state='active'"
                     + (" AND delegate_id=? AND delegate_generation=?" if delegate_id is not None else ""),
                     (now,actor,work_key,owner_id,generation,*((delegate_id,delegate_generation) if delegate_id is not None else ())))
        for row in rows:
            conn.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                         (now,"supervisor_pool_revoked",work_key,json.dumps({"owner":owner_id,
                          "delegate":row["delegate_id"],"delegate_generation":row["delegate_generation"],
                          "actor":actor,"execution_fence":fence},sort_keys=True)))
        supervisor_memory._recheck(conn,owner_id,generation,token,lease,now=now,clock=clock,stale_seconds=stale_seconds)
        conn.execute("COMMIT")
        return {"work_key":work_key,"revoked":True,
                "delegates":[{"id":row["delegate_id"],"generation":row["delegate_generation"]} for row in rows]}
    except Exception:
        if conn.in_transaction: conn.execute("ROLLBACK")
        raise
