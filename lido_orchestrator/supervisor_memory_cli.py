"""Explicit local operator interface for authenticated supervisor memory."""
from __future__ import annotations

import argparse
import json
import math
import os
import sqlite3
import stat
import sys
from pathlib import Path
from typing import Any

from .engine import Engine
from . import action_quarantine, execution_lease, supervisor_memory, supervisor_pool, stateless_shift, terminal_evidence_bundle

MAX_LEASE_JSON_BYTES = 2_048
MAX_SUMMARY_FILE_BYTES = supervisor_memory.MAX_SUMMARY_CHARS * 4
MAX_RESULT_BYTES = 600_000


def _read_file(path_text: str, limit: int, label: str) -> bytes:
    """Read one bounded regular file without following a final symlink."""
    path = Path(path_text)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"cannot read {label}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError(f"invalid {label} file")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(8192, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise ValueError(f"{label} exceeds size limit")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_json(path_text: str, limit: int, label: str) -> Any:
    raw = _read_file(path_text, limit, label)
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"invalid {label} JSON") from exc


def _read_token() -> str:
    raw = sys.stdin.read(1026)
    if raw.endswith("\n"):
        raw = raw[:-1]
        if raw.endswith("\r"):
            raw = raw[:-1]
    if len(raw) > 1024 or not 32 <= len(raw) <= 1024 or raw != raw.strip():
        raise ValueError("token input rejected")
    return raw


def _lease(path_text: str, supervisor_id: str, generation: int) -> execution_lease.ExecutionLease:
    value = _read_json(path_text, MAX_LEASE_JSON_BYTES, "lease")
    if not isinstance(value, dict) or set(value) != {
        "supervisor_id", "generation", "execution_id", "fencing_token", "lease_until"
    }:
        raise ValueError("invalid lease handle")
    if (type(value["supervisor_id"]) is not str or not value["supervisor_id"]
            or type(value["generation"]) is not int or value["generation"] < 1
            or type(value["execution_id"]) is not str or not value["execution_id"]
            or type(value["fencing_token"]) is not int or value["fencing_token"] < 1
            or type(value["lease_until"]) not in (int, float)
            or not math.isfinite(value["lease_until"])):
        raise ValueError("invalid lease handle")
    lease = execution_lease.ExecutionLease(**value)
    if lease.supervisor_id != supervisor_id or lease.generation != generation:
        raise ValueError("lease identity mismatch")
    return lease


def _write_result(value: dict[str, Any]) -> None:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(raw) > MAX_RESULT_BYTES:
        raise ValueError("result exceeds size limit")
    sys.stdout.buffer.write(raw + b"\n")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Authenticated local supervisor run, lease, and memory operations")
    parser.add_argument("--db", required=True, help="explicit SQLite database path")
    commands = parser.add_subparsers(dest="operation", required=True)

    def identity(command):
        command.add_argument("--supervisor", required=True, help="registered supervisor ID")
        command.add_argument("--generation", required=True, type=int, help="exact registered generation")

    begin = commands.add_parser("begin", help="authenticate and acquire one execution lease")
    identity(begin)
    begin.add_argument("--ttl-seconds", type=float, default=300)

    renew = commands.add_parser("renew", help="extend this exact live execution lease")
    identity(renew)
    renew.add_argument("--lease-file", required=True)
    renew.add_argument("--ttl-seconds", type=float, default=300)

    read = commands.add_parser("read", help="read bootstrap, checkpoint, summary, and one journal page")
    identity(read)
    read.add_argument("--lease-file", required=True, help="JSON lease handle returned by begin")
    read.add_argument("--after-sequence", type=int, default=0)
    read.add_argument("--limit", type=int, default=50, help="journal page size, maximum 100")

    bootstrap = commands.add_parser("bootstrap", help="create or confirm the permanent bootstrap contract")
    identity(bootstrap)
    bootstrap.add_argument("--lease-file", required=True)
    bootstrap.add_argument("--contract-file", required=True, help="bounded v1 bootstrap JSON")

    checkpoint = commands.add_parser("checkpoint", help="compare-and-swap checkpoint and rolling summary")
    identity(checkpoint)
    checkpoint.add_argument("--lease-file", required=True)
    checkpoint.add_argument("--expected-revision", required=True,
                            help="current revision, or 'none' for first creation")
    checkpoint.add_argument("--checkpoint-file", required=True, help="bounded checkpoint JSON object")
    checkpoint.add_argument("--summary-file", required=True, help="rolling summary UTF-8 text")

    journal = commands.add_parser("journal", help="append one bounded factual journal entry")
    identity(journal)
    journal.add_argument("--lease-file", required=True)
    journal.add_argument("--entry-file", required=True, help="bounded journal JSON object")

    end = commands.add_parser("end", help="release this exact execution lease")
    identity(end)
    end.add_argument("--lease-file", required=True)

    delegation = commands.add_parser("delegate", help="delegate one owned responsibility to another registered supervisor")
    identity(delegation)
    delegation.add_argument("--lease-file", required=True)
    delegation.add_argument("--work-key", required=True)
    delegation.add_argument("--delegate", required=True)
    delegation.add_argument("--delegate-generation", required=True, type=int)

    pool = commands.add_parser("pool", help="list eligible delegated work and shared checkpoints")
    identity(pool)
    pool.add_argument("--lease-file", required=True)
    pool.add_argument("--limit", type=int, default=20)

    pool_checkpoint = commands.add_parser("pool-checkpoint", help="CAS-write a shared delegated-work checkpoint")
    identity(pool_checkpoint)
    pool_checkpoint.add_argument("--lease-file", required=True)
    pool_checkpoint.add_argument("--work-key", required=True)
    pool_checkpoint.add_argument("--expected-revision", required=True)
    pool_checkpoint.add_argument("--checkpoint-file", required=True)
    pool_checkpoint.add_argument("--summary-file", required=True)

    pool_revoke = commands.add_parser("pool-revoke", help="revoke a delegation owned by this supervisor")
    identity(pool_revoke)
    pool_revoke.add_argument("--lease-file", required=True)
    pool_revoke.add_argument("--work-key", required=True)
    pool_revoke.add_argument("--actor", required=True, help="trusted-local audit label")
    pool_revoke.add_argument("--delegate", help="revoke only this exact delegate grant")
    pool_revoke.add_argument("--delegate-generation", type=int,
                              help="exact delegate generation; required with --delegate")

    action_list = commands.add_parser("action-list", help="inspect action claims in one owned or delegated work key")
    identity(action_list)
    action_list.add_argument("--lease-file", required=True)
    action_list.add_argument("--work-key", required=True)
    action_list.add_argument("--limit", type=int, default=50)

    for name, help_text in (("action-claim", "atomically claim one canonical action key"),
                            ("action-renew", "renew this exact action claim for 30 minutes"),
                            ("action-release", "persist a factual result and release this action claim")):
        command = commands.add_parser(name, help=help_text)
        identity(command)
        command.add_argument("--lease-file", required=True)
        command.add_argument("--work-key", required=True)
        command.add_argument("--action-key", required=True)
        if name == "action-release":
            command.add_argument("--result-file", required=True)

    reconcile = commands.add_parser("action-reconcile-evidence",
        help="preview or explicitly reconcile one expired action from a qualified local evidence bundle")
    identity(reconcile)
    reconcile.add_argument("--lease-file", required=True)
    reconcile.add_argument("--work-key", required=True)
    reconcile.add_argument("--action-key", required=True)
    reconcile.add_argument("--bundle-file", required=True)
    reconcile.add_argument("--review-file", required=True)
    reconcile.add_argument("--execute", action="store_true", help="commit the exact reviewed reconciliation")
    quarantine = commands.add_parser("action-quarantine-legacy",
        help="preview or execute one administrator-reviewed legacy ambiguity batch")
    identity(quarantine)
    quarantine.add_argument("--lease-file", required=True)
    quarantine.add_argument("--manifest-file", required=True)
    quarantine.add_argument("--approved-manifest-sha256",
        help="exact digest from the independently reviewed preview; required with --execute")
    quarantine.add_argument("--execute", action="store_true")

    enroll = commands.add_parser("stateless-provision", help="trusted-local provisioning of one stateless shift identity")
    enroll.add_argument("--identity", required=True)
    enroll.add_argument("--project", required=True)
    enroll.add_argument("--role", required=True, choices=sorted(stateless_shift.IDENTITY_ROLES))
    enroll.add_argument("--work-keys", required=True, help="JSON array of exact work keys")
    enroll.add_argument("--actor", required=True, help="trusted-local audit label")
    enroll.add_argument("--max-budget-seconds", type=int, default=900)
    enroll.add_argument("--trusted-local", action="store_true", required=True)

    revoke = commands.add_parser("stateless-revoke", help="trusted-local revocation of one stateless identity")
    revoke.add_argument("--identity", required=True)
    revoke.add_argument("--actor", required=True)
    revoke.add_argument("--trusted-local", action="store_true", required=True)

    observe = commands.add_parser("stateless-observation-grant",
        help="trusted-local reviewed 27-key, seven-project read-only observation grant")
    observe.add_argument("--identity", required=True)
    observe.add_argument("--project-by-key", required=True, help="JSON object of exact work keys to project IDs")
    observe.add_argument("--expires-at", type=float, required=True)
    observe.add_argument("--review-reference", required=True)
    observe.add_argument("--reviewed-scope-sha256", required=True,
                         help="digest of the independently reviewed canonical key-to-project JSON")
    observe.add_argument("--actor", required=True)
    observe.add_argument("--trusted-local", action="store_true", required=True)
    unobserve = commands.add_parser("stateless-observation-revoke",
        help="trusted-local revocation of the read-only observation grant")
    unobserve.add_argument("--identity", required=True)
    unobserve.add_argument("--actor", required=True)
    unobserve.add_argument("--trusted-local", action="store_true", required=True)

    for name in ("stateless-role-grant", "stateless-role-revoke"):
        grant = commands.add_parser(name, help="trusted-local exact role authorization for a neutral identity")
        grant.add_argument("--identity", required=True)
        grant.add_argument("--work-key", required=True)
        grant.add_argument("--role", required=True, choices=sorted(stateless_shift.ROLES))
        grant.add_argument("--actor", required=True)
        grant.add_argument("--trusted-local", action="store_true", required=True)

    shift_begin = commands.add_parser("shift-begin", help="authenticate and fence one stateless scheduled invocation")
    shift_begin.add_argument("--identity", required=True)
    shift_begin.add_argument("--lease-seconds", type=int, default=300)
    shift_begin.add_argument("--budget-seconds", type=int, default=300)
    shift_begin.add_argument("--work-key", help="required for a neutral invocation")
    shift_begin.add_argument("--role", choices=sorted(stateless_shift.ROLES),
                             help="exact granted role for a neutral invocation")

    for name, help_text in (("shift-read", "read a factual shared work-key checkpoint"),
                            ("shift-checkpoint", "compare-and-swap a factual shared work-key checkpoint"),
                            ("shift-action-claim", "atomically claim one role-scoped stable action key"),
                            ("shift-action-release", "record one factual result and release its exact action claim")):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--identity", required=True)
        command.add_argument("--invocation-file", required=True)
        command.add_argument("--work-key", required=True)
        if name == "shift-checkpoint":
            command.add_argument("--expected-revision", required=True)
            command.add_argument("--checkpoint-file", required=True)
            command.add_argument("--summary-file", required=True)
        elif name == "shift-action-claim":
            command.add_argument("--action-key", required=True)
        elif name == "shift-action-release":
            command.add_argument("--action-key", required=True)
            command.add_argument("--result-file", required=True)
    return parser


def _revision(value: str) -> int | None:
    if value == "none":
        return None
    try:
        revision = int(value)
    except ValueError as exc:
        raise ValueError("invalid checkpoint revision") from exc
    if revision < 1:
        raise ValueError("invalid checkpoint revision")
    return revision


def _shift_invocation(path_text: str) -> stateless_shift.Invocation:
    value = _read_json(path_text, MAX_LEASE_JSON_BYTES, "stateless invocation")
    fields = {"identity_id", "role", "project_id", "execution_id", "fencing_token", "lease_until", "budget_until"}
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError("invalid stateless invocation handle")
    if (any(type(value[k]) is not str or not value[k] for k in ("identity_id", "role", "project_id", "execution_id"))
            or type(value["fencing_token"]) is not int or value["fencing_token"] < 1
            or any(type(value[k]) not in (int, float) or not math.isfinite(value[k])
                   for k in ("lease_until", "budget_until"))):
        raise ValueError("invalid stateless invocation handle")
    return stateless_shift.Invocation(**value)


def _run(args: argparse.Namespace, token: str) -> dict[str, Any]:
    if args.operation == "action-quarantine-legacy":
        manifest = action_quarantine.read_manifest(args.manifest_file)
        if not args.execute:
            return {"operation": args.operation, **action_quarantine.execute(
                None, args.supervisor, args.generation, token, lease=None, manifest=manifest)}
        if (not isinstance(args.approved_manifest_sha256, str)
                or args.approved_manifest_sha256 != action_quarantine.validate_manifest(manifest)[1]):
            raise ValueError("approved quarantine manifest digest differs from protected input")
    if args.operation == "action-reconcile-evidence":
        review = terminal_evidence_bundle.read_review(args.review_file)
        original = review["original"]
        if original["action_key"] != args.action_key or original["work_key"] != args.work_key:
            raise ValueError("review receipt does not name exact action and work key")
        fact = terminal_evidence_bundle.read_record(args.bundle_file, original, review)
        if not args.execute:
            return {"operation": args.operation, "execute": False,
                    "action_key": args.action_key, "work_key": args.work_key,
                    "source": fact["source"], "source_identity": fact["source_identity"],
                    "source_fence": fact["source_fence"], "outcome": fact["outcome"],
                    "evidence_sha256": review["evidence_sha256"]}
    if args.operation.startswith("stateless-") or args.operation.startswith("shift-"):
        engine = Engine(args.db)
        try:
            db = engine.db
            if args.operation == "stateless-provision":
                try:
                    work_keys = json.loads(args.work_keys)
                except json.JSONDecodeError as exc:
                    raise ValueError("invalid work-key JSON") from exc
                issued = stateless_shift.provision(db, args.identity, args.project, args.role,
                    work_keys, actor=args.actor, max_budget_seconds=args.max_budget_seconds,
                    clock=engine.clock)
                return {"operation": args.operation, "identity": args.identity, "role": args.role,
                        "project_id": args.project, "token_once": issued}
            if args.operation == "stateless-revoke":
                return {"operation": args.operation, "identity": args.identity,
                        "revoked": stateless_shift.revoke(db, args.identity, actor=args.actor, clock=engine.clock)}
            if args.operation == "stateless-observation-grant":
                try:
                    project_by_key = json.loads(args.project_by_key)
                except json.JSONDecodeError as exc:
                    raise ValueError("invalid observation scope JSON") from exc
                stateless_shift.grant_observation(db, args.identity, project_by_key,
                    actor=args.actor, review_reference=args.review_reference,
                    reviewed_scope_sha256=args.reviewed_scope_sha256,
                    expires=args.expires_at, clock=engine.clock)
                return {"operation": args.operation, "identity": args.identity, "granted": True}
            if args.operation == "stateless-observation-revoke":
                return {"operation": args.operation, "identity": args.identity,
                        "revoked": stateless_shift.revoke_observation(
                            db, args.identity, actor=args.actor, clock=engine.clock)}
            if args.operation in ("stateless-role-grant", "stateless-role-revoke"):
                enabled = args.operation == "stateless-role-grant"
                stateless_shift.set_neutral_role(db, args.identity, args.work_key, args.role,
                                                 actor=args.actor, enabled=enabled, clock=engine.clock)
                return {"operation": args.operation, "identity": args.identity,
                        "work_key": args.work_key, "role": args.role, "enabled": enabled}
            if args.operation == "shift-begin":
                run = stateless_shift.begin(db, args.identity, token, lease_seconds=args.lease_seconds,
                    budget_seconds=args.budget_seconds, work_key=args.work_key,
                    role=args.role, clock=engine.clock)
                return {"operation": args.operation, "invocation": run.__dict__}
            invocation = _shift_invocation(args.invocation_file)
            if invocation.identity_id != args.identity:
                raise ValueError("stateless invocation identity mismatch")
            if args.operation == "shift-read":
                result = stateless_shift.read_checkpoint(db, args.identity, token, invocation,
                    args.work_key, clock=engine.clock)
                return {"operation": args.operation, "checkpoint": result}
            if args.operation == "shift-checkpoint":
                value = _read_json(args.checkpoint_file, stateless_shift.MAX_CHECKPOINT_BYTES, "shift checkpoint")
                summary = _read_file(args.summary_file, stateless_shift.MAX_SUMMARY_CHARS * 4,
                                     "shift summary").decode("utf-8")
                result = stateless_shift.checkpoint(db, args.identity, token, invocation, args.work_key,
                    _revision(args.expected_revision), value, summary, clock=engine.clock)
                return {"operation": args.operation, **result}
            if args.operation == "shift-action-claim":
                result = stateless_shift.claim_action(db, args.identity, token, invocation,
                    args.work_key, args.action_key, clock=engine.clock)
                return {"operation": args.operation, **result}
            if args.operation == "shift-action-release":
                result_value = _read_json(args.result_file, stateless_shift.MAX_ACTION_RESULT_BYTES,
                                          "shift action result")
                result = stateless_shift.release_action(db, args.identity, token, invocation,
                    args.work_key, args.action_key, result_value, clock=engine.clock)
                return {"operation": args.operation, **result}
        finally:
            engine.close()

    if not isinstance(args.supervisor, str) or not args.supervisor or len(args.supervisor) > 200:
        raise ValueError("invalid supervisor identity")
    if type(args.generation) is not int or args.generation < 1:
        raise ValueError("invalid supervisor generation")

    engine = Engine(args.db)
    try:
        db = engine.db
        stale = engine.supervisor_stale_seconds
        if args.operation == "begin":
            lease = execution_lease.acquire(
                db, args.supervisor, generation=args.generation, token=token,
                ttl_seconds=args.ttl_seconds, stale_seconds=stale)
            return {"operation": "begin", "lease": lease.__dict__}

        lease = _lease(args.lease_file, args.supervisor, args.generation)
        if args.operation == "action-reconcile-evidence":
            def read_terminal(current):
                record = terminal_evidence_bundle.read_record(args.bundle_file, current, review)
                return {**{name: record[name] for name in record if name != "record"},
                        "evidence": record["record"]}
            result = supervisor_pool.reconcile_expired_action_from_reader(
                db, args.supervisor, args.generation, token, args.work_key, args.action_key,
                lease=lease, expected=original, outcome=review["outcome"],
                evidence_sha256=review["evidence_sha256"], read_terminal=read_terminal,
                supported_sources=frozenset({review["source"]}),
                clock=engine.clock, stale_seconds=stale)
            return {"operation": args.operation, "execute": True, **result}
        if args.operation == "action-quarantine-legacy":
            return {"operation": args.operation, **action_quarantine.execute(
                db, args.supervisor, args.generation, token, lease=lease,
                manifest=manifest, execute=True,
                approved_manifest_sha256=args.approved_manifest_sha256,
                clock=engine.clock, stale_seconds=stale)}
        if args.operation == "renew":
            renewed = execution_lease.renew(
                db, lease, token=token, ttl_seconds=args.ttl_seconds, stale_seconds=stale)
            return {"operation": "renew", "lease": renewed.__dict__}

        if args.operation == "read":
            if args.limit > 100:
                raise ValueError("journal page limit exceeds 100")
            bootstrap = supervisor_memory.get_bootstrap_contract(
                db, args.supervisor, args.generation, token, lease=lease, stale_seconds=stale)
            checkpoint = supervisor_memory.get_checkpoint(
                db, args.supervisor, args.generation, token, lease=lease, stale_seconds=stale)
            journal = supervisor_memory.read_journal(
                db, args.supervisor, args.generation, token, lease=lease,
                after_sequence=args.after_sequence, limit=args.limit, stale_seconds=stale)
            return {"operation": "read", "bootstrap": bootstrap, "checkpoint": checkpoint,
                    "journal": journal, "next_after_sequence": journal[-1]["sequence"] if journal else args.after_sequence}

        if args.operation == "bootstrap":
            contract = _read_json(args.contract_file, supervisor_memory.MAX_CONTRACT_BYTES, "bootstrap contract")
            result = supervisor_memory.put_bootstrap_contract(
                db, args.supervisor, args.generation, token, contract, lease=lease, stale_seconds=stale)
            return {"operation": "bootstrap", **result}

        if args.operation == "checkpoint":
            checkpoint = _read_json(args.checkpoint_file, supervisor_memory.MAX_CHECKPOINT_BYTES, "checkpoint")
            if not isinstance(checkpoint, dict):
                raise ValueError("checkpoint must be a JSON object")
            summary_raw = _read_file(args.summary_file, MAX_SUMMARY_FILE_BYTES, "summary")
            summary = summary_raw.decode("utf-8")
            result = supervisor_memory.save_checkpoint(
                db, args.supervisor, args.generation, token, checkpoint, summary, lease=lease,
                expected_revision=_revision(args.expected_revision), stale_seconds=stale)
            return {"operation": "checkpoint", **result}

        if args.operation == "journal":
            entry = _read_json(args.entry_file, supervisor_memory.MAX_JOURNAL_ENTRY_BYTES, "journal entry")
            result = supervisor_memory.append_journal(
                db, args.supervisor, args.generation, token, entry, lease=lease, stale_seconds=stale)
            return {"operation": "journal", **result}

        if args.operation == "delegate":
            result = supervisor_pool.delegate(db, args.supervisor, args.generation, token,
                args.work_key, args.delegate, args.delegate_generation, lease=lease,
                clock=engine.clock, stale_seconds=stale)
            return {"operation": "delegate", **result}

        if args.operation == "pool":
            return {"operation": "pool", **supervisor_pool.pool(db, args.supervisor,
                args.generation, token, lease=lease, limit=args.limit, clock=engine.clock,
                stale_seconds=stale)}

        if args.operation == "pool-checkpoint":
            checkpoint = _read_json(args.checkpoint_file, supervisor_pool.MAX_CHECKPOINT_BYTES, "pool checkpoint")
            summary_raw = _read_file(args.summary_file, supervisor_pool.MAX_SUMMARY_CHARS * 4, "pool summary")
            result = supervisor_pool.save_checkpoint(db, args.supervisor, args.generation, token,
                args.work_key, checkpoint, summary_raw.decode("utf-8"), lease=lease,
                expected_revision=_revision(args.expected_revision), clock=engine.clock,
                stale_seconds=stale)
            return {"operation": "pool-checkpoint", **result}

        if args.operation == "pool-revoke":
            result = supervisor_pool.revoke(db, args.supervisor, args.generation, token,
                args.work_key, lease=lease, actor=args.actor, delegate_id=args.delegate,
                delegate_generation=args.delegate_generation, clock=engine.clock,
                stale_seconds=stale)
            return {"operation": "pool-revoke", **result}

        if args.operation == "action-list":
            result = supervisor_pool.action_list(db,args.supervisor,args.generation,token,
                args.work_key,lease=lease,limit=args.limit,clock=engine.clock,stale_seconds=stale)
            return {"operation":"action-list",**result}

        if args.operation == "action-claim":
            result = supervisor_pool.action_claim(db,args.supervisor,args.generation,token,
                args.work_key,args.action_key,lease=lease,clock=engine.clock,stale_seconds=stale)
            return {"operation":"action-claim",**result}

        if args.operation == "action-renew":
            result = supervisor_pool.action_renew(db,args.supervisor,args.generation,token,
                args.work_key,args.action_key,lease=lease,clock=engine.clock,stale_seconds=stale)
            return {"operation":"action-renew",**result}

        if args.operation == "action-release":
            result_file=_read_json(args.result_file,supervisor_pool.MAX_ACTION_RESULT_BYTES,"action result")
            result = supervisor_pool.action_release(db,args.supervisor,args.generation,token,
                args.work_key,args.action_key,result_file,lease=lease,clock=engine.clock,stale_seconds=stale)
            return {"operation":"action-release",**result}

        if args.operation == "end":
            execution_lease.release(db, lease, token=token, stale_seconds=stale)
            return {"operation": "end", "released": True,
                    "supervisor_id": lease.supervisor_id, "generation": lease.generation,
                    "execution_id": lease.execution_id, "fencing_token": lease.fencing_token}
        raise ValueError("unknown operation")
    finally:
        engine.close()


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        token = "" if args.operation in ("stateless-provision", "stateless-revoke",
                                          "stateless-observation-grant", "stateless-observation-revoke",
                                          "stateless-role-grant", "stateless-role-revoke") else _read_token()
        result = _run(args, token)
        _write_result(result)
        return 0
    except execution_lease.ExecutionLeaseBusy:
        message = "execution lease is busy"
    except execution_lease.ExecutionLeaseLost:
        message = "supervisor authentication or execution fence rejected"
    except (ValueError, OSError, sqlite3.Error):
        message = "operation rejected; inspect current supervisor state and retry only with a fresh invocation"
    except Exception:
        message = "operation failed; inspect local database state before continuing"
    sys.stderr.write(json.dumps({"error": message}, separators=(",", ":")) + "\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
