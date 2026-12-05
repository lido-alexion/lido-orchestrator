# Authenticated supervisor execution leases

`lido_orchestrator.execution_lease` provides durable local exclusivity for one logical supervisor. It is separate from heartbeat freshness, supervisor generation, task ownership, and dispatch authority. Every lease operation authenticates the current supervisor token and exact generation against SQLite and requires `lifecycle='active'` with a heartbeat younger than `stale_seconds`.

## API

```python
from lido_orchestrator import execution_lease, supervisor_memory

lease = execution_lease.acquire(
    engine.db, supervisor_id,
    generation=generation, token=token, ttl_seconds=300,
    stale_seconds=engine.supervisor_stale_seconds)
try:
    state = supervisor_memory.get_checkpoint(
        engine.db, supervisor_id, generation, token,
        lease=lease, stale_seconds=engine.supervisor_stale_seconds)
    saved = supervisor_memory.save_checkpoint(
        engine.db, supervisor_id, generation, token, checkpoint, summary,
        lease=lease, expected_revision=state["revision"] if state else None,
        stale_seconds=engine.supervisor_stale_seconds)
    lease = execution_lease.renew(
        engine.db, lease, token=token, ttl_seconds=300,
        stale_seconds=engine.supervisor_stale_seconds)
except BaseException as primary_error:
    try:
        execution_lease.release(engine.db, lease, token=token,
                                stale_seconds=engine.supervisor_stale_seconds)
    except BaseException as release_error:
        primary_error.add_note(f"lease release also failed: {type(release_error).__name__}")
    raise
else:
    execution_lease.release(engine.db, lease, token=token,
                            stale_seconds=engine.supervisor_stale_seconds)
```

`Engine` initializes lease and memory schemas at startup. The `ExecutionLease` value contains the stable supervisor ID, exact registered generation, random execution ID, monotonically increasing fencing token, and lease expiry. The token is supplied separately to acquire, renew, release, and memory operations; it is not stored in the lease tables. The database stores only execution coordination metadata and run state.

Acquisition uses `BEGIN IMMEDIATE`. Production time is sampled after that writer lock is acquired; acquisition, renewal, and release recheck the generation, token, lifecycle, heartbeat, and resulting lease state immediately before commit. Invocation callers may supply an absolute monotonic deadline and its clock; acquisition checks it after lock acquisition and before commit, rolling back a lease created too late. Lock contention that makes the heartbeat, deadline, or lease stale fails closed and rolls back tentative lease changes. A non-expired lease for the same current generation rejects a competing execution. A new registered generation can supersede an older generation's lease and increments the fence; old handles then fail. Expired runs are marked `recovered`, not replayed. Renew and release require the exact current execution ID and fence, valid current token, same generation, active lifecycle, and fresh heartbeat. Renewal preserves the later of the existing expiry and `now + ttl`; it cannot shorten or resurrect a lease. The local CLI returns the refreshed handle, which the caller must save and use. Lifecycle suspension, completion, deboarding, takeover, token rotation, or heartbeat expiry makes the handle unusable. Release failure after a successful checkpoint does not undo that committed checkpoint; preserve the lease failure for inspection.

## Atomic memory fencing

Checkpoint, rolling summary, bootstrap-contract, and journal APIs begin their own `BEGIN IMMEDIATE`, sample time after lock acquisition, recheck token/generation/lifecycle/heartbeat, call `execution_lease.assert_current` on the same connection, and recheck both immediately before commit. The lease assertion rejects a connection without an open transaction. Do not perform a preflight check and write memory later in a separate transaction. On any failure, the full memory transaction rolls back. Numeric `now=` values are deterministic fixture overrides; production callers should omit `now` or inject a callable `clock`, never pass a timestamp sampled before the transaction.

The lease is local coordination, not process containment. SQLite cannot stop a process that already began a remote side effect. This library adds no provider adapter, listener, scheduler, task dispatch, or prompt integration. Callers must keep separate approvals, project policy, workflow budgets, emergency stop, attempt/generation ownership, and ambiguity handling intact.

## Schema migration and rollback

The current schema adds `execution_lease_heads`, `execution_lease_runs`, and one index. It adds nullable `supervisor_generation` columns when opening the earlier experimental lease tables. Rows from that unbound schema remain historical evidence and cannot pass current fence checks. The next authenticated acquisition for the current generation supersedes any old-generation or unbound head with a higher fencing token; an unexpired lease already bound to that same generation remains busy.

Initialization is idempotent and transactional. It does not change supervisor, task, approval, dispatch, or event records. Normal rollback may leave these additive lease and memory tables in place if the prior binary ignores them. Do not drop them or erase run history as part of rollback. Before any future valuable-state migration, use the documented SQLite online-backup and validation procedure; rehearse with disposable state and preserve WAL/SHM/journal state.

The implementation and adversarial tests use synthetic SQLite databases only. The explicit trusted-local `lido-memory` helper exposes bounded lease and memory operations but does not activate automation or task execution on its own.
