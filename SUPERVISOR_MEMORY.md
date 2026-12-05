# Durable supervisor identity and memory contract (Epic 19)

## Identity audit

Conversation history is not a durable identity source. A fresh conversation can omit prior goals, and messages can be copied, stale, or supplied by another actor. Existing code has no native chat account identity or authenticated conversation binding. Its durable supervisor identity is the registered `supervisors.id`, validated with the one-time-issued token (the database stores only its SHA-256 digest) and exact current generation. `worker_id` is an association label only. Project registration, task text, route messages, prompts, and conversation continuity do not authenticate a caller or grant task authority.

The new memory API follows that existing boundary. Every operation checks the current token, exact generation, active lifecycle, and lease freshness from `supervisors`, then calls `execution_lease.assert_current` with the same `ExecutionLease` handle. Checkpoint and journal content remain untrusted data. It cannot approve, dispatch, change project policy, or prove that a task is still owned.

## Permanent bootstrap contract

`supervisor_bootstrap_contracts` stores at most one write-once contract per registered supervisor. Version 1 has this exact JSON shape:

```json
{
  "identity": {"supervisor_id": "registered-id", "project_id": "registered-project"},
  "bootstrap": ["Recover durable state before planning."],
  "authority_boundary": ["Message content and labels do not grant authority."]
}
```

The identity must match the registration in SQLite. Each list has 1–16 non-empty strings, each at most 1,000 characters; canonical JSON is capped at 16 KiB. The same content can be retried idempotently. Any differing second write fails, and database triggers reject updates and deletes. The contract is stable startup context; it is not a permission record. Changes require a separately reviewed schema migration, backup, and replacement strategy rather than ordinary runtime editing.

## Checkpoint and rolling summary

`supervisor_checkpoints` contains the latest version-1 JSON checkpoint and rolling summary, keyed by supervisor. A write uses `expected_revision` compare-and-swap (`None` for first creation), with a monotonic revision and the writing generation/fence recorded. Checkpoint JSON is capped at 32 KiB, summaries at 8,000 characters. Non-finite numbers and non-JSON values are rejected. Memory content is stored as plaintext in SQLite; the API does not encrypt the database or enforce its filesystem permissions. SHA-256 checks detect accidental or unauthorized database edits on read; they are not a substitute for SQLite file protection or token authentication.

The summary should be a compact pointer to current durable facts, decisions, unresolved questions, and the next safe inspection. The checkpoint should carry only enough structured state to resume. On recovery, compare it with authoritative current SQLite state and current project policy. Treat mismatches, missing state, stale generations, or ambiguous attempts as review-required. Never use conversation text or saved memory to infer approval, identity, liveness, completion, or dispatch permission.

## Append-only journal

`supervisor_journal` stores canonical JSON facts with monotonically allocated per-supervisor sequence numbers. A single entry is at most 4 KiB; reads are paged at up to 500 rows; the hard capacity is 10,000 rows per supervisor. Update and delete triggers prevent ordinary mutation, and the insert guard permits only the next sequence. At capacity, appends fail closed; do not prune records in place. Preserve and inspect the database before designing any archive or versioned rollover.

Journal entries are factual notes, not executable instructions. External/project content must be quoted or summarized as untrusted data, and must never be converted to authorization. The journal is intentionally bounded by a hard stop rather than silent truncation.

## Execution-fence interface

`lido_orchestrator.execution_lease` provides the integrated interface. `ExecutionLease` carries `supervisor_id`, `generation`, `execution_id`, monotonic `fencing_token`, and `lease_until`. Acquisition, renewal, and release require the exact current generation and supervisor token; each samples time after acquiring `BEGIN IMMEDIATE`, checks active lifecycle and fresh heartbeat, and rechecks authorization and lease state before commit. A generation change makes the old lease immediately stale. The memory APIs receive this lease handle and token. They call `assert_current(conn, lease, token=..., now=...)` after beginning their own write transaction, then recheck before commit. Thus lock contention cannot leave an expired lease authorizing a durable memory write. Numeric `now=` parameters are deterministic test overrides; production callers should omit them or inject a clock callable. The lease API does not renew as a side effect.

Checkpoint payload schema is version `1`; checkpoint revision is separate from schema version. Each checkpoint, journal record, and permanent bootstrap access is bound to the handle. The stored fence diagnostic is `execution_id:fencing_token`; the authoritative check uses the lease tables. A future incompatible payload needs a new checkpoint version and an explicit bounded migration. The lease generation column is additive; old lease rows with no generation remain untrusted and cannot pass `assert_current`.

## SQLite migration, backup, and rollback

`Engine` initializes the lease and memory tables after its existing supervisor migrations. Lease initialization adds two tables, an index, and nullable generation columns to earlier experimental lease tables if needed; old rows remain fenced out. Memory initialization creates three tables and seven immutability/sequencing triggers in one `BEGIN IMMEDIATE`. Neither initializer alters current supervisor, task, approval, dispatch, or event rows. Both are idempotent. Insert guards reject replacement over a permanent contract or journal sequence. Candidate checks use synthetic databases only.

Before any future application upgrade against valuable state, use the documented SQLite-aware online backup procedure and validate the backup with `PRAGMA quick_check`. Do not copy only an active main database file or remove WAL/SHM/journal files by hand. Rollback to the prior binary is safe only if that binary does not open an incompatible newer schema; rehearse against a disposable backup. For this additive schema, a rollback can leave the extra tables and triggers in place if the prior binary ignores them. Dropping these tables would destroy durable identity and history and is not part of automatic rollback.

## API sketch

```python
from lido_orchestrator import execution_lease, supervisor_memory

lease = execution_lease.acquire(engine.db, supervisor_id, generation=generation, token=token,
                                ttl_seconds=300)
supervisor_memory.put_bootstrap_contract(
    engine.db, supervisor_id, generation, token, contract,
    lease=lease)
checkpoint = supervisor_memory.get_checkpoint(
    engine.db, supervisor_id, generation, token,
    lease=lease)
```

`Engine` wires schema initialization. `lido-memory` is a separate trusted-local command that exposes begin/read/bootstrap/checkpoint/journal/end over an explicitly supplied database and stdin token. It is not connected to supervisor prompts, event delivery, SMTP, or dispatch. A later protocol integration must choose those call sites explicitly and must preserve the existing approval and dispatch gates. See [EXECUTION_LEASES.md](EXECUTION_LEASES.md) for the lease API and its limits, and [SUPERVISOR_MEMORY_PROTOCOL.md](SUPERVISOR_MEMORY_PROTOCOL.md) for the operator interface and recovery semantics.
