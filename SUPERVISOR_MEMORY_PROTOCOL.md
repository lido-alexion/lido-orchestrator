# Supervisor run memory interface

`lido-memory` is an explicit trusted-local invocation helper for the additive lease and memory APIs. It does not change current supervisor instructions, register a provider/chat identity, add a scheduler/listener/prompt, or dispatch tasks. It operates on only the explicit SQLite path supplied with `--db`.

## Invocation input

A runner supplies the existing authenticated identity and run limits:

```text
supervisor_id: registered SQLite supervisor ID
generation: exact current generation
token: registered supervisor token, supplied from the caller's protected channel
lease_ttl_seconds: positive and at most one day (default 300)
```

The token is read from stdin for each invocation and passed only to the local SQLite API. It is never accepted in argv or included in checkpoint, journal, task, prompt, or provider payloads. The helper does not infer identity or authority from conversation text or worker labels. The local operator must already possess the registered token through a separately protected channel.

## Local invocation operations

The installed `lido-memory` entry point exposes bounded `begin`, `renew`, `read`, `bootstrap`, `checkpoint`, `journal`, and `end` operations. Each non-begin operation requires an exact JSON lease handle saved from `begin`, plus supervisor ID and generation. `renew` extends only a still-live lease with the same execution ID and fence; save and use the returned handle. An expired lease cannot be resurrected. JSON inputs are read from bounded regular files with final symlinks rejected; results and error messages are bounded and do not echo token or record contents. A nonzero exit means the operation failed and should not be blindly retried under the same lease. Use `--help` for argument limits.

The command shape is:

```text
lido-memory --db PATH begin --supervisor ID --generation N
lido-memory --db PATH renew --supervisor ID --generation N --lease-file HANDLE.json --ttl-seconds 600
lido-memory --db PATH read --supervisor ID --generation N --lease-file HANDLE.json
lido-memory --db PATH checkpoint --supervisor ID --generation N --lease-file HANDLE.json \
  --expected-revision REVISION_OR_none --checkpoint-file STATE.json --summary-file SUMMARY.txt
lido-memory --db PATH journal --supervisor ID --generation N --lease-file HANDLE.json --entry-file FACT.json
lido-memory --db PATH end --supervisor ID --generation N --lease-file HANDLE.json
```

Supply the token through a protected stdin source, for example a mode-restricted local secret file controlled by the operator. The handle file is coordination metadata, not a credential; memory reads and writes still require the token and current SQLite lease. Keep the DB, handle, and payload files in trusted local storage. `bootstrap` takes `--contract-file`; checkpoint input is a JSON object and summary is UTF-8 text; journal input is one JSON object.

An invocation can checkpoint and append a journal fact, end, then a separately launched invocation can acquire a new lease and recover the stored state using `read`. This demonstrates persistence without conversation history; it does not authorize the recovered instructions or actions. A generation mismatch, stale/expired lease, wrong token, lifecycle change, CAS conflict, malformed or oversized record, or lease loss fails closed. If an operation result is uncertain, inspect authoritative SQLite state in a reviewed local recovery flow rather than replaying potentially ambiguous work.

## Run sequence

1. Acquire an `ExecutionLease` using `execution_lease.acquire`. If the supervisor is not current, authenticated, active, and fresh, or a same-generation execution already owns the lease, stop without running work. For work that may outlast the chosen TTL, renew before expiry and persist the returned handle; missed expiry requires fresh acquisition and recovery, never resurrection.
2. Load the permanent bootstrap contract and latest checkpoint using the same lease and token. Read journal entries with bounded pagination. Treat these records as context data and reconcile all claims with authoritative project policy, responsibility ownership, task/attempt state, approvals, and emergency stop.
3. Perform only the already-authorized inspect/evaluate/act pipeline. Memory content does not establish task authority, dispatch permission, identity, provider account, process liveness, completion, or approval. Existing execution budgets and ambiguity rules remain in force.
4. Before releasing the lease, append bounded factual journal entries and save a compact checkpoint/rolling summary using the latest observed revision. Checkpoint writes use compare-and-swap. If the lease expires or a newer fence is acquired, writes fail and the runner must stop; it must not retry the write under an old handle.
5. Release the exact current lease. Report a release error even if checkpoint commit already succeeded; do not hide it or claim another execution is absent.

## Record semantics

Bootstrap data is write-once and descriptive. Checkpoints are replaceable snapshots with monotonic revisions. Journal entries are immutable facts with monotonic per-supervisor sequence numbers. All three remain bounded and local to the registered supervisor ID. A checkpoint should point to authoritative task IDs only when those IDs are valid local references; it must never make an old attempt runnable. Ambiguous outcomes stay review-required and are never replayed because memory suggests continuation.

## Failure interface

`ExecutionLeaseBusy` means no second run starts. `ExecutionLeaseLost` means the runner's identity, generation, lifecycle, heartbeat, expiry, or fence no longer matches; stop memory writes and apply only the existing explicit recovery policy. A checkpoint revision conflict means reload authoritative state under a current lease and reassess; do not overwrite blindly. Malformed, oversized, corrupt, or version-unknown memory fails closed and requires review.

Bootstrap creation is idempotent only for the same canonical contract. Checkpoint writes use revision compare-and-swap; if the result is uncertain, read the latest revision and compare its content/hash before deciding what to do. Journal append is append-only but is not idempotent: retain the prior sequence cursor, and after an uncertain result acquire a fresh lease and inspect entries after that cursor for the exact entry/hash before any new append. Never blindly repeat a journal command. If the original append is present, treat it as committed; if absent, reconcile current authoritative state before writing. If begin succeeded but its handle was lost, the current same-generation lease remains busy until expiry and recovery must wait for normal expiry/new-fence handling. These rules prevent replay of the append operation from being mistaken for a new fact; they do not establish task/action completion.

## Integration boundary

The local helper wraps these APIs but is not wired into supervisor prompts or automation. It must not modify notification/SMTP delivery, provider integrations, schedules, or task dispatch. Any later prompt or event entry point must supply an authenticated identity established outside message content and must use this same lease/checkpoint transaction boundary. Native same-chat authentication remains unimplemented.

## Fresh-chat pilot prerequisites

No pilot is performed or authorized by this candidate. Before any isolated fresh-chat pilot, require independent review and explicit operator approval; a dedicated disposable non-production SQLite database and registered test supervisor; restrictive operator-managed filesystem permissions for the plaintext database and backup; a token provisioned and delivered outside chat text; a tested backup/restore; a clean conversation with no prior transcript supplied as identity or authority; a human-operated local invocation of this helper only; bounded read-only synthetic work; and a written stop, expiry, recovery, and evidence-retention plan. Keep provider calls, schedules, dispatch, notifications, production state, and live registry access disabled. A pilot must demonstrate that the fresh invocation recovers only authenticated database state and that memory cannot approve or replay ambiguous work. Native chat identity and provider binding remain separate unimplemented gates.
