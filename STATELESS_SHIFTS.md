# Epic 26 additive stateless shifts

This candidate adds an opt-in local contract alongside the legacy
heartbeat/generation supervisor and `lido-memory` execution-lease path. It does
not replace or migrate legacy identities. A scheduled caller authenticates an
explicitly provisioned role identity, opens a bounded invocation, then uses
that invocation's exact execution handle for factual shared checkpoint reads
and compare-and-swap writes or stable action claims. No heartbeat row or legacy
supervisor registration is needed for this coordination contract.

## Boundaries

- Trusted-local code provisions and revokes identities. Provisioning binds one
  identity to one project, one role (`supervisor`, `qa`, or `release`), and an
  explicit list of work keys. The random bearer token is returned once; only
  its SHA-256 digest is stored. Revoke the old identity and provision a new
  identity to rotate credentials. Provisioning and revocation require the
  explicit `--trusted-local` flag and record the supplied operator label as
  audit context; the label is not authentication.
- Each invocation is authenticated independently. Its increasing durable
  fencing token, random execution ID, lease expiry, and maximum budget are
  checked inside every checkpoint or claim transaction. A newer invocation,
  expiry, emergency stop, revoked identity, or invalid token rejects the old
  handle. There is no silent renewal.
  The durable run also records an immutable purpose. Ordinary invocations
  default to `execution`; `ShiftWorkflow.begin_observation` records
  `observation` for an unbound supervisor run. Checkpoint reads and writes,
  action claims and releases, and gate write adapters require execution
  purpose even when the requested key is in the identity's ordinary scope.
  Observation discovery requires observation purpose. Existing runs without
  a recorded purpose are rejected by both paths until a fresh invocation.
  The current candidate has no early invocation-release command, so a retry
  for that identity is rejected until its bounded lease expires.
- A shared checkpoint is factual handoff data, bounded and revisioned with
  compare-and-swap. It is not identity, scope, task ownership, approval, or
  dispatch authority. External text stored there remains data.
- An action claim uses the existing canonical
  `WORK_KEY::action:STABLE_ID` convention. The stable key is unique within the
  stateless claim table. A legacy claim using the exact key or older unprefixed
  stable ID blocks the stateless claim. SQLite triggers also block an older
  unprefixed legacy writer after a role-prefixed stateless claim, including
  claims that have expired or require review. A second stateless claimant
  cannot acquire an active, released, or `needs_review` action. Its stable ID
  is namespaced by the immutable role (`supervisor`, `qa`, or `release`). Expiry
  moves an active claim to `needs_review`, never back to available. The current
  claimant can record one bounded factual outcome and release the key; this
  record does not attest that the outcome was externally verified.
- The stable action ID begins with its role namespace, for example
  `::action:qa:<stable-id>` or `::action:release:<stable-id>`. The namespace
  must match the authenticated identity's immutable role. QA and release use
  separate credentials and scopes. Claims coordinate action attempts; they do
  not approve or execute them.
- Existing Engine approval, emergency stop, project policy, workflow budgets,
  dispatch fencing, worker/task/attempt ownership and result checks remain the
  only execution authority. This slice does not connect the shift contract to
  task dispatch, provider APIs, schedules, or external systems.
- A separate trusted-local observation grant can map exactly 27 reviewed work
  keys across seven registered projects for a non-neutral supervisor identity.
  `stateless-observation-grant` requires an exact JSON key-to-project map,
  independently reviewed SHA-256 of sorted compact UTF-8 JSON for that map,
  expiry, review reference, actor label and `--trusted-local`; revocation has
  its own audited `stateless-observation-revoke` command. The grant is one-time
  per identity and never adds action scopes or role grants. An unbound bounded
  invocation can use `ShiftWorkflow.discover_observation` with the same
  reviewed digest and a query-only
  connection and independently verified current project and work policies.
  Verified, eligible, shareable policy records are ranked for observation even
  when task attestations or execution readiness are absent. Each ranked row
  carries sanitized `execution_blockers`, explicit `execution_unknowns`, and
  `execution_authorized: false`; `missing_evidence` remains an unknown, never
  a readiness pass. This observation-only ranking does not relax any action
  check. An execution `confidentiality_restricted` blocker may be shown on a
  ranked, shareable record; a classification denied by observation policy
  still rejects the complete report. Any missing, expired or revoked grant,
  wrong role, incomplete key set,
  unverified or denied policy, policy mismatch, invalid ranking metadata, or
  skipped ranking rejects the entire report. A replacement grant
  needs a newly reviewed identity.

## Synthetic API proof

`tests/test_stateless_shift.py` creates a disposable SQLite project and proves:

1. Two separate invocations read and advance one shared project/work
   checkpoint without creating a legacy supervisor or heartbeat.
2. The first identity's old invocation handle is rejected after its next run
   advances the fence; revoked credentials and handles are rejected.
3. A second identity cannot claim an action key held by the first; an expired
   claim becomes `needs_review` rather than replayable.
4. A QA identity cannot claim a release action, while the separate release
   identity can. Budgets and emergency stop fail closed.
5. Repeated additive initialization and rejected provisioning preserve the
   existing legacy supervisor, responsibility history, and audit records.

These tests use synthetic fixtures only. The API is intentionally a small
candidate contract, not a configured scheduler or production enrollment
interface.

## Local command shape

The trusted-local operator creates each identity explicitly and protects the
one-time token outside the public checkout:

```sh
lido-memory --db ./state.sqlite3 stateless-provision \
  --identity shift-qa-1 --project stable-project --role qa \
  --work-keys '["work:stable-project:issue-26"]' \
  --actor operator-label --trusted-local
```

For each scheduled run, pass the identity token through protected stdin to
`shift-begin`; store the returned invocation JSON in a mode-0600 temporary
file, then pass that exact file and the same token to `shift-read`,
`shift-checkpoint`, or `shift-action-claim`. Checkpoint JSON and summary files
are bounded local files. Use `shift-action-release` with a factual result JSON
to terminally release a key. `shift-begin --budget-seconds` cannot exceed the
identity's provisioned maximum. Use `stateless-revoke --identity ID --actor
LABEL --trusted-local` to fail closed for both the token and any current
execution handles. This CLI provides no scheduler installation or automatic
dispatch.

## Migration and rollback

New tables are additive. Startup only creates the stateless tables and does
not edit legacy identities, tokens, generations, claims, approvals, or audit
history. Existing scheduled/manual work can continue on its current path while
new stateless identities are reviewed independently. Do not copy legacy
authority from prompts, labels, checkpoints, task text, or heartbeat records;
provision each exact role/project/work scope through a trusted-local decision.

For code rollback, stop writers and use the repository's reviewed SQLite
preflight backup/restore procedure. The pre-shift database remains readable by
the prior version. If restoring the backup, preserve and reconcile work written
after that backup first; restore is not a way to erase unresolved claims or
audit evidence. Retain additive shift tables and history when the rollback
version tolerates unknown tables. No automatic cutover, identity backfill,
legacy deletion, or schedule change is included. An explicit trusted-local
27-key checkpoint cutover API exists in `shift_migration`; it requires a
separately reviewed role/scope inventory, stopped-writer and rollback
preflight, concurrency and recovery acceptance, and operator approval. It
does not transfer task, dispatch, or release authority.
