# Epic 26 exact checkpoint preservation and rollback

`migrate` is an **explicit additive copy** of the 27 legacy shared checkpoints.
It does not enroll identities, populate `stateless_shift_checkpoints`, switch a
reader or writer, transfer authority, or change a schedule. The canonical
stateless reader returns the exact legacy record before cutover. The legacy
`supervisor_pool_checkpoints` table remains authoritative until a separately
reviewed `cutover` call. `shift_migration.initialize` creates only evidence
tables; neither `migrate` nor `cutover` runs at Engine startup.

## Parent integration interface

The parent integration may import `lido_orchestrator.shift_migration` and call:

| Operation | Input and result | Required boundary |
| --- | --- | --- |
| `initialize(conn)` | Adds batch/baseline tables and immutability triggers. No copy. | Explicit writable SQLite connection outside a transaction; no startup requirement. |
| `inspect(conn, manifest)` | Returns count, canonical manifest SHA-256 and sorted keys; no checkpoint payload. | Read-only transaction on the frozen source snapshot. |
| `migrate(conn, manifest, actor=label, trusted_local=True)` | Atomically copies 27 complete source rows and adds one batch and audit row. An exact retry returns `migrated: false`. | Separate trusted-local operator decision after backup and manifest review. The label is audit context, not authentication. |
| `cutover(conn, manifest, project_by_key, actor=label, trusted_local=True)` | Atomically freezes the exact 27 legacy rows, copies their payloads and revisions into active stateless checkpoints, installs the legacy writer barrier, and records an audit row. | Separate trusted-local decision after migration, stopped-writer preflight, exact project/work enrollment, and ambiguity review. There is no automatic or CLI cutover. |

The manifest is an array of exactly 27 objects with **only** `work_key`,
positive `revision`, and lowercase 64-hex `checkpoint_sha256`. It must cover
the source key set exactly. The module checks each stored SHA-256 against the
actual UTF-8 JSON bytes and rejects changed revisions, missing/extra keys,
invalid attribution, corrupt payloads, incomplete source or audit schema,
partial baselines, and conflicting retries. It copies the original payload
bytes, digest, summary, writer ID and generation, execution fence, revision,
and timestamp without transforming them. Existing audit history remains
in place; one new migration audit record is appended. A failed transaction
leaves no migration tables or rows unless `initialize` was called earlier.

The manifest is **metadata, not a backup**. The parent must supply a reviewed
manifest from independent private inventory and compare it with the exact
frozen source. It must not infer work scope or authorization from checkpoint
text, a writer label, a prompt, or project association. Keep the manifest and
any database copy in private operator storage; do not add them to this export.

## Exact operator sequence for a later approved integration

1. Identify the installed revision, authoritative SQLite path, all users and
   writers, and the exact 27-key inventory. Stop and verify all writers are
   quiescent. Preserve current database directory and sidecars. Use the
   [reviewed SQLite backup procedure](README.md#versioned-install-preflight-backup-and-rollback)
   to create a new private **pre-migration** online backup; verify its
   `PRAGMA quick_check` and complete 27 source rows. Keep writers stopped.
2. On a separate disposable copy of that backup, run `inspect` against the
   reviewed manifest. Compare its 27 sorted keys and manifest digest with the
   private inventory. Run `migrate` there, verify exactly 27 byte-equal
   baselines, one batch, one appended audit record, unchanged source rows and
   prior audit history, and an idempotent exact retry. Rehearse restoration of
   the pre-migration backup into a **new absent path**, quick-check it, and
   confirm the legacy reader sees all 27 original rows and old audit history.
3. Only after separate approval for the real database, repeat `inspect` and
   `migrate` on the stopped authoritative database with the identical manifest
   digest. Record the returned digest, count, revision, backup identity, actor,
   and time privately. Verify source, baseline, batch, and audit invariants
   before any writer resumes. If any comparison differs, stop for review;
   do not regenerate the manifest to make it pass.

The runnable synthetic rehearsal is:

```sh
python3.12 -m unittest tests.test_shift_migration -v
```

It uses invented 27-key SQLite fixtures and proves preflight backup, exact
copy, legacy-reader coexistence, restore into an absent file, immutability,
idempotence, and rollback of a failed audit insert. It does not exercise any
live database or credential.

## Rollback and cutover gate

For a failed *migration transaction*, leave the legacy reader and schedules
in place, inspect the preserved source and backup, and correct only the
reviewed input. Never retry ambiguous external work. For **code rollback**,
stop and verify all writers are gone; preserve the complete stopped current
database including sidecars and all post-backup tasks, events, claims and
audit records. If the prior binary tolerates unknown additive tables, retain
them and their history. Otherwise restore the validated pre-migration backup
through the README's separate-new-file procedure and independently reconcile
all post-backup writes before choosing the restored state. Never overwrite the
current database or use the manifest to reconstruct payloads. A rollback is
not permission to erase unresolved work.

No checkpoint cutover follows from `migrate` alone. The implemented `cutover`
requires the same reviewed 27-key manifest, a complete project map, exact
stateless supervisor enrollment, matching immutable baselines and audit, no
active or ambiguous legacy action, and no existing stateless action or
checkpoint. It copies each exact payload, digest, revision, and writer into
the stateless table; the first stateless continuation must compare against the
legacy revision. SQLite triggers then reject legacy checkpoint writes and
action claims for those keys. Before cutover, a legacy claim with either the
role-prefixed or older unprefixed key blocks a matching stateless claim, and
an exact role-prefixed stateless claim also blocks the older unprefixed legacy
key. The triggers are replaced atomically on startup and preserve this barrier
for older legacy writers, including when claims expire or require review.
Released legacy claims remain fenced after cutover. This is
checkpoint coordination only: approval,
dispatch, task/attempt ownership, role separation, external scheduling, and
release activation still need their own evidence and authorization. A real
switch and reverse procedure remain separate operator decisions; preserve
the stopped current database and all post-backup history during rollback.

### Expired legacy action claim reconciliation (#32 prerequisite)

`supervisor_pool.reconcile_expired_action` is a trusted-local **library** API
for one reviewed expired `supervisor_pool_action_claims` row. There is no
automatic reaper. An authorized current owner or exact active
delegate presents its own token and current #19 lease, the complete original
row identity/state/fence from `action-list`'s `original` snapshot, an expected
terminal outcome (`completed`, `not_started`, or `failed`), a lowercase SHA-256
digest, and a trusted read-only `verify_terminal(original)` callback. The
callback must independently inspect the action's authoritative task/attempt,
dispatch, process, or release-operation fence and return the terminal outcome
and the exact evidence bytes. A prompt, checkpoint, claim expiry, or caller
assertion is not verification. Inconclusive evidence must reject.

For a trusted local caller with an independently readable terminal record,
`supervisor_pool.reconcile_expired_action_from_reader` wraps that API. Its
`read_terminal(original)` reader must return the exact action key, work key,
claim execution fence, authoritative source name, source identity and fence,
terminal outcome, and raw immutable record bytes. The caller must pass a fixed
nonempty `supported_sources` frozenset; the wrapper rejects any source outside
it, as well as missing fields or identity/fence mismatches. This allowlist is
only a trusted-local configuration gate, not proof of source authority. The
reviewed SHA-256 is over canonical
UTF-8 JSON with sorted keys and compact separators: `original` (the complete
original claim snapshot), `source`, `source_identity`, `source_fence`, `outcome`,
and `record_sha256` (SHA-256 of the raw record bytes). The operator must compute
and review this digest from an independent source before calling. A
caller-supplied fact document alone is not source qualification. The reader is trusted in-process code; the
wrapper cannot attest its source. The explicit `action-reconcile-evidence` CLI
accepts a protected local SQLite bundle and separate reviewed receipt,
previews by default, and invokes this same transaction only with `--execute`.
It does not qualify a production source or bind arbitrary action keys to
authoritative task/attempt or provider terminal records. Production
reconciliation still requires independently reviewed source qualification and
exact terminal facts for each claim. Synthetic fixture receipts demonstrate
the contract only. See
[TERMINAL_EVIDENCE_QUALIFICATION.md](TERMINAL_EVIDENCE_QUALIFICATION.md) for
the source qualification and current review-held decision.

The transaction checks expiry, exact original fields, scope, lease, emergency
stop, verifier result, and digest, then rechecks owner/delegate scope at a fresh
commit-time clock reading. A stale owner or delegate rolls back the claim and
audit. A successful resolution changes only the claim state to
`released`, its result, and release time. Original owner, actor, generation,
start/activity/expiry, and execution fence remain intact; one audit record
stores the original snapshot, resolver identity, outcome, and evidence digest.
An exact retry returns `reconciled: false`; conflicting retries and failed
audit writes roll back. The stable action key stays terminal and cannot be
reclaimed or replayed. Unverified `active` or `needs_review` claims continue
to block `cutover`; a verified resolved row passes the existing guard, while
the cross-contract claim fence still blocks reuse of its action occurrence.
This API does not authorize any actual cutover, dispatch, or provider action.

### One-time legacy ambiguity quarantine (Epic #26 correction)

The accepted terminal-evidence audit found no qualifying terminal record for
the 34 historical unresolved action claims. Do not assign `completed`,
`failed`, or `not_started` to them. The separate
`lido-memory action-quarantine-legacy` operation records an administrator's
reviewed decision that each exact old action is **permanently abandoned and
must never be replayed** while its terminal outcome remains **unknown**. It
does not reconcile terminal evidence, release a claim, or change any original
`supervisor_pool_action_claims` field. The comprehensive Epic #32 terminal
evidence and claims-management enhancement remains deferred.

Prepare one local, current-user-owned mode-0600 JSON manifest inside a
current-user-owned mode-0700 directory, with no symlink in its path. Its shape
is exactly:

```json
{
  "schema_version": 1,
  "authorization": {
    "reference": "ADMIN-REVIEW-26-001",
    "reviewed": true,
    "reason": "Independent review found no qualifying terminal record."
  },
  "claims": [
    {
      "action_key": "work:project:item::action:stable-id",
      "work_key": "work:project:item",
      "owner_id": "canonical-owner",
      "owner_generation": 1,
      "supervisor_id": "original-actor",
      "generation": 1,
      "state": "needs_review",
      "started": 1.0,
      "last_activity": 1.0,
      "expires": 2.0,
      "execution_fence": "original-execution:1",
      "result_json": null,
      "released": null
    }
  ]
}
```

The example values are placeholders. Obtain all 13 original fields from a
read-only snapshot of the actual claim rows, preserve the exact stored numeric
values, and independently review the authorization reference and reason.
`action-list` may expire an active claim, so use a read-only SQLite query or
backup when preparing the manifest. The manifest may contain at most 100
distinct claims; one execution handles the reviewed 34 as one atomic batch.
Keep the private manifest and authorization record outside the public source
export and protect the resolver's token and lease file separately.

With the current authenticated canonical owner or exact active delegate for
**every** work key and a live #19 execution lease, preview locally:

```sh
lido-memory --db DB action-quarantine-legacy --supervisor CURRENT_ID \
  --generation CURRENT_GENERATION --lease-file LEASE.json \
  --manifest-file PRIVATE_MANIFEST.json < TOKEN_FILE
```

Preview checks only the protected manifest and does not open the database.
Record the preview's `manifest_sha256` in a separate, independently reviewed
administrator approval record. The `reviewed: true` manifest field and its
reference/reason are form checks; they do not prove administrator approval.
After checking the complete batch, administrator authorization, exact scope,
lease, emergency stop, and current rows, repeat with `--execute` and the exact
approved digest:

```sh
lido-memory --db DB action-quarantine-legacy --supervisor CURRENT_ID \
  --generation CURRENT_GENERATION --lease-file LEASE.json \
  --manifest-file PRIVATE_MANIFEST.json \
  --approved-manifest-sha256 INDEPENDENTLY_APPROVED_SHA256 --execute < TOKEN_FILE
```

The protected manifest reader opens each path component without following
symlinks, checks the opened directory and file descriptors, reads the bounded
file twice, and rejects changed content, metadata, or path identity. Execution
rejects a merely valid manifest whose digest differs from the separately
approved exact digest before opening the database. Execution then
rechecks these inside one immediate transaction and again before commit. A
missing, changed, unexpired, released, or result-bearing row rejects the
whole batch. Exact retries with the same manifest and resolver execution
fence are idempotent; a conflicting or partial retry rejects. The append-only
quarantine table and audit store each full original snapshot and digest,
owner and resolver generations, resolver execution fence, authorization
reference and reason, fixed disposition code, timestamp, and batch digest.

The 27-key cutover blocker excludes only an unresolved claim whose **current
full row** and audit exactly match its quarantine record. It reports the
excluded count and keys as `quarantined_action_count` and
`quarantined_action_keys`. A changed or unquarantined unresolved row still
blocks. The original stable key remains occupied and never becomes replayable.
This source change does not execute the disposition on any live database and
does not authorize cutover, deployment, provider action, or service selection.
For code rollback **after quarantine**, stop all writers and prevent any
previous-release `action-list`, `action-claim`, `action-renew`, or
`action-release` command from touching quarantined expired `active` keys. The
previous release does not know the quarantine exception and may change the
frozen `active` state to `needs_review`. Preserve the current database together
with its WAL, SHM, and journal sidecars, plus every post-backup claim,
quarantine, and audit record, before following the reviewed SQLite-aware
backup/restore procedure. Do not open the current database with previous
action commands until those keys are fenced. If any original row has changed,
the exact quarantine no longer qualifies; cutover must remain blocked and the
claim needs fresh administrator review. Restoring an older backup must not
erase the disposition or justify replay. An older binary tolerating the
additive table is not operational compatibility for frozen active claims.
