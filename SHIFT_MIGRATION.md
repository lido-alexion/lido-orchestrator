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
