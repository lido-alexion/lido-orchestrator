# Operational terminal evidence reader qualification

Base accepted corrective commit: `9b53bcf92d4070c013cf64decea75e18dbeb3c6f`.

## Decision

No production terminal-record source is qualified by this source checkout or by
synthetic fixtures. Legacy expired action claims remain `needs_review` until
an independently reviewed source and exact record are prepared. The local
bundle adapter transports reviewed records into the accepted transaction; it
does not authenticate a provider, writer, or outcome on its own. Its
`supported_sources` gate names only the source in the separately reviewed
receipt. This package enables no production source by default.

The one-time Epic #26 administrative ambiguity disposition is documented in
[SHIFT_MIGRATION.md](SHIFT_MIGRATION.md#one-time-legacy-ambiguity-quarantine-epic-26-correction).
It records an unknown terminal outcome and permanent no-replay decision for
an exact frozen claim. It is separate from terminal-evidence reconciliation
and does not qualify any terminal source.

## Contract for a separately reviewed reader

1. A trusted operator first maps one stable action occurrence to one
   independently authoritative terminal record using durable records created
   by the action's execution path. The mapping must identify the exact work
   key, action key, original actor and generation, claim execution fence,
   source name, source record identity, and source attempt or generation fence.
   Do not derive this mapping from action-key text, task descriptions,
   checkpoints, worker labels, logs, prompts, caller parameters, or PID absence.
   An old claim with no verifiable mapping stays review held.
2. The reader queries only its reviewed source and requires exactly one
   immutable terminal record for that mapping. It extracts identity, fence,
   outcome, and raw record bytes from source data; it must not fill them from
   the expected claim or an operator-supplied fact document. Missing, multiple,
   mutable, stale, unknown, or contradictory records reject. An explicit
   `not_started` result needs positive authoritative nonexecution evidence;
   absence of a row, process, or callback is insufficient.
3. The source must have an independently justified outcome authority. A local
   log line, action-claim result, caller assertion, callback payload, or
   synthetic receipt can demonstrate shape and digest handling but cannot
   establish provider or worker terminal state. A release observation marked
   advisory or fixture-only cannot establish a real release outcome.
4. Before reconciliation, an independent reviewer obtains the source record
   and computes the documented canonical envelope digest in
   [SHIFT_MIGRATION.md](SHIFT_MIGRATION.md#expired-legacy-action-claim-reconciliation-32-prerequisite).
   The reader must return the same source identity, fence, outcome, and raw
   bytes. The wrapper checks the digest inside the claim transaction along
   with current owner/delegate, lease, emergency stop, exact original claim,
    and expiry. A mismatch leaves the claim unchanged. Successful resolution
    leaves the stable action key terminal; no replay or new key is authorized.

## Protected local bundle procedure

Use this only after the source writer, exact action-to-record mapping,
immutability, uniqueness, outcome semantics, and attempt/generation fence have
been independently reviewed. An export of assertions, logs, callbacks, or
claims is insufficient. Export one standalone SQLite file in an operator-owned
directory without group/world write permission, with file mode `0600`, no
symlinks, and no WAL/SHM/journal sidecars. It has a `terminal_records` table
with columns in this exact order:

```sql
CREATE TABLE terminal_records(
  action_key TEXT, work_key TEXT, owner_id TEXT, owner_generation INTEGER,
  supervisor_id TEXT, generation INTEGER, execution_fence TEXT,
  source TEXT, source_identity TEXT, source_fence TEXT, outcome TEXT,
  record BLOB
);
```

Each row must be copied from the qualified source, including its actual raw
immutable terminal record bytes. The reader searches by exact action key and
reviewed source identity/fence, and requires exactly one row; a second row
fails even if its action key or other fields differ.
It checks the original owner, actor, generations, execution fence, source
identity/fence, outcome, and raw-record SHA-256. Keep the private export outside
the public repository and inventory.

The independent reviewer writes a separate protected JSON receipt with exactly
`schema_version: 1`, `original` (all eleven `ACTION_ORIGINAL_FIELDS` from the
pre-reconciliation claim snapshot), `source`, `source_identity`, `source_fence`,
`outcome`, `record_sha256`, and `evidence_sha256`. The last digest is SHA-256 of
canonical UTF-8 JSON containing `original`, `source`, `source_identity`,
`source_fence`, `outcome`, and `record_sha256`, with sorted keys, compact
separators, and no ASCII escaping. The reviewer obtains these values from the
independent source and exact claim, then compares the copied bundle bytes to
the source. A receipt generated solely from bundle contents is not an
independent review. Preserve the review record privately.

With a current owner or explicitly scoped delegate generation and its active
execution lease, preview the exact action. The command reads the protected
files but does not open or mutate the Lido database in preview mode:

```sh
python3.12 -m lido_orchestrator.supervisor_memory_cli --db DB \
  action-reconcile-evidence --supervisor CURRENT_ID --generation CURRENT_GENERATION \
  --lease-file LEASE.json --work-key EXACT_WORK_KEY --action-key EXACT_ACTION_KEY \
  --bundle-file PRIVATE_BUNDLE.sqlite3 --review-file PRIVATE_REVIEW.json < TOKEN_FILE
```

After independently comparing the preview, claim snapshot, source record,
current ownership/delegation, lease, and emergency stop, repeat the same
command with `--execute`. Execution reopens the bundle inside the accepted
`BEGIN IMMEDIATE` reconciliation transaction and rechecks original claim,
expiry, current scope, token, generation, lease, emergency stop, reviewed
digest, and commit-time scope. It appends one audit record and terminally
releases the exact key. An exact retry is idempotent; a conflicting retry
rejects. Missing, duplicate, changed, or unqualified evidence leaves the
claim and reconciliation audit unchanged. Do not change the stable key to
bypass a held claim.

## Operational acceptance still required

A retained private source assessment must name its actual authoritative source
and demonstrate how its writer links each action occurrence and original claim
fence to a terminal record. Review the source's writer, immutability,
uniqueness, outcome semantics, and generation/attempt fencing independently.
Then prepare one exact protected bundle and receipt for every unresolved claim,
and perform a separately authorized read-only operational source assessment
before any actual legacy reconciliation. Production installation, database
mutation, pool activation, and the 27-key cutover remain separate approvals.

The focused fixture tests cover exact action/work/fence binding, source
allowlisting, reviewed digest, source identity/fence changes, tampering, missing
and actual duplicate matching rows, exact retry, and the claim's no-replay
behavior. Fixture rows are deliberately not treated as authority for real work.
