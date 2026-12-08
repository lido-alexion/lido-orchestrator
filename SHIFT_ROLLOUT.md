# Proposed neutral supervisor shift rollout

**Status: proposal for parent integration and later operator review.** No
provider automation, conversation, credential, database migration, or live
dispatch is created by this repository change. The assembled candidate
supplies stateless identity/invocation/checkpoint/action-claim coordination,
an additive legacy checkpoint preservation module, an explicit trusted-local
cutover API, a read-only stateless neutral inventory bridge, and an opt-in
candidate role gate. Its observational workflow keeps release activation
closed. These capabilities do not authorize a real cutover, worker dispatch,
or release execution.
Follow [SUPERVISOR_PROTOCOL.md](SUPERVISOR_PROTOCOL.md),
[ONBOARDING.md](ONBOARDING.md), and the installed CLI help at every actual
supervisor execution.

## Invariants before any pilot

- Preserve the 27 legacy checkpoint payloads, revisions, digests, writer
  attribution, execution fences, and audit history using the exact process in
  [SHIFT_MIGRATION.md](SHIFT_MIGRATION.md). The copy is not a live checkpoint
  handoff. Keep legacy readers, owners, generation and #19 execution leases,
  manual/hourly schedules, approvals, task/attempt fences, budgets, emergency
  stop, project policies, and independent QA/release roles active.
- One neutral invocation must rank the **same complete 27-key portfolio** from
  independently verified current policy and registry evidence. No
  historically assigned work key receives an implicit preference. A ranked
  item grants neither scope nor execution authority. Each selected action
  still needs the exact owner/delegate or later reviewed stateless grant,
  approval, project policy, stable action claim, and task/attempt/generation
  fence. Unknown or contradictory evidence blocks the affected action.
- The two-conversation observational pilot uses two separately authenticated
  supervisor identities and two separately reviewed, trusted-local observation
  grants. Each grant lists the same exact 27 work keys mapped to seven registered
  projects, the same independently reviewed canonical map SHA-256, an audit
  actor and review reference, and an expiry. Granting and
  revocation use `stateless-observation-grant` and
  `stateless-observation-revoke` with `--trusted-local`; neither changes the
  identity's single-project action scope. Each invocation is unbound to one
  work key, and `ShiftWorkflow.discover_observation` requires that reviewed
  digest and reads the grant on an idle
  query-only SQLite connection. It verifies the current Engine project policy
  and independently authenticated project and work policy for every key. A
  missing, expired, revoked, wrong-role or partial grant, any policy mismatch,
  or an incomplete ranking rejects the whole report. A ranked key gives no
  checkpoint, action-claim, dispatch, QA or release authority. Independently
  review the exact grant maps and policy provenance before local provisioning;
  this source candidate provisions none.
- The observation bridge assembles the report in one query-only snapshot, then
  ends that transaction and rechecks the invocation, grant map, emergency stop,
  and bound Engine project policies in a fresh snapshot before returning the
  report. Disposable WAL tests commit a grant revoke and a project-policy edit
  from a verifier callback while the first snapshot is open; both reject the
  entire report. This gives the report a final local read point. A later
  change can still make it stale, so every action must use its own current
  authority checks.
- `neutral_inventory_bridge.bridge_stateless_portfolio` now authenticates an
  exact stateless invocation and requires a query-only SQLite connection,
  complete policy maps and trusted provenance callbacks. Its synthetic tests
  do not establish provider scheduling, live policy completeness or action
  authority. A checkpoint, conversation, label or token cannot create a grant.
  Focused synthetic tests also exercise the trusted-local grant/revoke CLI,
  wrong-token and superseded-invocation rejection, and transaction rollback
  after a synthetic grant-key insert failure. Tokens stay out of test output
  and public evidence. These tests do not establish a provider pilot or an
  independently reviewed private policy source.
- Legacy and stateless action claims use separate tables with an exact-key
  database fence. A legacy claim blocks a matching stateless claim, including
  older keys without a role prefix. The reverse also blocks an older
  unprefixed legacy insert for the same stable action before cutover. The
  formerly failing assertion and focused reopen/race regressions pass in the
  independently source-QA-verified b8f7e0b candidate (453/453 synthetic tests;
  99 public inventory hashes). A real action pilot remains gated by separate
  operational/hosted acceptance and explicit authorization. A pilot claim still
  grants no worker launch, external mutation, approval, task adoption, cleanup
  or release action.
  Ambiguous or expired claims require review; never change a stable ID just
  to retry.

## Bounded rollout sequence

1. **Local readiness:** Run the documented synthetic suite from a clean
   reviewed checkout and the focused migration, stateless shift, neutral
   inventory and bridge tests. Verify the installed `lido supervisor --help`
   and `lido-memory --help`, database backup/restore rehearsal, exact 27-key
   policy evidence, and private rollback record. Resolve all discrepancies
   before any actual enrollment. This candidate verification uses only
   disposable fixtures.
2. **Two distinct neutral invocation pilot:** After separate approval and
   parent wiring, designate two different persistent conversations `N00` and
   `N06` with two independently provisioned supervisor-role identities and
   exact reviewed scopes. Run one bounded invocation in each, six minutes
   apart. Record conversation/automation IDs privately; verify the intended
   conversation received each run, the wrong conversation did not, the
   invocation identity/fence and 27-key inventory digest, all ranking inputs,
   no mutation, actual start/end times, report and error state. Exercise an
   exact second invocation only after the first lease expires; verify the old
   handle is fenced. A missing run, wrong target, partial ranking, stale
   evidence, credential failure or unexpected mutation stops expansion.
3. **Ten-conversation observation:** Only after the two-pilot acceptance,
   configure ten **persistent hourly** conversations total, including `N00`
   and `N06`. One reviewed external schedule per conversation uses the
   following minute offsets from the same hour boundary. Keep each run's
   invocation lease and budget at or below 300 seconds; offsets are a cadence,
   not a lock. The exact action fence and SQLite transactions remain the
   concurrency control.

   | Conversation | Minute each hour | Identity |
   | --- | ---: | --- |
   | N00 | 00 | shift-supervisor-00 |
   | N06 | 06 | shift-supervisor-06 |
   | N12 | 12 | shift-supervisor-12 |
   | N18 | 18 | shift-supervisor-18 |
   | N24 | 24 | shift-supervisor-24 |
   | N30 | 30 | shift-supervisor-30 |
   | N36 | 36 | shift-supervisor-36 |
   | N42 | 42 | shift-supervisor-42 |
   | N48 | 48 | shift-supervisor-48 |
   | N54 | 54 | shift-supervisor-54 |

   Expand in bounded stages, verifying each new conversation's exact target,
   credential, one-hour recurrence, 27-key coverage, private report, and
   no-action result before the next stage. Preserve every no-change and
   tool-failure receipt. Test concurrent runs and missed-run recovery on
   synthetic fixtures; a missed offset never authorizes a replay.
4. **Active cutover:** This is a separate decision. The implemented trusted-local
   `shift_migration.cutover` API accepts an exact reviewed 27-key project map,
   after a verified preservation copy and stopped-writer preflight. Before
   that decision, the canonical reader returns the exact legacy payload,
   revision, digest, and attribution, while the stateless writer rejects the
   key. Synthetic cutover tests verify exact revision continuation and a
   SQLite barrier against legacy writes. Require old/new reader comparison
   against the private inventory, an exact shared action and dispatch
   acceptance test, explicit
   approval and project policy checks, emergency-stop behavior, QA/release
   separation, bounded concurrency/expiry tests, and a reversible switch.
   Verify actual task acceptance and rollback on a separately authorized
   isolated pilot before widening action scope. Do not retire any legacy
   supervisor, hourly/manual fallback, credential, checkpoint or audit trail
   merely because ten observational conversations run successfully.

## Credential and schedule handling

For a later approved pilot, provision each exact project/role/work scope
through the installed `lido-memory --db PATH stateless-provision` command with
`--trusted-local` and a separate operator audit label. It returns a random
bearer token **once** in command output. Capture it through a protected local
operator procedure into a current-user-owned mode-0700 private directory and
mode-0600 file, outside this checkout and outside logs, chat, shell history,
reports and backups distributed with source. Supply only that identity's
token via protected stdin to `shift-begin` and subsequent calls. Keep the
exact invocation JSON in a mode-0600 temporary file; do not reuse it after
expiry or a newer fence. Do not discover credentials automatically, copy
legacy route tokens, share one token across conversations, or place tokens in
the provider prompt. A trusted operator must verify the provider's actual
same-conversation scheduling controls and identity/target behavior before
configuration; this package has no scheduler or provider adapter.

For rollback, first pause the proposed external schedules using the reviewed
provider control and verify future runs are disabled; a pause may not stop a
run already in flight. Revoke each affected stateless identity through
`stateless-revoke --trusted-local` from the trusted local operator path to
fence its token and current handle. Inspect exact active/expired claims and
task/attempt/process evidence; preserve any `needs_review` state, private
receipts, checkpoint and audit history. Keep legacy schedules and manual
fallback running under their original credentials and generation fences.
Restore database code/state only through [SHIFT_MIGRATION.md](SHIFT_MIGRATION.md)
and the README's stopped-writer, sidecar-aware backup procedure. Resuming a
conversation or issuing a replacement credential requires fresh scope review
and a new explicit operator decision. No deletion is part of this plan.

## Parent handoff and open gates

The read-only dashboard consumer contract is [SHIFT_CONTRACT.md](SHIFT_CONTRACT.md).

The parent should receive the `shift_migration` API/27-row manifest contract,
the synthetic restore proof, this offset plan, and the proposed common
instructions in [PROPOSED_SHIFT_OPERATING_INSTRUCTIONS.md](PROPOSED_SHIFT_OPERATING_INSTRUCTIONS.md).
It must review the assembled stateless inventory bridge, exact-key claim
fence, and explicit checkpoint cutover API, then provide schedule/target
evidence, private policy and credential procedures, and separate cutover
review. Until
those gates close, this proposal authorizes no
real provider, scheduler, database, credential or dispatch operation.

The earlier independent source QA at b8f7e0b predates this corrective follow-up.
Its result does not constitute independent review of the new read-transaction
boundary or the added regressions. The follow-up passed 488/488 tests in the
documented local synthetic suite, including the focused WAL and CLI cases;
that remains local verification only until a reviewer accepts it. No provider
pilot or private policy-source review occurred.
