# Release handoff

## Candidate scope

This generic candidate adds normalized supervisor responsibilities, authenticated responsibility updates, explicit legacy mapping, a sanitized read-only status collector, and opt-in event-specific SMTP delivery with durable retry. Public onboarding, supervisor guidance, and the prompt guide describe the new operations. The export contains only allowlisted package code, generic documentation, synthetic tests, and release tooling; it excludes runtime databases, credentials, private adapters, operational records, and historical snapshots.

## Responsibilities and status contract

Responsibility claims are atomically unique across supervisors. Authenticated edits require the current token, generation and active lease. Existing registrations remain explicitly unmapped until an operator applies a complete reviewed mapping; migration preserves credentials, generations, task ownership and history. Registration and responsibility claims do not authorize dispatch.

The schema-version-3 collector opens SQLite read-only and emits bounded, sanitized status for downstream administrator interfaces. It carries a validated observer-supplied service restart count, separates observed service, reconciliation and effective boot status from database mutation activity, reports current-generation responsibilities and per-supervisor pending task counts, and leaves process liveness unknown without independent evidence. Legacy registry absence is explicitly `unavailable`/unknown with an error; it is not rendered as a reviewed empty inventory. Existing trusted host observers can pass service-manager, reconciliation, and effective boot evidence through stdin or the embedding API; the collector invokes no host commands. Explicit cross-project work claims are resolved only when one registered project prefix matches; ambiguous or unmapped identities are withheld with an error. It adds no listener, service or web-server permission.

An explicit `--publish-directory` option atomically publishes the strict schema-v3 allowlist as `lido-status-v3.json` inside a caller-authorized, owned, non-group/world-writable directory. Symlink path components and unsafe target identities fail closed. A stable lock and monotonic observation-time fence serialize cooperating publishers and prevent an older completed observation overwriting a newer one. The bounded temporary file is forced to mode 0600 regardless of umask, fsynced and atomically replaced. Pre-replacement errors use `SnapshotPublicationError`; post-replacement directory-fsync failure uses `SnapshotDurabilityUncertain`, since the new complete file may already be visible. `read_snapshot` rejects malformed, oversized, stale, future-dated, or non-new observations when the caller supplies its previous accepted timestamp. Readers must report unavailable on failure, never cached green, and honor component-level unknown/stale fields. Publication is disabled by default; no observer, cadence, or service-cycle producer is activated. Any producer schedule or service-cycle integration remains separately authorized.

## Local event notification boundary

Opted-in worker callbacks may attempt one exact event notification before dependent reconciliation. A throttled callback does not reserve a future SMTP slot or advance its deadline; SMTP-only delivery can retry durable outbox items without dispatching work. Signed receipts remain bound to authoritative events, the exact recipient and supervisor generation, with replay fencing. Receipt acceptance does not approve or launch work. Native provider subscription account binding, exact-conversation wake, and subsequent authorized task assignment still require a separately verified isolated pilot.

## Cleanup capability

Cleanup preview is read-only. Deletion still requires explicit execution, a terminal task, exact attempt and generation ownership, durable `process_free` classification, separate inactivity evidence, and distinct preservation authorization. Any tree containing Git metadata or uncertain Git state within its dedicated managed root is retained, including invalid Git directory markers in ancestors, bare, nested, linked, and parent repositories. Only an explicit ordinary outside-repository probe result means Git metadata is absent. Git, identity, and mount checks repeat at the final deletion fence; empty managed-root removal repeats mount and identity checks. Process-backed cleanup is unsupported and remains fail-closed.

The byte cap is an eligibility limit, not a runtime quota. The package does not provide OS process containment, descendant-quiescence proof, write confinement, or hard resource quotas; those capabilities and their runtime acceptance are outside this practical launch milestone.

## CI and verification

The normal CI workflow runs the unittest suite and compile check on Python 3.12, then builds and installs the package into a disposable virtual environment and exercises lifecycle behavior against disposable SQLite state. Run the workflow from this candidate root. Local checks are:

```sh
env -u PYTHONPATH python3.12 -m unittest discover -s tests -q
python3.12 -m compileall -q lido_orchestrator tests
git diff --check
```

Synthetic tests use temporary fixtures only. Package installation must pass in the normal disposable CI job before release acceptance.

## Reconciliation observability

Each CLI reconciliation cycle emits a fixed-schema JSON record to stderr. Records distinguish `reconcile` from `serve`, carry a fresh process-session UUID, use monotonic duration, and contain no task or error detail. Stdout JSON remains unchanged and telemetry failure is isolated from reconciliation. systemd journal capture and retention remain host-managed and may be unavailable or lossy; see the read-only inspection procedure in `README.md` and synthetic coverage in `tests/test_periodic_cli.py`.

## Epic 24 deterministic operations: initial slice (extended locally)

`SUPERVISOR_OPERATIONS.md` describes the bounded Engine and CLI APIs. In addition to exact-generation result and ambiguity evidence, tasks can be explicitly linked to current normalized responsibility keys, and runnable unassigned work is actionable only through such a link and existing engine gates. Invocation authenticates once, observes only exact registered process identities, persists overdue review and process identity alerts under the Epic 19 execution fence, and never resolves alerts from incomplete snapshots. Process/session reporting does not infer descendant absence or `process_free`. Registered resources remain `preserve` with filesystem presence `unknown`. There is no background heartbeat renewal or registration-on-missing behavior, and no provider, service, host, transport, or dispatch integration. Epic 18 remains the P0 integration gate; the Epic 5 release coordinator boundary is unchanged.

## Deployment guidance and periodic acceptance

The README documents revision-pinned isolated installation with explicit preflight guards, a reviewed offline build wheelhouse, and operator-assisted SQLite backup and recovery. It does not automate restore or service replacement. The example user unit remains dry-run; its revision placeholder must be resolved by the operator. Synthetic tests exercise an actual periodic CLI loop on disposable state and document guard behavior. Package installation, deployment and persistent-service behavior still require their own acceptance evidence.

## Noninteractive Codex launch

The Codex adapter explicitly connects child stdin to `DEVNULL`, preventing inherited supervisor pipes or sockets from waiting for interactive input. A synthetic socket-backed stdin regression verifies this without launching Codex; it does not change the opt-in gates, sandbox arguments, task fencing, or dispatch budgets.

## Remaining acceptance

- Independent operational and release review of the source-QA-passed candidate, generic documentation, and frozen inventory.
- Successful normal package CI, including disposable package installation.
- Independent supervisor review and explicit approval before any real non-production Codex pilot.

This handoff does not authorize commit, tag, publication, push, install outside CI, deployment, host policy changes, real workers, external provider actions, or production cleanup.

## Epic 5 generic coordinator integration

The generic Release Coordinator is integrated on core base `b546f57` (PR9 dashboard schema v3). It retains the disabled-by-default local shadow queue, bounded fixture observation and GET-only opt-in transport, synthetic stage lifecycle, durable fencing and restart receipts, ambiguity no-replay behavior, sanitized captures, and existing task/dispatch safety gates. Shared CLI and documentation changes preserve the v3 status collector/dashboard contract, responsibility registry, SMTP callback/fencing, and cleanup implementation. The refreshed `RELEASE_INVENTORY.sha256` covers the allowlisted public export; reconstruction patches and audit notes are kept outside that export.

The provider assessment adds explicit GitHub merge queue eligibility: public organization-owned repositories qualify; private organization-owned repositories qualify only on GitHub Enterprise Cloud; personal-owned repositories are ineligible. Unknown owner, visibility, or private organization plan stays unknown. The approved expected policy maps GitHub Actions required checks to workflow paths, and the observer reads those workflow definitions at the captured base SHA. It recognizes explicit event declarations, keeps unfamiliar or nested filter syntax unknown, accepts valid line-wrapped Contents base64, and rejects malformed data. Missing or inaccessible mapping/evidence remains unknown and never relaxes exact head/base/policy/run freshness. These checks are advisory, do not infer atomic enforcement from voluntary locking, and cannot authorize writes.

Queue aging is bounded: admitted priorities are `-1000..1000`, promotion caps at 2,000 points, and durable enqueue FIFO orders the tie when old work reaches the maximum newly admitted score. Idempotency compares immutable admission priority and initial hold reason; later authorized hold/release edits do not change admission identity. Legacy rows with unknown admission identity fail closed for retries. The operator credential checklist is least-privilege and scoped to one approved repository: repository `Metadata: read`; the GitHub App `Organization plan` permission only when private plan evidence is needed; `Contents: read` for private workflow files; `Administration: read` for branch protection; `Pull requests: read`; `Checks: read`; `Commit statuses: read`; `Actions: read`; and `Deployments: read` only when explicitly configured. GitHub documents organization-owner visibility requirements for full organization details. Unknown/unavailable fields remain unknown; no write grant or permission relaxation follows.

## Local readiness and remaining operator gates

The documented synthetic candidate suite, compilation, practical validator, independent reconstruction from core `b546f57`, inventory verification, and diff checks establish local candidate readiness only. No provider was contacted and no read-only shadow pilot has occurred. An actual pilot requires separate explicit operator approval of one repository/account, an operator-supplied scoped read-only GitHub App user/installation credential on stdin, repository-specific policy/evidence review, and independent review. Local fixtures and candidate readiness do not supply any of those gates.

The parent owns independent review and release decisions. This handoff authorizes no provider call, merge, push, PR, publish, deployment, live database, host permission, process cleanup, or additional VPS. The export contains no license, credentials, private history, raw provider capture, or local identifying paths.

## Epic 24 deterministic supervisor operations slice

The local candidate now has an invocation-time authenticated heartbeat followed by a generation-fenced Epic 19 execution lease, append-only trusted-local task-submission work-key declarations that a current supervisor must confirm, exact registered process/session-leader observation, bounded obligation classification, durable deduplicated alert transitions and generation-bound notifications through the existing leased SMTP outbox, and append-only ordinary worker result dispositions. Alert transitions now recompute obligations under SQLite `BEGIN IMMEDIATE` after authentication and lease-fence validation; callers cannot submit an obligation list or assert scan completeness. The report returns the exact snapshot used for alert state, and only a complete recomputed snapshot can resolve alerts. CLI commands `supervisor operations`, `supervisor link-task`, and `supervisor review-result` accept tokens only through bounded noninteractive stdin. The operations report includes explicit deadlines, authorization blockers, process-observation results, obligation snapshots, and durable alert readback. Review dispositions are independent of Epic 18 successor-processing evidence and bind to the exact event row; legacy review records without verifiable provenance remain unknown. Their actor field is audit text, and neither the work submission declaration nor review record proves external identity, independent human judgment, or human attestation. Alert SMTP remains explicitly opt-in and carries no worker receipt semantics. Process observations never enumerate unrelated PIDs, signal processes, or infer process-free/session-descendant absence; resource inventory remains preservation-only. No provider, schedule, dispatch, cleanup, host operation, or live database was exercised. See `SUPERVISOR_OPERATIONS.md` for contracts and remaining independent slices.

The P2 alert-resolution review is covered by fabricated-input rejection, stale pre-scan/source change, competing SQLite writer, and valid complete-snapshot resolution tests. The documented full suite passed 350 tests; compilation, diff checks, and allowlisted inventory verification passed. The isolated environment lacks the `bdist_wheel` command, so its offline disposable package install did not complete. Normal package CI wheel build/install remains required before release acceptance; no network access was used to fill that environment gap.

The P1 SQLite contention review is addressed across heartbeat, execution lease acquire/renew/release, task linkage, result review, process observation, alert transitions, and durable supervisor memory. Production paths sample the injected/system clock only after `BEGIN IMMEDIATE`; leased writes recheck authorization and the exact fence before commit, and heartbeat verifies its newly written freshness window. Adversarial tests hold a real second-connection writer lock past lease expiry and verify rejection, then separately expire leases at pre-commit rechecks and verify rollback. The full synthetic suite passed 357 tests after this fix; compile, diff, and refreshed allowlisted inventory checks pass. The package-install limitation above remains: wheel installation requires the normal CI build job.

The P2 deadline review is addressed end to end for `review-result` and the operations scan. The monotonic budget now caps the lease to its remaining time and is enforced after heartbeat/lease/operation writer-lock acquisition and immediately before durable commits. Late lease acquisition, review, process observation, or alert transition rolls back; CLI timeout output is blocked with `deadline_exceeded=true`. Deterministic tests cover real SQLite lock waits, acquisition rollback, pre-commit expiry, and the CLI report. The full synthetic suite passed 361 tests; compilation, diff checks, and refreshed allowlisted inventory verification pass. The prior offline package-install limitation remains; normal CI wheel build/install is still required.

## Epic 26 stateless shift candidate

The additive candidate adds authenticated stateless identities scoped to one project, exact work keys, and independent supervisor/QA/release roles; bounded invocation budgets and increasing execution fences; shared factual compare-and-swap checkpoints; and unique stable action claims that fail closed on conflict or expiry. Startup creates only new tables. No heartbeat or legacy generation is required for these coordination operations, while Engine approvals, emergency stop, project policy, task/attempt ownership, dispatch fences, and ambiguity handling remain unchanged. The CLI makes trusted-local enrollment/revocation explicit and prints a random token only at enrollment. No scheduler, dispatch, #18 wake/coalescing, provider integration, or automatic cutover is included. Four disposable synthetic tests cover handoff, stale/revoked rejection, claim dedupe, role separation, budgets, emergency stop, and additive migration/failed-transaction rollback evidence. Independent review, operational enrollment review, concurrency/recovery acceptance, inventory cutover, and explicit release approval remain open.

## Epic 26 assembled candidate closeout

The integrated synthetic acceptance module confirms that the canonical reader
returns the exact legacy payload, revision, digest, writer, and generation
before cutover. It verifies that legacy claims block the matching stateless
stable action and that stateless claims block exact role-prefixed and older
unprefixed legacy keys. The original ordinary failing assertion now passes;
focused synthetic regressions cover an existing trigger on reopen, competing
SQLite writers, and expired or ambiguous claims. Independent source QA at
b8f7e0b passed 453/453 synthetic tests with 99 public inventory hashes; this
does not constitute operational/hosted action-pilot approval. The explicit trusted-local
27-key cutover copies exact source bytes, revisions, and hashes into active
stateless checkpoints, retains the legacy source row, blocks further legacy
writes, rejects a wrong expected
revision, and continues revision 7 at 8. The preservation copy alone still
does not switch writers. No expected failure marker remains in that module;
the formerly unmet duplicate fence now passes its ordinary assertion.

The consolidated read-only dashboard consumer contract is
[SHIFT_CONTRACT.md](SHIFT_CONTRACT.md). It distinguishes implemented producer
fields from dashboard-only projections.

The assembled `ShiftWorkflow.observational` path requires a trusted immutable
artifact reader and disables release activation. Generic role-gate tests with
injected synthetic source and outcome verifiers exercise only local fences;
they do not attest a real provider outcome. A real cutover, pilot, schedule,
provider observation, dispatch, and release activation each remain separate
operator and evidence gates. The independently source-QA-verified candidate
is at local snapshot b8f7e0b; normal package CI and operational/hosted
acceptance remain separate gates. The final local suite, package
and inventory evidence is recorded in the terminal acceptance report; no
private database, credential, log, provider capture, or operational history
belongs in the public inventory.
