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

## Deployment guidance and periodic acceptance

The README documents revision-pinned isolated installation with explicit preflight guards, a reviewed offline build wheelhouse, and operator-assisted SQLite backup and recovery. It does not automate restore or service replacement. The example user unit remains dry-run; its revision placeholder must be resolved by the operator. Synthetic tests exercise an actual periodic CLI loop on disposable state and document guard behavior. Package installation, deployment and persistent-service behavior still require their own acceptance evidence.

## Noninteractive Codex launch

The Codex adapter explicitly connects child stdin to `DEVNULL`, preventing inherited supervisor pipes or sockets from waiting for interactive input. A synthetic socket-backed stdin regression verifies this without launching Codex; it does not change the opt-in gates, sandbox arguments, task fencing, or dispatch budgets.

## Remaining acceptance

- Independent review of source, adversarial tests, generic documentation, and frozen inventory.
- Successful normal package CI, including disposable package installation.
- Independent supervisor review and explicit approval before any real non-production Codex pilot.

This handoff does not authorize commit, tag, publication, push, install outside CI, deployment, host policy changes, real workers, external provider actions, or production cleanup.

## Generic coordinator integration

### Positive-control check-run attribution diagnosis

Prior diagnostics were incomplete and cannot establish current provider gate state. Missing per-name records, duplicate or conflicting rows, uncertain job links, incomplete reviews, or ambiguous supersession remain unknown or failing as appropriate. Exact-attempt attribution is advisory and never replaces aggregate required-gate evaluation. A separately approved, scoped provider diagnostic is needed to inspect current exact-attempt links and review completeness.

Exact-attempt job linkage is an advisory attribution diagnostic. Aggregate required-gate state evaluates every observed same-name check run and status; a failure remains a failure, pending or missing evidence remains unknown, and a source-bound legacy status cannot supply success. Attribution is proven only when there is exactly one same-name check-run row and exactly one matching job link with successful status and identity. Duplicate rows, multiple links, mismatched identities, or non-success outcomes remain unknown. The adapter does not infer that one row supersedes another without positive evidence and applicable policy semantics.

For a separately approved, scoped read-only diagnostic, compare sanitized check-run status/conclusion/source with exact-attempt job status/conclusion and parsed link identity, plus pagination and review completeness/counts. Do not retain tokens, raw response bodies, review text, or repository-private history. Missing, duplicated, conflicting, or unlinked rows remain unresolved unless independent evidence and applicable policy establish supersession.

Expected REST sources are `GET /repos/{owner}/{repo}/commits/{sha}/check-runs` and `GET /repos/{owner}/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs`. PR-triggered checks are evaluated against the captured PR head SHA and linked to that run attempt; only a separately identified natural `push` run at the exact merged candidate SHA/base branch uses post-merge checks. Review association requires the run's `pull_requests` array to contain the exact integer PR number; absent/empty/malformed association stays unknown, and a complete different-PR association is a mismatch. `COMMENTED` reviews do not supersede an approval; `DISMISSED` and `CHANGES_REQUESTED` do. No nearby run, rerun, or prior capture can fill missing evidence.

The next executable action is a separately approved, one-repository, read-only diagnostic for the same exact attempt and current policy identity. Preserve unknown on any absent, duplicated, conflicting, or malformed identity. Keep the configured local HOLD; this observation remains advisory and all authority flags remain false. No provider invocation was made for this remediation.

The generic Release Coordinator retains the disabled-by-default local shadow queue, bounded fixture observation and GET-only opt-in transport, synthetic stage lifecycle, durable fencing and restart receipts, ambiguity no-replay behavior, sanitized captures, and existing task/dispatch safety gates. Shared CLI and documentation changes preserve the status collector/dashboard contract, responsibility registry, SMTP callback/fencing, and cleanup implementation. The refreshed `RELEASE_INVENTORY.sha256` covers the allowlisted public export; reconstruction patches and audit notes are kept outside that export.

The provider assessment adds explicit GitHub merge queue eligibility: public organization-owned repositories qualify; private organization-owned repositories qualify only on GitHub Enterprise Cloud; personal-owned repositories are ineligible. Unknown owner, visibility, or private organization plan stays unknown. The approved expected policy maps GitHub Actions required checks to workflow paths, and the observer reads those workflow definitions at the captured base SHA. It recognizes explicit event declarations, keeps unfamiliar or nested filter syntax unknown, accepts valid line-wrapped Contents base64, and rejects malformed data. Missing or inaccessible mapping/evidence remains unknown and never relaxes exact head/base/policy/run freshness. These checks are advisory, do not infer atomic enforcement from voluntary locking, and cannot authorize writes.

Queue aging is bounded: admitted priorities are `-1000..1000`, promotion caps at 2,000 points, and durable enqueue FIFO orders the tie when old work reaches the maximum newly admitted score. Idempotency compares immutable admission priority and initial hold reason; later authorized hold/release edits do not change admission identity. Legacy rows with unknown admission identity fail closed for retries. The operator credential checklist is least-privilege and scoped to one approved repository: repository `Metadata: read`; the GitHub App `Organization plan` permission only when private plan evidence is needed; `Contents: read` for private workflow files; `Administration: read` for branch protection; `Pull requests: read`; `Checks: read`; `Commit statuses: read`; `Actions: read`; and `Deployments: read` only when explicitly configured. GitHub documents organization-owner visibility requirements for full organization details. Unknown/unavailable fields remain unknown; no write grant or permission relaxation follows.

## Local readiness and remaining operator gates

Prior candidate verification predates this remediation and cannot validate it. The offline synthetic suite for this remediation is summarized below. No provider was contacted and no read-only shadow pilot has occurred. Any provider diagnostic requires separate explicit scope and approval, an operator-supplied scoped read-only credential, repository-specific policy/evidence review, and independent review. Local fixtures and candidate readiness do not supply those gates.

The parent owns independent review and release decisions. This handoff authorizes no provider call, merge, push, PR, publish, deployment, live database, host permission, process cleanup, or additional VPS. The export contains no license, credentials, private history, raw provider capture, or local identifying paths.

## Coordinator policy compatibility and integration handoff

Branch protection and effective branch rules are reported as provider inventory. They do not supply the separate local project/supervisor review requirement. `release policy` continues to default to one approving review; an explicit integer `--required-approvals 0` is supported for projects whose local policy requires none. The offline/read-only observer must receive that configured count explicitly, evaluates review evidence against it, and keeps observed provider rules separate. Boolean, negative, missing, or malformed counts remain invalid or unknown. This does not remove the coordinator's explicit operator approval, HOLD, emergency stop, owner/generation, exact identity, attempt, or durable intent fences.

The recent merge-observation concurrency work is covered by same-connection serialization, independent SQLite connection races, injected transaction interruption/rollback, competing observations, and thread-error propagation fixtures. It establishes the behavior of this local SQLite fixture model. The coordinator does not promise general thread safety when other operations share one connection, and synthetic compare-and-apply does not establish atomicity at a real provider.

Review parsing requires explicit completeness and correctly typed nonnegative counters and decisions. Malformed review rows, unknown decisions, and missing reviewer identity remain incomplete; an empty complete review list satisfies only an explicit local zero-approval policy. The REST observer performs bounded pagination of GitHub's documented workflow-attempt jobs endpoint. Attempt jobs can establish attribution only through a returned `check_run_url` linked to the unique check-run row, with matching job run ID/head SHA and exact job/check-run name; missing, duplicate, conflicting, mismatched, or non-success linkage and incomplete pages remain unknown. A supplied job attempt number must match; the endpoint path binds the requested attempt. Configured check app identity still applies. PR-head and post-merge candidate-SHA check sets remain distinct, and natural push classification requires proven post-merge attribution. Persisted summaries retain bounded attribution and review diagnostics and downgrade positive labels that lack required proof. Merge-queue eligibility and workflow compatibility remain separate from candidate readiness. All outcomes remain advisory; no provider was accessed.

The earlier clean export and test results predate this remediation and do not validate it. Offline verification for this remediation ran `python3.12 -m unittest discover -s tests -q` against the integrated workspace: 295 tests passed. The focused provider-observation suite passed 56 tests. Inventory checksum verification and `git diff --check` are the remaining local handoff checks. This is not the documented clean-checkout release run. The repository CI workflow also has a `package-smoke` job; it was not run because this task excludes package installation. Before release, run the documented suite from a clean checkout and obtain independent source review and approval. Any provider diagnostic remains a separate operation requiring explicit scope and approval, with operator-supplied read-only credentials and human review of sanitized results. No provider endpoint, registry, service, production task, credential, or live observation was used for this remediation.



## Broad offline shadow acceptance handoff

The remaining evidence boundary is exact identity and observed check attribution. A PR run with an absent, empty, or malformed `pull_requests` association is unavailable identity evidence; an association list that is complete and names only a different PR is an explicit conflict. Both cases fail closed: unavailable evidence yields unknown gates, while explicit conflict yields `identity_mismatch`. Neither can establish readiness. Natural post-merge `push` observations remain separate and are accepted as linked only when the captured candidate SHA/base branch and exact run attempt match.

The synthetic positive control is the fixture whose workflow run names the expected PR and whose required checks each have one successful exact-attempt job linked by `check_run_url` to a unique check run with matching name, run ID, attempt, and SHA. Negative controls cover absent/empty association, malformed association numbers (including `17.0` and booleans), explicit different PR, malformed entries alongside an otherwise matching association, missing or duplicate link, duplicate required-check rows, name mismatch, skipped required check, failed job, and incomplete pagination. Exact JSON integer association identity remains valid; malformed values stay unknown, and only complete well-formed conflicting associations become identity mismatches. `linked_check_count` is bounded by distinct required checks already proven. They must remain unknown or mismatch as appropriate; skipped checks are unsatisfied. These controls test parsing and classification only.

A provider's real merge boundary is not reproduced by these fixtures. Local SQLite compare-and-apply can serialize local observations but cannot prove that GitHub atomically checked the same head/base/policy while merging, prevent a concurrent writer, or establish that a voluntary lock is enforced. Shadow observations never grant release authority, merge/deploy permission, lock release, or acceptance.

A supervisor-owned repeat should collect the exact approved expected tuple and corresponding observed repository/PR/run identity, required check name and target SHA/status/conclusion/source, exact-attempt job-to-check-run ID/name/run/attempt/SHA links, full pagination status, and review-list completeness/count against the captured local approval requirement. Missing values must be recorded as unknown; explicit conflicting values should be preserved as conflicts. Keep repository-specific evidence outside the public export. A next pilot is suitable only after separate single-repository/account approval and scoped read-only access, with no reruns or writes; first establish one positive linked-check control and the negative controls above. No historical identity may be inferred from nearby runs or prior captures.

Release acceptance still requires independent source review, independent approval, and normal CI. Provider pilot readiness separately requires explicit approval for one repository/account, scoped read-only credentials supplied on stdin, repository-specific policy and enforcement review, workflow merge-group evidence, and an isolated shadow pilot. No provider access or publication occurred here.
