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

## Epic 5 generic coordinator integration

The generic Release Coordinator's historical provenance includes `b546f57` (PR9 dashboard schema v3); the actual public base for this isolated candidate is `a4df097ed2c2239018200fe695918315d8b2b433`. It retains the disabled-by-default local shadow queue, bounded fixture observation and GET-only opt-in transport, synthetic stage lifecycle, durable fencing and restart receipts, ambiguity no-replay behavior, sanitized captures, and existing task/dispatch safety gates. Shared CLI and documentation changes preserve the v3 status collector/dashboard contract, responsibility registry, SMTP callback/fencing, and cleanup implementation. The refreshed `RELEASE_INVENTORY.sha256` covers the allowlisted public export; reconstruction patches and audit notes are kept outside that export.

The provider assessment adds explicit GitHub merge queue eligibility: public organization-owned repositories qualify; private organization-owned repositories qualify only on GitHub Enterprise Cloud; personal-owned repositories are ineligible. Unknown owner, visibility, or private organization plan stays unknown. The approved expected policy maps GitHub Actions required checks to workflow paths, and the observer reads those workflow definitions at the captured base SHA. It recognizes explicit event declarations, keeps unfamiliar or nested filter syntax unknown, accepts valid line-wrapped Contents base64, and rejects malformed data. Missing or inaccessible mapping/evidence remains unknown and never relaxes exact head/base/policy/run freshness. These checks are advisory, do not infer atomic enforcement from voluntary locking, and cannot authorize writes.

Queue aging is bounded: admitted priorities are `-1000..1000`, promotion caps at 2,000 points, and durable enqueue FIFO orders the tie when old work reaches the maximum newly admitted score. Idempotency compares immutable admission priority and initial hold reason; later authorized hold/release edits do not change admission identity. Legacy rows with unknown admission identity fail closed for retries. The operator credential checklist is least-privilege and scoped to one approved repository: repository `Metadata: read`; the GitHub App `Organization plan` permission only when private plan evidence is needed; `Contents: read` for private workflow files; `Administration: read` for branch protection; `Pull requests: read`; `Checks: read`; `Commit statuses: read`; `Actions: read`; and `Deployments: read` only when explicitly configured. GitHub documents organization-owner visibility requirements for full organization details. Unknown/unavailable fields remain unknown; no write grant or permission relaxation follows.

## Local readiness and remaining operator gates

Earlier candidate verification recorded the documented synthetic suite, compilation, practical validator, independent reconstruction from core `b546f57`, inventory verification, and diff checks. This turn reran the full synthetic suite against the existing dirty workspace. Neither result establishes integration against the currently requested public tip. No provider was contacted and no read-only shadow pilot has occurred. An actual pilot requires separate explicit operator approval of one repository/account, an operator-supplied scoped read-only GitHub App user/installation credential on stdin, repository-specific policy/evidence review, and independent review. Local fixtures and candidate readiness do not supply any of those gates.

The parent owns independent review and release decisions. This handoff authorizes no provider call, merge, push, PR, publish, deployment, live database, host permission, process cleanup, or additional VPS. The export contains no license, credentials, private history, raw provider capture, or local identifying paths.

## Coordinator policy compatibility and integration handoff

Branch protection and effective branch rules are reported as provider inventory. They do not supply the separate local project/supervisor review requirement. `release policy` continues to default to one approving review; an explicit integer `--required-approvals 0` is supported for projects whose local policy requires none. The offline/read-only observer must receive that configured count explicitly, evaluates review evidence against it, and keeps observed provider rules separate. Boolean, negative, missing, or malformed counts remain invalid or unknown. This does not remove the coordinator's explicit operator approval, HOLD, emergency stop, owner/generation, exact identity, attempt, or durable intent fences.

The recent merge-observation concurrency work is covered by same-connection serialization, independent SQLite connection races, injected transaction interruption/rollback, competing observations, and thread-error propagation fixtures. It establishes the behavior of this local SQLite fixture model. The coordinator does not promise general thread safety when other operations share one connection, and synthetic compare-and-apply does not establish atomicity at a real provider.

This isolated checkout is based directly on public main `a4df097ed2c2239018200fe695918315d8b2b433`; prior candidate changes remain present. Review parsing requires explicit completeness and correctly typed nonnegative counters and decisions. Malformed review rows, unknown decisions, and missing reviewer identity remain incomplete; an empty complete review list satisfies only an explicit local zero-approval policy. The REST observer now performs bounded pagination of GitHub's documented `GET /repos/{owner}/{repo}/actions/runs/{run_id}/attempts/{attempt_number}/jobs` endpoint. Exact attempt jobs can prove check attribution only through a returned `check_run_url` linked to the exact check-run ID, with matching job run ID/head SHA and an exact job/check-run name match; missing, duplicate, mismatched, or non-success/skipped linkage, malformed identity, or incomplete/unavailable pages remain unknown. A supplied job `run_attempt` must match; the endpoint path itself binds the requested attempt. Configured check app ID and slug still apply. The PR-head and post-merge candidate-SHA check sets stay distinct, and the natural push classification becomes positive only with proven post-merge linkage. Persisted summaries retain both attribution states and downgrade any positive caller-supplied classification lacking the required proof. Merge-queue eligibility and workflow compatibility are separate from candidate readiness. All outcomes remain advisory; no provider was accessed.

Verification ran from a clean exported snapshot of this exact integrated candidate (source and tests matched the working tree; `.git` metadata was excluded): `python3.12 -m unittest discover -s tests -v` passed all 285 tests, and `python3.12 -m compileall -q lido_orchestrator tests` passed. No provider endpoint, registry, service, production task, credential, or live observation was used. One public GitHub workflow-jobs documentation page was consulted to confirm the documented endpoint and response fields; no provider API was contacted. The repository CI workflow also has a `package-smoke` job; it was not run because this task explicitly excludes package installation. Before release, still run the normal CI jobs from a clean checkout, including package-smoke in its disposable venv; obtain independent source review and approval. A real read-only pilot separately requires explicit approval for one repository/account, immutable expected identity and approved local policy, operator-supplied scoped GitHub App user or installation credential on stdin, endpoint/permission and pagination confirmation, and human review of the sanitized repository capture and all unknown fields. The expected schema includes item/attempt/generation, project/repository/PR identity, head/base/candidate SHAs and refs, policy version, run ID/attempt/event/target SHA, required checks and optional source app IDs/slugs, explicit approval count, hold, and optional deployment identity/environment. Same-account permission visibility and target-specific evidence completeness remain unknown until that approved pilot.

Release acceptance still requires independent source review, independent approval, and normal CI. Provider pilot readiness separately requires explicit approval for one repository/account, scoped read-only credentials supplied on stdin, repository-specific policy and enforcement review, workflow merge-group evidence, and an isolated shadow pilot. No provider access or publication occurred here.
