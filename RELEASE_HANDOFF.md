# Release handoff

## Candidate scope

This generic candidate adds normalized supervisor responsibilities, authenticated responsibility updates, explicit legacy mapping, a sanitized read-only status collector, and opt-in event-specific SMTP delivery with durable retry. Public onboarding, supervisor guidance, and the prompt guide describe the new operations. The export contains only allowlisted package code, generic documentation, synthetic tests, and release tooling; it excludes runtime databases, credentials, private adapters, operational records, and historical snapshots.

## Responsibilities and status contract

Responsibility claims are atomically unique across supervisors. Authenticated edits require the current token, generation and active lease. Existing registrations remain explicitly unmapped until an operator applies a complete reviewed mapping; migration preserves credentials, generations, task ownership and history. Registration and responsibility claims do not authorize dispatch.

The schema-version-3 collector opens SQLite read-only and emits bounded, sanitized status for downstream administrator interfaces. It carries a validated observer-supplied service restart count, separates observed service, reconciliation and effective boot status from database mutation activity, reports current-generation responsibilities and per-supervisor pending task counts, and leaves process liveness unknown without independent evidence. Legacy registry absence is explicitly `unavailable`/unknown with an error; it is not rendered as a reviewed empty inventory. Existing trusted host observers can pass service-manager, reconciliation, and effective boot evidence through stdin or the embedding API; the collector invokes no host commands. Explicit cross-project work claims are resolved only when one registered project prefix matches; ambiguous or unmapped identities are withheld with an error. It adds no listener, service or web-server permission.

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
