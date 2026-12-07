# Release coordinator handoff

## Current scope

The release coordinator is a trusted-local, disabled-by-default shadow ledger for bounded release work. It records candidate identity and policy snapshots, schedules and leases local verification attempts, persists immutable evidence and review decisions, and can compare supplied observations against exact candidate identities. Claims, attempt/generation fences, explicit holds, emergency stop, durable intent, and fail-closed recovery protect local state. Ambiguous or attempted work is not replayed automatically.

The coordinator is disconnected from task dispatch. Its deterministic lifecycle and provider-shaped stages operate on disposable local SQLite fixtures. Optional provider observation is read-only and separately opted in; there is no provider write, merge, deployment, publication, or production promotion path. Caller-supplied labels, digests, artifacts, and proof objects are data until an independently governed verifier checks them. The public CLI has no trusted production verifier.

The public export is allowlisted. It excludes local databases, credentials, raw provider captures, private adapters, private operational history, and local reconciliation artifacts.

## Generic capabilities

- Admission binds work to a registered project, complete typed domain scope, canonical PR or commit membership, current policy version, dependencies, and immutable idempotency fields. Priority aging is bounded and durable enqueue order breaks ties. Conflicting identities and incomplete or changed retries fail closed.
- Activation claims require a current supervisor token, active generation, effective lease, project membership, unchanged policy, no hold, and available overlapping resource locks. Unresolved intent retains its locks. Recovery is an explicit trusted-local disposition of an exact attempt and does not replay work.
- Verification attempts use a separate bounded lease and append-only history. They do not acquire activation locks. A verified candidate can be selected for activation only through the explicit `--require-verified-candidate` option and only after current dependency, policy, identity, evidence, owner, hold, and lock checks pass atomically.
- Optional evidence policy defines an ordered source review, hosted verification, and integration acceptance gate, with production acceptance optional and last. QA requests bind exact candidate and release identity, stage dependencies, worker/session labels, and release and QA generations. Evaluation remains advisory unless an embedding supplies every required trusted verification hook. The CLI supplies none.
- Offline schedule-cause receipts, frozen verification snapshots, cross-stage evidence, applicability records, authorization decisions, and synthetic consumption receipts are append-only local records. They preserve exact identity and replay fences; caller assertions and SHA-256 digests do not authenticate sources or bytes.
- The fixture observer accepts mocked REST response maps. The separately opted-in live observer is bounded, pinned to the configured GitHub API host, GET-only, rejects redirects, and requires a caller-supplied token on stdin. Both produce advisory results with authority, provider-write, and lock-release flags fixed false. Incomplete, stale, inaccessible, malformed, contradictory, or unbound observations remain unknown.

## Acceptance boundaries

| Level | What it can establish | What it does not establish |
| --- | --- | --- |
| Synthetic | Behavior of documented tests and disposable local fixtures, including persistence, fencing, migration, and no-replay contracts | Hosted identity, genuine provider evidence, production readiness, or release authorization |
| Hosted shadow | A separately approved, scoped, read-only observation of one repository, reviewed against that repository's policy and exact identities | Provider writes, merge/deploy authority, enforcement adoption, or production acceptance |
| Production | Nothing in the current package; production trust, verifiers, and an effecting adapter are not implemented | A fixture, local decision, read-only credential, successful observation, or caller assertion cannot stand in for these missing gates |

Synthetic QA for the parent implementation was reported as passed. That result is limited to its synthetic scope and does not establish hosted or production acceptance. This documentation cleanup does not extend that result or independently accept the implementation.

## Remaining gates

- Run the documented synthetic suite and disposable package build/install in the normal CI environment for the candidate being reviewed.
- Complete independent source, adversarial-test, documentation, and allowlist review. Report its exact scope and disposition; author tests are not independent acceptance.
- Before any hosted observation, obtain separate operator approval for one repository/account, a scoped read-only credential supplied on stdin, the repository-specific policy and expected identity, and a review plan for unavailable or unknown settings. Observe naturally occurring workflow runs; do not dispatch or rerun CI to manufacture evidence. Keep raw captures and reports in operator-controlled storage.
- Production use would require independently governed policy and identity, artifact and hosted check-source verification, reviewer and execution provenance, recovery attestations, and a separately reviewed bounded effecting adapter with durable intent, idempotency, final outcome evidence, and crash/restart handling. These are not implemented or accepted here.
- Any release decision remains a separate explicit decision by the responsible operator. Nothing in this handoff authorizes provider access, registry or service operations, credentials, host changes, publication, merge, deployment, or production work.

## Operator verification

Use a clean disposable checkout and synthetic fixtures only. The repository's documented local checks are:

```sh
env -u PYTHONPATH python3.12 -m unittest discover -s tests -q
python3.12 -m compileall -q lido_orchestrator tests
sha256sum -c RELEASE_INVENTORY.sha256
git diff --check
```

The normal CI workflow additionally builds and installs the package into a disposable virtual environment and exercises lifecycle behavior against disposable SQLite state. A successful synthetic run is evidence for that run only; it does not satisfy the independent review, hosted pilot, or production gates above.

For an offline provider-shaped comparison, prepare a bounded expected-identity/policy file and mocked response map outside the public export, then use `release observe ... --fixture-only`. To persist a sanitized advisory summary in a disposable shadow ledger, use `release capture ... --fixture-only --enable-shadow` and inspect `release metrics`. Capture labels and timestamps are operator-supplied claims, not authenticated provenance. See [RELEASE_COORDINATOR_ARCHITECTURE.md](RELEASE_COORDINATOR_ARCHITECTURE.md) for field bindings, limits, and failure handling. Check installed behavior with `lido release --help` and the relevant subcommand help before relying on an option.
