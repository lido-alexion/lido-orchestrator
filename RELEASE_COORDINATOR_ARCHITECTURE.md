# Release coordinator architecture

## Purpose and authority boundary

The coordinator is a trusted-local SQLite shadow ledger for release candidates, verification attempts, evidence, and operator review. It is disabled by default and disconnected from task dispatch. It does not provide a production promotion path. The deterministic lifecycle and provider-shaped stages operate only on supplied data and disposable local state; they do not call Git, CI, deployment, or release APIs.

The optional live observer is a separate read-only capability. It requires explicit `--enable-read-only-provider` opt-in and a caller-supplied token on stdin. Its transport is bounded, pinned to the GitHub API host, GET-only, and rejects redirects. It cannot mutate provider state. Fixture observations make no network calls. All observation output is advisory and fixes `authoritative_acceptance`, `provider_write_authorized`, and `locks_may_be_released` to false.

Prompts, project data, event messages, worker labels, caller-supplied policy, evidence, hashes, and source labels do not establish authority. Local supervisor credentials authenticate only the registered local credential and generation. External identity, bytes, workflow results, reviews, and artifact provenance require an independently governed verifier; the public CLI configures no trusted production verifier.

## Admission, ownership, and activation

Admission captures a trusted-local registered project, immutable policy version and complete typed domain set, canonical candidate identity, ordered membership, dependencies, priority, and initial hold state. The request must match the complete policy domain set. PR and commit identities are validated and stored immutably; multi-PR candidates require an exact head for every member. Duplicate or conflicting identities and changed idempotency retries fail closed.

The bounded queue admits at most 5,000 entries and priorities from -1000 to 1000. Waiting priority gains are capped at 2,000 points; durable enqueue order breaks ties. The full bounded queue is considered, so a smaller scan window cannot let lower priority work bypass an eligible candidate. Later hold and reprioritization edits do not change the original admission identity.

An activation claim runs inside an immediate SQLite transaction. It checks the current policy, exact owner project and domain scope, current token and generation, active lifecycle and lease, emergency stop, dependencies, HOLD, and overlapping resource locks before writing `intent` and acquiring locks atomically. Attempt, heartbeat, and evidence operations remain fenced to the exact item, attempt, owner, and generation. Unresolved or ambiguous work retains its locks. Staleness does not expire locks or trigger replay.

Resolution requires the exact ordered stage set and evidence bound to candidate, item, attempt, policy, stage, and SHA provenance. Trusted-local recovery requires explicit outcome and quiescence statements for the exact attempt, advances its fence, and does not replay the work. These recovery statements are not provider-authenticated evidence.

## Verification, QA, and evidence

Verification attempts have a separate per-item sequence, owner/generation, heartbeat, base, policy, identity digest, and append-only history. They do not change activation state or acquire activation locks. Expired or interrupted attempts are not reclaimed automatically; explicit review can move them to `needs_review`. The explicit `release claim ... --require-verified-candidate` path selects only queued work whose latest verification and frozen evidence satisfy current dependency, policy, identity, artifact, candidate/tree, owner, generation, HOLD, and lock checks in the same transaction. It does not migrate existing ownership or rewrite existing attempts.

An optional immutable evidence policy orders source review and hosted verification before integration acceptance; production acceptance may be configured last. Each record binds the candidate, policy, requirements, stage, reviewer or hosted run provenance, and exact predecessor records. QA requests bind item, attempt, release generation, separate QA authority generation, candidate digest, stage, dependencies, and worker/session labels. Heartbeat progress and liveness remain unknown unless an embedding verifier accepts them. Failed, stale, malformed, incomplete, or ambiguous records are blocked or held for review; they are not scheduled or replayed.

`EvidenceBoundary` is an embedding interface, not an installed verifier. Each required hook must independently verify its exact tuple against a governed source and return literal `True`. Missing hooks, exceptions, or other values reject. Local hashes establish byte equality only. Evidence evaluation and promotion authorization remain advisory without a configured trusted boundary. The public CLI exposes no trusted production verifier or promotion command.

Schedule-cause receipts, frozen-verification snapshots, cross-stage records, applicability contracts, authorization decisions, and synthetic consumption receipts are append-only. Their uniqueness constraints and exact bindings prevent silent substitution and replay. Synthetic consumption writes only a local intent and terminal receipt; interruption resolves to `needs_review` with `replay_allowed:false`. It has no callback or external effect.

## Provider-shaped fixture and observation contracts

The deterministic provider-shaped fixture contract accepts supplied dictionaries only. It binds PR readiness to exact repository, PR, head, base, policy, required checks, and approval count; merge, CI, and acceptance observations bind to the exact candidate or release SHA. Pending, missing, contradictory, or non-final evidence remains unresolved. Explicit final failure can terminalize only when the contract's required no-effect evidence is present. Typed fixture methods own their evidence issuer and stage shape; generic evidence cannot impersonate those typed stages.

The fixture REST observer consumes mocked response maps. It can summarize PR identity, check runs, commit statuses, reviews, workflow runs, optional deployment data, branch protection, ruleset detail, and effective branch rules. It never makes requests or writes provider-derived coordinator evidence. The separate live observer performs only bounded GET requests for an explicitly expected repository and identity. Neither path decides compliance or release acceptance.

All identity and pagination checks are exact and fail closed. Missing, inaccessible, stale, malformed, contradictory, mismatched, non-final, or incompletely paginated data remains unknown or incomplete. A 403 is denied; a 404 is missing-or-concealed, not evidence of absence; explicitly unsupported endpoints remain separately classified. Unknown bypass actors, ruleset applicability, owner/plan facts, workflow contents, or check sources are not inferred. PR checks, observed merge, natural post-merge `push` CI, and deployment status remain separate observations.

The observer can report advisory merge-queue eligibility and `merge_group` workflow compatibility. These are informational fields, not merge authority. A missing expected-policy mapping or inaccessible workflow file at the captured base SHA stays unknown. Exact head/base/policy/run freshness is not relaxed to compensate for missing information.

## Offline operator procedures

### Inspect implemented commands

Check the installed CLI rather than assuming that a documentation example implies support:

```sh
python3.12 -m lido_orchestrator --help
python3.12 -m lido_orchestrator info
python3.12 -m lido_orchestrator release --help
```

Use only a disposable local database and fixture files during offline rehearsal. Store expected-identity/policy files, response maps, raw provider data, and reports outside this public export.

### Compare a captured response map offline

Create an `expected.json` containing the exact repository, PR number, head/base refs and SHAs, candidate SHA, item/attempt/generation/project, policy version, run identity, required check names, approval count, and any configured deployment identity. `capture.json` contains a `responses` map keyed by the exact requested API path, including pagination query strings. Each value contains the captured status, headers, and body. Preserve denied, missing, and unsupported responses rather than replacing them with assumed values.

```sh
python3.12 -m lido_orchestrator --db ./disposable.sqlite3 \
  release observe @./expected.json @./capture.json --fixture-only
```

To store only a bounded normalized summary in a disposable shadow ledger, explicitly opt in:

```sh
python3.12 -m lido_orchestrator --db ./disposable.sqlite3 \
  release capture @./expected.json @./capture.json \
  --source operator-supplied-label --observer local-operator \
  --captured-at TIMEZONE_QUALIFIED_TIMESTAMP \
  --authentication operator_asserted_read_only \
  --fixture-only --enable-shadow
python3.12 -m lido_orchestrator --db ./disposable.sqlite3 release metrics
```

The source, observer, timestamp, and authentication category are caller claims; the command cannot authenticate them. The capture stores a canonical input digest and a bounded parsed summary, not raw response bodies or arbitrary connector fields. Identical provenance and input are idempotent; conflicting reuse is rejected. Missing capture and attempted capture with missing data remain distinct. `release metrics` reports local ledger state, not provider health or release success.

### Review an authorized read-only pilot

A hosted observation requires separate operator approval for one repository/account, an operator-supplied scoped read-only credential on stdin, exact expected identity, and an approved repository-specific policy mapping. Check the installed subcommand help for current bounds, then review every unavailable or unknown field. Use naturally occurring workflow runs; never dispatch or rerun CI to create evidence. Keep raw data and reports in operator-controlled storage. No pilot result is acceptance or authority to merge, deploy, change settings, or release locks.

For any future hosted pilot, request only the read permissions required for the configured endpoints: repository metadata; organization plan only when private eligibility requires it; contents only for private workflow files; administration for branch protection; pull requests; checks; commit statuses; actions; and deployments only when explicitly configured. Do not add write access to reveal bypass details. If the authorized account cannot see required facts, record them as unknown.

## Acceptance and remaining gates

| Boundary | Required evidence | Current limit |
| --- | --- | --- |
| Synthetic | Full documented suite, compile check, disposable package build/install, and reviewed fixture scope | Tests establish synthetic behavior only; they do not authenticate hosted or production evidence |
| Hosted shadow | Separate repository/account approval, scoped read-only access, reviewed policy and identity, complete representative observations, and independent review | No hosted pilot is established by this documentation or by fixtures; results remain advisory |
| Production | Independently governed identity, policy, reviewer/execution, artifact and check-source verifiers; reviewed effecting adapter; bounded plan, durable intent, outcome attestation, and restart-safe ambiguity handling | These production components and acceptance are not implemented |

Before a release decision, reviewers should inspect the exact candidate source, adversarial tests, public allowlist, dry-run defaults, explicit opt-ins, identity and generation fences, emergency stop, budget limits, and ambiguous-work handling. Independently verify package build/install and any separately authorized hosted pilot. The responsible operator makes any release decision explicitly. No fixture, local receipt, queue state, token, provider response, or documentation statement grants authority.

The package does not create listeners, discover credentials, automatically dispatch live work, or install a timer/service. SMTP delivery remains explicitly opt-in in the wider operator workflow. No provider, registry, service, production task, host, publishing, merge, deployment, or permission operation is authorized by this documentation.
