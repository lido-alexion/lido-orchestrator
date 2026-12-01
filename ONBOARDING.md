# Operator onboarding

For launch preparation, manual/hourly fallback, and the bounded synthetic fixture, see [PRACTICAL_LAUNCH.md](PRACTICAL_LAUNCH.md). Mandatory operating guidance: [SUPERVISOR_PROTOCOL.md](SUPERVISOR_PROTOCOL.md). Prompt examples: [QUICK_GUIDE.md](QUICK_GUIDE.md). Prompt wording does not imply a supported CLI feature; inspect installed `lido supervisor --help` and run `lido --db PATH_TO_DISPOSABLE_FIXTURE info` before relying on an operation.

Install the reviewed source snapshot into a dedicated Python 3.12 virtual environment using that environment’s Python with `python -m pip install .`; this installs the `lido` CLI at the version in `pyproject.toml`. Record the source revision and package version for upgrades and rollback. See [README.md](README.md#versioned-install-preflight-backup-and-rollback) for the install, SQLite online-backup, preflight, and rollback procedure. Keep `--db` pointed at one trusted local SQLite database for manual and scheduled commands.

Lido is a trusted-local operator tool. It has no user login, remote API, or network listener. SQLite is authoritative for projects, tasks, events, the supervisor registry, route deduplication, and dispatch intents. Store the database in a user-private directory and protect backups and WAL files.

## Inspect commands

```sh
python3.12 -m lido_orchestrator --help
python3.12 -m lido_orchestrator info
python3.12 -m lido_orchestrator supervisor --help
```

All commands default to dry-run. `submit` requires approval by default. `reconcile` and `serve` do not enable the Codex adapter. Real Codex execution requires both `--codex` and `LIDO_ENABLE_CODEX=1`; it is read-only and still requires separate operator review.

## Register a supervisor locally

First register a project root, inspect the responsibility inventory, resolve aliases, and explicitly confirm trusted-local operator enrollment. Include every assigned work item in the declaration. Registration and all claims commit atomically; any conflicting key rejects enrollment.

```sh
python3.12 -m lido_orchestrator --db ./state.sqlite3 register-project demo ./demo-project
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor responsibilities
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor register sup-demo demo worker-demo --responsibilities '[{"repository":"https://github.com/org/repo","issue":42,"description":"Fix issue 42"}]' --trusted-local
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor list
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor status sup-demo
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor unregister sup-demo --actor local-operator
```

Registration prints a random route token once. Capture the one-time output in a user-owned mode-0600 file (for example, run the command under `umask 077` and redirect the JSON output to a private enrollment file), then extract the token into its own mode-0600 file and remove the enrollment file after checking the registration. The registry persists only the token's SHA-256 digest. The project association scopes which authoritative project events can route to that supervisor. `worker_id` is an operator-managed association label; it does not grant worker execution authority. Unknown, revoked, wrong-project, stale, tampered, and repeated routes fail closed.

Registration generation is 1. Check `supervisor responsibilities` before enrollment. The `tools/supervisor-operator.py` helper provides `list`, `status SUPERVISOR_ID`, `responsibilities`, `owner WORK_KEY`, and authenticated `responsibility SUPERVISOR_ID add|update|remove` and `responsibility-batch` commands; updates read the token from the helper's protected state directory and never print it. Duplicate enrollment reports safe existing owner IDs and generations without returning one-time token material. After assignment of new work, add it immediately with `supervisor responsibility SUPERVISOR_ID add --generation N --declaration JSON` and the current token on stdin. Use authenticated `update` and `remove` for changes and inspect `responsibility-history`. Report conflicts to the administrator and do not supervise overlapping work. Legacy registrations appear under `legacy_unmapped`; do not guess mappings. Transfer requires explicit administrator recovery with exact owner and generation. Authenticate a heartbeat with the current token on stdin; a valid heartbeat renews an active or stale lease only before the inactive threshold. The trusted-local actor is an audit label, not the chat identity. Run this from a protected shell and private token file:

Apply several ledger changes as one authenticated transaction when a handoff changes multiple work items:

```sh
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor responsibility-batch sup-demo --generation 1 --actor sup-demo --changes '[{"action":"remove","responsibility":{"project":"demo","work_id":"old-work","description":"Completed handoff"}},{"action":"add","responsibility":{"project":"demo","work_id":"new-work","description":"New assignment"}}]' < ./sup-demo.token
```

The entire batch rolls back if any key is invalid, owned elsewhere, or fenced to another generation. Conflicts report all existing owners found by the batch preflight.

Existing databases add legacy supervisors to an unmapped inventory without changing their tokens, generations, task ownership, approvals, or history. New registrations and new responsibility claims stay blocked while any legacy owner is unmapped. A trusted-local administrator must independently review a complete mapping for every listed supervisor, including `[]` when the reviewed conclusion is that no work is owned, and apply it atomically:

```sh
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor responsibility-backfill --actor local-operator --mapping '{"legacy-a":[{"project":"demo","work_id":"issue-42","description":"Reviewed issue 42"}],"legacy-b":[]}'
```

The JSON keys must match the entire unmapped inventory exactly. Any overlap, omitted supervisor, extra supervisor, or malformed declaration rolls back the whole operation. Review `supervisor responsibilities` afterward. Do not use a supervisor label, project membership, prompts, task history, or route messages as proof of ownership.

```sh
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor heartbeat sup-demo --generation 1 < ./sup-demo.token
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor status sup-demo
```

The default lease thresholds are 3 hours stale, 6 hours inactive, and 24 hours orphaned. Configure them for any CLI command with `--supervisor-stale-seconds`, `--supervisor-inactive-seconds`, and `--supervisor-orphan-seconds`; values must be positive, ordered, and at most one year. They are based on the authenticated heartbeat, falling back to registration time. `reconcile` and `serve` run the reaper on their existing local cadence; `serve` reconciles every five minutes by default. That local loop does not schedule an external supervisor, provide hourly/manual external wakes, or renew any heartbeat. Hourly or manual external supervisor runs are separate operator/provider scheduling and must follow [SUPERVISOR_PROTOCOL.md](SUPERVISOR_PROTOCOL.md). Native provider event and same-chat wake integrations are not implemented; their identity, routing, replay, and target-account validation gates remain open. All authority checks use elapsed lease age even before a reaper updates the stored lifecycle. Missing heartbeat is not proof of deletion. The reaper preserves pending approvals/history, changes explicitly owned running and approved-ready tasks to `needs_review`, and disables recipient routing at inactive/orphaned. Takeover does not transfer old-generation work automatically: a trusted-local operator may explicitly adopt eligible never-dispatched pending tasks into the active generation, which requires fresh approval. Adoption is one-way; an active source owner blocks it, and the new active owner blocks later transfers. A deboarded ID stays revoked; register a replacement ID to recover eligible pending tasks. No attempted or ambiguous task is automatically replayed.

Completing a supervisor does not delete its responsibility claims. Complete authenticated releases before completion; a completed registration cannot make authenticated claims. Later recovery needs the explicit administrator transfer procedure with its exact source and generation checks. A replacement cannot claim an occupied key through ordinary enrollment or add, even when the previous owner is complete, inactive, or deboarded.

## Read-only status collector contract

`python3.12 -m lido_orchestrator.status_collector --db PATH --observation-stdin` emits one bounded JSON object for downstream health collection (schema version 3). Stdin supplies `{ "service": {"state":"active|inactive|failed|unknown", "boot_enabled":true, "restart_count":2, "observed_at":UNIX_SECONDS}, "reconciliation": {"state":"healthy|failed|unknown", "observed_at":UNIX_SECONDS, "last_success_at":UNIX_SECONDS, "cycle_count":4, "version":"..."}, "boot": {"state":"healthy|failed|unknown", "observed_at":UNIX_SECONDS, "enabled":true} }`. `restart_count` is a trusted nonnegative integer (booleans are rejected); missing or invalid evidence is `null`, and invalid evidence adds an error. The legacy `--service-observation-stdin` flag and service-only object remain accepted. Embedders may call `collect_status` with separate `reconciliation_observation` and `boot_observation` records. An existing host observer or service manager adapter supplies these records; the collector itself invokes no host commands. For example, an operator-owned observer can read the service manager's current state, restart counter and boot enablement, the existing scheduler/reconciliation observer's last successful cycle, and the effective boot configuration, then serialize only those sanitized fields to stdin (or pass the same records to the Python API). Do not infer these values from SQLite mutations. Absent evidence remains `unknown`/`null`. Healthy reconciliation requires a present, non-future, fresh `last_success_at`; stale success is reported as unknown. Service, reconciliation, and effective boot persistence are separate from `database.last_mutation_*`, which records activity only and never implies health. The module opens SQLite read-only.

Schema version 3 includes every registered supervisor (also those without claims), safe project/supervisor identifiers, generation, heartbeat age, lifecycle (active/stale/inactive/orphaned/suspended/completed/deboarded), explicit `legacy_inventory` state (`declared`, `unmapped`, `reviewed`, `unavailable`, or `unknown`) plus the backward-compatible nullable `legacy_unmapped` flag, canonical work claims resolved against registered project IDs (including explicit cross-project declarations and colon-containing IDs), and normalized repository issue claims. If the old schema has no usable responsibility registry, the collector reports `legacy_unmapped: null`, `legacy_inventory: "unavailable"`, and `responsibility_registry_unavailable`; it does not imply an empty reviewed responsibility list. A work key is released only when exactly one registered project prefix yields a valid work ID; ambiguous identities remain withheld and are signaled by error code. Claims must match the owner and current generation; collisions are flagged and malformed/stale claims are withheld. Global `pending_counts` retains its per-status totals; each supervisor's `task_evidence.pending_counts` reports `ready`, `awaiting_approval`, and `needs_review` for that exact current generation. Missing ownership columns or generation evidence yields null counts and an error rather than a zero. Running and attempted evidence remains generation fenced. Persisted dispatch/task rows are not process liveness; `process_liveness` remains `unknown` without an independent process observer. Work identifiers are safe canonical identifiers, not raw task IDs. Invalid/unmapped claims are signaled by error code and withheld. Native event integration is reported `not_implemented` for this package; configuration records do not prove an integration exists. The interface never returns paths, descriptions, responsibility keys, worker labels, token material, payloads, or task IDs. It adds no service or listener.

Lifecycle actions are trusted-local management operations. They preserve history and pending approvals; in-flight and approved-ready work becomes `needs_review` with ambiguous dispatch intent. Adoption requires zero attempts, no dispatch intent, same project, active target lease, and a resolved parent; it atomically transfers one task and restores explicit approval. `supervisor dispose TASK_ID --actor OPERATOR --reason REASON` cancels a pending task and its descendants only when the entire tree has zero attempts and no dispatch intents. Any attempted or ambiguous node rejects the entire operation. Suspension blocks event routing and scoped assignments; resume is for a suspended registration. Completion and deboarding block routing. Takeover rotates the route token and increments generation atomically, rejecting old tokens and old-generation tasks/events. Capture the new one-time token securely. Takeover does not restore an unbound recipient; explicitly bind it again if authorized. New assignments can be scoped with `submit PROJECT 'task' --supervisor sup-demo`; this requires a currently active lease. Existing/unscoped tasks are not assumed to belong to a supervisor.

```sh
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor lifecycle sup-demo suspend --actor local-operator
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor lifecycle sup-demo resume --actor local-operator
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor lifecycle sup-demo takeover --actor local-operator
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor reap --actor local-operator
```

Maintain an ownership ledger of supervisor/project IDs, generation, observed lease state, owned task IDs, approvals, in-flight disposition, and next action. `worker_id` remains a label; no worker authentication is implemented. Natural-language prompts in [QUICK_GUIDE.md](QUICK_GUIDE.md) are examples, not executable commands. Follow [SUPERVISOR_PROTOCOL.md](SUPERVISOR_PROTOCOL.md) for every supervisor run.

For a route, sign the authoritative event identity and type with the registration token. The `route` command reads the token from stdin and resolves the event fields from SQLite:

```sh
python3.12 - <<'PY' > route.json
import hashlib, hmac, json, time
supervisor, event_id, event_type = "sup-demo", "EVENT_ID", "worker.escalation"
issued = int(time.time())
token = open("./sup-demo.token", encoding="utf-8").read().strip()
sig = hmac.new(token.encode(), f"{supervisor}\n{event_id}\n{event_type}\n{issued}".encode(), hashlib.sha256).hexdigest()
print(json.dumps({"issued": issued, "signature": sig}))
PY
python3.12 -c 'import json; d=json.load(open("route.json")); print(d["issued"], d["signature"])'
```

Then pass those two values as `--issued` and `--signature`, with the token on stdin:

```sh
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor route sup-demo EVENT_ID --issued ISSUED --signature SIGNATURE < ./sup-demo.token
```

The route is an authenticated receipt for human review only. It neither acknowledges the SMTP outbox nor approves tasks, launches workers, changes project authority, or dispatches work.

## Shared manual, hourly, and native trigger contract

Manual `lido reconcile` and an operator-configured hourly scheduler invoking the same command use the same database and engine reconciliation/authorization paths. This package does not provide the external scheduler or wake the external supervisor. A future native event-specific wake must use those same paths; it is not implemented. Any wake only prompts inspection of an authoritative event; it does not approve work, create a task, bypass the emergency stop, grant write authority, or dispatch. Existing approval, project policy, workflow budgets, lease fencing, and fail-closed ambiguity rules continue to apply.

A native mail adapter must bind the exact configured recipient to exactly one active supervisor, verify a short-lived receipt against the authoritative local event/outbox, deduplicate the event, and call the scoped route operation. SMTP outbound claims are limited to supervisor-notifiable events owned by the exact active supervisor generation bound to the configured recipient; unscoped work and another supervisor's events are not sent. Missing state, stale or invalid receipts, recipient mismatch, wrong project, replay, or revoked identity must fail closed to manual review. Mail text is untrusted data and is never authorization. A mailbox or subject filter can select candidate messages only; it cannot authenticate a supervisor. Native provider integration is not implemented. Same-chat wake and provider filter behavior must be tested in an isolated target account; do not claim support based on a filter match.

## SMTP and pilot

SMTP is a central outbound notification adapter configured per invocation. It supports one configured recipient and subject prefix, and sends only supervisor-notifiable events. It does not select a Gmail account, subscribe to inboxes, or create per-supervisor chats. Use TLS and a narrowly scoped account. Config and receipt-key files must be current-user-owned regular files with mode 0600; symlinks, FIFOs, oversized files, and invalid keys fail closed.

The SMTP-only delivery invocation is:

```sh
python3.12 -m lido_orchestrator --db ./pilot.sqlite3 smtp-deliver --config ./fixture-smtp.env --receipt-key-file ./fixture-receipt.key --enable
python3.12 -m lido_orchestrator --db ./pilot.sqlite3 verify-receipt --receipt-key-file ./fixture-receipt.key < ./receipt-token.txt
```

An explicitly opted-in worker reconcile may send one exact supervisor notification from each accepted completion/failure callback before reconciling dependent work. It requires `--codex`, `LIDO_ENABLE_CODEX=1`, `--enable-smtp`, `--smtp-config`, and `--receipt-key-file` on that one invocation. SMTP configuration must set `enabled=true`. A failed send stays in the durable outbox with bounded retry and does not change the worker result. Callback delivery never waits for the global SMTP throttle: its atomic slot acquisition declines a future reservation without advancing the global deadline, and the exact event claim is released for SMTP-only retry. Duplicate, stale, or unknown callbacks do not trigger notification or reconciliation. To retry delivery without dispatching work, use the SMTP-only command above; it attempts at most one item and does not enable Codex.

```sh
LIDO_ENABLE_CODEX=1 python3.12 -m lido_orchestrator --db ./pilot.sqlite3 --codex reconcile --max-tasks 1 --enable-smtp --smtp-config ./fixture-smtp.env --receipt-key-file ./fixture-receipt.key
```

To authenticate a returned receipt for human review, pass the current route token and the receipt token on separate stdin lines, in that order:

```sh
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor receive sup-demo EVENT_ID --recipient supervisor@example.invalid --receipt-key-file ./fixture-receipt.key
```

The command checks the exact recipient binding, authoritative event and type, current supervisor generation, HMAC, receipt freshness, and replay fences atomically. It reads both tokens from stdin and prints only the accepted event/task record. A routed receipt does not approve work or dispatch a task. This is a local SMTP/receipt path only; provider event discovery and same-chat wake remain unsupported pending an independently verified provider pilot.

For an isolated pilot, use a new temporary SQLite database, fixture-only config/key, and a fake SMTP transport. Run `python3.12 -m unittest discover -s tests -v`; the CLI pilot test uses a mocked SMTP client. Never use real credentials, mail, service state, production dispatch, or existing supervisor registrations in candidate verification. See [PROTOCOL.md](PROTOCOL.md) and [SECURITY.md](SECURITY.md).

## Release observation and local fallback

The release coordinator remains disabled unless explicitly opted in. `release observe ... --fixture-only` uses mocked GitHub GET responses only. `release live-observe` separately requires `--enable-read-only-provider` and an operator-supplied token on stdin. Its pinned GET-only transport observes repository ownership/visibility, organization plan when private eligibility needs it, mapped workflow contents at the exact captured base SHA, PR/check/status/review/workflow data, optional deployment data, target-branch protection, documented per-ruleset detail GETs, and the effective branch rules endpoint. For an operator-approved single-repository pilot, request only repository `Metadata: read`; the GitHub App `Organization plan` permission only when private plan evidence is needed; `Contents: read` for private workflow files; `Administration: read` for branch protection; `Pull requests: read`; `Checks: read`; `Commit statuses: read`; and `Actions: read`; add `Deployments: read` only when deployment evidence is explicitly configured. GitHub also documents organization-owner visibility requirements for full organization details. No write permission is required. The check-runs endpoint documents GitHub App user or installation tokens for `Checks: read`; use one of those token types for a complete private-repository observer, rather than assuming a fine-grained PAT supports check runs ([GitHub check runs permissions](https://docs.github.com/en/rest/checks/runs#list-check-runs-for-a-git-reference)). GitHub withholds ruleset `bypass_actors` unless the caller has write access; the inventory marks that detail unavailable rather than requesting write access. Ruleset condition applicability remains unknown; the effective branch rules endpoint is the authoritative advisory inventory for active rules on that branch. Enforcement output is an inventory, not a compliance result: policy supplied in the expected JSON is never used to infer effective settings. Inaccessible, 404, malformed, timed-out, incomplete, or permission-limited reads stay unknown, never absent; an unknown owner, plan, or workflow is not permission to relax freshness. The adapter bounds time/pages/items and digest-binds responses; results remain advisory with all authority flags fixed false. `--capture --enable-shadow` separately persists a sanitized summary with provenance/digest, pagination, and enforcement state/counts; it discards raw settings and response bodies. `release metrics` includes a read-only latest capture summary.

For a bounded recurring observation, `release observe-schedule @./expected.json pilot-2026-11 --ticks 3 --enable-read-only-provider --enable-shadow` reads the same operator-supplied token from stdin and performs three advisory GET passes 300 seconds apart. The exact expected identity is digest-bound to the stable schedule ID. Each tick is durably claimed before timer/provider work, preventing concurrent same-ID processes from duplicating GETs. Reusing an ID returns completed receipts and recovers a capture whose ID was durably attached to its claim. If a process dies with a claim that has no attached capture ID, that tick is ambiguous and is never fetched again under that ID; inspect the local receipt/capture ledger and use a new schedule ID only after operator review. Changing identities or limits also requires a new schedule ID. There is no daemon/service installation and no credentials discovery. The existing local timer fallback remains dry-run. See [RELEASE_COORDINATOR_ARCHITECTURE.md](RELEASE_COORDINATOR_ARCHITECTURE.md) for the operator command and remaining pilot gates.

The generic read-only assessment reports merge queue account eligibility and `merge_group` workflow compatibility as separate advisory fields. Public organization-owned repositories qualify; private organization-owned repositories require GitHub Enterprise Cloud, and personal-owned repositories are ineligible. Unknown owner or plan remains unknown. The approved expected policy must map required Actions checks to workflow paths; fetched workflow content must include `merge_group` for every mapped check. Missing policy mapping, inaccessible content, or trigger syntax the bounded parser cannot understand remains unknown and cannot relax exact head/base/policy/run freshness. Required check attribution uses the documented exact-run-attempt jobs endpoint and job-to-check-run URL linkage, and requires the linked job name to exactly match the required check-run name. Attribution remains advisory: aggregate gate state includes every matching check-run and status, so failure remains failure, and pending or missing evidence remains unknown. Duplicate or conflicting rows are not treated as superseded without positive evidence and applicable provider policy semantics. Missing, ambiguous, or mismatched linkage remains unknown, including for natural post-merge push runs. An absent or empty workflow-run `pull_requests` association is unavailable identity evidence and remains unknown; a complete association list containing only a different PR is an explicit identity conflict. Neither can establish readiness. Sanitized captures preserve fixed mismatch/unknown identity labels and bounded attribution reason/count fields, including a distinct skipped-check reason and review conflict/malformed counts; they do not include provider payloads, check names, refs, SHAs, or job/check IDs. For a definitive diagnosis, the supervisor must separately authorize and retain an operator-controlled read-only comparison of the exact expected and observed PR/run identity fields, required check outcomes/source identities, exact-attempt job-to-check links, pagination completeness, and review completeness/count against the captured local approval requirement. A skipped check or unavailable review list remains unknown/negative evidence, not proof of an implementation defect. Candidate readiness and merge-queue readiness stay separate. These fields do not authorize merges. See [GitHub workflow jobs](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt), [merge queue eligibility](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue), and [Actions `merge_group` event](https://docs.github.com/en/actions/using-workflows/events-that-trigger-workflows#merge_group) documentation.

Association identity uses exact JSON integer typing: `17.0`, `true`, strings, and null values do not match PR 17 and leave identity unknown. A complete, well-formed association list containing only another PR is a conflict. Duplicate provider rows for a required check are ambiguous; `linked_check_count` counts only distinct required checks already proven.

Local synthetic readiness is not a read-only shadow pilot. No provider was contacted for candidate verification. A pilot requires separate explicit operator approval for one repository/account and an operator-supplied scoped read-only GitHub App user/installation credential on stdin, followed by review of the repository-specific capture and unknown evidence. No credentials are discovered by the package.

`release tick` runs one bounded local pass; `release drive --passes N --limit N` runs bounded dry-run passes immediately. `release schedule manual|event|poll ID --ticks N --limit N` is an explicitly invoked bounded local loop that sleeps at the fallback cadence (default 300 seconds) and durably deduplicates its trigger identity. The scheduler is not installed or run as a daemon. Existing event IDs and poll sequence identities also retain their durable deduplication rules. Each pass scans at most 100 active items, reports due observations, and moves stale or timed-out ownership to review while retaining locks; no tick fetches provider data or decides outcomes. Use only an isolated disposable fixture database during verification.

## Process-free resource cleanup

Only use these trusted-local commands for resources already registered by an adapter. First inspect the task and resource identity, verify exact-attempt inactivity, and separately record that outputs and audit evidence are preserved:

Registration accepts only the documented filesystem shapes. SQLite resources are registered as a containing directory; do not register or remove a standalone database or WAL/SHM/journal sidecar. If mount topology cannot be read, any mountpoint appears at the managed root or below it, kind and shape disagree, or workspace Git state includes ignored content, nested repositories, or unpreserved local refs, retain the resource for review.

```sh
python3.12 -m lido_orchestrator --db ./state.sqlite3 worker-resource-verify TASK_ID ATTEMPT GENERATION --evidence 'specific inactivity evidence'
python3.12 -m lido_orchestrator --db ./state.sqlite3 worker-resource-authorize TASK_ID ATTEMPT GENERATION --evidence 'specific preservation decision'
python3.12 -m lido_orchestrator --db ./state.sqlite3 worker-resource-cleanup TASK_ID
python3.12 -m lido_orchestrator --db ./state.sqlite3 worker-resource-cleanup TASK_ID --execute
```

The first cleanup call is preview-only. Explicit execution still retains any resource whose durable execution classification is missing, ambiguous, or process-backed. Automatic cleanup is disabled unless the global `--automatic-worker-cleanup` option is supplied; even then, it is restricted to exact process-free attempts with both distinct records. No launched or ambiguous attempt can be cleaned. Set persisted bounds with `worker-resource-policy --retention-days DAYS --max-bytes BYTES`. These operations do not establish runtime write quotas or Codex process containment; see [CLEANUP_LIFECYCLE.md](CLEANUP_LIFECYCLE.md).

For reusable trusted-local supervisor token handling, the included helper protects a private state directory and token file and supports enrollment, heartbeat, status, and deboarding:

```sh
python3.12 tools/supervisor-operator.py --db ./state.sqlite3 --state-dir ./private-supervisor-state enroll sup-demo PROJECT_ID WORKER_LABEL --responsibilities '[{"project":"PROJECT_ID","work_id":"stable-work-id","description":"Assigned work"}]'
python3.12 tools/supervisor-operator.py --db ./state.sqlite3 --state-dir ./private-supervisor-state responsibilities
python3.12 tools/supervisor-operator.py --db ./state.sqlite3 --state-dir ./private-supervisor-state heartbeat sup-demo --generation 1
python3.12 tools/supervisor-operator.py --db ./state.sqlite3 --state-dir ./private-supervisor-state status sup-demo
python3.12 tools/supervisor-operator.py --db ./state.sqlite3 --state-dir ./private-supervisor-state deboard sup-demo
```

The helper stores the one-time route token in a mode-0600 file below a mode-0700 current-user-owned state directory. Protect and back up the SQLite database separately; the helper does not authenticate the local operator or alter the trusted-local security model.

## Deployed-service inspection and existing-supervisor adoption

The reusable copyable prompts and read-only service/registry commands are in [QUICK_GUIDE.md](QUICK_GUIDE.md#verify-a-deployed-service-terminal-commands). Identify the exact installed executable and authoritative database from the service configuration. Never use the disposable onboarding example against production by simply changing the database path. Existing-supervisor registration requires an approved project mapping and trusted-local enrollment; preserve existing worker execution, approvals and hourly schedules. Verify the exact registration and generation, explicitly heartbeat using a private token, and reconcile without enabling real dispatch. Existing work is not automatically adopted.

## Event-driven objective acceptance

An immediate worker-to-supervisor wake is distinct from local reconciliation, SMTP delivery and supervisor registration. Use an isolated supervisor to prove authenticated completion/failure/escalation routing, correct target conversation, event replay and hourly/event concurrency safety, then the next authorized task assignment before the hourly fallback. Record actual latency. Supported provider triggers may be configured via ChatGPT Work where available; see [OpenAI scheduled tasks](https://help.openai.com/en/articles/10291617-scheduled-tasks-in-chatgpt). Account eligibility and same-conversation targeting require actual verification. Do not infer integration support from a generic Gmail test. Keep the hourly fallback and fail closed until this end-to-end gate passes.
