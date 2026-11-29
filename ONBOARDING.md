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

First register a project root, then explicitly confirm trusted-local operator enrollment:

```sh
python3.12 -m lido_orchestrator --db ./state.sqlite3 register-project demo ./demo-project
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor register sup-demo demo worker-demo --trusted-local
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor list
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor status sup-demo
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor unregister sup-demo --actor local-operator
```

Registration prints a random route token once. Capture the one-time output in a user-owned mode-0600 file (for example, run the command under `umask 077` and redirect the JSON output to a private enrollment file), then extract the token into its own mode-0600 file and remove the enrollment file after checking the registration. The registry persists only the token's SHA-256 digest. The project association scopes which authoritative project events can route to that supervisor. `worker_id` is an operator-managed association label; it does not grant worker execution authority. Unknown, revoked, wrong-project, stale, tampered, and repeated routes fail closed.

Registration generation is 1. Authenticate a heartbeat with the current token on stdin; a valid heartbeat renews an active or stale lease only before the inactive threshold. The trusted-local actor is an audit label, not the chat identity. Run this from a protected shell and private token file:

```sh
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor heartbeat sup-demo --generation 1 < ./sup-demo.token
python3.12 -m lido_orchestrator --db ./state.sqlite3 supervisor status sup-demo
```

The default lease thresholds are 3 hours stale, 6 hours inactive, and 24 hours orphaned. Configure them for any CLI command with `--supervisor-stale-seconds`, `--supervisor-inactive-seconds`, and `--supervisor-orphan-seconds`; values must be positive, ordered, and at most one year. They are based on the authenticated heartbeat, falling back to registration time. `reconcile` and `serve` run the reaper on their existing local cadence; `serve` reconciles every five minutes by default. That local loop does not schedule an external supervisor, provide hourly/manual external wakes, or renew any heartbeat. Hourly or manual external supervisor runs are separate operator/provider scheduling and must follow [SUPERVISOR_PROTOCOL.md](SUPERVISOR_PROTOCOL.md). Native provider event and same-chat wake integrations are not implemented; their identity, routing, replay, and target-account validation gates remain open. All authority checks use elapsed lease age even before a reaper updates the stored lifecycle. Missing heartbeat is not proof of deletion. The reaper preserves pending approvals/history, changes explicitly owned running and approved-ready tasks to `needs_review`, and disables recipient routing at inactive/orphaned. Takeover does not transfer old-generation work automatically: a trusted-local operator may explicitly adopt eligible never-dispatched pending tasks into the active generation, which requires fresh approval. Adoption is one-way; an active source owner blocks it, and the new active owner blocks later transfers. A deboarded ID stays revoked; register a replacement ID to recover eligible pending tasks. No attempted or ambiguous task is automatically replayed.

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

SMTP is a central outbound notification adapter configured per invocation. It supports a configured recipient list and subject prefix, and sends only supervisor-notifiable events. It does not select a Gmail account, subscribe to inboxes, or create per-supervisor chats. Use TLS and a narrowly scoped account. Config and receipt-key files must be current-user-owned regular files with mode 0600; symlinks, FIFOs, oversized files, and invalid keys fail closed.

The explicit invocation is:

```sh
python3.12 -m lido_orchestrator --db ./pilot.sqlite3 smtp-deliver --config ./fixture-smtp.env --receipt-key-file ./fixture-receipt.key --enable
python3.12 -m lido_orchestrator --db ./pilot.sqlite3 verify-receipt --receipt-key-file ./fixture-receipt.key < ./receipt-token.txt
```

For an isolated pilot, use a new temporary SQLite database, fixture-only config/key, and a fake SMTP transport. Run `python3.12 -m unittest discover -s tests -v`; the CLI pilot test uses a mocked SMTP client. Never use real credentials, mail, service state, production dispatch, or existing supervisor registrations in candidate verification. See [PROTOCOL.md](PROTOCOL.md) and [SECURITY.md](SECURITY.md).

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
python3.12 tools/supervisor-operator.py --db ./state.sqlite3 --state-dir ./private-supervisor-state enroll sup-demo PROJECT_ID WORKER_LABEL
python3.12 tools/supervisor-operator.py --db ./state.sqlite3 --state-dir ./private-supervisor-state heartbeat sup-demo --generation 1
python3.12 tools/supervisor-operator.py --db ./state.sqlite3 --state-dir ./private-supervisor-state status sup-demo
python3.12 tools/supervisor-operator.py --db ./state.sqlite3 --state-dir ./private-supervisor-state deboard sup-demo
```

The helper stores the one-time route token in a mode-0600 file below a mode-0700 current-user-owned state directory. Protect and back up the SQLite database separately; the helper does not authenticate the local operator or alter the trusted-local security model.

## Deployed-service inspection and existing-supervisor adoption

The reusable copyable prompts and read-only service/registry commands are in [QUICK_GUIDE.md](QUICK_GUIDE.md#verify-a-deployed-service-terminal-commands). Identify the exact installed executable and authoritative database from the service configuration. Never use the disposable onboarding example against production by simply changing the database path. Existing-supervisor registration requires an approved project mapping and trusted-local enrollment; preserve existing worker execution, approvals and hourly schedules. Verify the exact registration and generation, explicitly heartbeat using a private token, and reconcile without enabling real dispatch. Existing work is not automatically adopted.

## Event-driven objective acceptance

An immediate worker-to-supervisor wake is distinct from local reconciliation, SMTP delivery and supervisor registration. Use an isolated supervisor to prove authenticated completion/failure/escalation routing, correct target conversation, event replay and hourly/event concurrency safety, then the next authorized task assignment before the hourly fallback. Record actual latency. Supported provider triggers may be configured via ChatGPT Work where available; see [OpenAI scheduled tasks](https://help.openai.com/en/articles/10291617-scheduled-tasks-in-chatgpt). Account eligibility and same-conversation targeting require actual verification. Do not infer integration support from a generic Gmail test. Keep the hourly fallback and fail closed until this end-to-end gate passes.
