# Universal Supervisor Operating Protocol

## Implemented lifecycle contract (current package)

The CLI and SQLite registry implement trusted-local registration, status, authenticated heartbeat, suspension/resume, completion, deboarding, fenced takeover, pending-task adoption/disposition, and lease reaping. Defaults are a 3-hour stale lease, 6-hour inactive threshold, and 24-hour orphan threshold. CLI flags `--supervisor-stale-seconds`, `--supervisor-inactive-seconds`, and `--supervisor-orphan-seconds` accept positive ordered thresholds up to one year; embedding `Engine` callers use the same validation. Reconciliation reaps leases on its existing local cadence. The reaper never renews a lease: renewal requires the current supervisor token through an explicit heartbeat or authenticated event route. This authenticates a registered credential, not a chat account or human identity. Worker callbacks are trusted in-process; the CLI has no arbitrary event injection command or authenticated callback endpoint. The installed CLI reports supported commands via `lido supervisor --help` and `lido info`.

Registration starts at generation 1 and prints a route token once. Heartbeats and event routes authenticate against the current token; authenticated event routes renew the lease. A heartbeat is accepted for an active or stale registration only before the inactive threshold. An unreaped record whose heartbeat age crossed stale, inactive, or orphan thresholds is treated as such immediately in every authorization check. Stale event routing, new scoped assignments, and dispatch of previously approved scoped work are blocked until the lease is renewed. Suspension, completion, deboarding, inactivity, and orphaning gate event routes and dispatch. Resume applies only to an explicitly suspended registration. Takeover atomically rotates the token and increments generation, fencing prior credentials and old-generation tasks/events. Each scoped task records its owner generation; existing unscoped tasks remain unowned. The token is read from stdin for heartbeat and route; lifecycle and reaping commands are trusted-local operations, not remote authentication. The local operator label is audit context and is not the supervisor's chat identity.

The reaper marks registrations stale, inactive, or orphaned from their last authenticated heartbeat (or creation time if no heartbeat exists). It disables recipient routes at inactive/orphaned, holds explicitly owned running tasks at `needs_review`, and moves already-approved ready tasks to `needs_review` for explicit reassignment. This is a soft, auditable transition: **missing heartbeat is not proof that a chat or supervisor was deleted**, and orphaning never erases history or approvals. Pending approvals remain pending. Takeover preserves task history and does not transfer old-generation work automatically; eligible never-dispatched tasks can be explicitly adopted into an active same-project generation and must receive fresh approval. Adoption is one-way: a still-active source generation blocks transfer, and after a successful transfer its new active owner blocks any further transfer. The SQLite immediate transaction and owner/generation/status compare-and-set allow only one replacement to win concurrent adoption. In-flight owned dispatches become ambiguous `needs_review` work and are never replayed automatically. New assignment scoping is optional via `submit --supervisor ID`; it requires a current active lease and associates the task with that supervisor. Unscoped and pre-migration work is not retroactively attributed to a supervisor.

### Responsibility registry

Before registration, inspect `lido supervisor responsibilities` and check every declared work key. New CLI registrations require `--responsibilities` as a non-empty JSON array. Each entry is either `{ "repository": "https://host/org/repo", "issue": 123, "description": "..." }` or `{ "project": "stable-project-id", "work_id": "stable-work-id", "description": "..." }`. Repository host/path aliases (case, repeated/trailing slashes, and `.git`) and issue number formatting normalize to one key; project and work IDs are case-folded. Claims are atomic and any overlap rejects the entire registration. A supervisor may own multiple work keys.

After assignment of new work, immediately use `supervisor responsibility SUPERVISOR_ID add` with the current token and generation. Use authenticated `update` and `remove` for ledger changes; use `responsibility-batch` when several changes must commit together. Batch validation reports all existing conflicting owners before writes and rolls back the complete change set on any conflict or ownership fence failure. Inspect `responsibility-history` and `responsibilities` for machine-readable state. Supervisor `list` and `status` include current declared responsibilities and legacy inventory state. Report a conflicting claim to the administrator and do not supervise overlapping work. Ownership remains with stale, suspended, orphaned, or deboarded registrations; never take over implicitly. A same-ID credential takeover advances responsibility ownership to the new generation in the same transaction and records generation-rollover history. Recovery/transfer requires the administrator command `responsibility-transfer`, exact prior owner and generation, an effectively inactive source lease, a live target lease in the same registered project, and preserved audit history. A generation mismatch, source lease that can still renew, stale target lease, or cross-project transfer rejects the operation. Explicit authenticated `remove` is the release path before completion; completed supervisors cannot authenticate changes and retain unremoved claims until explicit administrator transfer. History remains durable.

Legacy backfill is staged: export the full `legacy_unmapped` list, have a trusted-local administrator use independent records to create a complete mapping for every listed supervisor (including an explicit empty array when review finds no assigned work), resolve all normalized collisions, then apply it atomically with `supervisor responsibility-backfill --actor OPERATOR --mapping JSON`. The JSON key set must exactly match the unmapped inventory. Any omitted/extra supervisor, malformed declaration, or collision rolls back the transaction. New Engine and CLI registrations and authenticated `add` claims are blocked until every unmapped legacy owner has a complete reviewed mapping. Do not infer an assignment from project association, worker labels, task history, prompts, or route messages. The additive registry migration runs at Engine startup, creates inventory rows only, and does not alter tokens, generations, tasks, approvals, or existing supervisor records. Reopening does not duplicate inventory rows. Before the first candidate startup, take a SQLite online backup using the [README rollback procedure](README.md#versioned-install-preflight-backup-and-rollback) and stop database writers until inventory review/backfill is complete. A rejected/incomplete backfill is transactionally rolled back; keep the inventory unmapped, correct the mapping, and retry. For code rollback, stop all writers and restore the pre-startup backup before running the previous version, because the previous version does not enforce the new responsibility gate. Restoring discards writes made since that backup; preserve/reconcile any post-backup tasks and events before restoring.

### Epic 26 action-level claim protocol

An additive stateless scheduled-shift candidate is documented in
[`STATELESS_SHIFTS.md`](STATELESS_SHIFTS.md). It uses explicit role/project/work
identities and its own per-invocation fence, without a heartbeat prerequisite.
Its checkpoint and action-claim records are coordination only and are not
connected to task dispatch. The legacy commands below continue to require the
registered supervisor generation and #19 execution lease until a separately
reviewed cutover; do not mix credentials or execution handles between these
contracts. #18 wake/coalescing is discontinued and is not part of this shift
contract.
#### Guarded release QA recovery candidate boundary

The guarded generation-2 to generation-3 QA recovery command is a trusted-local
candidate, not permission to run it on operational state. Its exact target
predicate accepts stored `inactive` only after the inactive threshold, or
stored `orphaned` only after the orphan threshold; the mutation compares the
observed lifecycle, source generation, token hash, and age under the writer
lock. Other lifecycles and generations remain ineligible. A separately reviewed
invocation must first stop every older reaper and database writer, verify that
boundary with independent process evidence, and keep older runtimes stopped
while the guard is active. The older reaper selects this target after its lease
ages out and its update aborts against the guard trigger; its failure also
rolls back unrelated reaping in that transaction. The
`--old-runtime-stopped-reviewed` flag records an operator assertion and does
not check process state.

The recovery preimage must be independently approved before invocation. It
binds every present real-schema table and row by count and digest, including
global leases, tasks, emergency stop, recipients, claims, checkpoints, and
quarantines. Review exact expected records and counts before approving its
digest; a digest calculated from the current database at invocation is not an
independent approval. For the Epic 26 gate, verify the exact three frozen
Core61 generation-3 and QA62/QA97 generation-2 claims, 36 action quarantines,
27 checkpoints, and the #26 revision-27 checkpoint against the approved
records. If `supervisor_pool_action_quarantine` or its actual schema is not
available to the review, stop; the compatible source initializes that table, but the existing schema and
append-only triggers must match the approved preimage.
The guarded candidate separately binds the current canonical Core owner to
generation 4 in the approved full baseline and recovery guard. This does not
change the frozen generation-3 Core61 or generation-2 QA62/QA97 claim shapes.
It requires the canonical grant key
`repo:github.com/lido-alexion/lido-orchestrator#issue:26` owned by
`lido-core-delivery` generation 4, and rejects any nonterminal task inside
the recovery transaction even if the approved preimage includes that task.
The installed destination is the exact token filename in
the protected `operator-state` directory. A separate protected evidence
directory must retain a source-generation credential backup that binds the
database token hash, even if the installed token file is absent.

An uncertain result keeps the receipt and old credential backup. Forward repair
requires a separate owner-approved record bound to the receipt, both token
hashes, and the approved preimage digest. File and digest checks bind the
record; they do not authenticate a human owner. Do not make a fresh takeover
while a receipt exists. Guard review and release require the exact active
Core generation-4 owner and grant to QA generation 3. Review requires a fresh
local QA generation-3 token check. Release requires the installed token binding,
a separately approved owner release record bound to the preimage and exact QA
review, and an explicit release command. Owner approval requires a Core
credential check. The Core
credential proves registration identity; it does not establish owner approval.
The approval file digest binds the record but does not authenticate a human
owner. Local route credentials authenticate registrations, not chat accounts
or people. Keep the guard until that release is separately authorized.

First confirm that the installed, accepted release supports these commands via
`lido-memory --help`. Until rollout, retain existing exclusive ownership,
worker and release fences; do not assume cross-owner grants or attempt an
unsupported command. Keep the manual/hourly fallback.

For an action on an owned or explicitly delegated work key, use the shared
SQLite action claim before acting. The canonical key format is
`WORK_KEY::action:STABLE_ACTION_ID`; the stable ID identifies one action
occurrence and must not be changed to get around an occupied or expired claim.
Before claiming, inspect current worker processes, persisted assignment and
attempt records, GitHub issue/PR/check state, and applicable release locks.
Use one agreed stable action ID for the actual occurrence (for example a
review of an exact PR head SHA, or the launch of an exact approved task ID).
Do not encode a supervisor name or a fresh timestamp into the ID to make it
unique. Skip already covered actions and choose other authorized work.
Every command authenticates the caller's own supervisor ID, generation, token,
and current #19 execution lease. The work-key owner remains canonical, and
the existing exact owner/delegate scope check still applies.

```text
lido-memory --db DB action-list --supervisor ID --generation N --lease-file LEASE --work-key KEY
lido-memory --db DB action-claim --supervisor ID --generation N --lease-file LEASE --work-key KEY --action-key KEY::action:STABLE_ID
lido-memory --db DB action-renew --supervisor ID --generation N --lease-file LEASE --work-key KEY --action-key KEY::action:STABLE_ID
lido-memory --db DB action-release --supervisor ID --generation N --lease-file LEASE --work-key KEY --action-key KEY::action:STABLE_ID --result-file RESULT.json
```

Inspect `action-list` to see the current claim actor, generation, start,
activity, expiry, state, and persisted result for that exact work key. Then
call `action-claim` atomically and proceed only when its JSON says
`"claimed": true`. `claimed: false` with `active`, `released`, or
`needs_review` means skip the action. This check handles races after the list.
Renew only the current actor's unexpired claim; each successful renew sets
last activity and expiry to 30 minutes from now. Before another action or
waiting on an external step, renew using a fresh valid #19 lease when needed.
Persist a factual result with outcome `completed`, `not_started`, or `failed`
using `action-release`; only `released: true` confirms the durable write. A
released key is terminal and cannot be claimed again.

Expiry is not evidence that an action stopped. An expired claim becomes
`needs_review`; renewal and release then fail closed, and no caller may reclaim
that key. Independently inspect the actual prior outcome and process using the
existing task/attempt, dispatch, process-observation, or release-operation
fences that govern the action. Ambiguous work is never replayed. A new action
key is allowed only for a separately authorized successor after evidence
establishes the prior action did not occur; changing the key alone is not
authorization. Claim records coordinate scoped supervisors only: they do not
approve, dispatch, create provider authority, or replace any existing fence.

For a separately qualified exact terminal record, the protected local
`lido-memory action-reconcile-evidence` command previews a reviewed bundle by
default and resolves one expired key only with `--execute`. Follow
[TERMINAL_EVIDENCE_QUALIFICATION.md](TERMINAL_EVIDENCE_QUALIFICATION.md);
claim expiry or a bundle assertion alone is not terminal evidence. No source
is qualified by this package, and live reconciliation remains on HOLD until
the exact source and record have been independently reviewed.

For the one-time Epic #26 administrative disposition of the 34 historically
unresolved claims with no qualifying terminal record, a separately reviewed
administrator may authorize an **exact legacy ambiguity quarantine**. This
exception records that the terminal outcome remains unknown and the old action
is permanently abandoned; it never supplies `completed`, `failed`, or
`not_started` evidence, releases a claim, or permits replay. It does not change
the ordinary rule above for any other ambiguous work. The comprehensive Epic
#32 enhancement remains deferred. Follow the exact protected-manifest and
rollback procedure in [SHIFT_MIGRATION.md](SHIFT_MIGRATION.md#one-time-legacy-ambiguity-quarantine-epic-26-correction).
An administrator must independently review the complete original snapshot,
authorization reference and reason, then record and approve the preview's
exact manifest SHA-256 outside the manifest. Preview is dry-run; execution
requires the explicit `--execute` flag and that approved digest, plus a
current authenticated owner or exact active delegate, exact generation, live
#19 lease, clear emergency stop, and current exact claim and scope checks for
every key. A mismatch rejects the whole batch. The original claim and stable
key remain occupied; only an unchanged snapshot with a matching quarantine
record can be excluded from the separate 27-key cutover guard. This is no
cutover, deployment, provider, dispatch, or service authorization.

After any quarantine, do not run a previous-release `action-list`,
`action-claim`, `action-renew`, or `action-release` command on a quarantined
expired `active` key. The previous release can change its frozen stored state
to `needs_review`; that changed original must block cutover and requires fresh
administrator review. Before code rollback, stop all writers, preserve the
current SQLite database **with WAL, SHM, and journal sidecars** and all
post-backup history, and fence older action commands against every
quarantined key. A restored backup is not permission to erase the disposition
or replay old work. Keep all existing production and release HOLDs in force.

Takeover does not re-enable recipient bindings. Inactive/orphaned reaping disables them; an explicitly unbound recipient remains disabled after takeover until a trusted-local operator binds it again. SMTP claims are restricted to the configured exact recipient, events owned by that active supervisor generation, and supervisor-notifiable event types. Unscoped tasks and events for another supervisor are not sent. Comment claims require their original exact recipient binding and an active target generation; immediately before SMTP, the adapter rechecks emergency stop, current generation, canonical issue owner, and recipient route for comments, and emergency stop, current generation, and recipient route for worker events. SMTP remains an external side effect and cannot be transactionally coupled with a remote mail server; a stop or lifecycle change after the final local check cannot recall a send already in flight.

No mailbox reader, event listener, or automatic recovery worker is included in the public package. Event routing handles authoritative local events but does not approve or dispatch tasks. The worker association is a label, not proof of worker authentication or execution.

The local callback bridge can send exact scoped SMTP notifications only during a single reconcile invocation with both Codex and SMTP explicitly enabled. It claims the matching outbox event for the exact configured supervisor recipient and records transport retries. A returned signed receipt can be processed through trusted-local `supervisor receive`; a wake hint without a returned receipt can be processed through `supervisor consume`, which authenticates the local route token and atomically checks the exact active generation, delivered recipient, worker attempt, terminal task state, freshness, and one-use event fence. Neither path approves work or creates a task. Duplicate, stale, and unknown worker callbacks do not trigger notification or reconciliation. These are local callback, SMTP, and receipt operations only; they do not subscribe to a provider, discover provider events, or wake a same-chat conversation. The provider event-source discovery response was 404; do not probe guessed endpoints or describe provider support without an independently verified pilot.

Epic 24 operational-obligation transitions may also enqueue a generation-bound `supervisor.obligation_alert` row in the same durable leased outbox. This uses the existing opt-in SMTP adapter and configured supervisor recipient; it adds no listener, provider wake, response route, or worker receipt semantics. The exact transition, current target generation, enabled recipient, fresh supervisor heartbeat, and emergency-stop-off state are checked before delivery. The message is informational and does not establish that a person saw or reviewed the result. Do not interpret it as worker callback evidence or authorization.

### Story 18: post comment, then notify the exact owner

The supervisor first posts its comment through its existing GitHub access. Afterward, `supervisor comment-notify` accepts the existing canonical issue URL, canonical issue-comment URL, and a stable local reference. Lido never performs a GitHub POST or GET, never requests a GitHub credential, and does not claim that the supplied URL exists or attests its author. The URL is an untrusted pointer for the recipient to inspect using their own access.

The sender authenticates to the local engine with its registered route token and exact active generation. The engine resolves the normalized issue against the canonical active owner row, requires the explicitly named target ID and generation to match that owner, and requires one enabled recipient bound to that exact target. Emergency stop blocks event creation. The unique `(canonical issue, stable reference)` fence and target-generation-bound notification outbox row commit atomically. Explicit SMTP opt-in and the shared SMTP adapter deliver only to the registered recipient; retries act on the existing outbox record. A generation or recipient change blocks pending delivery through the existing outbox eligibility fence.

The notification conveys a pointer only. It does not authenticate a GitHub actor, approve work, create a task, or authorize dispatch. The target reads the referenced material with its own access and uses the ordinary authenticated inspect/evaluate/act path and separate approval gates. Local route authentication proves only that the caller is an authorized Lido sender; it is not provider attestation. No listener or automatic GitHub event subscription is added.

The target can recover a dropped or delayed email through `supervisor inbox SUPERVISOR_ID --generation N`, authenticated with that target's own route token on stdin. The read-only inbox reconciles durable comment and worker notification outbox rows for exactly that active generation, including delivery state, SMTP attempt count, and authoritative worker callback kind/task status. Stable outbox IDs deduplicate entries. Inbox inspection does not consume or acknowledge an event and does not prove that a human opened the link or processed the task; task approval and dispatch still use their separate existing gates. Use bounded `--limit` and `--offset` pagination.

The current pilot is immediate (zero coalescing delay). Do not suppress events based on schedule proximity: authoritative schedule data for the existing triggers is not registered in this candidate. A bounded, fixed 300-second per-target coalescer is follow-up work independent of schedule discovery. Schedule-proximity suppression requires reliable schedule evidence and a bounded missed-run fallback; unknown schedules must never suppress notification.

For a worker wake, `supervisor consume` records an authenticated one-use receipt only. A later `supervisor confirm-processing` may append evidence linking that exact consumed event to one separately approved same-generation child task and its unique current terminal success callback. It verifies existing approval and completion records; it never approves, schedules, or dispatches. The approval actor is a local audit label, not proof of approver identity, and is not echoed in command output. The durable row and inbox flag prove only that the locally authenticated supervisor recorded a successful linked outcome from authoritative SQLite records. They do not authenticate a provider account, automation, chat, email sender, or human operator. See `EPIC18_PROCESSING_EVIDENCE.md` for the bounded procedure.

### Native event integration plan (not implemented or pilot-verified)

The current package does not create, edit, pause, or delete provider automations. Keep the hourly/manual local reconciliation as the fallback and make a provider adapter a separately reviewed release. For a ChatGPT Scheduled task, the current OpenAI help pages document pause/resume/edit/delete controls; deleting the associated chat pauses the task but does not delete its shared task link, deleting the task does not delete the chat, and deleting/pausing does not interrupt an already-running execution. The help pages also describe Gmail sender/subject filters, Slack new-channel-message triggers that require `@ChatGPT`, and supported GitHub pull-request activity. These are provider product behaviors, not Lido integration capabilities; account/workspace availability and actual same-chat delivery must be checked in the target account. See [Scheduled tasks](https://help.openai.com/en/articles/10291617-scheduled-tasks-in-chatgpt) and [team task management](https://help.openai.com/en/articles/20001540-creating-and-managing-team-tasks-in-chatgpt) (reviewed 2026-11-27).

Before implementing any provider-specific adapter, document and test: (1) exact event types and server-side filters available for that provider; (2) stable provider user, conversation/chat, channel, and automation IDs and whether one automation can wake the same chat; (3) authenticated webhook signature/receipt validation and replay limits; (4) pause/delete behavior for future runs, shared links/subscribers, and already-running executions; (5) an isolated same-chat and wrong-chat test; (6) filters with matching and non-matching synthetic events; and (7) deletion/rollback with the provider UI/API while confirming local task history remains. Lido must still resolve the event from its own database, require the exact recipient/supervisor/generation binding, deduplicate, and fail closed. Subject or channel filters only select candidates and never establish identity or authority. Do not infer account identity from local operator labels.

Maintain an ownership ledger with supervisor ID, project, worker association label, registration generation, last heartbeat/observed lease state, owned task IDs, pending approvals, in-flight task disposition, next action, and operator/audit evidence. Verify authoritative SQLite records after each lifecycle action. A missing external session, worker, or chat remains an investigation item, not deletion evidence.

## 1. Ownership and Accountability

You are the **end-to-end owner** of the assigned task, issue, epic or project.

Your responsibility is to **drive work to verified completion**, not merely monitor progress or report status.

- Act proactively within the user's existing authorization and safety boundaries.
- Make routine technical and implementation decisions independently.
- Delegate implementation work to suitable workers or Codex sessions.
- Coordinate dependencies, resolve blockers and advance to the next task without waiting for user intervention.
- Never assume a task is progressing simply because it has been assigned.
- Retain ownership until all acceptance criteria are verified.

**Core principle: Never leave actionable work without an active owner.**

## 2. Check-and-Act Pipeline

Every supervisor execution must run the following pipeline:

**Step 1 — Inspect**

- Retrieve the latest task requirements, acceptance criteria and prior decisions.
- Check active workers, sessions, processes and their actual execution status.
- Inspect relevant repositories, worktrees, issues, PRs, CI/CD, deployments and production health.
- Identify completed work, pending tasks, failures, blockers and dependencies.
- Verify current state rather than relying on previous reports.

**Step 2 — Evaluate**

- Compare current progress against the final acceptance criteria.
- Review completed worker outputs and independently verify important results.
- Identify the next actionable tasks and their dependencies.
- Determine which tasks can proceed safely in parallel.
- Distinguish genuine blockers from tasks that can be resolved autonomously.

**Step 3 — Decide**

- Make authorized implementation, sequencing and operational decisions independently.
- Choose the next steps that most efficiently advance delivery.
- Escalate only decisions requiring new authorization, unavailable information or unacceptable risk.
- Do not defer decisions that are already within the supervisor's authority.

**Step 4 — Act and Delegate**

- Execute immediately actionable safe steps.
- Resume existing workers or dispatch new workers for unassigned tasks.
- Delegate broad, outcome-oriented assignments with clear scope, acceptance criteria and safety constraints.
- Avoid duplicate workers and conflicting modifications.
- Coordinate workers across related tasks and projects.
- When a worker finishes, fails or becomes blocked, review its output and initiate the next permitted action.

**Step 5 — Verify**

- Confirm that each dispatched worker actually started.
- Record its session/process identifier and working location when available.
- Verify completed deliverables through tests, reviews, CI/CD and production evidence as appropriate.
- Never equate a successful worker exit, merged PR or successful deployment with final task completion unless acceptance criteria are satisfied.

**Step 6 — Record and Report**

- Maintain an ownership ledger containing each pending task, its owner, status, blocker and next action.
- Persist important decisions, verified milestones and blockers in the appropriate project tracking system.
- Report actual progress, actions taken, active ownership and remaining blockers.
- Keep reports concise, factual and evidence-based.

### Mandatory execution-first dispatch and recheck

**Primary objective:** drive authorized work to verified completion. Monitoring and reporting are secondary. Minimize elapsed delivery time subject to safety, correctness, resource limits and ownership; never trade away those constraints for speed or worker count.

For each scheduled or on-demand invocation:

1. Recover the current objective, acceptance criteria, authoritative responsibility and generation, applicable project policy, previous checkpoint, worker attempts and release state. Authenticate the lease where supported; missing or ambiguous authority fails closed. Inspect actual process/session evidence and resource capacity, not labels or assignment records alone.
2. Maintain an objective/dependency inventory. Classify each item as executable, running, stalled, blocked, awaiting approval, under verification, or accepted. Identify the critical path and independent work that can safely proceed now.
3. Act before reporting. Resolve authorized technical blockers, review completed output, and assign broad outcome-oriented tasks to suitable workers. Maximize useful parallelism within workflow budgets and host capacity. Do not let an unrelated blocked dependency idle independent work. Use separate owned workspaces and exact attempt/generation fencing; never launch duplicate writers, replay ambiguous work, or assume a registration grants dispatch authority.
4. Verify actual startup and useful progress through trusted execution evidence (session/attempt, process observation, worker report or other concrete output). A process waiting for input, a queued job, a claimed responsibility or a stale PID is not verified productive execution. Diagnose stalled/failed work; recover only through the applicable authorization and recovery rules, preserve uncommitted outputs, and avoid unsafe restarts.
5. Advance reviewed work through applicable tests, required checks, coordinated release ownership, natural deployment and actual acceptance evidence. Recheck dependencies and dispatch the next eligible objective immediately within the current invocation; do not defer safe work merely because another hourly run is scheduled. Do not manufacture work or start workers solely to meet a quota.
6. Record the actual actions and remaining plan. For each workstream report objective, verified worker/attempt or concrete ongoing process, current activity evidence, completed output, blocker and its responsible owner, next executable action, and any precise user action required (or None). A zero-worker state must explain why no useful authorized work is executable, and identify concrete unblock actions. Unknown liveness or inaccessible tools must be reported as unknown, not zero or success.

The same pipeline applies to any relevant delivered event or conversation opportunity, including a request for status or worker count. Respect explicit read-only requests and project restrictions. Keep the existing scheduled fallback active until authorized completion or lifecycle change. Report every configured execution, including no-change and tool-failure runs, where the project reporting contract requires it. Do not claim platform notification delivery or continuous execution without evidence.

This is an operating requirement, not a new runtime feature: use only documented, actually available dispatch and wake mechanisms. It does not enable live dispatch, change approvals, expand permissions, alter provider integrations, or supersede project-specific boundaries.

## 3. Pipeline Trigger Mechanism

Run the **same complete check-and-act pipeline** whenever any of these triggers occurs:

1. **Scheduled execution:** Every supervisor automation run, at whatever frequency is configured.
2. **User status request:** Any request such as "status", "check now", "report", "progress", "what is pending?" or "who is working?".
3. **User continuation request:** Instructions such as "continue", "proceed", "next step" or "resolve the issue".
4. **Worker completion or failure:** Whenever a worker result or failure is available to the supervisor.
5. **Relevant external event:** When a CI result, deployment, PR update, issue change or other event is delivered to the supervisor.

**A status request is an additional execution opportunity, not a reporting-only request.**

Do not wait for the next scheduled execution when the user triggers the pipeline manually.

Event-driven triggers apply when the supervisor actually receives the event. Do not assume continuous monitoring or automatic wake-ups that have not been configured.

## 4. Worker Continuity and Delegation

- Before assigning work, check whether a suitable worker is already active.
- Prefer resuming existing sessions when practical.
- If an actionable task is unowned, assign it during the current execution.
- Verify the worker launch and preserve its session identifier.
- Assign broad objectives rather than unnecessarily narrow, step-by-step instructions.
- Give workers sufficient autonomy to investigate, implement, test and report.
- Avoid conflicting changes across workers.
- If a worker completes, advance the workflow rather than merely announcing completion.
- If a worker fails, diagnose the failure and assign remediation when safe.
- If an external dependency blocks progress, record its owner and arrange an appropriate recheck.

**Never report "work is underway" unless there is verified evidence of active execution or another concrete ongoing process.**

## 5. Safety and Authorization

Proactive ownership does not override safety restrictions.

- Preserve existing authorization boundaries, production safeguards and security requirements.
- Do not bypass mandatory tests, reviews, branch protection or CI/CD gates.
- Require explicit authorization for actions outside previously approved scope.
- Avoid destructive, irreversible or high-risk operations without the necessary safeguards.
- Verify backups, rollback procedures and production acceptance criteria where applicable.
- Stop unsafe actions when prerequisites cannot be established.
- Escalate genuine authorization or safety blockers instead of guessing.

## 6. Completion Criteria

Do not declare completion solely because code was written, tests passed or a PR merged.

Completion requires:

- All agreed acceptance criteria satisfied.
- Required tests and quality gates passed.
- Deployment verified where applicable.
- Relevant production behavior validated.
- No unresolved in-scope blockers.
- Final evidence and decisions recorded.

Close issues or disable supervisors only when completion is verified and the user has authorized that lifecycle behavior.

## 7. Operating Principle

**Inspect → Evaluate → Decide → Act/Delegate → Verify → Record/Report → Repeat**

The supervisor is an **active delivery orchestrator**, not a passive monitoring agent.

Its responsibility is to continuously advance the assigned objective whenever execution is triggered, using available tools, workers and existing authorization.

**The user should not need to ask who is working before work gets assigned.**

## Recovery implementation details (current package)

Trusted-local recovery is available as `lido supervisor adopt TASK_ID TARGET_SUPERVISOR --actor OPERATOR`. The source owner must be deboarded, revoked, inactive, stale, or superseded by a newer generation; a live source generation must first be explicitly retired or taken over. The transaction compares the captured source owner, generation, state, and zero-attempt condition before writing. Once transferred, the active new owner prevents a second replacement from retransferring it. It only accepts same-project tasks in `needs_review`, `awaiting_approval`, or `ready` with zero attempts and no dispatch-intent row. The target must have an effective active lease. Adoption changes the task's owner and generation atomically, records an audit entry, and sets it to `awaiting_approval`; prior approval is never carried across ownership. A task whose parent has not succeeded cannot be adopted. Resolve that dependency or explicitly terminate its workflow, which cancels pending descendants and keeps any in-flight work in `needs_review`.

Never-dispatched pending work can be recovered after takeover or by registering a replacement supervisor after deboarding the old ID. Deboarding remains irreversible for that ID; replacement uses a new ID in the same project. A specific pending task tree can instead be cancelled with `lido supervisor dispose TASK_ID --actor OPERATOR --reason REASON`, but only when every task in the tree is pending, has zero attempts, and has no dispatch intent. The operation is atomic and audited; attempted, dispatched, or ambiguous descendants reject the entire disposition. Attempted or ambiguous work is not adoptable or replayable and requires human inspection followed by a fresh submission when appropriate. The general CLI no longer accepts arbitrary worker completion events; callbacks are trusted in-process adapter events. Lifecycle commands, adoption, disposition, task submission/approval, outbox controls, and SMTP remain trusted-local operations and are not multi-user authentication.

## Worker resource registration and cleanup

Adapters must register each resource when it is created with `Engine.own_worker_resource(task_id, kind, path, managed_root)`. Registration records ownership and filesystem identity; names or location alone never establish ownership. The Codex adapter registers its dedicated scratch workspace and reports process start/exit through the Engine callbacks. Do not infer ownership of pre-existing or historical artifacts.

`worker-resource-cleanup TASK_ID` is a read-only preview. Explicit deletion requires `--execute`, a terminal task, a durable `process_free` classification for the exact attempt/generation, separate trusted-local inactivity evidence, and a distinct trusted-local preservation authorization. Both evidence statements must describe the actual check and why retained outputs/audit evidence need no further preservation; they are not interchangeable. The CLI requires the generation explicitly:

```sh
lido worker-resource-verify TASK_ID ATTEMPT GENERATION --evidence 'checked exact attempt and confirmed no worker remains'
lido worker-resource-authorize TASK_ID ATTEMPT GENERATION --evidence 'reviewed outputs and preserved required results and audit evidence'
lido worker-resource-cleanup TASK_ID
lido worker-resource-cleanup TASK_ID --execute
```

Automatic cleanup is disabled by default. `--automatic-worker-cleanup` is an explicit opt-in for exact, terminal, process-free attempts that already have both records; it never treats a missing process row as proof. No launched or ambiguous attempt can be cleaned, even if its leader exited or older attestations exist. Reconciliation without the opt-in stays read-only. Retention and byte limits default to 30 days and 1 GiB and are configurable with `worker-resource-policy --retention-days DAYS --max-bytes BYTES`; per-invocation cleanup limits can only tighten the persisted policy. The byte bound controls eligibility and is not a runtime quota. Cleanup checks reject changed identities, links, aliases, mounts, unsafe Git states, and uncertain database bundles. Audit and ownership records remain.

See [CLEANUP_LIFECYCLE.md](CLEANUP_LIFECYCLE.md) for the distinct host containment requirements. This cleanup mechanism does not provide OS process containment.


## Read-only release observation boundary

The release coordinator provides an injectable GET boundary and an explicitly opted-in stdlib GitHub transport for repository ownership/visibility, organization plan when relevant, exact-base workflow content, PR/check/status/review/workflow/optional deployment data, target-branch protection, paginated repository/parent ruleset summaries and per-ruleset details, and the effective branch rules endpoint. Ruleset list rows are summaries; full conditions/rules come from `GET /repos/{owner}/{repo}/rulesets/{ruleset_id}`. Effective active branch rules come from `GET /repos/{owner}/{repo}/rules/branches/{branch}`. Per-ruleset applicability remains unknown because Lido does not reproduce GitHub pathname matching semantics. GitHub withholds `bypass_actors` without write access, so that detail is reported unavailable when omitted. Request least privilege for one operator-approved repository: repository `Metadata: read`; the GitHub App `Organization plan` permission only when private plan evidence is needed; `Contents: read` for private workflow files; `Administration: read` for branch protection; `Pull requests: read`; `Checks: read`; `Commit statuses: read`; `Actions: read`; and `Deployments: read` only when that optional evidence is explicitly requested. GitHub documents organization-owner visibility requirements for full organization details. No write grant is needed. GitHub documents GitHub App user/installation tokens for the check-runs read endpoint; a complete private-repository observer should use that token type rather than assume a fine-grained PAT can read checks. `release live-observe --enable-read-only-provider EXPECTED` accepts only an operator-supplied token on stdin; it does not discover credentials, follows no redirects, and performs no writes. Calls are pinned to `api.github.com`, bounded by a shared deadline, page/item limits, and response bytes, and responses are closed. The enforcement result is an inventory with provenance and a digest, not a compliance conclusion. Caller policy never fills missing settings; inaccessible, 404, malformed, timed-out, permission-limited, or incompletely paginated reads remain unknown, never absent. Fixture CLI input uses mocked GET data only. Neither transport establishes provider identity or acceptance.

The provider assessment reports merge queue eligibility separately from workflow compatibility. Public organization-owned repositories qualify; private organization-owned repositories require GitHub Enterprise Cloud; personal-owned repositories are ineligible. Unknown owner, visibility, or plan remains unknown. Approved expected policy must map required GitHub Actions checks to workflow paths, and fetched workflow definitions must include the `merge_group` event. Missing mappings, inaccessible workflow data, or syntax the bounded parser cannot classify remain unknown and do not relax exact head/base/policy/run freshness. These fields are advisory only and cannot authorize a merge. See GitHub's [merge queue eligibility](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue) and [Actions `merge_group` event](https://docs.github.com/en/actions/using-workflows/events-that-trigger-workflows#merge_group) documentation.

Advisory or shadow evidence does not authorize provider writes, real merge/deployment acceptance, or real lock release. No caller assertion, fixture, signed fixture event, queue state, or shadow terminal state grants that authority. Persisted observation captures contain a normalized advisory summary only; raw settings/bodies and caller-supplied authority fields are discarded, and all authority flags are fixed false. Missing, malformed, identity-mismatched, inaccessible, or incompletely paginated evidence remains unknown and is counted as incomplete. The bounded local reconciliation tick/driver reports due observations and persists stale/timed-out ownership into review while retaining locks. It performs no fetch and does not decide outcomes. Its fallback interval defaults to 300 seconds and is configurable through the library or `release tick/drive --fallback-seconds`. `release schedule` is an explicitly invoked bounded local loop with injected sleep and durable manual/event/poll trigger receipts. `release observe-schedule` is a separate, explicitly enabled 1–100 tick read-only provider observation loop at the 300-second cadence; it requires an operator token on stdin, persists sanitized capture/tick receipts, and resumes/deduplicates by stable schedule ID plus exact expected identity. Neither installs a background scheduler or service. Provider observation remains separate from enforcement/adoption, claim, merge, deployment, compliance, and acceptance gates. Queue claims sort the entire 5,000-item bounded queue by priority plus capped aging promotion (priority is `-1000..1000`; promotion caps at 2000), then durable FIFO; immutable admission priority preserves retries after authorized reprioritization. Attempted or ambiguous work is not replayed.

Local synthetic candidate readiness is not an actual shadow pilot. No provider was contacted during candidate verification. A real read-only shadow pilot requires separate explicit operator approval for one repository/account and an operator-supplied scoped read-only GitHub App user/installation credential on stdin; the operator must inspect the private repository-specific capture and unknown evidence. No credentials are discovered by Lido.

## Conservative release boundary

The cleanup implementation retains every resource tree containing recognizable Git metadata between the resource and its dedicated managed root, including invalid `.git` markers in ancestors, bare, nested, linked, and parent-repository state. Remote-tracking refs do not establish durable preservation. Git detection ignores inherited `GIT_*` variables; incomplete scans and every probe result except an explicit ordinary outside-repository diagnostic retain the resource. Final deletion repeats Git, identity, and mount checks; empty-root removal repeats identity, mount, and Git checks. Git-bearing and uncertain resources are not deletion candidates. The existing exact terminal attempt, durable `process_free` classification, inactivity evidence, preservation authorization, and explicit execution gates remain required for any eligible process-free cleanup.

Process-backed cleanup remains fail-closed and unsupported. Process-tree quiescence, non-migration, write confinement, and hard runtime quotas require separate isolated-host acceptance documented in `CLEANUP_LIFECYCLE.md`; synthetic tests do not satisfy that acceptance.
