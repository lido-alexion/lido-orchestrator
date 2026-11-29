# Quick guide: supervisor prompts

Copy the relevant prompt into the supervisor conversation. For takeover or recovery, use a replacement conversation and substitute the actual supervisor ID. For listing or cleanup, use an authorized management conversation.

**Capability notice:** These are intended user-facing prompts, not a guarantee that every lifecycle operation is deployed. Consult [ONBOARDING.md](ONBOARDING.md) and the installed CLI for current support. Report unsupported steps explicitly; never invent successful registration, deboarding, recovery, or event delivery.

The current package supports trusted-local lifecycle and responsibility management through `lido supervisor`; it does not interpret prompts as commands automatically. Check the responsibility inventory before registration, declare ownership atomically, and immediately update it when assigned work. Report conflicts to an administrator and do not supervise overlapping work. Legacy registrations are unmapped pending admin review. Recovery uses explicit transfer, generation fencing, and preserved history; never infer ownership from stale or suspended registrations. See the protocol for exact behavior and provider-specific integration gates.

## Register

```text
Check Lido's responsibility inventory and normalize all assigned work keys. If any key is already claimed, report the conflict to the administrator and do not supervise overlapping work. Otherwise register with a complete responsibility declaration and retain hourly fallback.
```

## Deboard

```text
Gracefully deboard yourself from Lido Orchestrator, preserving all task history and evidence.
```

## Take over

```text
Take over supervisor <supervisor-id> from Lido Orchestrator. Recover its context, pending tasks and active workers, and continue its work.
```

## Recover deleted chat

```text
Recover the orphaned supervisor <supervisor-id> from Lido Orchestrator and resume its assigned responsibilities.
```

## List supervisors

```text
List the machine-readable Lido responsibility inventory, unmapped legacy registrations, supervisor health and status. Report conflicts without making ownership guesses.
```

## Check progress

```text
Check current status.
```

## Continue

```text
Continue with the remaining work.
```

## Suspend

```text
Temporarily suspend yourself in Lido Orchestrator without losing task state or history.
```

## Resume

```text
Resume your Lido Orchestrator supervision and continue pending work.
```

## Clean up orphaned registrations

```text
Inspect all stale and orphaned Lido Orchestrator supervisors and safely deactivate abandoned registrations. Preserve pending work and history.
```

## Finish work

```text
Verify all acceptance criteria and complete your assigned work. Deboard when completion is verified and lifecycle authorization permits.
```

## Integration health

```text
Verify your Lido Orchestrator registration, event triggers, hourly fallback and worker associations.
```

## Rules

- Follow [SUPERVISOR_PROTOCOL.md](SUPERVISOR_PROTOCOL.md) for every execution, including manual status and continuation requests.
- Preserve existing project authorization, approval gates, task history and evidence.
- Takeover requires authorized ownership transfer, fencing or revoking the previous registration and checking live workers before assigning new work.
- Deboarding or suspension must safely hold unfinished work, retain results and disable only associated triggers where authorized.
- Missing heartbeats indicate possible abandonment, not proof a chat was deleted. Never permanently erase history merely because a lease expired.
- Local trusted-operator identity is audit context, not authenticated chat identity. Verify provider user/chat IDs independently before routing an event.
- Provider filters select candidate events only. Verify same-chat behavior, filtered and unfiltered events, and pause/delete limits in an isolated account before enabling a native integration.
- Verify each operation against authoritative state and report any remaining manual steps.

## Verify a deployed service (terminal commands)

Run on the host as the account owning the user service. These commands inspect state only; they do not register a supervisor or dispatch work.

```sh
systemctl --user status lido-orchestrator --no-pager
systemctl --user show lido-orchestrator -p ActiveState -p SubState -p MainPID -p NRestarts -p ExecStart
journalctl --user -u lido-orchestrator -n 20 --no-pager
```

Use the installed CLI path and database shown by the service's ExecStart. Do not accidentally create or inspect a new default database. Substitute the actual paths in the following examples:

```sh
LIDO=/path/to/installed/venv/bin/lido
DB="$HOME/.local/state/lido-orchestrator/state.sqlite3"
"$LIDO" --db "$DB" info
"$LIDO" --db "$DB" supervisor list
"$LIDO" --db "$DB" supervisor status SUPERVISOR_ID
"$LIDO" --db "$DB" status
```

Verify active/running service, successful natural reconciliation cycles, and the actual registry entries. A running service with an empty registry is a deployed platform, not an adopted supervisor system. A local five-minute reconciliation loop is not a ChatGPT wake-up.

## Onboard an existing supervisor (registration-only pilot)

Copy into that supervisor's conversation:

```text
Register yourself with Lido Orchestrator. Read the current AGENTS.md, ONBOARDING.md and SUPERVISOR_PROTOCOL.md in its official repository. Identify the deployed authoritative database and approved project association. Preserve my existing responsibilities, authorization boundaries, active workers and hourly automation. Start with registration, authenticated heartbeat, worker association and read-only reconciliation. Do not enable real dispatch or duplicate existing workers. Verify and report your supervisor ID, generation, heartbeat, owned tasks and integration status. If enrollment authority or project identity is uncertain, stop and report it. Keep route tokens private. Do not claim native wake-up is enabled unless verified.
```

Use the trusted-local enrollment and heartbeat instructions in [ONBOARDING.md](ONBOARDING.md). Inspect existing registrations before enrolling; do not duplicate identities. Registration does not automatically adopt existing tasks or prove worker or chat identity.

## Verify all registered supervisors

```text
List all registered Lido Orchestrator supervisors, their responsibilities, health, active workers, heartbeat status and pending tasks. Verify against the authoritative deployed SQLite database. Distinguish registered associations from observed live worker identity, and report unknowns. Do not mutate anything.
```

## Verify immediate event-driven wake-up

```text
Verify the end-to-end worker completion/failure to responsible ChatGPT supervisor wake-up. Use an authorized isolated non-production supervisor and a bounded synthetic task. Verify the target conversation, event ownership and authenticated receipt, replay rejection, concurrent hourly/event deduplication and next safe task assignment without waiting for the hourly trigger. Report actual latency, delivery evidence and remaining platform restrictions. Do not enable production dispatch or change existing supervisors.
```

A successful local worker completion, an SMTP email, or a generic event-triggered test is not proof that the correct supervisor has resumed. The event-driven objective remains incomplete until the full loop is independently demonstrated. See [PRACTICAL_LAUNCH.md](PRACTICAL_LAUNCH.md) for the current fallback and limitations.
