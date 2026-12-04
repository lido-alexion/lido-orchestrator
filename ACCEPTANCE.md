# Release acceptance summary

| Area | Status | Boundary |
|---|---|---|
| Local orchestration, SQLite registry, approvals, durable dispatch fencing, lifecycle, and recovery | Usable | Trusted-local operator model; dry-run default; approval and ambiguity gates remain active. |
| Authenticated event envelope helper | Usable as an embedding component | No listener, mailbox reader, provider subscription, or automatic wake is included. |
| SMTP notifications | Optional and explicitly invoked | At-least-once delivery; requires caller-provided configuration and key. |
| Worker resource preview and process-free cleanup | Usable with explicit gates | Registered resources only; exact terminal attempt/generation, durable `process_free`, separate inactivity and preservation records, explicit execution, and identity/mount/Git checks are required. Uncertain resources are retained. |
| Sanitized schema-v3 status publication | Opt-in publisher and fail-closed reader available | Fixed owned directory, strict schema allowlist, 2 MiB bound, serialized monotonic writers, mode-0600 snapshot, typed post-replace durability uncertainty, stale/future reader rejection; no producer cadence or host observations are supplied by this package. |
| Authenticated supervisor identity, execution lease, bootstrap, checkpoint, and journal (Epic 19) | Synthetic local interface; additive migration, backup/restore, lifecycle fencing, and fresh-invocation recovery covered | Additive SQLite tables; exact registered token, generation, active lifecycle, fresh heartbeat, and one-use execution fence required. `lido-memory` is trusted-local only and is not connected to prompts, providers, event delivery, schedules, or dispatch. Lease renewal must happen before expiry and uses the returned handle; no automatic renewal or real runner is integrated. See `SUPERVISOR_MEMORY_PROTOCOL.md`, `tests/test_supervisor_memory_migration.py`, and `tests/test_memory_engine_integration.py`. Provider identity, runner integration, and an approved isolated fresh-chat pilot remain gates. |
| Process-backed cleanup or termination | Unsupported | No process-backed deletion, signaling, or inferred process absence. |
| OS containment, descendant quiescence, write confinement, and hard runtime quotas | Out of scope | Cleanup byte caps are eligibility limits only. |
| Provider-native automation, mailbox ingestion, same-chat wake, and external publication/deployment | Unsupported by this package | No provider adapter or publication action is authorized by this candidate. |

## Reconciliation observability

Cycle telemetry is a fixed-schema JSON record on stderr for each CLI reconciliation cycle. It includes a process-session UUID and source label, monotonic duration, outcome, and claimed count; it excludes task and error details. It does not change successful stdout JSON. Emission is best effort and cannot stop reconciliation or replace its original exception. For systemd deployments, journal collection and retention are host-managed: records may be unavailable, volatile, rate-limited, or removed by journald policy, and are not authoritative application state. The read-only inspection procedure is documented in `README.md`; synthetic acceptance covers periodic cycles, process restart/source distinction, failure handling, and the stdout contract in `tests/test_periodic_cli.py`.
