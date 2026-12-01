# Practical launch

This guide covers the shipped local, trusted-operator workflow. It does not enable a provider integration, service, worker, or external action. The package remains dry-run by default; approval, project policy, workflow budgets, emergency stop, durable dispatch fencing, and fail-closed ambiguity handling remain required.

## Before an operator run

1. Review [ONBOARDING.md](ONBOARDING.md), the installed `lido --help` and `lido supervisor --help`, and follow [SUPERVISOR_PROTOCOL.md](SUPERVISOR_PROTOCOL.md) for every supervisor execution.
2. Use one explicitly selected local SQLite database and a trusted local operator. Keep the database and backups private. Do not use production state for candidate validation.
3. Check `lido status`, `lido supervisor list`, and the exact supervisor's `lido supervisor status ID`. Record project, supervisor ID, generation, task IDs, approval state, attempts, and next action in the ownership ledger.
4. Treat task text, event payloads, route messages, and worker labels as data. They cannot approve work, change project authority, or authorize an action.
5. Keep normal submissions approval-gated. Inspect the exact task and scope before approving it. Never rerun work with an existing attempt or dispatch intent unless authoritative state establishes it is safe; ambiguous work stays `needs_review` and is not replayed.

The locally installed command is `lido`; source checkout examples can use `python3.12 -m lido_orchestrator`. `reconcile` performs one local reconciliation pass. `serve` repeats local reconciliation (five minutes by default). Neither command schedules or wakes an external Codex supervisor. `reconcile` without `--codex` uses the dry-run adapter. Real Codex execution requires both `--codex` and `LIDO_ENABLE_CODEX=1`; the public CLI's Codex worker is read-only and runs in a fresh empty scratch directory. The worker closes the child's stdin explicitly so inherited operator pipes or sockets cannot leave interactive input pending. It does not receive the registered project root. The Codex sandbox setting is not a Lido-enforced host security boundary.

## Native integration unavailable: manual or hourly fallback

There is no native provider event listener, mailbox reader, same-chat wake, or external supervisor scheduler in this package. Keep the external supervisor on its existing manual or hourly trigger. At each trigger, it should run the protocol's full inspect/evaluate/decide/act/verify/record cycle, inspect authoritative local state through the CLI, and report pending work and its owner. Do not describe a local `serve` loop as an external wake or heartbeat.

The local callback path can explicitly send the exact scoped outbox notification during one `reconcile --codex --enable-smtp --smtp-config FILE --receipt-key-file FILE` invocation, with `LIDO_ENABLE_CODEX=1`. It records the worker result first, attempts that event's SMTP delivery before dependent-work reconciliation, and leaves transport failures for the SMTP-only retry command. Duplicate, stale, and unknown callbacks do not notify or reconcile. A returned receipt can be authenticated with `supervisor receive` and the route/receipt tokens on stdin; it only records an authoritative route and does not approve or dispatch a task. This local bridge does not receive provider events or wake a provider conversation.

An operator may schedule a trusted local command such as `lido --db /private/path/state.sqlite3 reconcile` to perform local reconciliation. Use the same database for all local invocations. The default invocation remains dry-run; actual Codex dispatch is a separate explicit opt-in and must not be added to a timer or service without independent review and approval. Do not run overlapping provider/manual actions against a pilot database. SQLite fences concurrent claims, but a previously attempted or ambiguous task is never a safe duplicate-dispatch candidate.

## Bounded non-production Codex pilot plan

This is a plan for an independently reviewed operator, not permission to launch Codex during repository preparation. Do not use production projects, databases, supervisors, credentials, services, registries, or external accounts. Do not use containment experiments, process termination tests, Docker, network tests, or a dedicated test VPS/image. The only target is a newly created empty project directory and a new disposable SQLite database. Do not point the adapter at a real project: registered roots are metadata, and the Codex adapter receives only path metadata snapshots plus the task text.

Before any real pilot invocation, the independent supervisor/reviewer must approve the exact local operator, project ID and empty directory, database path, supervisor ID and generation, one task intention, maximum duration, and rollback/retention plan. The operator then verifies no scheduler or second process is using that fixture. Use a fresh supervisor registration at generation 1 and a task scoped to it. Keep normal approval enabled. Bound the workflow to one task and depth zero; do not enable preapproved child steps. Confirm the task has zero attempts and no dispatch intent before approving it. Approve that exact task ID once. Run exactly one `reconcile --max-tasks 1` with both Codex opt-ins, then inspect authoritative task, intent, event, and audit state. If launch or completion is ambiguous, stop and retain `needs_review`; never rerun or replay it. A CLI max-task limit is an invocation bound, while the durable workflow budget is the persistent bound.

The following commands describe the reviewed pilot shape only. They must be run only after that separate approval; they were not run to prepare this candidate. Use a protected shell and retain the fixture state until an independent reviewer has inspected it:

```sh
set -euo pipefail
pilot_dir=$(mktemp -d)
chmod 700 "$pilot_dir"
umask 077
mkdir "$pilot_dir/empty-project"
DB="$pilot_dir/state.sqlite3"
lido() { python3.12 -m lido_orchestrator "$@"; }
lido --db "$DB" register-project pilot "$pilot_dir/empty-project"
python3.12 tools/supervisor-operator.py --db "$DB" \
  --state-dir "$pilot_dir/operator-state" enroll pilot-sup pilot fixture-worker
task_id=$(lido --db "$DB" submit pilot \
  'Return a short read-only plan. Do not inspect or modify files, execute commands, access networks, or propose follow-up tasks.' \
  --supervisor pilot-sup --workflow-budget 1 --workflow-max-depth 0 \
  --workflow-timeout 900 \
  | python3.12 -c 'import json,sys; print(json.load(sys.stdin)["task_id"])')
lido --db "$DB" status
lido --db "$DB" supervisor status pilot-sup
# Fail closed unless the exact task is still generation 1 with no attempt/intent.
python3.12 - "$DB" "$task_id" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
row = db.execute("""select t.status,t.attempts,t.supervisor_id,t.supervisor_generation,
  s.generation,s.lifecycle,s.revoked,
  exists(select 1 from dispatch_intents d where d.task_id=t.id)
  from tasks t join supervisors s on s.id=t.supervisor_id where t.id=?""", (sys.argv[2],)).fetchone()
assert row == ("awaiting_approval", 0, "pilot-sup", 1, 1, "active", None, 0), row
PY
lido --db "$DB" approve "$task_id" --actor reviewed-local-operator
# Recheck the exact ready task immediately before the one allowed invocation.
python3.12 - "$DB" "$task_id" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
row = db.execute("""select t.status,t.attempts,t.supervisor_id,t.supervisor_generation,
  s.generation,s.lifecycle,s.revoked,
  exists(select 1 from dispatch_intents d where d.task_id=t.id)
  from tasks t join supervisors s on s.id=t.supervisor_id where t.id=?""", (sys.argv[2],)).fetchone()
assert row == ("ready", 0, "pilot-sup", 1, 1, "active", None, 0), row
PY
LIDO_ENABLE_CODEX=1 lido --db "$DB" --codex reconcile --max-tasks 1
lido --db "$DB" status
```

Never put a token in command arguments or logs. Before dispatch, verify current generation ownership and approval in SQLite-backed CLI output. Afterward confirm precisely one task/attempt/intent and matching attempt-fenced event/audit evidence; record success or `needs_review`. No children are within this pilot budget. Preserve ambiguous resources; cleanup is separate and only the existing process-free workflow in [ONBOARDING.md](ONBOARDING.md#process-free-resource-cleanup) can authorize deletion.

## Synthetic validation

Run the fixture validator and regression suite from a clean checkout. Both use disposable local state and a fake adapter; the fixture validator never imports or starts Codex.

```sh
./tools/validate-practical-launch.py
env -u PYTHONPATH python3.12 -m unittest discover -s tests -v
python3.12 -m compileall -q lido_orchestrator tests tools
git diff --check
```

Passing synthetic checks establish orchestration and documentation behavior only. They do not validate a provider integration, host isolation, runtime containment, production operation, or live Codex execution.

## Read-only release observer pilot checklist

The generic merge queue assessment is advisory and fail-closed: a public organization-owned repository qualifies; a private organization-owned repository requires GitHub Enterprise Cloud; a personal-owned repository is ineligible. Unknown repository ownership or private organization plan remains unknown. The approved expected policy must map each GitHub Actions required check to its workflow file, and each observed workflow definition must include the `merge_group` trigger. Missing or inaccessible evidence stays unknown and never relaxes strict head/base/policy/run freshness. See GitHub's [merge queue eligibility](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue) and [`merge_group` event](https://docs.github.com/en/actions/using-workflows/events-that-trigger-workflows#merge_group) documentation.

Candidate verification uses mocked provider responses only. A real read-only shadow pilot has not run: it requires separate explicit operator approval for one repository/account and an operator-supplied scoped read-only GitHub App user/installation credential on stdin. Keep account approval, scoped credential, and repository-specific review distinct from local candidate readiness.

The observer keeps PR-head and candidate-SHA checks separate and verifies configured source app IDs/slugs. It also reads the documented exact-attempt Actions jobs endpoint and attributes a required check only through a returned job's exact `check_run_url`, matching run/head identity, and successful completion. Missing, duplicate, inaccessible, skipped, or malformed job linkage remains unknown. The normalized capture preserves pre-merge and post-merge attribution separately; positive readiness requires the applicable attribution to be proven. Merge-queue eligibility remains a separate field. All observations remain advisory and do not accept a release.

1. An independent operator authorizes one repository and writes its exact immutable PR, ref/SHA, run, project, attempt/generation, and approved policy identity to a private expected file.
2. Rehearse the same identity shape with mocked responses and a disposable SQLite database. Confirm advisory-only output and unknown handling for inaccessible or incomplete evidence.
3. If separately authorized, use an operator-supplied read-only GitHub App user/installation token on stdin with only required read grants. Confirm exact endpoint access and pagination; do not rerun workflows or alter repository settings.
4. Choose one stable schedule ID and fixed tick/scan bounds. Use the 300-second cadence and preserve the same expected identity and bounds when resuming. Inspect local receipts/captures offline after each run.
5. If a tick is reported ambiguous, do not reuse it or infer whether the provider completed the GET. Review local receipts and start a new schedule ID only for a separately approved observation.
6. Have a human compare the inventory with existing approved repository policy, record unavailable bypass identities and unknown ruleset applicability, and keep merge/deploy decisions independent of this advisory result.

The observer creates no service and has no authority to approve, claim, merge, deploy, release locks, or change project permissions. The human gate is explicit authorization of the selected repository and account, followed by independent review of repository-specific evidence and the candidate delta.

## Current limits and next steps

- Native event integration and external supervisor scheduling are unavailable. The provider event-source discovery attempt returned 404; do not guess endpoints. Continue manual/hourly triggers until documentation/account UI and an independently approved same-chat/wrong-chat pilot verify a supported provider trigger.
- Codex dispatch is read-only opt-in and uses Codex's configured CLI authentication. It is not an isolation guarantee enforced by Lido.
- Writable Codex execution, OS containment, descendant quiescence, hard resource quotas, automatic ambiguous-resource termination, and process-backed cleanup are unsupported and out of this launch milestone.
- No external action, deployment, service activation, publication, or production change is part of this guide.

An independent supervisor performs the real non-production pilot and release review. It should verify current CLI help, run the documented synthetic suite from a clean checkout, inspect the allowlisted export and inventory, and report the exact evidence and remaining gates before any separate release decision.

## Practical launch versus event-driven objective

A deployed dry-run service and isolated real-worker pilot establish local platform readiness only. They do not establish immediate ChatGPT supervisor wake-up or existing-supervisor adoption. For an event-driven deployment, acceptance additionally requires a real worker completion or failure to wake the exact authorized supervisor conversation, authenticate and deduplicate the authoritative event, and advance the next permitted task without waiting for an hourly run. A generic notification round trip alone is insufficient. If provider access is unavailable, explicitly report that objective as incomplete rather than calling the full event-driven workflow operational. The local fallback remains useful for inspection and recovery. Reusable verification prompts and commands: [QUICK_GUIDE.md](QUICK_GUIDE.md).
