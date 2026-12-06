# Shared supervisor pool (Epic 26 MVP)

The pool is an additive SQLite coordination layer over the existing
responsibility registry and #19 execution leases. Each logical supervisor
continues to authenticate as its own registered ID, generation, and token. A
current responsibility owner may explicitly grant the exact work key to
multiple active registered supervisors, including identities registered in
other projects. The owner remains canonical; grants do not confer general
project access. The owner and each active delegate see the same factual
checkpoint, and may write CAS revisions under their own #19 leases.

## Common supervisor instructions

1. Use the same trusted-local SQLite DB and this protocol. Authenticate only
   with your own registered ID, generation, and token on stdin. Worker labels,
   task content, and pool records are not identity or authorization.
2. Start with `lido-memory --db DB begin --supervisor ID --generation N`, then
   use the returned lease handle. Keep tokens out of argv, files, checkpoints,
   and messages.
3. Inspect `pool` before selecting work. It lists your current canonical
   responsibilities and your exact active grants, in bounded order, with the
   shared checkpoint and a simple eligible task queue. Verify task, attempt,
   approval, target project policy, emergency stop, and ownership in SQLite.
4. Checkpoint contents are factual notes only. They do not prove approval,
   completion, liveness, or permission. Stop on missing, stale, or ambiguous
   task/attempt state. Never replay attempted or ambiguous work.
5. Use the current checkpoint revision for `pool-checkpoint`, then end the
   exact lease. A fresh invocation reads the durable revision from SQLite.
   Inspect durable state after an uncertain write; do not blindly retry.

For an action, inspect its scoped action list, then atomically claim its
canonical key before doing anything. Continue only when the claim response is
`claimed: true`; skip any occupied, released, or review-held action. Renew
before the 30-minute expiry if needed. Persist the factual result and release
the claim before ending the lease. The action key is one occurrence and cannot
be reused after release.

## Commands and scope

```text
lido-memory --db DB delegate --supervisor OWNER --generation N --lease-file LEASE \
  --work-key KEY --delegate ACTOR --delegate-generation ACTOR_GENERATION
lido-memory --db DB pool --supervisor ID --generation N --lease-file LEASE --limit 20
lido-memory --db DB pool-checkpoint --supervisor ID --generation N --lease-file LEASE \
  --work-key KEY --expected-revision REVISION_OR_none \
  --checkpoint-file STATE.json --summary-file SUMMARY.txt
lido-memory --db DB pool-revoke --supervisor OWNER --generation N --lease-file LEASE \
  --work-key KEY --actor LOCAL_AUDIT_LABEL [--delegate ID --delegate-generation N]
lido-memory --db DB action-list --supervisor ID --generation N --lease-file LEASE --work-key KEY
lido-memory --db DB action-claim --supervisor ID --generation N --lease-file LEASE \
  --work-key KEY --action-key 'KEY::action:STABLE_ID'
lido-memory --db DB action-renew --supervisor ID --generation N --lease-file LEASE \
  --work-key KEY --action-key 'KEY::action:STABLE_ID'
lido-memory --db DB action-release --supervisor ID --generation N --lease-file LEASE \
  --work-key KEY --action-key 'KEY::action:STABLE_ID' --result-file RESULT.json
```

Only the exact current owner can grant/revoke under its active #19 lease. Each
grant names a single responsibility key, delegate ID, and exact generation;
multiple grants may be active for one key. Revoke one delegate with both
optional flags, or omit both flags to revoke all grants. A later grant to a
new exact active generation is allowed; checkpoint history remains attached
to the work key. The `pool` queue includes only exact owner-attested tasks that
are `ready`, unassigned, never attempted, unlinked, and have no dispatch
intent. It is creation-time/ID ordered and capped at 50. Task intention text
is not returned.

A trusted-local operator submits and approves tasks in the owner's project
using the existing CLI. The owner or an explicitly granted delegate may use
the existing authenticated `supervisor link-task`. The task must still match
the owner's exact #24 attestation and target project. The link retains the
canonical owner and records the acting supervisor's exact #19 execution
fence. Linking neither approves nor dispatches. Normal engine reconciliation
still applies target project policy, approval, emergency stop, workflow
budget, and attempt/ambiguity fences. Cross-project reads alone grant no
action; a delegate cannot use the grant on another key or project.

Action claims are keyed by `WORK_KEY::action:STABLE_ACTION_ID`, with the
canonical owner, acting supervisor ID/generation, start, last activity, expiry,
execution fence, and final result stored in SQLite. `action-list` is visible
only to the current owner or an exact active delegate for that work key and
shows claims made by other authorized supervisors. `action-claim` is an
atomic insert with a fixed 30-minute expiry; proceed only if its JSON says
`claimed: true`. Occupied, released, and `needs_review` responses all mean skip.
`action-renew` only renews the same actor's unexpired claim. `action-release`
stores a factual JSON result (`completed`, `not_started`, or `failed`) and
terminally releases that action key. The result is an audit record, not
independent proof of outcome.

An expired claim becomes `needs_review` and cannot be renewed, released, or
claimed again. Expiry does not show whether the action or its process ended.
Verify actual outcome/process through the existing task/attempt,
dispatch/process-observation, or release-operation fences before considering
any successor action. Never replay ambiguous work; a new action key requires
independent evidence that the prior action did not occur and separate
authorization. The claim table grants no task, provider, resource, or project
permissions and does not replace approval, emergency stop, dispatch, release,
or process fences.

For a limited local pilot, prepare one disposable DB backup, verify the exact
owner and delegate generations, and select one pre-approved bounded action
under an already authorized work key. Use a stable one-occurrence action ID.
Acquire the action claim before starting; if another actor holds it, skip the
action. Keep the operation inside the 30-minute window, renewing both the
action claim and its #19 lease through their authenticated commands as needed.
Before release, inspect the authoritative outcome and actual process state
using the existing task/attempt or release fences, then write a small factual
result JSON and require `released: true`. The action-release record alone does
not prove completion. If the claim expires, stop at `needs_review`; independently
verify prior outcome/process and do not replay ambiguous work. A code rollback
uses the reviewed disposable DB backup and preserves/reconciles post-backup
records; do not drop action, grant, or audit tables in place.

## Synthetic evidence

`tests/test_supervisor_pool.py` uses a disposable SQLite DB and separate CLI
processes for an owner and two delegates registered in other projects, plus an
ungranted identity. It verifies all three authorized identities see one
checkpoint; delegates select and link different eligible tasks; the owner
finds its own canonical key; and ungranted access is rejected. Approved
read-only fixtures then pass through the existing engine launch/callback
fences using an in-memory, process-free test adapter. Attempt-fenced synthetic
callbacks record `succeeded`; this is test-only and performs no external action.
The manual pilot below does not reconcile or dispatch.

## Two-invocation disposable CLI pilot

The commands below create a new disposable local SQLite DB, two synthetic
projects, two separately authenticated supervisor IDs, one owner responsibility,
and two approved read-only tasks. Use a new unique `/tmp` path. `umask 077`
keeps generated token and run files private. The pilot uses local CLI calls only;
no service, reconcile, provider, SMTP, schedule, or worker completion is involved.

**Setup — trusted-local fixture operator (run once):**

```sh
set -euo pipefail
umask 077
PILOT_ROOT=/tmp/lido-epic26-pilot-unique
mkdir -m 700 "$PILOT_ROOT"
RUN_DIR="$PILOT_ROOT/run"
mkdir -m 700 "$RUN_DIR"
DB="$PILOT_ROOT/pool.sqlite3"
PROJECT_ID=fixture-target
DELEGATE_PROJECT=fixture-delegate-project
OWNER_ID=fixture-owner
GEN_OWNER=1
DELEGATE_ID=fixture-delegate
GEN_DELEGATE=1
WORK_KEY=work:fixture-target:pool-demo
OWNER_TOKEN_FILE="$PILOT_ROOT/owner.token"
DELEGATE_TOKEN_FILE="$PILOT_ROOT/delegate.token"
mkdir -m 700 "$PILOT_ROOT/target-root" "$PILOT_ROOT/delegate-root"
lido --db "$DB" register-project "$PROJECT_ID" "$PILOT_ROOT/target-root"
lido --db "$DB" register-project "$DELEGATE_PROJECT" "$PILOT_ROOT/delegate-root"
lido --db "$DB" supervisor register "$OWNER_ID" "$PROJECT_ID" synthetic-owner --responsibilities '[{"project":"fixture-target","work_id":"pool-demo","description":"Disposable read-only pool pilot"}]' --trusted-local > "$PILOT_ROOT/owner-registration.json"
lido --db "$DB" supervisor register "$DELEGATE_ID" "$DELEGATE_PROJECT" synthetic-delegate --responsibilities '[{"project":"fixture-delegate-project","work_id":"own-fixture","description":"Disposable delegate fixture responsibility"}]' --trusted-local > "$PILOT_ROOT/delegate-registration.json"
python3.12 -c 'import json,sys; open(sys.argv[2],"w").write(json.load(open(sys.argv[1]))["route_token_once"]+"\n")' "$PILOT_ROOT/owner-registration.json" "$OWNER_TOKEN_FILE"
python3.12 -c 'import json,sys; open(sys.argv[2],"w").write(json.load(open(sys.argv[1]))["route_token_once"]+"\n")' "$PILOT_ROOT/delegate-registration.json" "$DELEGATE_TOKEN_FILE"
TASK_A=$(lido --db "$DB" submit "$PROJECT_ID" 'Synthetic pool item A: inspect fixture metadata only' --read-only --responsibility-work-key "$WORK_KEY" | python3.12 -c 'import json,sys; print(json.load(sys.stdin)["task_id"])')
TASK_B=$(lido --db "$DB" submit "$PROJECT_ID" 'Synthetic pool item B: inspect fixture metadata only' --read-only --responsibility-work-key "$WORK_KEY" | python3.12 -c 'import json,sys; print(json.load(sys.stdin)["task_id"])')
lido --db "$DB" approve "$TASK_A" --actor synthetic-operator
lido --db "$DB" approve "$TASK_B" --actor synthetic-operator
cat > "$PILOT_ROOT/pilot.env" <<EOF
PILOT_ROOT=$PILOT_ROOT
RUN_DIR=$RUN_DIR
DB=$DB
PROJECT_ID=$PROJECT_ID
DELEGATE_PROJECT=$DELEGATE_PROJECT
OWNER_ID=$OWNER_ID
GEN_OWNER=$GEN_OWNER
DELEGATE_ID=$DELEGATE_ID
GEN_DELEGATE=$GEN_DELEGATE
WORK_KEY=$WORK_KEY
OWNER_TOKEN_FILE=$OWNER_TOKEN_FILE
DELEGATE_TOKEN_FILE=$DELEGATE_TOKEN_FILE
TASK_A=$TASK_A
TASK_B=$TASK_B
EOF
```

**Invocation A — owner identity (new shell / run):**

```sh
set -euo pipefail
source /tmp/lido-epic26-pilot-unique/pilot.env
lido-memory --db "$DB" begin --supervisor "$OWNER_ID" --generation "$GEN_OWNER" < "$OWNER_TOKEN_FILE" > "$RUN_DIR/owner-begin.json"
python3.12 -c 'import json,sys; json.dump(json.load(open(sys.argv[1]))["lease"],open(sys.argv[2],"w"))' "$RUN_DIR/owner-begin.json" "$RUN_DIR/owner-lease.json"
lido-memory --db "$DB" delegate --supervisor "$OWNER_ID" --generation "$GEN_OWNER" --lease-file "$RUN_DIR/owner-lease.json" --work-key "$WORK_KEY" --delegate "$DELEGATE_ID" --delegate-generation "$GEN_DELEGATE" < "$OWNER_TOKEN_FILE"
printf '%s\n' '{"step":"owner reviewed synthetic task IDs"}' > "$RUN_DIR/checkpoint-a.json"
printf '%s\n' 'Owner recorded fixture task references.' > "$RUN_DIR/summary-a.txt"
lido-memory --db "$DB" pool-checkpoint --supervisor "$OWNER_ID" --generation "$GEN_OWNER" --lease-file "$RUN_DIR/owner-lease.json" --work-key "$WORK_KEY" --expected-revision none --checkpoint-file "$RUN_DIR/checkpoint-a.json" --summary-file "$RUN_DIR/summary-a.txt" < "$OWNER_TOKEN_FILE"
lido-memory --db "$DB" end --supervisor "$OWNER_ID" --generation "$GEN_OWNER" --lease-file "$RUN_DIR/owner-lease.json" < "$OWNER_TOKEN_FILE"
lido --db "$DB" supervisor link-task "$OWNER_ID" "$TASK_A" "$WORK_KEY" --generation "$GEN_OWNER" < "$OWNER_TOKEN_FILE" > "$RUN_DIR/owner-link.json"
python3.12 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["linked"] is True and d["owner"]==sys.argv[2] and d["linked_by"]==sys.argv[2]; print(d)' "$RUN_DIR/owner-link.json" "$OWNER_ID"
```

**Invocation B — delegate identity only (new shell / run; no owner token):**

```sh
set -euo pipefail
source /tmp/lido-epic26-pilot-unique/pilot.env
lido-memory --db "$DB" begin --supervisor "$DELEGATE_ID" --generation "$GEN_DELEGATE" < "$DELEGATE_TOKEN_FILE" > "$RUN_DIR/delegate-begin.json"
python3.12 -c 'import json,sys; json.dump(json.load(open(sys.argv[1]))["lease"],open(sys.argv[2],"w"))' "$RUN_DIR/delegate-begin.json" "$RUN_DIR/delegate-lease.json"
lido-memory --db "$DB" pool --supervisor "$DELEGATE_ID" --generation "$GEN_DELEGATE" --lease-file "$RUN_DIR/delegate-lease.json" < "$DELEGATE_TOKEN_FILE" > "$RUN_DIR/delegate-pool.json"
python3.12 -c 'import json,sys; d=json.load(open(sys.argv[1])); item=next(x for x in d["items"] if x["work_key"]==sys.argv[2]); assert item["checkpoint"]["revision"]==1; assert sys.argv[3] in [x["task_id"] for x in d["eligible_tasks"]]; print("owner checkpoint recovered; task B eligible")' "$RUN_DIR/delegate-pool.json" "$WORK_KEY" "$TASK_B"
printf '%s\n' '{"step":"delegate saw owner checkpoint and task B eligible"}' > "$RUN_DIR/checkpoint-b.json"
printf '%s\n' 'Delegate recorded the bounded pool view.' > "$RUN_DIR/summary-b.txt"
lido-memory --db "$DB" pool-checkpoint --supervisor "$DELEGATE_ID" --generation "$GEN_DELEGATE" --lease-file "$RUN_DIR/delegate-lease.json" --work-key "$WORK_KEY" --expected-revision 1 --checkpoint-file "$RUN_DIR/checkpoint-b.json" --summary-file "$RUN_DIR/summary-b.txt" < "$DELEGATE_TOKEN_FILE"
lido-memory --db "$DB" end --supervisor "$DELEGATE_ID" --generation "$GEN_DELEGATE" --lease-file "$RUN_DIR/delegate-lease.json" < "$DELEGATE_TOKEN_FILE"
python3.12 - "$DB" "$TASK_B" <<'PY'
import sqlite3,sys
conn=sqlite3.connect(f"file:{sys.argv[1]}?mode=ro",uri=True)
task=sys.argv[2]
row=conn.execute("SELECT status,attempts FROM tasks WHERE id=?",(task,)).fetchone()
assert row==("ready",0),row
assert conn.execute("SELECT 1 FROM supervisor_task_work_links WHERE task_id=?",(task,)).fetchone() is None
assert conn.execute("SELECT 1 FROM dispatch_intents WHERE task_id=?",(task,)).fetchone() is None
print("task B is still eligible: ready, attempt 0, no prior link or dispatch intent")
PY
lido --db "$DB" supervisor link-task "$DELEGATE_ID" "$TASK_B" "$WORK_KEY" --generation "$GEN_DELEGATE" < "$DELEGATE_TOKEN_FILE" > "$RUN_DIR/delegate-link.json"
python3.12 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["linked"] is True and d["owner"]==sys.argv[2] and d["owner_generation"]==1 and d["linked_by"]==sys.argv[3] and d["linked_by_generation"]==1; print(d)' "$RUN_DIR/delegate-link.json" "$OWNER_ID" "$DELEGATE_ID"
lido-memory --db "$DB" begin --supervisor "$DELEGATE_ID" --generation "$GEN_DELEGATE" < "$DELEGATE_TOKEN_FILE" > "$RUN_DIR/delegate-resume.json"
python3.12 -c 'import json,sys; json.dump(json.load(open(sys.argv[1]))["lease"],open(sys.argv[2],"w"))' "$RUN_DIR/delegate-resume.json" "$RUN_DIR/delegate-resume-lease.json"
printf '%s\n' '{"step":"delegate linked task B; both links remain unattempted"}' > "$RUN_DIR/checkpoint-c.json"
printf '%s\n' 'Delegate verified the durable owner and actor links.' > "$RUN_DIR/summary-c.txt"
lido-memory --db "$DB" pool-checkpoint --supervisor "$DELEGATE_ID" --generation "$GEN_DELEGATE" --lease-file "$RUN_DIR/delegate-resume-lease.json" --work-key "$WORK_KEY" --expected-revision 2 --checkpoint-file "$RUN_DIR/checkpoint-c.json" --summary-file "$RUN_DIR/summary-c.txt" < "$DELEGATE_TOKEN_FILE"
lido-memory --db "$DB" end --supervisor "$DELEGATE_ID" --generation "$GEN_DELEGATE" --lease-file "$RUN_DIR/delegate-resume-lease.json" < "$DELEGATE_TOKEN_FILE"
python3.12 - "$DB" "$TASK_A" "$TASK_B" "$WORK_KEY" "$OWNER_ID" "$DELEGATE_ID" <<'PY'
import sqlite3,sys
path,task_a,task_b,key,owner,delegate=sys.argv[1:]
conn=sqlite3.connect(f"file:{path}?mode=ro",uri=True)
for task,actor in ((task_a,owner),(task_b,delegate)):
    row=conn.execute("""SELECT t.status,t.attempts,l.work_key,l.supervisor_id,l.generation,
      (SELECT supervisor_id FROM execution_lease_runs r WHERE r.execution_id=
       substr(l.execution_fence,1,instr(l.execution_fence,':')-1))
      FROM tasks t JOIN supervisor_task_work_links l ON l.task_id=t.id WHERE t.id=?""",(task,)).fetchone()
    assert row==("ready",0,key,owner,1,actor),(task,row)
checkpoint=conn.execute("SELECT revision,writer_id FROM supervisor_pool_checkpoints WHERE work_key=?",(key,)).fetchone()
assert checkpoint==(3,delegate),checkpoint
print("durable links:",task_a,task_b,"checkpoint:",checkpoint)
PY
```

The pool memory lease is explicitly ended before `link-task`, which acquires
its own #19 execution lease. Link JSON and the final read-only SQLite query
verify canonical owner, distinct actor fences, `ready` status, and zero
attempts. The fresh delegate lease writes checkpoint revision 3. This is
coordination and task linkage only; it is not a worker action or completion.
Default dry-run reconciliation would record `dry_run`, which is also not
worker completion. Only the in-memory callback test records a synthetic
`succeeded` result, and it performs no external action.
## Rollback and remaining pilot requirements

Pool tables are additive and initialized by the engine. For rollback, stop DB
writers and restore the disposable pre-pilot SQLite backup; do not drop pool
tables in place because that removes audit/checkpoint history. No release,
real pilot, provider integration, native chat identity binding, or live worker
dispatch is implemented here. The smallest actual pilot prerequisites are the
local disposable DB and backup, two separately registered synthetic identities
with separately provisioned credentials, the reviewed owner responsibility,
manual approval of read-only fixture tasks, and local availability of the
existing CLI. The invocation commands above remain the complete two-run
procedure; no owner credentials are passed to the delegate invocation.
