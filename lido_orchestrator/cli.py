from __future__ import annotations
import argparse, json, os, time, sys, uuid
import hashlib, hmac, secrets
from dataclasses import replace
from .engine import Engine
from .codex_worker import CodexWorker
from .smtp_delivery import SMTPOutboxAdapter, load_config, load_receipt_key, verify_receipt
from . import resource_cleanup
from .release_coordinator import ReleaseCoordinator
from .provider_observation import GitHubReadOnlyObservationAdapter
from .github_transport import GitHubReadOnlyTransport


def _new_session_id() -> str:
    try:
        return str(uuid.uuid4())
    except BaseException:
        return "unavailable"


def _json_input(value: str, *, limit: int, label: str) -> str:
    """Accept inline JSON or a bounded local @file capture; never fetch data."""
    if not value.startswith("@"):
        if len(value.encode()) > limit:
            raise ValueError(f"{label} exceeds its size limit")
        return value
    path = value[1:]
    if not path:
        raise ValueError(f"{label} @file path is empty")
    with open(path, "rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{label} exceeds its size limit")
    return data.decode("utf-8")


def _reconcile_cycle(engine, *, source: str, session_id: str, cycle: int) -> list[str]:
    """Run one cycle and emit bounded operational telemetry without affecting it."""
    try:
        started = time.monotonic_ns()
    except BaseException:
        started = None
    outcome = "success"
    claimed_count = None
    try:
        claimed = engine.reconcile()
        claimed_count = len(claimed)
        return claimed
    except BaseException:
        outcome = "error"
        raise
    finally:
        try:
            record = {
                "event": "reconciliation_cycle",
                "schema_version": 1,
                "session_id": session_id,
                "cycle": cycle,
                "source": source,
                "outcome": outcome,
                "duration_ns": max(0, time.monotonic_ns() - started) if started is not None else None,
                "claimed_count": claimed_count,
            }
            sys.stderr.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")
            sys.stderr.flush()
        except BaseException:
            # Telemetry is best effort; it must not change reconciliation behavior.
            pass

def _worker_event(engine, notifier, event_id, task_id, kind, payload):
    """Persist a callback, notify its exact event when enabled, then hand off work."""
    accepted = engine.ingest_event(event_id, task_id, kind, payload, reconcile=False)
    if not accepted:
        return False
    if notifier is not None:
        try:
            notifier.deliver_once(event_id="worker:" + event_id)
        except Exception:
            # The task result is committed; outbox retry remains independently durable.
            pass
    engine.reconcile()
    return True

def main(argv=None):
    p=argparse.ArgumentParser(prog="lido",description="Local durable Codex supervisor (dry-run by default)",allow_abbrev=False)
    p.add_argument("--db",default=os.environ.get("LIDO_DB","lido.sqlite3"))
    p.add_argument("--supervisor-stale-seconds",type=int,default=10800,help="supervisor lease stale threshold (default 10800)")
    p.add_argument("--supervisor-inactive-seconds",type=int,default=21600,help="supervisor lease inactive threshold (default 21600)")
    p.add_argument("--supervisor-orphan-seconds",type=int,default=86400,help="supervisor lease orphan threshold (default 86400)")
    p.add_argument("--codex",action="store_true",help="enable the real Codex adapter (also requires LIDO_ENABLE_CODEX=1)")
    p.add_argument("--allow-preapproved-read-only-steps",action="store_true",
                   help="release explicitly preapproved read-only dependent steps immediately")
    p.add_argument("--automatic-worker-cleanup",action="store_true",
                   help="opt in to process-free cleanup after exact inactivity and preservation authorization")
    sub=p.add_subparsers(dest="cmd",required=True)
    sub.add_parser("info",help="show command and safety summary")
    sup=sub.add_parser("supervisor"); ss=sup.add_subparsers(dest="supervisor_cmd",required=True)
    a=ss.add_parser("register"); a.add_argument("supervisor_id"); a.add_argument("project_id"); a.add_argument("worker_id"); a.add_argument("--responsibilities",required=True,help="JSON array of {repository,issue,description} or {project,work_id,description}"); a.add_argument("--trusted-local",action="store_true",required=True,help="confirm registration by the trusted local operator")
    ss.add_parser("list")
    ss.add_parser("responsibilities",help="machine-readable responsibility and unmapped legacy inventory")
    a=ss.add_parser("responsibility-backfill",help="apply complete administrator-reviewed legacy ownership mapping"); a.add_argument("--mapping",required=True,help="JSON object mapping every legacy supervisor ID to an array of declarations"); a.add_argument("--actor",required=True,help="trusted local administrator reviewing the complete mapping")
    a=ss.add_parser("responsibility"); a.add_argument("supervisor_id"); a.add_argument("action",choices=["add","update","remove"]); a.add_argument("--generation",type=int,required=True); a.add_argument("--actor",default="supervisor"); a.add_argument("--declaration",required=True,help="JSON responsibility object");
    a=ss.add_parser("responsibility-batch",help="atomically apply multiple responsibility changes"); a.add_argument("supervisor_id"); a.add_argument("--generation",type=int,required=True); a.add_argument("--actor",default="supervisor"); a.add_argument("--changes",required=True,help="JSON array of {action, responsibility}")
    ss.add_parser("responsibility-history",help="machine-readable immutable responsibility history")
    a=ss.add_parser("responsibility-transfer"); a.add_argument("work_key"); a.add_argument("target_supervisor"); a.add_argument("--expected-owner",required=True); a.add_argument("--expected-generation",type=int,required=True); a.add_argument("--actor",required=True,help="trusted local administrator authorizing recovery")
    a=ss.add_parser("status"); a.add_argument("supervisor_id")
    a=ss.add_parser("unregister"); a.add_argument("supervisor_id"); a.add_argument("--actor",required=True)
    a=ss.add_parser("heartbeat"); a.add_argument("supervisor_id"); a.add_argument("--generation",type=int)
    a=ss.add_parser("operations",help="heartbeat once, acquire an execution fence, scan obligations, and persist alert transitions"); a.add_argument("supervisor_id"); a.add_argument("--generation",type=int,required=True); a.add_argument("--deadline-seconds",type=int,default=300); a.add_argument("--lease-seconds",type=int,default=240); a.add_argument("--overdue-seconds",type=int,default=3600)
    a=ss.add_parser("link-task",help="link one exact unassigned task to an owned normalized responsibility key"); a.add_argument("supervisor_id"); a.add_argument("task_id"); a.add_argument("work_key"); a.add_argument("--generation",type=int,required=True); a.add_argument("--lease-seconds",type=int,default=60)
    a=ss.add_parser("review-result",help="append a review disposition for one exact completed worker result"); a.add_argument("supervisor_id"); a.add_argument("event_id"); a.add_argument("--generation",type=int,required=True); a.add_argument("--attempt",type=int,required=True); a.add_argument("--disposition",choices=["reviewed","needs_followup"],required=True); a.add_argument("--actor",required=True); a.add_argument("--note",default=""); a.add_argument("--deadline-seconds",type=int,default=60); a.add_argument("--lease-seconds",type=int,default=45)
    a=ss.add_parser("lifecycle"); a.add_argument("supervisor_id"); a.add_argument("action",choices=["suspend","resume","complete","deboard","takeover"]); a.add_argument("--actor",required=True)
    a=ss.add_parser("adopt"); a.add_argument("task_id"); a.add_argument("supervisor_id"); a.add_argument("--actor",required=True,help="trusted local operator making an audited recovery decision")
    a=ss.add_parser("dispose"); a.add_argument("task_id"); a.add_argument("--actor",required=True); a.add_argument("--reason",required=True)
    a=ss.add_parser("reap"); a.add_argument("--actor",required=True,help="trusted local management identity")
    a=ss.add_parser("route"); a.add_argument("supervisor_id"); a.add_argument("event_id"); a.add_argument("--issued",type=int,required=True); a.add_argument("--signature",required=True,help="hex HMAC over supervisor id, event id, authoritative type and issued time")
    a=ss.add_parser("receive",help="authenticate a scoped SMTP receipt for human review"); a.add_argument("supervisor_id"); a.add_argument("event_id"); a.add_argument("--recipient",required=True); a.add_argument("--receipt-key-file",required=True)
    a=ss.add_parser("consume",help="authenticate and consume one exact delivered worker event for local review"); a.add_argument("supervisor_id"); a.add_argument("event_id",help="untrusted event-ID hint; authority is resolved from SQLite"); a.add_argument("--generation",type=int,required=True); a.add_argument("--recipient",required=True)
    a=ss.add_parser("confirm-processing",help="record terminal evidence for an independently approved successor of a consumed event"); a.add_argument("supervisor_id"); a.add_argument("event_id",help="exact consumed worker event ID from the authenticated local inbox"); a.add_argument("successor_task_id",help="exact independently approved child task ID"); a.add_argument("--generation",type=int,required=True); a.add_argument("--recipient",required=True)
    a=ss.add_parser("comment-notify",help="notify the exact issue owner about an already-posted GitHub comment"); a.add_argument("supervisor_id"); a.add_argument("--generation",type=int,required=True); a.add_argument("--target-supervisor",required=True); a.add_argument("--target-generation",type=int,required=True); a.add_argument("--issue-url",required=True); a.add_argument("--comment-url",required=True); a.add_argument("--reference",required=True); a.add_argument("--smtp-config",required=True); a.add_argument("--enable-smtp",action="store_true",required=True)
    a=ss.add_parser("comment-status",help="read one comment handoff and SMTP acceptance state using the authenticated sender generation"); a.add_argument("supervisor_id"); a.add_argument("--generation",type=int,required=True); a.add_argument("--issue-url",required=True); a.add_argument("--reference",required=True)
    a=ss.add_parser("inbox",help="inspect durable worker and comment notifications for this authenticated supervisor generation"); a.add_argument("supervisor_id"); a.add_argument("--generation",type=int,required=True); a.add_argument("--limit",type=int,default=100); a.add_argument("--offset",type=int,default=0)
    a=ss.add_parser("bind-recipient"); a.add_argument("supervisor_id"); a.add_argument("recipient"); a.add_argument("--actor",required=True)
    a=ss.add_parser("unbind-recipient"); a.add_argument("recipient"); a.add_argument("--actor",required=True)
    a=sub.add_parser("register-project"); a.add_argument("project_id"); a.add_argument("root"); a.add_argument("--writable",action="store_true")
    a=sub.add_parser("submit"); a.add_argument("project_id"); a.add_argument("intention"); a.add_argument("--no-approval",action="store_true"); a.add_argument("--read-only",action="store_true",default=None); a.add_argument("--max-attempts",type=int,default=3); a.add_argument("--supervisor",help="scope this new assignment to an active registered supervisor"); a.add_argument("--responsibility-work-key",help="explicit normalized work key attested at trusted-local task submission")
    a.add_argument("--workflow-budget",type=int,default=None,help="durable total task/dispatch budget for this workflow")
    a.add_argument("--workflow-max-depth",type=int,default=None); a.add_argument("--workflow-timeout",type=int,default=None,help="workflow lifetime in seconds")
    a=sub.add_parser("approve"); a.add_argument("task_id"); a.add_argument("--actor",default="local-operator")
    a=sub.add_parser("status")
    a=sub.add_parser("project-snapshot"); a.add_argument("project_id"); a.add_argument("--max-entries",type=int,default=200)
    sub.add_parser("outbox")
    a=sub.add_parser("claim-outbox"); a.add_argument("owner"); a.add_argument("--limit",type=int,default=20); a.add_argument("--lease-seconds",type=int,default=60)
    a=sub.add_parser("retry-outbox"); a.add_argument("event_id"); a.add_argument("claim_token"); a.add_argument("--error",default="delivery failed")
    a=sub.add_parser("ack-outbox"); a.add_argument("event_id"); a.add_argument("--actor",default="local-operator"); a.add_argument("--claim-token")
    a=sub.add_parser("smtp-deliver"); a.add_argument("--config",required=True); a.add_argument("--receipt-key-file",help="optional local HMAC key for separately managed legacy receipts"); a.add_argument("--event-id",help="attempt only this exact durable outbox item"); a.add_argument("--enable",action="store_true",help="explicitly enable SMTP delivery for this invocation")
    a=sub.add_parser("verify-receipt"); a.add_argument("--receipt-key-file",required=True)
    a=sub.add_parser("reconcile"); a.add_argument("--max-tasks",type=int,default=20); a.add_argument("--smtp-config"); a.add_argument("--receipt-key-file"); a.add_argument("--enable-smtp",action="store_true",help="explicitly enable SMTP from worker callbacks during this invocation")
    a=sub.add_parser("serve"); a.add_argument("--interval",type=int,default=300); a.add_argument("--once",action="store_true"); a.add_argument("--max-tasks",type=int,default=20)
    a=sub.add_parser("stop"); a.add_argument("state",choices=["on","off"])
    a=sub.add_parser("terminate-workflow"); a.add_argument("workflow_id"); a.add_argument("--actor",default="local-operator"); a.add_argument("--reason",required=True)
    a=sub.add_parser("worker-resource-verify",help="record trusted-local exact-attempt inactivity evidence"); a.add_argument("task_id"); a.add_argument("attempt",type=int); a.add_argument("generation",type=int); a.add_argument("--evidence",required=True)
    a=sub.add_parser("worker-resource-authorize",help="separately authorize disposal after preservation review"); a.add_argument("task_id"); a.add_argument("attempt",type=int); a.add_argument("generation",type=int); a.add_argument("--evidence",required=True)
    a=sub.add_parser("worker-resource-cleanup",help="inspect or clean resources explicitly owned by a task"); a.add_argument("task_id"); a.add_argument("--execute",action="store_true",help="perform cleanup; default is dry-run"); a.add_argument("--retry",action="store_true"); a.add_argument("--retention-days",type=int); a.add_argument("--max-bytes",type=int)
    a=sub.add_parser("worker-resource-policy",help="persist cleanup retention and byte limits"); a.add_argument("--retention-days",type=int,required=True); a.add_argument("--max-bytes",type=int,required=True)
    rel=sub.add_parser("release",help="inspect or explicitly enable shadow release coordination"); rs=rel.add_subparsers(dest="release_cmd",required=True)
    a=rs.add_parser("enqueue"); a.add_argument("idempotency_key"); a.add_argument("payload",help="JSON object including domains"); a.add_argument("--priority",type=int,default=0); a.add_argument("--dependency",action="append",default=[]); a.add_argument("--hold")
    a=rs.add_parser("claim"); a.add_argument("owner"); a.add_argument("--domain",action="append",required=True); a.add_argument("--generation",type=int,default=1); a.add_argument("--enable-shadow",action="store_true",help="enable local shadow queue claim; no external action; requires current supervisor token on stdin"); a.add_argument("--require-verified-candidate",action="store_true",help="claim only a fully verified candidate; does not migrate existing active ownership")
    a=rs.add_parser("verify-claim",help="claim independent verification work without activation locks"); a.add_argument("owner"); a.add_argument("--generation",type=int,required=True); a.add_argument("--capacity",type=int,default=1); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("verify-heartbeat",help="renew the exact independent verification lease"); a.add_argument("verification_id"); a.add_argument("owner"); a.add_argument("generation",type=int); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("verify-complete",help="record exact sourced compatibility and mandatory CI evidence"); a.add_argument("verification_id"); a.add_argument("owner"); a.add_argument("generation",type=int); a.add_argument("evidence",help="verification evidence JSON object"); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("verify-review",help="fence interrupted verification for explicit local review; no replay"); a.add_argument("verification_id"); a.add_argument("--actor",required=True); a.add_argument("--reason",required=True); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("evidence-policy",help="explicitly enable immutable per-project evidence gating"); a.add_argument("project_id"); a.add_argument("version"); a.add_argument("requirements",help="canonical requirements JSON"); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("evidence-record",help="append exact canonical cross-stage evidence JSON"); a.add_argument("record",help="canonical evidence record JSON"); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("evidence-evaluate",help="evaluate evidence for exact item/attempt/generation/candidate"); a.add_argument("item_id"); a.add_argument("attempt",type=int); a.add_argument("generation",type=int); a.add_argument("candidate",help="exact candidate identity JSON")
    a=rs.add_parser("qa-request",help="create an independent QA request without replay or activation"); a.add_argument("request_id"); a.add_argument("item_id"); a.add_argument("attempt",type=int); a.add_argument("generation",type=int,help="release generation"); a.add_argument("owner"); a.add_argument("dependencies",help="JSON list of exact predecessor QA request IDs"); a.add_argument("--authority-generation",type=int,default=1,help="separate QA authority generation"); a.add_argument("--stage",choices=["source_review","hosted_verification","integration_acceptance","production_acceptance"],required=True); a.add_argument("--candidate",required=True,help="exact candidate identity JSON"); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("qa-transition",help="fenced QA lifecycle transition; acceptance requires verified provenance"); a.add_argument("request_id"); a.add_argument("expected_state",choices=["requested","ready","running","blocked","accepted","rejected","needs_review"]); a.add_argument("state",choices=["requested","ready","running","blocked","accepted","rejected","needs_review"]); a.add_argument("generation",type=int,help="release generation"); a.add_argument("--authority-generation",type=int,default=1); a.add_argument("--worker"); a.add_argument("--session-id"); a.add_argument("--progress"); a.add_argument("--result"); a.add_argument("--execution-proof"); a.add_argument("--reviewer-proof"); a.add_argument("--liveness",choices=["alive","dead","unknown"],default="unknown"); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("qa-heartbeat",help="record advisory progress for the exact running QA worker/session"); a.add_argument("request_id"); a.add_argument("generation",type=int); a.add_argument("worker"); a.add_argument("session_id"); a.add_argument("progress",help="progress JSON object with a strictly increasing integer sequence"); a.add_argument("--authority-generation",type=int,default=1); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("qa-scan",help="bounded QA readiness and liveness scan; advances only its local cursor"); a.add_argument("--limit",type=int,default=50); a.add_argument("--stalled-after",type=int,default=900)
    a=rs.add_parser("qa-schedule",help="bounded dependency-aware readiness pass; never dispatches"); a.add_argument("--limit",type=int,default=25); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("heartbeat"); a.add_argument("item_id"); a.add_argument("owner"); a.add_argument("generation",type=int); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("intent"); a.add_argument("item_id"); a.add_argument("owner"); a.add_argument("generation",type=int); a.add_argument("operation"); a.add_argument("request",help="exact operation request JSON object"); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("evidence",help="record evidence for a generic operation; fixture and synthetic outcomes use typed methods"); a.add_argument("item_id"); a.add_argument("owner"); a.add_argument("generation",type=int); a.add_argument("kind"); a.add_argument("issuer"); a.add_argument("exact_sha"); a.add_argument("policy_version"); a.add_argument("intent_id"); a.add_argument("body",help="generic operation evidence JSON object; cannot terminalize typed fixture work"); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("resolve"); a.add_argument("item_id"); a.add_argument("owner"); a.add_argument("generation",type=int); a.add_argument("state",choices=["accepted","failed","needs_review"]); a.add_argument("--evidence-id"); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("synthetic"); a.add_argument("item_id"); a.add_argument("owner"); a.add_argument("generation",type=int); a.add_argument("--enable-shadow",action="store_true",help="explicitly run the local deterministic synthetic lifecycle"); a.add_argument("--crash-at",choices=["before_merge","after_merge","during_deployment","after_deployment","after_acceptance"]); a.add_argument("--external-merge",action="store_true"); a.add_argument("--fail-deployment",action="store_true"); a.add_argument("--fail-acceptance",action="store_true"); a.add_argument("--ambiguous-deployment",action="store_true")
    a=rs.add_parser("recover"); a.add_argument("item_id"); a.add_argument("--actor",required=True); a.add_argument("--reason",required=True); a.add_argument("--quiescent",action="store_true"); a.add_argument("--evidence-id",required=True); a.add_argument("--outcome",choices=["accepted","failed"],required=True)
    a=rs.add_parser("hold"); a.add_argument("item_id"); a.add_argument("--actor",required=True); a.add_argument("--reason",help="set a hold; omit to release an existing hold")
    a=rs.add_parser("policy"); a.add_argument("project_id"); a.add_argument("version",help="immutable policy snapshot label"); a.add_argument("--domain",action="append",required=True); a.add_argument("--required-check",action="append"); a.add_argument("--required-approvals",type=int,default=1); a.add_argument("--required-acceptance",action="append"); a.add_argument("--actor",required=True)
    a=rs.add_parser("inspect"); a.add_argument("item_id")
    a=rs.add_parser("history"); a.add_argument("item_id")
    a=rs.add_parser("prioritize"); a.add_argument("item_id"); a.add_argument("priority",type=int); a.add_argument("--actor",required=True)
    a=rs.add_parser("suspend"); a.add_argument("item_id"); a.add_argument("--actor",required=True); a.add_argument("--reason",required=True)
    a=rs.add_parser("resume"); a.add_argument("item_id"); a.add_argument("--actor",required=True)
    a=rs.add_parser("cancel"); a.add_argument("item_id"); a.add_argument("--actor",required=True); a.add_argument("--reason",required=True)
    a=rs.add_parser("retry"); a.add_argument("item_id"); a.add_argument("--actor",required=True); a.add_argument("--reason",required=True)
    rs.add_parser("list")
    rs.add_parser("metrics",help="inspect bounded local release queue and timer metrics")
    a=rs.add_parser("event-source",help="enroll an explicitly scoped fixture event source"); a.add_argument("source_id"); a.add_argument("project_id"); a.add_argument("--actor",required=True); a.add_argument("--enable-shadow",action="store_true")
    a=rs.add_parser("poll",help="process caller-supplied fixture snapshots only; performs no provider fetch"); a.add_argument("fixtures",help="JSON array of fixture observations (maximum 64 KiB)"); a.add_argument("--source",required=True); a.add_argument("--owner",required=True); a.add_argument("--generation",type=int,required=True); a.add_argument("--limit",type=int,default=20); a.add_argument("--enable-shadow",action="store_true"); a.add_argument("--fixture-only",action="store_true",required=True)
    a=rs.add_parser("tick",help="run one bounded local dry-run reconciliation pass; no provider fetch"); a.add_argument("--fallback-seconds",type=int,default=300)
    a=rs.add_parser("drive",help="run bounded local dry-run reconciliation passes; no provider fetch"); a.add_argument("--passes",type=int,default=1); a.add_argument("--limit",type=int,default=100); a.add_argument("--fallback-seconds",type=int,default=300)
    a=rs.add_parser("schedule",help="run bounded restart-deduplicated local dry-run ticks; sleeps at fallback cadence"); a.add_argument("trigger_type",choices=["manual","event","poll"]); a.add_argument("trigger_id"); a.add_argument("--ticks",type=int,default=1); a.add_argument("--limit",type=int,default=100); a.add_argument("--fallback-seconds",type=int,default=300)
    a=rs.add_parser("observe",help="evaluate a local captured GET map as advisory JSON; never accesses the network"); a.add_argument("expected",help="inline JSON or @local-file expected identity and policy"); a.add_argument("fixtures",help="inline JSON or @local-file object mapping GET paths to captured responses"); a.add_argument("--fixture-only",action="store_true",required=True)
    a=rs.add_parser("live-observe",help="explicit bounded read-only GitHub GET observation; injected token on stdin; advisory only"); a.add_argument("expected",help="inline JSON or @local-file exact item/PR/run identity and local policy"); a.add_argument("--enable-read-only-provider",action="store_true",help="explicitly enable read-only GitHub GETs for this invocation"); a.add_argument("--timeout-seconds",type=float,default=30); a.add_argument("--max-pages",type=int,default=10); a.add_argument("--max-items",type=int,default=1000); a.add_argument("--capture",action="store_true",help="persist sanitized advisory summary to the separate observation ledger"); a.add_argument("--enable-shadow",action="store_true",help="explicitly enable local advisory capture"); a.add_argument("--source",default="github-rest"); a.add_argument("--observer",default="local-operator")
    a=rs.add_parser("observe-schedule",help="explicit bounded recurring read-only GitHub observation; durable advisory receipts; no service"); a.add_argument("expected",help="@local-file or inline exact immutable item/PR/run identities and local policy"); a.add_argument("schedule_id",help="stable operator-chosen ID reused to resume/deduplicate this bounded schedule"); a.add_argument("--ticks",type=int,default=1); a.add_argument("--limit",type=int,default=100); a.add_argument("--fallback-seconds",type=int,default=300); a.add_argument("--enable-read-only-provider",action="store_true",help="explicitly enable GitHub GET requests"); a.add_argument("--enable-shadow",action="store_true",help="explicitly enable durable local advisory captures"); a.add_argument("--timeout-seconds",type=float,default=30); a.add_argument("--max-pages",type=int,default=10); a.add_argument("--max-items",type=int,default=1000); a.add_argument("--source",default="github-rest"); a.add_argument("--observer",default="local-operator")
    a=rs.add_parser("capture",help="ingest a bounded connector capture with explicit provenance; no provider fetch"); a.add_argument("expected",help="inline JSON or @local-file expected identity and policy"); a.add_argument("fixtures",help="inline JSON or @local-file captured GET response map"); a.add_argument("--source",required=True); a.add_argument("--observer",required=True); a.add_argument("--captured-at",required=True); a.add_argument("--authentication",choices=["operator_asserted_read_only","fixture","inaccessible","unknown"],required=True); a.add_argument("--enable-shadow",action="store_true"); a.add_argument("--fixture-only",action="store_true",required=True)
    args=p.parse_args(argv)
    if not 1 <= args.supervisor_stale_seconds <= args.supervisor_inactive_seconds <= args.supervisor_orphan_seconds <= 31536000:
        p.error("supervisor lease thresholds must be positive, ordered, and at most one year")
    if args.codex and os.environ.get("LIDO_ENABLE_CODEX") != "1":
        p.error("--codex also requires LIDO_ENABLE_CODEX=1")
    notifier = None
    if args.cmd == "reconcile" and args.enable_smtp:
        if not args.smtp_config: p.error("--enable-smtp requires --smtp-config")
        if not args.codex: p.error("event-triggered SMTP requires the explicitly enabled worker callback (--codex)")
        config = load_config(args.smtp_config)
        if args.receipt_key_file: config = replace(config, receipt_key=load_receipt_key(args.receipt_key_file))
        if not config.enabled: p.error("SMTP config must set enabled=true")
        notifier = SMTPOutboxAdapter  # Constructed once Engine is available.
    elif args.cmd == "reconcile" and (args.smtp_config or args.receipt_key_file):
        p.error("SMTP configuration requires --enable-smtp")
    if args.cmd=="release" and args.release_cmd=="observe-schedule" and args.fallback_seconds!=300:
        p.error("read-only provider observation cadence is fixed at the documented 300-second fallback")
    worker=CodexWorker(enabled=True,
        event_sink=lambda eid,tid,kind,payload: _worker_event(engine, notifier, eid,tid,kind,payload),
        resource_register=lambda tid,kind,path,root: engine.own_worker_resource(tid,kind,path,root),
        process_started=lambda tid,attempt,generation,pid,pgid: engine.record_worker_process(tid,attempt,generation,pid,pgid),
        process_exited=lambda tid,attempt,generation,pid,code: engine.record_worker_process_exit(tid,attempt,generation,pid,code)) if args.codex else None
    engine=Engine(args.db,dry_run=not args.codex,worker=worker,
                  allow_preapproved_read_only_steps=args.allow_preapproved_read_only_steps,
                  supervisor_stale_seconds=args.supervisor_stale_seconds,
                  supervisor_inactive_seconds=args.supervisor_inactive_seconds,
                  supervisor_orphan_seconds=args.supervisor_orphan_seconds,
                  automatic_worker_cleanup=args.automatic_worker_cleanup)
    if notifier is not None:
        notifier = notifier(engine, config)
    try:
        if args.cmd=="register-project": engine.register_project(args.project_id,args.root,read_only=not args.writable); out={"registered":args.project_id}
        elif args.cmd=="info": out={"commands":["supervisor register|list|responsibilities|responsibility-backfill|responsibility|responsibility-batch|responsibility-history|responsibility-transfer|status|heartbeat|operations|link-task|review-result|lifecycle|adopt|dispose|reap|unregister|route|receive|consume|confirm-processing|comment-notify|comment-status|inbox|bind-recipient|unbind-recipient","release enqueue|claim|verify-claim|verify-heartbeat|verify-complete|verify-review|evidence-policy|evidence-record|evidence-evaluate|qa-request|qa-transition|qa-heartbeat|qa-scan|qa-schedule|heartbeat|evidence|resolve|synthetic|recover|hold|policy|event-source|poll|tick|drive|schedule|observe|live-observe|observe-schedule|capture|list|inspect|history|prioritize|suspend|resume|cancel|retry|metrics","register-project","submit","approve","status","reconcile","serve","smtp-deliver","verify-receipt","worker-resource-verify","worker-resource-authorize","worker-resource-cleanup","worker-resource-policy"],"defaults":{"dispatch":"disabled unless explicitly opted in","release_claim":"disabled unless --enable-shadow; local SQLite only","release_evidence_gate":"disabled until explicit per-project evidence-policy; closes legacy activation claim path in configured projects","release_evidence":"disabled unless --enable-shadow; canonical append-only local records; digests are not authentication","release_qa":"disabled unless --enable-shadow; separate release and QA generations; verified provenance required for acceptance; dependency-aware bounded readiness only; no replay or activation locks","release_verification":"disabled unless --enable-shadow; independent bounded leases; no activation locks or provider access","release_synthetic":"disabled unless --enable-shadow; deterministic local fixture only","release_poll":"disabled unless --enable-shadow and --fixture-only; caller-supplied JSON only; no fetcher","release_observe":"mocked GitHub REST GET fixture only; advisory; no network","release_live_observe":"disabled unless --enable-read-only-provider; operator token on stdin; bounded GET-only to api.github.com; advisory","release_observation_schedule":"disabled unless --enable-read-only-provider and --enable-shadow; supplied token on stdin; bounded 1..100 tick GET-only schedule at 300 seconds; restart-deduplicated advisory captures; no service","release_capture":"disabled unless --enable-shadow; sanitized local summary only","release_retry":"never-attempted cancelled items only","approval":"required","network_listener":False,"responsibility_claims":"atomic; CLI and Engine registration require declarations; complete admin-reviewed legacy backfill gates all new claims","worker_resource_cleanup":"dry-run; --execute required for explicit deletion","automatic_worker_cleanup":"disabled unless --automatic-worker-cleanup is set; process_free attempts only","supervisor_lease_stale_seconds":args.supervisor_stale_seconds,"supervisor_inactive_seconds":args.supervisor_inactive_seconds,"supervisor_orphan_seconds":args.supervisor_orphan_seconds}}
        elif args.cmd=="release":
            coordinator=ReleaseCoordinator(engine.db, clock=engine.clock, enabled=getattr(args,"enable_shadow",False), supervisor_engine=engine,
                                           fallback_seconds=getattr(args,"fallback_seconds",300))
            if args.release_cmd=="enqueue":
                payload=json.loads(args.payload)
                if not isinstance(payload,dict): raise ValueError("payload must be a JSON object")
                out={"item_id":coordinator.enqueue(args.idempotency_key,payload,priority=args.priority,dependencies=args.dependency,hold_reason=args.hold),"mode":"shadow"}
            elif args.release_cmd=="claim":
                token=sys.stdin.readline(1026).strip() if args.enable_shadow else None
                if args.enable_shadow and (not token or len(token) >= 1025): raise ValueError("current supervisor token is required on stdin")
                claim=(coordinator.claim_verified_candidate if args.require_verified_candidate else coordinator.claim)
                out={"item_id":claim(args.owner,args.domain,generation=args.generation,token=token),"mode":"verified_candidate_shadow" if args.require_verified_candidate and args.enable_shadow else "shadow" if args.enable_shadow else "disabled"}
            elif args.release_cmd=="evidence-policy":
                if not args.enable_shadow: raise ValueError("evidence policy changes require --enable-shadow")
                requirements=json.loads(args.requirements)
                out=coordinator.configure_evidence_gate(args.project_id,version=args.version,requirements=requirements)
            elif args.release_cmd=="evidence-record":
                if not args.enable_shadow: raise ValueError("evidence recording requires --enable-shadow")
                record=json.loads(args.record)
                if type(record) is not dict: raise ValueError("evidence record must be a JSON object")
                out=coordinator.record_stage_evidence(record)
            elif args.release_cmd=="evidence-evaluate":
                candidate=json.loads(args.candidate)
                if type(candidate) is not dict: raise ValueError("candidate identity must be a JSON object")
                out=coordinator.evaluate_stage_evidence(item_id=args.item_id,attempt=args.attempt,generation=args.generation,candidate=candidate)
            elif args.release_cmd=="qa-request":
                if not args.enable_shadow: raise ValueError("QA request creation requires --enable-shadow")
                deps=json.loads(args.dependencies)
                if type(deps) is not list: raise ValueError("QA dependencies must be a JSON list")
                candidate=json.loads(args.candidate)
                if type(candidate) is not dict: raise ValueError("QA candidate must be a JSON object")
                out=coordinator.evidence_ledger.request_qa(request_id=args.request_id,item_id=args.item_id,attempt=args.attempt,generation=args.generation,authority_generation=args.authority_generation,owner=args.owner,dependencies=deps,stage=args.stage,candidate=candidate)
            elif args.release_cmd=="qa-scan": out=coordinator.evidence_ledger.scan_qa(limit=args.limit,stalled_after=args.stalled_after)
            elif args.release_cmd=="qa-heartbeat":
                if not args.enable_shadow: raise ValueError("QA progress heartbeat requires --enable-shadow")
                progress=json.loads(args.progress)
                if type(progress) is not dict: raise ValueError("QA progress must be a JSON object")
                out=coordinator.evidence_ledger.heartbeat_qa(args.request_id,generation=args.generation,authority_generation=args.authority_generation,worker=args.worker,session_id=args.session_id,progress=progress)
            elif args.release_cmd=="qa-schedule":
                if not args.enable_shadow: raise ValueError("QA scheduling requires --enable-shadow")
                out=coordinator.evidence_ledger.schedule_qa(limit=args.limit)
            elif args.release_cmd=="qa-transition":
                if not args.enable_shadow: raise ValueError("QA transitions require --enable-shadow")
                progress=json.loads(args.progress) if args.progress is not None else None
                result=json.loads(args.result) if args.result is not None else None
                execution_proof=json.loads(args.execution_proof) if args.execution_proof is not None else None
                reviewer_proof=json.loads(args.reviewer_proof) if args.reviewer_proof is not None else None
                out=coordinator.evidence_ledger.transition_qa(args.request_id,expected_state=args.expected_state,state=args.state,generation=args.generation,authority_generation=args.authority_generation,worker=args.worker,session_id=args.session_id,progress=progress,liveness=args.liveness,result=result,execution_proof=execution_proof,reviewer_proof=reviewer_proof)
            elif args.release_cmd=="verify-review":
                if not args.enable_shadow: raise ValueError("verification review requires --enable-shadow")
                out=coordinator.review_verification(args.verification_id,actor=args.actor,reason=args.reason)
            elif args.release_cmd in {"verify-claim","verify-heartbeat","verify-complete"}:
                if not args.enable_shadow: raise ValueError("verification action requires --enable-shadow")
                token=sys.stdin.readline(1026).strip()
                if not token or len(token)>=1025: raise ValueError("current supervisor token is required on stdin")
                if args.release_cmd=="verify-claim": out={"verification_jobs":coordinator.claim_verifications(args.owner,generation=args.generation,token=token,limit=args.capacity),"activation_locks_acquired":False}
                elif args.release_cmd=="verify-heartbeat": coordinator.heartbeat_verification(args.verification_id,args.owner,args.generation,token=token); out={"verification_id":args.verification_id,"heartbeat":True}
                else:
                    evidence=json.loads(args.evidence)
                    if type(evidence) is not dict: raise ValueError("verification evidence must be a JSON object")
                    out=coordinator.complete_verification(args.verification_id,args.owner,args.generation,token=token,evidence=evidence)
            elif args.release_cmd in {"heartbeat","intent","evidence","resolve","synthetic"}:
                if not getattr(args,"enable_shadow",False): raise ValueError("release owner action requires --enable-shadow")
                token=sys.stdin.readline(1026).strip()
                if not token or len(token) >= 1025: raise ValueError("current supervisor token is required on stdin")
                if args.release_cmd=="synthetic":
                    if not args.enable_shadow: raise ValueError("synthetic lifecycle requires --enable-shadow")
                    out=coordinator.run_synthetic_lifecycle(args.item_id,args.owner,args.generation,token=token,crash_at=args.crash_at,external_merge=args.external_merge,fail_deployment=args.fail_deployment,fail_acceptance=args.fail_acceptance,ambiguous_deployment=args.ambiguous_deployment)
                elif args.release_cmd=="heartbeat": coordinator.heartbeat(args.item_id,args.owner,args.generation,token=token); out={"heartbeat":args.item_id}
                elif args.release_cmd=="intent":
                    request=json.loads(args.request)
                    if not isinstance(request,dict): raise ValueError("operation request must be a JSON object")
                    out={"intent_id":coordinator.create_external_intent(args.item_id,args.owner,args.generation,args.operation,request,token=token)}
                elif args.release_cmd=="evidence":
                    body=json.loads(args.body)
                    if not isinstance(body,dict): raise ValueError("evidence body must be a JSON object")
                    evidence_id=coordinator.record_evidence(args.item_id,kind=args.kind,issuer=args.issuer,exact_sha=args.exact_sha,policy_version=args.policy_version,body=body,intent_id=args.intent_id,owner=args.owner,generation=args.generation,token=token)
                    out={"evidence_id":evidence_id}
                else:
                    coordinator.resolve(args.item_id,args.owner,args.generation,args.state,evidence_id=args.evidence_id,token=token); out={"resolved":args.item_id,"state":args.state}
            elif args.release_cmd=="recover": out={"recovered":coordinator.recover(args.item_id,actor=args.actor,reason=args.reason,quiescent=args.quiescent,outcome=args.outcome,evidence_id=args.evidence_id)}
            elif args.release_cmd=="hold": coordinator.set_hold(args.item_id,actor=args.actor,reason=args.reason); out={"item_id":args.item_id,"held":bool(args.reason)}
            elif args.release_cmd=="policy":
                checks=args.required_check if args.required_check is not None else ["ci"]
                acceptance=args.required_acceptance if args.required_acceptance is not None else ["healthy"]
                coordinator.set_project_policy(args.project_id,version=args.version,domains=args.domain,actor=args.actor,required_checks=checks,required_approvals=args.required_approvals,required_acceptance=acceptance)
                out={"project_id":args.project_id,"policy_version":args.version,"required_checks":checks,"required_approvals":args.required_approvals,"required_acceptance":acceptance}
            elif args.release_cmd=="inspect":
                row=next((entry for entry in coordinator.list() if entry["id"]==args.item_id),None)
                if row is None: raise ValueError("unknown release item")
                out={"item":row,"history":coordinator.history(args.item_id)}
            elif args.release_cmd=="history": out={"item_id":args.item_id,"history":coordinator.history(args.item_id)}
            elif args.release_cmd=="prioritize": coordinator.prioritize(args.item_id,args.priority,actor=args.actor); out={"item_id":args.item_id,"priority":args.priority}
            elif args.release_cmd=="suspend": coordinator.set_hold(args.item_id,actor=args.actor,reason=args.reason); out={"item_id":args.item_id,"state":"held"}
            elif args.release_cmd=="resume": coordinator.set_hold(args.item_id,actor=args.actor); out={"item_id":args.item_id,"state":"queued"}
            elif args.release_cmd=="cancel": coordinator.cancel(args.item_id,actor=args.actor,reason=args.reason); out={"item_id":args.item_id,"state":"cancelled"}
            elif args.release_cmd=="retry": coordinator.retry(args.item_id,actor=args.actor,reason=args.reason); out={"item_id":args.item_id,"state":"queued","attempt":0}
            elif args.release_cmd=="event-source":
                if not args.enable_shadow: raise ValueError("fixture event source enrollment requires --enable-shadow")
                secret=sys.stdin.readline(1026).strip()
                if not secret or len(secret)>=1025: raise ValueError("fixture event source secret is required on stdin")
                coordinator.register_event_source(args.source_id,args.project_id,secret,actor=args.actor)
                out={"source_id":args.source_id,"project_id":args.project_id,"fixture_only":True}
            elif args.release_cmd=="poll":
                if not args.enable_shadow: raise ValueError("fixture poll requires --enable-shadow")
                token=sys.stdin.readline(1026).strip()
                if not token or len(token)>=1025: raise ValueError("current supervisor token is required on stdin")
                if len(args.fixtures.encode())>65536: raise ValueError("fixture JSON exceeds 64 KiB")
                fixtures=json.loads(args.fixtures)
                out=coordinator.run_fixture_poll_batch(args.source,args.owner,args.generation,token=token,observations=fixtures,limit=args.limit)
            elif args.release_cmd=="metrics": out=coordinator.metrics()
            elif args.release_cmd=="tick": out=coordinator.reconciliation_tick()
            elif args.release_cmd=="drive": out=coordinator.run_dry_run_driver(passes=args.passes,limit=args.limit)
            elif args.release_cmd=="schedule":
                coordinator.fallback_seconds=args.fallback_seconds
                out=coordinator.run_scheduled_dry_run(trigger_type=args.trigger_type,trigger_id=args.trigger_id,ticks=args.ticks,limit=args.limit)
            elif args.release_cmd == "live-observe":
                if not args.enable_read_only_provider: raise ValueError("live observation requires --enable-read-only-provider")
                if args.capture and not args.enable_shadow: raise ValueError("sanitized capture requires --enable-shadow")
                token=sys.stdin.readline(1026).strip()
                if not token or len(token)>=1025: raise ValueError("operator-supplied read-only GitHub token is required on stdin")
                expected=json.loads(_json_input(args.expected,limit=8192,label="expected identity"))
                transport=GitHubReadOnlyTransport(token)
                out=GitHubReadOnlyObservationAdapter(transport,timeout_seconds=args.timeout_seconds,max_pages=args.max_pages,max_items=args.max_items).observe(expected)
                if args.capture:
                    now=__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()
                    out=coordinator.record_observation_capture(out,source=args.source,observer=args.observer,captured_at=now,
                        authentication="operator_asserted_read_only",input_sha256=out["snapshot_sha256"])
            elif args.release_cmd == "observe-schedule":
                if not args.enable_read_only_provider: raise ValueError("recurring live observation requires --enable-read-only-provider")
                if not args.enable_shadow: raise ValueError("recurring live observation requires --enable-shadow for durable advisory captures")
                if any(type(value) is not str or not value.strip() or len(value)>128 for value in (args.source,args.observer)):
                    raise ValueError("observation source and observer labels must be non-empty and at most 128 characters")
                token=sys.stdin.readline(1026).strip()
                if not token or len(token)>=1025: raise ValueError("operator-supplied read-only GitHub token is required on stdin")
                expected=json.loads(_json_input(args.expected,limit=8192,label="expected identity"))
                canonical_expected=json.dumps(expected,sort_keys=True,separators=(",",":"),allow_nan=False)
                expected_sha256=hashlib.sha256(canonical_expected.encode()).hexdigest()
                transport=GitHubReadOnlyTransport(token)
                adapter=GitHubReadOnlyObservationAdapter(transport,timeout_seconds=args.timeout_seconds,max_pages=args.max_pages,max_items=args.max_items)
                coordinator.fallback_seconds=args.fallback_seconds
                def _observe():
                    return adapter.observe(expected)
                def _capture(result,index):
                    stamp=__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()
                    return coordinator.record_observation_capture(result,source=args.source,observer=args.observer,
                        captured_at=stamp,authentication="operator_asserted_read_only",input_sha256=result["snapshot_sha256"])
                out=coordinator.run_scheduled_live_observations(schedule_id=args.schedule_id,expected_sha256=expected_sha256,
                    observe=_observe,capture=_capture,ticks=args.ticks,limit=args.limit)
            elif args.release_cmd in {"observe","capture"}:
                if args.release_cmd=="capture" and not args.enable_shadow: raise ValueError("capture ingestion requires --enable-shadow")
                expected=json.loads(_json_input(args.expected,limit=8192,label="expected identity")); fixtures=json.loads(_json_input(args.fixtures,limit=65536,label="observation fixture"))
                if type(fixtures) is not dict or type(fixtures.get("responses")) is not dict: raise ValueError("fixture input requires a responses object")
                class _FixtureResponse:
                    def __init__(self, item): self.status_code=item.get("status",200); self.headers=item.get("headers",{}); self.body=item.get("body")
                    def json(self): return self.body
                def _get(path, *, timeout_seconds):
                    item=fixtures["responses"].get(path)
                    return _FixtureResponse(item) if type(item) is dict else _FixtureResponse({"status":404,"body":{}})
                out=GitHubReadOnlyObservationAdapter(_get).observe(expected)
                out["provenance"]["transport"]="fixture_mocked_get"
                out["provenance"]["authenticated"]=False
                if args.release_cmd=="capture":
                    canonical=json.dumps(fixtures,sort_keys=True,separators=(",",":"))
                    out=coordinator.record_observation_capture(out,source=args.source,observer=args.observer,
                        captured_at=args.captured_at,authentication=args.authentication,
                        input_sha256=hashlib.sha256(canonical.encode()).hexdigest())
            else: out={"items":coordinator.list()}
        elif args.cmd=="supervisor":
            if args.supervisor_cmd=="register":
                token=secrets.token_urlsafe(32)
                try: responsibilities=json.loads(args.responsibilities)
                except (TypeError, ValueError): p.error("--responsibilities must be a JSON array")
                engine.register_supervisor(args.supervisor_id,args.project_id,args.worker_id,token_hash=hashlib.sha256(token.encode()).hexdigest(),responsibilities=responsibilities)
                out={"registered":args.supervisor_id,"project_id":args.project_id,"worker_id":args.worker_id,"generation":1,"trusted_local":True,"route_token_once":token}
            elif args.supervisor_cmd=="list": out={"supervisors":engine.list_supervisors()}
            elif args.supervisor_cmd=="responsibilities": out=engine.responsibility_inventory()
            elif args.supervisor_cmd=="responsibility-backfill":
                try: mapping=json.loads(args.mapping)
                except (TypeError, ValueError): p.error("--mapping must be a JSON object")
                out=engine.backfill_responsibilities(mapping,actor=args.actor)
            elif args.supervisor_cmd=="responsibility-history": out={"history":[dict(r) for r in engine.db.execute("SELECT * FROM responsibility_history ORDER BY id")]}
            elif args.supervisor_cmd=="responsibility":
                try: declaration=json.loads(args.declaration)
                except ValueError: p.error("--declaration must be a JSON object")
                token=sys.stdin.readline(1026).strip()
                out=engine.change_responsibility(args.supervisor_id,token=token,generation=args.generation,action=args.action,responsibility=declaration,actor=args.actor)
            elif args.supervisor_cmd=="responsibility-batch":
                try: changes=json.loads(args.changes)
                except (TypeError, ValueError): p.error("--changes must be a JSON array")
                token=sys.stdin.readline(1026).strip()
                out={"changes":engine.change_responsibilities(args.supervisor_id,token=token,generation=args.generation,changes=changes,actor=args.actor)}
            elif args.supervisor_cmd=="responsibility-transfer": out=engine.transfer_responsibility(args.work_key,args.target_supervisor,expected_owner=args.expected_owner,expected_generation=args.expected_generation,actor=args.actor)
            elif args.supervisor_cmd=="consume":
                try:
                    if sys.stdin.isatty(): raise ValueError("route token must come from private non-interactive stdin")
                    route_token=sys.stdin.readline(1026).rstrip("\r\n")
                    if not route_token or len(route_token)>1024 or sys.stdin.read(1):
                        raise ValueError("provide exactly one bounded route-token line")
                    out=engine.consume_supervisor_worker_event(args.supervisor_id,args.event_id,
                        generation=args.generation,recipient=args.recipient,token=route_token)
                except Exception:
                    p.error("authenticated worker event consumption rejected")
            elif args.supervisor_cmd=="confirm-processing":
                try:
                    if sys.stdin.isatty(): raise ValueError("route token must come from private non-interactive stdin")
                    route_token=sys.stdin.readline(1026).rstrip("\r\n")
                    if not route_token or len(route_token)>1024 or sys.stdin.read(1):
                        raise ValueError("provide exactly one bounded route-token line")
                    out=engine.confirm_supervisor_event_processing(args.supervisor_id,args.event_id,
                        args.successor_task_id,generation=args.generation,recipient=args.recipient,token=route_token)
                except Exception:
                    p.error("authenticated successor processing evidence rejected")
            elif args.supervisor_cmd=="receive":
                try:
                    lines=[sys.stdin.readline(1026),sys.stdin.readline(1026)]
                    if any(len(line)>1024 for line in lines): raise ValueError("oversized receipt input")
                    route_token, receipt_token=(line.strip() for line in lines)
                    key=load_receipt_key(args.receipt_key_file)
                    receipt=verify_receipt(receipt_token,key)
                    issued=receipt["issued"]
                    signature=hmac.new(route_token.encode(),
                        f"{args.supervisor_id}\n{args.event_id}\n{receipt['event_type']}\n{issued}".encode(),
                        hashlib.sha256).hexdigest()
                    out=engine.route_verified_supervisor_receipt(args.supervisor_id,args.event_id,
                        recipient=args.recipient,receipt_token=receipt_token,receipt_key=key,
                        issued=issued,signature=signature,token=route_token)
                except Exception:
                    p.error("supervisor receipt rejected")
            elif args.supervisor_cmd=="comment-notify":
                try:
                    if sys.stdin.isatty(): raise ValueError("local route token must come from private non-interactive stdin")
                    smtp_config=load_config(args.smtp_config)
                    route_token=sys.stdin.readline(1026).rstrip("\r\n")
                    if not route_token or len(route_token)>1024 or sys.stdin.read(1):
                        raise ValueError("provide exactly one bounded route-token line")
                    queued=engine.raise_supervisor_comment_notification(args.supervisor_id,
                        sender_generation=args.generation,token=route_token,
                        target_id=args.target_supervisor,target_generation=args.target_generation,
                        issue_url=args.issue_url,comment_url=args.comment_url,reference=args.reference,
                        smtp_recipient=smtp_config.recipients[0],smtp_enabled=(args.enable_smtp and smtp_config.enabled))
                    sent=SMTPOutboxAdapter(engine,smtp_config).deliver_once(event_id=queued["outbox_id"])
                    queued["smtp_notification"]="smtp_accepted" if sent else "durable_outbox_pending"
                    out=queued
                except Exception:
                    p.error("comment notification rejected; inspect local status and do not reuse an accepted reference")
            elif args.supervisor_cmd=="comment-status":
                token=sys.stdin.readline(1026).rstrip("\r\n")
                if not token or len(token)>1024: p.error("comment handoff status rejected")
                try:
                    out=engine.supervisor_comment_handoff_status(args.supervisor_id,
                        generation=args.generation,token=token,issue_url=args.issue_url,reference=args.reference)
                except Exception:
                    p.error("comment handoff status rejected")
            elif args.supervisor_cmd=="inbox":
                try:
                    if sys.stdin.isatty(): raise ValueError("route token must come from private non-interactive stdin")
                    token=sys.stdin.readline(1026).rstrip("\r\n")
                    if not token or len(token)>1024 or sys.stdin.read(1):
                        raise ValueError("provide exactly one bounded route-token line")
                    out=engine.supervisor_notification_inbox(args.supervisor_id,
                        generation=args.generation,token=token,limit=args.limit,offset=args.offset)
                except Exception:
                    p.error("authenticated supervisor inbox rejected")
            elif args.supervisor_cmd=="status": out=engine.supervisor_status(args.supervisor_id)
            elif args.supervisor_cmd=="unregister": engine.unregister_supervisor(args.supervisor_id,actor=args.actor); out={"revoked":args.supervisor_id}
            elif args.supervisor_cmd=="heartbeat":
                token=sys.stdin.readline(1026).strip(); out=engine.supervisor_heartbeat(args.supervisor_id,token=token,generation=args.generation)
            elif args.supervisor_cmd in {"operations", "review-result", "link-task"}:
                operation_deadline_at=None
                try:
                    if sys.stdin.isatty(): raise ValueError("supervisor token must come from private non-interactive stdin")
                    token=sys.stdin.readline(1026).rstrip("\r\n")
                    if not token or len(token)>1024 or sys.stdin.read(1):
                        raise ValueError("provide exactly one bounded supervisor-token line")
                    if hasattr(args,"deadline_seconds"):
                        operation_deadline_at=engine.clock()+args.deadline_seconds
                    if args.supervisor_cmd=="operations":
                        if not 1<=args.overdue_seconds<=31536000: raise ValueError("overdue threshold must be bounded")
                        out=engine.invoke_supervisor_operations(args.supervisor_id,args.generation,token,
                            deadline_seconds=args.deadline_seconds,lease_seconds=args.lease_seconds,
                            overdue_seconds=args.overdue_seconds)
                    elif args.supervisor_cmd=="review-result":
                        review=engine.review_supervisor_result(args.supervisor_id,args.generation,token,
                            args.event_id,attempt=args.attempt,disposition=args.disposition,
                            actor=args.actor,note=args.note,lease_seconds=args.lease_seconds,
                            deadline_seconds=args.deadline_seconds)
                        out={"state":"complete","review":review,"deadline_seconds":args.deadline_seconds,
                             "deadline_at":operation_deadline_at,
                             "deadline_enforced":"after writer-lock acquisition and before durable commit",
                             "authorization_blockers":[]}
                    else:
                        out=engine.link_supervisor_task(args.supervisor_id,args.generation,token,
                            args.task_id,args.work_key,lease_seconds=args.lease_seconds)
                except Exception as exc:
                    out={"state":"blocked","authorization_blockers":[type(exc).__name__ + ": " + str(exc)[:256]]}
                    if isinstance(exc, TimeoutError):
                        out["deadline_exceeded"] = True
                    if hasattr(args,"deadline_seconds"):
                        out.update({"deadline_seconds":args.deadline_seconds,"deadline_at":operation_deadline_at})
            elif args.supervisor_cmd=="reap": out={"changed":engine.reap_supervisors(actor=args.actor)}
            elif args.supervisor_cmd=="lifecycle":
                new_token=secrets.token_urlsafe(32) if args.action=="takeover" else None
                result=engine.supervisor_lifecycle(args.supervisor_id,action=args.action,actor=args.actor,
                    token_hash=hashlib.sha256(new_token.encode()).hexdigest() if new_token else None)
                out={"supervisor":result}
                if new_token: out["route_token_once"]=new_token
            elif args.supervisor_cmd=="adopt": out={"task":engine.adopt_supervisor_task(args.task_id,args.supervisor_id,actor=args.actor)}
            elif args.supervisor_cmd=="dispose": out={"cancelled":engine.dispose_supervisor_task(args.task_id,actor=args.actor,reason=args.reason)}
            elif args.supervisor_cmd=="bind-recipient": engine.bind_supervisor_recipient(args.supervisor_id,args.recipient,actor=args.actor); out={"bound":args.recipient,"supervisor_id":args.supervisor_id}
            elif args.supervisor_cmd=="unbind-recipient": engine.unbind_supervisor_recipient(args.recipient,actor=args.actor); out={"unbound":args.recipient}
            else:
                token=sys.stdin.readline(1026).strip()
                if len(token)>1024: p.error("supervisor route rejected")
                out=engine.route_supervisor_event(args.supervisor_id,args.event_id,issued=args.issued,signature=args.signature,token=token)
        elif args.cmd=="submit": out={"task_id":engine.submit(args.project_id,args.intention,approval_required=not args.no_approval,read_only=args.read_only,max_attempts=args.max_attempts,
            supervisor_id=args.supervisor,responsibility_work_key=args.responsibility_work_key,
            workflow_budget=args.workflow_budget,workflow_max_depth=args.workflow_max_depth,workflow_timeout=args.workflow_timeout)}
        elif args.cmd=="approve": engine.approve(args.task_id,actor=args.actor); out={"approved":args.task_id}
        elif args.cmd=="status": out=engine.snapshot()
        elif args.cmd=="project-snapshot": out=engine.project_snapshot(args.project_id,max_entries=args.max_entries)
        elif args.cmd=="outbox": out={"pending":engine.pending_outbox()}
        elif args.cmd=="claim-outbox": out={"claimed":engine.claim_outbox(owner=args.owner,limit=args.limit,lease_seconds=args.lease_seconds)}
        elif args.cmd=="retry-outbox": out={"retry_in_seconds":engine.retry_outbox(args.event_id,claim_token=args.claim_token,error=args.error)}
        elif args.cmd=="ack-outbox": engine.acknowledge_outbox(args.event_id,actor=args.actor,claim_token=args.claim_token); out={"acknowledged":args.event_id}
        elif args.cmd=="smtp-deliver":
            if not args.enable: p.error("SMTP delivery is disabled; pass --enable for an explicit invocation")
            config=load_config(args.config)
            if args.receipt_key_file: config=replace(config, receipt_key=load_receipt_key(args.receipt_key_file))
            out={"sent":SMTPOutboxAdapter(engine,config).deliver_once(event_id=args.event_id)}
        elif args.cmd=="verify-receipt":
            try:
                token=sys.stdin.readline(1026)
                if len(token)>1024: raise ValueError
                token=token.strip()
                key=load_receipt_key(args.receipt_key_file)
                receipt=verify_receipt(token,key)
                event=engine.consume_receipt(receipt["event_id"],receipt["token_id"],expected_type=receipt["event_type"])
                out={"accepted":True,"event_id":event["id"],"event_type":event["event_type"],"task_id":event["task_id"]}
            except Exception:
                p.error("receipt rejected")
        elif args.cmd=="reconcile":
            if not 1<=args.max_tasks<=Engine.MAX_WORKFLOW_TASKS: p.error("--max-tasks must be between 1 and 100")
            engine.max_dispatches=args.max_tasks
            claimed=_reconcile_cycle(engine, source="reconcile", session_id=_new_session_id(), cycle=1)
            if worker is not None:
                worker.wait()
            out={"claimed":claimed}
        elif args.cmd=="stop": engine.stop(args.state=="on"); out={"emergency_stop":args.state=="on"}
        elif args.cmd=="terminate-workflow": engine.terminate_workflow(args.workflow_id,actor=args.actor,reason=args.reason); out={"terminated":args.workflow_id}
        elif args.cmd=="worker-resource-verify": out={"verified":engine.verify_worker_inactive(args.task_id,args.attempt,args.evidence,args.generation)}
        elif args.cmd=="worker-resource-authorize": out={"authorized":engine.authorize_worker_cleanup(args.task_id,args.attempt,args.evidence,args.generation)}
        elif args.cmd=="worker-resource-cleanup":
            if (args.retention_days is not None and args.retention_days < 0) or (args.max_bytes is not None and args.max_bytes < 1): p.error("retention and byte limits must be non-negative/positive")
            out=resource_cleanup.cleanup_task(engine,args.task_id,execute=args.execute,retry=args.retry,
                retention_seconds=args.retention_days*86400 if args.retention_days is not None else None,max_bytes=args.max_bytes)
        elif args.cmd=="worker-resource-policy":
            if args.retention_days < 0 or args.max_bytes < 1: p.error("retention and byte limits must be non-negative/positive")
            out=resource_cleanup.set_policy(engine,retention_seconds=args.retention_days*86400,max_bytes=args.max_bytes)
        else:
            if args.interval<1: p.error("interval must be positive")
            if args.once:
                if not 1<=args.max_tasks<=Engine.MAX_WORKFLOW_TASKS: p.error("--max-tasks must be between 1 and 100")
                engine.max_dispatches=args.max_tasks
            session_id = _new_session_id()
            cycle = 0
            while True:
                cycle += 1
                _reconcile_cycle(engine, source="serve", session_id=session_id, cycle=cycle)
                if args.once:
                    # The callback itself reconciles immediate dependent work.
                    # wait() drains that callback chain without starting a fresh
                    # unrelated batch after the one-shot boundary.
                    if worker is not None: worker.wait()
                    break
                time.sleep(args.interval)
            out={"serving":not args.once,"interval_seconds":args.interval}
        print(json.dumps(out,indent=2,sort_keys=True))
    finally:
        if worker is not None: worker.close()
        engine.close()

if __name__=="__main__": main()
