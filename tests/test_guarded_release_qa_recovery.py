import contextlib
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from lido_orchestrator.cli import main
from lido_orchestrator.engine import Engine
from lido_orchestrator.guarded_recovery import CORE_GRANT, CORE_OWNER, CORE_WORK_KEY, TARGET, TOKEN_NAME, snapshot_baseline
from lido_orchestrator import execution_lease, supervisor_pool


def seed_epic26(engine):
    """Disposable rows with the Core schema read back for this correction."""
    conn = engine.db
    engine.register_supervisor(CORE_OWNER, "fixture", "synthetic-core-worker",
        token_hash=hashlib.sha256(("c" * 48).encode()).hexdigest(),
        responsibilities=[{"repository": "https://github.com/lido-alexion/lido-orchestrator",
                           "issue": 26, "description": "Synthetic issue 26"}])
    engine.supervisor_lifecycle(CORE_OWNER, action="takeover", actor="fixture",
        token_hash=hashlib.sha256(("d" * 48).encode()).hexdigest())
    engine.supervisor_lifecycle(CORE_OWNER, action="takeover", actor="fixture",
        token_hash=hashlib.sha256(("e" * 48).encode()).hexdigest())
    engine.supervisor_lifecycle(CORE_OWNER, action="takeover", actor="fixture",
        token_hash=hashlib.sha256(("f" * 48).encode()).hexdigest())
    # Current Engine creates the real quarantine schema; use it directly.
    conn.execute("INSERT INTO supervisor_pool_checkpoints VALUES(?,?,?,?,?,?,?,?,?)",
                 (CORE_WORK_KEY, 27, "{}", "0" * 64, "synthetic", TARGET, 2, "old-run", 1000.0))
    for index in range(26):
        conn.execute("INSERT INTO supervisor_pool_checkpoints VALUES(?,?,?,?,?,?,?,?,?)",
                     (f"work:fixture:checkpoint-{index}", 1, "{}", "0" * 64,
                      "synthetic", TARGET, 2, "old-run", 1000.0))
    # Synthetic run IDs and action keys, matching the approved structural
    # distinction only. Never import live action rows or private identifiers.
    for actor, generation, fence in ((CORE_OWNER, 3, 61), (TARGET, 2, 62),
                                      (TARGET, 2, 97)):
        run_id = f"synthetic-run-{fence}"
        conn.execute("INSERT INTO execution_lease_runs VALUES(?,?,?,?,?,?,?,?)",
                     (run_id, actor, generation, fence,
                      "active" if fence == 97 else "recovered",
                      900.0, 1010.0, None if fence == 97 else 1011.0))
        conn.execute("INSERT INTO supervisor_pool_action_claims VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (CORE_WORK_KEY + f"::action:unresolved-{fence}", CORE_WORK_KEY,
                      CORE_OWNER, 3, actor, generation, "active", 900.0,
                      1000.0, 1010.0, f"{run_id}:{fence}", None, None))
    for index in range(36):
        work_key = f"work:fixture:historic-{index % 3}"
        action_key = work_key + f"::action:quarantined-{index}"
        original = json.dumps({"synthetic": index}, sort_keys=True)
        conn.execute("INSERT INTO supervisor_pool_action_claims VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (action_key, work_key, TARGET, 2, TARGET, 2,
                      "active" if index < 9 else "needs_review", 900.0,
                      1000.0, 1010.0, "historic:1", None, None))
        conn.execute("INSERT INTO supervisor_pool_action_quarantine VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (action_key, work_key, TARGET, 2, TARGET, 2, "historic:1",
                      original, hashlib.sha256(original.encode()).hexdigest(),
                      "synthetic-approved-ref", "synthetic approved reason", "synthetic_unresolved",
                      1000.0, f"{index:064x}"))
    for index in range(296):
        work_key = f"work:fixture:historic-{index % 3}"
        conn.execute("INSERT INTO supervisor_pool_action_claims VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (work_key + f"::action:released-{index}", work_key, TARGET, 2,
                      TARGET, 2, "released", 900.0, 1000.0, 1010.0,
                      "historic:1", '{"outcome":"completed"}', 1001.0))
    conn.execute("INSERT INTO supervisor_pool_action_claims VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 ("work:fixture:unrelated::action:review", "work:fixture:unrelated",
                  CORE_OWNER, 3, CORE_OWNER, 3, "needs_review",
                  900.0, 1000.0, 1010.0, "historic:1", None, None))


# Exact pre-guard reaper from the reviewed base, pinned here so hosted CI
# does not mistake the committed new HEAD for an older runtime.
def _legacy_reap_supervisors(self, *, actor: str) -> list[dict]:
    if not actor.strip(): raise ValueError("trusted-local actor required")
    now=self.clock(); changed=[]
    self.db.execute("BEGIN IMMEDIATE")
    try:
        rows=self.db.execute("SELECT * FROM supervisors WHERE revoked IS NULL AND lifecycle IN ('active','stale','inactive')").fetchall()
        for row in rows:
            age=now-(row["heartbeat"] if row["heartbeat"] is not None else row["created"])
            target="orphaned" if age>=self.supervisor_orphan_seconds else "inactive" if age>=self.supervisor_inactive_seconds else "stale" if age>=self.supervisor_stale_seconds else None
            if target and target != row["lifecycle"]:
                self.db.execute("UPDATE supervisors SET lifecycle=?,lifecycle_since=? WHERE id=?",(target,now,row["id"]))
                if target in ("inactive","orphaned"):
                    self.db.execute("UPDATE supervisor_recipients SET enabled=0 WHERE supervisor_id=?",(row["id"],))
                    self._hold_supervisor_tasks(row["id"], now, "supervisor lease expired; missing heartbeat is not proof of deletion")
                    self._hold_ready_supervisor_tasks(row["id"], now, "supervisor lease expired; explicit reassignment required")
                self._audit("supervisor_lease_reaped",row["id"],{"actor":actor,"lifecycle":target,"age_seconds":age}); changed.append({"supervisor_id":row["id"],"lifecycle":target})
        self.db.execute("COMMIT"); return changed
    except Exception:
        if self.db.in_transaction: self.db.execute("ROLLBACK")
        raise


class GuardedRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / "fixture.sqlite"
        self.private = self.root / "operator-state"
        self.private.mkdir(mode=0o700)
        self.evidence = self.root / "evidence"
        self.evidence.mkdir(mode=0o700)
        self.now = [1000.0]
        self.engine = Engine(self.path, clock=lambda: self.now[0],
                             supervisor_stale_seconds=10,
                             supervisor_inactive_seconds=20,
                             supervisor_orphan_seconds=40)
        self.addCleanup(self.engine.close)
        self.engine.register_project("fixture", str(self.root))
        self.old = "a" * 48
        self.second = "b" * 48
        self.engine.register_supervisor(TARGET, "fixture", "fixture-worker",
            token_hash=hashlib.sha256(self.old.encode()).hexdigest(),
            responsibilities=[{"project": "fixture", "work_id": "release-qa", "description": "Synthetic QA"}])
        self.engine.register_supervisor("unrelated", "fixture", "other-worker",
            token_hash=hashlib.sha256(("c" * 48).encode()).hexdigest(),
            responsibilities=[{"project": "fixture", "work_id": "other", "description": "Synthetic other"}])
        self.core_token = "f" * 48
        self.engine.supervisor_lifecycle(TARGET, action="takeover", actor="fixture",
            token_hash=hashlib.sha256(self.second.encode()).hexdigest())
        (self.private / TOKEN_NAME).write_text(self.second + "\n")
        os.chmod(self.private / TOKEN_NAME, 0o600)
        (self.evidence / "old-credential.token").write_text(self.second + "\n")
        os.chmod(self.evidence / "old-credential.token", 0o600)
        self.task = self.engine.submit("fixture", "preserved task", supervisor_id=TARGET)
        self.now[0] = 1025.0
        self.engine.reap_supervisors(actor="fixture")
        self.assertEqual("inactive", self.engine.supervisor_status(TARGET)["lifecycle"])
        self.engine.db.execute("UPDATE tasks SET status='cancelled' WHERE id=?", (self.task,))
        seed_epic26(self.engine)
        self.baselines = {}

    def _snapshot(self, engine=None, *, private=None, evidence=None):
        return snapshot_baseline((engine or self.engine).db, core_grant=CORE_GRANT,
                                 operator_state_dir=private or self.private,
                                 evidence_dir=evidence or self.evidence)

    def _recover(self, engine=None, *, private=None, evidence=None, **kwargs):
        engine = engine or self.engine
        evidence_path = evidence or self.evidence
        receipt_id = kwargs.get("receipt_id")
        if receipt_id and (evidence_path / f"receipt-{receipt_id}.json").exists():
            receipt = json.loads((evidence_path / f"receipt-{receipt_id}.json").read_text())
            kwargs["repair_approval"] = {key: receipt[key] for key in
                ("receipt_id", "source_token_hash", "token_hash", "baseline_sha256")}
            kwargs["repair_approval"].update(decision="forward_repair",
                                               owner_approval_reference="synthetic-owner-review")
        if kwargs.get("receipt_id") is None and (id(engine) not in self.baselines or not list(evidence_path.glob("receipt-*.json"))):
            self.baselines[id(engine)] = self._snapshot(engine, private=private, evidence=evidence)
        return engine.guarded_release_qa_recover(
            credential_dir=private or self.private, evidence_dir=evidence or self.evidence,
            baseline=self.baselines[id(engine)], old_runtime_stopped_reviewed=True,
            actor="fixture", **kwargs)

    def _receipt_id(self):
        files = list(self.evidence.glob("receipt-*.json"))
        self.assertEqual(1, len(files))
        return files[0].stem.removeprefix("receipt-")

    def _approve_cli_baseline(self):
        self.baseline_raw = json.dumps(self._snapshot(), sort_keys=True)
        self.baseline_path = self.root / "approved-baseline.json"
        self.baseline_path.write_text(self.baseline_raw)

    def _cli(self, *args, stdin_token=None):
        args = list(args)
        if args and args[0] == "guarded-release-qa-recover":
            if not hasattr(self, "baseline_raw"):
                raise AssertionError("independent fixture baseline must precede recovery invocation")
            args += ["--evidence-dir", str(self.evidence), "--baseline", "@" + str(self.baseline_path),
                     "--baseline-sha256", hashlib.sha256(self.baseline_raw.encode()).hexdigest(),
                     "--old-runtime-stopped-reviewed"]
            if "--receipt-id" in args:
                receipt_id = args[args.index("--receipt-id") + 1]
                receipt = json.loads((self.evidence / f"receipt-{receipt_id}.json").read_text())
                approval = {key: receipt[key] for key in
                    ("receipt_id", "source_token_hash", "token_hash", "baseline_sha256")}
                approval.update(decision="forward_repair", owner_approval_reference="synthetic-owner-review")
                approval_raw = json.dumps(approval, sort_keys=True)
                approval_path = self.root / "repair-approval.json"
                approval_path.write_text(approval_raw)
                args += ["--repair-approval", "@" + str(approval_path),
                         "--repair-approval-sha256", hashlib.sha256(approval_raw.encode()).hexdigest()]
        output = io.StringIO()
        with (contextlib.redirect_stdout(output),
              mock.patch("sys.stdin", io.StringIO((stdin_token or "") + "\n")),
              mock.patch("lido_orchestrator.cli.Engine",
                         side_effect=lambda *a, **kw: Engine(*a, clock=lambda: self.now[0], **kw))):
            main(["--db", str(self.path), "--supervisor-stale-seconds", "10",
                  "--supervisor-inactive-seconds", "20", "--supervisor-orphan-seconds", "40",
                  "supervisor", *args])
        return json.loads(output.getvalue())

    def test_actual_cli_binding_guard_heartbeat_and_reviewed_release(self):
        key = "work:fixture:release-qa"
        conn = self.engine.db
        conn.execute("INSERT INTO execution_lease_heads VALUES(?,?,?,?,?)", (TARGET, 2, 1, "old-run", 1010.0))
        conn.execute("INSERT INTO execution_lease_runs VALUES(?,?,?,?,?,?,?,?)",
                     ("old-run", TARGET, 2, 1, "released", 1000.0, 1010.0, 1010.0))
        conn.execute("INSERT INTO supervisor_pool_grants VALUES(?,?,?,?,?,?,?,?,?)",
                     (key, TARGET, 2, "unrelated", 1, 1000.0, "active", None, None))
        conn.execute("INSERT INTO supervisor_checkpoints VALUES(?,?,?,?,?,?,?,?,?)",
                     (TARGET, 1, 1, 2, "old-run", "{}", "0" * 64, "synthetic", 1000.0))
        conn.execute("INSERT INTO supervisor_recipients VALUES(?,?,?,?)",
                     ("qa@example.invalid", TARGET, 0, 1000.0))
        preserved = ("tasks", "execution_lease_heads", "execution_lease_runs",
                     "supervisor_pool_grants", "supervisor_pool_checkpoints",
                     "supervisor_pool_action_claims", "supervisor_checkpoints",
                     "supervisor_pool_action_quarantine", "supervisor_recipients")
        self.assertEqual(27, conn.execute("SELECT COUNT(*) FROM supervisor_pool_checkpoints").fetchone()[0])
        self.assertEqual(36, conn.execute("SELECT COUNT(*) FROM supervisor_pool_action_quarantine").fetchone()[0])
        self.assertEqual(336, conn.execute("SELECT COUNT(*) FROM supervisor_pool_action_claims").fetchone()[0])
        self.assertEqual([(CORE_OWNER, 3, CORE_OWNER, 3),
                          (CORE_OWNER, 3, TARGET, 2), (CORE_OWNER, 3, TARGET, 2)],
                         [tuple(r) for r in conn.execute("""
                            SELECT a.owner_id,a.owner_generation,a.supervisor_id,a.generation
                            FROM supervisor_pool_action_claims a
                            WHERE a.state='active' AND NOT EXISTS (
                              SELECT 1 FROM supervisor_pool_action_quarantine q
                              WHERE q.action_key=a.action_key)
                            ORDER BY a.action_key""")])
        prior_claims = [tuple(r) for r in conn.execute("SELECT * FROM responsibilities WHERE supervisor_id!=? ORDER BY work_key", (TARGET,))]
        prior_owners = [tuple(r) for r in conn.execute("SELECT * FROM responsibility_owners WHERE supervisor_id!=? ORDER BY work_key", (TARGET,))]
        prior_history = conn.execute("SELECT COUNT(*) FROM responsibility_history").fetchone()[0]
        before = {table: [tuple(r) for r in conn.execute(f"SELECT * FROM {table} ORDER BY 1")]
                  for table in preserved}
        self._approve_cli_baseline()
        result = self._cli("guarded-release-qa-recover", "--credential-dir", str(self.private), "--actor", "fixture")
        receipt_id = result["receipt_id"]
        self.assertEqual("bound", result["state"])
        self.assertEqual(3, self.engine.supervisor_status(TARGET)["generation"])
        self.assertEqual(before, {table: [tuple(r) for r in conn.execute(f"SELECT * FROM {table} ORDER BY 1")]
                                  for table in preserved})
        self.assertEqual(prior_history + 1, conn.execute("SELECT COUNT(*) FROM responsibility_history").fetchone()[0])
        self.assertEqual(prior_claims, [tuple(r) for r in conn.execute("SELECT * FROM responsibilities WHERE supervisor_id!=? ORDER BY work_key", (TARGET,))])
        self.assertEqual(prior_owners, [tuple(r) for r in conn.execute("SELECT * FROM responsibility_owners WHERE supervisor_id!=? ORDER BY work_key", (TARGET,))])
        self.assertEqual(3, conn.execute("SELECT generation FROM responsibility_owners WHERE supervisor_id=?", (TARGET,)).fetchone()[0])
        self.assertEqual(3, conn.execute("SELECT generation FROM responsibilities WHERE supervisor_id=?", (TARGET,)).fetchone()[0])
        self.assertEqual(0o600, (self.evidence / f"receipt-{receipt_id}.json").stat().st_mode & 0o777)
        self.assertEqual(0o600, (self.private / TOKEN_NAME).stat().st_mode & 0o777)
        self.assertNotIn("token", result)
        for action in ("takeover", "suspend", "deboard", "complete"):
            with self.assertRaises((sqlite3.IntegrityError, ValueError)):
                self.engine.supervisor_lifecycle(TARGET, action=action, actor="fixture",
                    token_hash=hashlib.sha256(("d" * 48).encode()).hexdigest() if action == "takeover" else None)
        with self.assertRaises(sqlite3.IntegrityError):
            self.engine.db.execute("DELETE FROM supervisors WHERE id=?", (TARGET,))
        with self.assertRaises(sqlite3.IntegrityError):
            self.engine.db.execute("UPDATE responsibility_owners SET generation=9 WHERE supervisor_id=?", (TARGET,))
        token = (self.private / TOKEN_NAME).read_text().strip()
        self.engine.supervisor_heartbeat(TARGET, token=token, generation=3)
        self.now[0] = 1033.0
        self.engine.supervisor_heartbeat(TARGET, token=token, generation=3)
        self.now[0] = 1041.0
        self.engine.supervisor_heartbeat(TARGET, token=token, generation=3)
        self.engine.supervisor_heartbeat(CORE_OWNER, token=self.core_token, generation=4)
        self.now[0] = 1050.0
        changed = self.engine.reap_supervisors(actor="fixture")
        self.assertEqual(["unrelated"], [item["supervisor_id"] for item in changed])
        self.assertEqual("active", self.engine.supervisor_status(TARGET)["lifecycle"])
        self.engine.reconcile()
        self.engine.supervisor_lifecycle("unrelated", action="suspend", actor="fixture")
        self.engine.supervisor_lifecycle("unrelated", action="resume", actor="fixture")
        core_token = self.core_token
        core_key = CORE_WORK_KEY
        self.engine.supervisor_heartbeat(CORE_OWNER, token=core_token, generation=4)
        self.engine.supervisor_heartbeat(TARGET, token=token, generation=3)
        core_lease = execution_lease.acquire(conn, CORE_OWNER, generation=4, token=core_token,
                                             now=self.now[0], stale_seconds=10)
        delegated = supervisor_pool.delegate(conn, CORE_OWNER, 4, core_token, core_key, TARGET, 3,
                                             lease=core_lease, clock=lambda: self.now[0], stale_seconds=10)
        self.assertEqual(CORE_WORK_KEY, delegated["work_key"])
        with self.assertRaises(ValueError):
            self._cli("guarded-release-qa-release", "--receipt-id", receipt_id, "--actor", "one")
        with self.assertRaisesRegex(ValueError, "separate exact owner release approval"):
            self.engine.guarded_release_qa_approve(receipt_id=receipt_id, core_token=self.core_token,
                                                   owner_approval={})
        with self.assertRaisesRegex(ValueError, "credential"):
            self._cli("guarded-release-qa-review", "--receipt-id", receipt_id,
                      "--reviewer", "one", "--reason", "synthetic review",
                      "--work-key", core_key, "--core-id", CORE_OWNER, "--core-generation", "4",
                      stdin_token="wrong-token")
        with self.assertRaisesRegex(ValueError, "reviewed grant differs"):
            self._cli("guarded-release-qa-review", "--receipt-id", receipt_id,
                      "--reviewer", "one", "--reason", "synthetic review",
                      "--work-key", core_key, "--core-id", CORE_OWNER, "--core-generation", "3",
                      stdin_token=token)
        conn.execute("UPDATE supervisors SET heartbeat=? WHERE id=?", (1039.0, CORE_OWNER))
        with self.assertRaisesRegex(ValueError, "effective Core grant"):
            self._cli("guarded-release-qa-review", "--receipt-id", receipt_id,
                      "--reviewer", "one", "--reason", "synthetic review",
                      "--work-key", core_key, "--core-id", CORE_OWNER, "--core-generation", "4",
                      stdin_token=token)
        self.engine.supervisor_heartbeat(CORE_OWNER, token=core_token, generation=4)
        installed = self.private / TOKEN_NAME
        parked = self.private / "parked.token"
        installed.rename(parked)
        with self.assertRaisesRegex(ValueError, "installed credential"):
            self._cli("guarded-release-qa-review", "--receipt-id", receipt_id,
                      "--reviewer", "one", "--reason", "synthetic review",
                      "--work-key", core_key, "--core-id", CORE_OWNER, "--core-generation", "4",
                      stdin_token=token)
        parked.rename(installed)
        reviewed = self._cli("guarded-release-qa-review", "--receipt-id", receipt_id,
                             "--reviewer", "one", "--reason", "separate review",
                             "--work-key", core_key, "--core-id", CORE_OWNER, "--core-generation", "4",
                             stdin_token=token)
        self.assertEqual("reviewed", reviewed["state"])
        with self.assertRaises(ValueError):
            self._cli("guarded-release-qa-release", "--receipt-id", receipt_id, "--actor", "one")
        guard = conn.execute("SELECT * FROM guarded_recovery WHERE receipt_id=?", (receipt_id,)).fetchone()
        review = conn.execute("SELECT * FROM guarded_recovery_release_reviews WHERE receipt_id=?", (receipt_id,)).fetchone()
        approval = {"decision": "release_guard", "receipt_id": receipt_id,
                    "preimage_sha256": guard["preimage_sha256"], "qa_token_hash": guard["token_hash"],
                    "work_key": core_key, "core_id": CORE_OWNER, "core_generation": 4,
                    "reviewed_at": review["reviewed"], "reviewer": review["reviewer"],
                    "review_reason": review["reason"], "approval_reference": "synthetic-separate-owner-record",
                    "reason": "owner approves exact reviewed guard"}
        approval_raw = json.dumps(approval, sort_keys=True)
        approval_path = self.root / "owner-release-approval.json"
        approval_path.write_text(approval_raw)
        approval_args = ("--owner-approval", "@" + str(approval_path),
                         "--owner-approval-sha256", hashlib.sha256(approval_raw.encode()).hexdigest())
        with self.assertRaisesRegex(ValueError, "Core credential"):
            self._cli("guarded-release-qa-approve", "--receipt-id", receipt_id,
                      *approval_args, stdin_token="wrong-token")
        changed_approval = dict(approval, review_reason="different review")
        changed_raw = json.dumps(changed_approval, sort_keys=True)
        approval_path.write_text(changed_raw)
        with self.assertRaisesRegex(ValueError, "exact reviewed preimage"):
            self._cli("guarded-release-qa-approve", "--receipt-id", receipt_id,
                      "--owner-approval", "@" + str(approval_path),
                      "--owner-approval-sha256", hashlib.sha256(changed_raw.encode()).hexdigest(),
                      stdin_token=core_token)
        approval_path.write_text(approval_raw)
        self._cli("guarded-release-qa-approve", "--receipt-id", receipt_id,
                  *approval_args, stdin_token=core_token)
        conn.execute("UPDATE responsibility_owners SET generation=3 WHERE work_key=?", (core_key,))
        with self.assertRaisesRegex(ValueError, "effective Core grant"):
            self._cli("guarded-release-qa-release", "--receipt-id", receipt_id, "--actor", "two")
        conn.execute("UPDATE responsibility_owners SET generation=4 WHERE work_key=?", (core_key,))
        conn.execute("UPDATE supervisors SET heartbeat=? WHERE id=?", (1039.0, CORE_OWNER))
        with self.assertRaisesRegex(ValueError, "effective Core grant"):
            self._cli("guarded-release-qa-release", "--receipt-id", receipt_id, "--actor", "two")
        self.engine.supervisor_heartbeat(CORE_OWNER, token=core_token, generation=4)
        supervisor_pool.revoke(conn, CORE_OWNER, 4, core_token, core_key, lease=core_lease,
                               actor="synthetic", delegate_id=TARGET, delegate_generation=3,
                               clock=lambda: self.now[0], stale_seconds=10)
        with self.assertRaisesRegex(ValueError, "effective Core grant"):
            self._cli("guarded-release-qa-release", "--receipt-id", receipt_id, "--actor", "two")
        self.assertEqual("active", conn.execute("SELECT state FROM guarded_recovery WHERE supervisor_id=?", (TARGET,)).fetchone()[0])
        regrant = supervisor_pool.delegate(conn, CORE_OWNER, 4, core_token, core_key, TARGET, 3,
                                           lease=core_lease, clock=lambda: self.now[0], stale_seconds=10)
        self.assertFalse(regrant["idempotent"])
        released = self._cli("guarded-release-qa-release", "--receipt-id", receipt_id, "--actor", "two")
        self.assertEqual("released", released["state"])
        self.engine.supervisor_lifecycle(TARGET, action="suspend", actor="fixture")

    def test_mismatch_fails_before_credential_mutation_and_two_connections_race(self):
        self.engine.db.execute("INSERT INTO execution_lease_heads VALUES(?,?,?,?,?)", (TARGET, 2, 1, "live", 1030.0))
        self.engine.db.execute("INSERT INTO execution_lease_runs VALUES(?,?,?,?,?,?,?,?)",
                               ("live", TARGET, 2, 1, "active", 1020.0, 1030.0, None))
        with self.assertRaisesRegex(ValueError, "lease remains live"):
            self._recover()
        self.assertEqual([], list(self.evidence.glob("receipt-*.json")))
        self.engine.db.execute("DELETE FROM execution_lease_runs WHERE execution_id='live'")
        self.engine.db.execute("DELETE FROM execution_lease_heads WHERE supervisor_id=?", (TARGET,))
        self.engine.db.execute("UPDATE supervisors SET generation=4 WHERE id=?", (TARGET,))
        with self.assertRaisesRegex(ValueError, "predicate"):
            self._recover()
        self.assertEqual([], list(self.evidence.glob("receipt-*.json")))
        self.assertEqual(self.second + "\n", (self.private / TOKEN_NAME).read_text())
        self.engine.db.execute("UPDATE supervisors SET generation=2 WHERE id=?", (TARGET,))
        second = Engine(self.path, clock=lambda: self.now[0], supervisor_stale_seconds=10,
                        supervisor_inactive_seconds=20, supervisor_orphan_seconds=40)
        self.addCleanup(second.close)
        results = []
        def run(engine):
            try:
                results.append(self._recover(engine)["state"])
            except ValueError:
                results.append("rejected")
        threads = [threading.Thread(target=run, args=(engine,)) for engine in (self.engine, second)]
        for thread in threads: thread.start()
        for thread in threads: thread.join(10)
        self.assertEqual(["bound", "rejected"], sorted(results))
        self.assertEqual(1, len(list(self.evidence.glob("receipt-*.json"))))

    def test_exact_orphaned_generation_two_target_requires_orphan_age(self):
        conn = self.engine.db
        conn.execute("UPDATE supervisors SET lifecycle='orphaned' WHERE id=?", (TARGET,))
        with self.assertRaisesRegex(ValueError, "target predicate"):
            self._recover()
        self.assertFalse(list(self.evidence.glob("receipt-*.json")))
        self.assertEqual(self.second + "\n", (self.private / TOKEN_NAME).read_text())
        self.now[0] = 1040.0
        result = self._recover()
        self.assertEqual("bound", result["state"])
        self.assertEqual(3, self.engine.supervisor_status(TARGET)["generation"])

    def test_other_target_lifecycles_and_wrong_core_owner_reject(self):
        conn = self.engine.db
        for lifecycle in ("active", "stale", "suspended", "completed", "deboarded"):
            with self.subTest(lifecycle=lifecycle):
                conn.execute("UPDATE supervisors SET lifecycle=? WHERE id=?", (lifecycle, TARGET))
                with self.assertRaisesRegex(ValueError, "target predicate"):
                    self._recover()
                self.assertFalse(list(self.evidence.glob("receipt-*.json")))
        conn.execute("UPDATE supervisors SET lifecycle='inactive' WHERE id=?", (TARGET,))
        conn.execute("UPDATE responsibility_owners SET generation=3 WHERE work_key=?", (CORE_WORK_KEY,))
        with self.assertRaisesRegex(ValueError, "exact Epic 26"):
            self._recover()
        conn.execute("UPDATE responsibility_owners SET generation=4 WHERE work_key=?", (CORE_WORK_KEY,))
        conn.execute("UPDATE supervisors SET generation=3 WHERE id=?", (CORE_OWNER,))
        with self.assertRaisesRegex(ValueError, "exact Epic 26"):
            self._recover()
        self.assertFalse(list(self.evidence.glob("receipt-*.json")))

    def test_faults_repair_only_with_retained_exact_receipt(self):
        for point in ("staged", "pre_rename", "post_rename", "pre_commit", "post_commit"):
            with self.subTest(point=point):
                # Fresh fixture for each failure window.
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    private = root / "operator-state"
                    private.mkdir(mode=0o700)
                    evidence = root / "evidence"
                    evidence.mkdir(mode=0o700)
                    db = root / "state.sqlite"
                    engine = Engine(db, clock=lambda: 1025.0, supervisor_stale_seconds=10,
                                    supervisor_inactive_seconds=20, supervisor_orphan_seconds=40)
                    try:
                        engine.register_project("fixture", str(root))
                        engine.register_supervisor(TARGET, "fixture", "worker",
                            token_hash=hashlib.sha256(self.second.encode()).hexdigest(),
                            responsibilities=[{"project": "fixture", "work_id": "qa", "description": "Synthetic"}])
                        engine.db.execute("UPDATE supervisors SET generation=2,lifecycle='inactive',heartbeat=1000 WHERE id=?", (TARGET,))
                        engine.db.execute("UPDATE responsibilities SET generation=2 WHERE supervisor_id=?", (TARGET,))
                        engine.db.execute("UPDATE responsibility_owners SET generation=2 WHERE supervisor_id=?", (TARGET,))
                        seed_epic26(engine)
                        (private / TOKEN_NAME).write_text(self.second + "\n")
                        os.chmod(private / TOKEN_NAME, 0o600)
                        (evidence / "old-credential.token").write_text(self.second + "\n")
                        os.chmod(evidence / "old-credential.token", 0o600)
                        def fail(where):
                            if where == point: raise RuntimeError(point)
                        with self.assertRaisesRegex(RuntimeError, point):
                            self._recover(engine, private=private, evidence=evidence, fault_hook=fail)
                        receipt_id = next(evidence.glob("receipt-*.json")).stem.removeprefix("receipt-")
                        with self.assertRaisesRegex(ValueError, "owner-authorized"):
                            engine.guarded_release_qa_recover(
                                credential_dir=private, evidence_dir=evidence,
                                baseline=self.baselines[id(engine)], old_runtime_stopped_reviewed=True,
                                actor="fixture", receipt_id=receipt_id)
                        with self.assertRaises(ValueError):
                            self._recover(engine, private=private, evidence=evidence)
                        with self.assertRaises((ValueError, FileNotFoundError)):
                            self._recover(engine, private=private, evidence=evidence, receipt_id="0" * 32)
                        result = self._recover(engine, private=private, evidence=evidence, receipt_id=receipt_id)
                        self.assertEqual("bound", result["state"])
                        self.assertEqual(3, engine.supervisor_status(TARGET)["generation"])
                    finally:
                        engine.close()

    def test_timeout_leaves_repairable_receipt(self):
        ticks = iter([0.0, 0.0, 2.0])
        with self.assertRaises(TimeoutError):
            self._recover(deadline_seconds=1, monotonic=lambda: next(ticks))
        receipt_id = self._receipt_id()
        self.assertEqual(2, self.engine.supervisor_status(TARGET)["generation"])
        self._recover(receipt_id=receipt_id)
        self.assertEqual(3, self.engine.supervisor_status(TARGET)["generation"])

    def test_postcommit_timeout_returns_uncertain_and_receipt_proves_binding(self):
        ticks = iter([0.0, 0.0, 0.0, 0.0, 2.0])
        with self.assertRaisesRegex(TimeoutError, "committed"):
            self._recover(deadline_seconds=1, monotonic=lambda: next(ticks))
        receipt_id = self._receipt_id()
        self.assertEqual(3, self.engine.supervisor_status(TARGET)["generation"])
        result = self._recover(receipt_id=receipt_id)
        self.assertEqual("bound", result["state"])

    def test_directory_fsync_failure_after_rename_repairs_from_receipt(self):
        original = os.fsync
        calls = [0]
        def fail_fifth(fd):
            calls[0] += 1
            if calls[0] == 5:
                raise OSError("synthetic directory fsync failure")
            return original(fd)
        with mock.patch("lido_orchestrator.guarded_recovery.os.fsync", side_effect=fail_fifth):
            with self.assertRaisesRegex(OSError, "synthetic"):
                self._recover()
        self.assertEqual(2, self.engine.supervisor_status(TARGET)["generation"])
        receipt_id = self._receipt_id()
        receipt = json.loads((self.evidence / f"receipt-{receipt_id}.json").read_text())
        self.assertEqual(receipt["token"], (self.private / TOKEN_NAME).read_text().strip())
        self._recover(receipt_id=receipt_id)
        self.assertEqual(3, self.engine.supervisor_status(TARGET)["generation"])

    def test_process_crash_after_rename_rolls_back_db_and_repairs(self):
        self._approve_cli_baseline()
        code = """import os, sys
import json
from lido_orchestrator.engine import Engine
engine = Engine(sys.argv[1], clock=lambda: 1025.0,
                supervisor_stale_seconds=10, supervisor_inactive_seconds=20,
                supervisor_orphan_seconds=40)
def crash(point):
    if point == 'post_rename': os._exit(77)
engine.guarded_release_qa_recover(credential_dir=sys.argv[2], evidence_dir=sys.argv[3],
    baseline=json.load(open(sys.argv[4])), old_runtime_stopped_reviewed=True,
    actor='fixture', fault_hook=crash)
"""
        done = subprocess.run([sys.executable, "-c", code, str(self.path), str(self.private), str(self.evidence), str(self.baseline_path)],
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(77, done.returncode, done.stderr)
        self.assertEqual(2, self.engine.supervisor_status(TARGET)["generation"])
        receipt_id = self._receipt_id()
        self.assertEqual("bound", self._cli("guarded-release-qa-recover", "--credential-dir",
            str(self.private), "--actor", "fixture", "--receipt-id", receipt_id)["state"])
        self.assertEqual(3, self.engine.supervisor_status(TARGET)["generation"])

    def test_old_reaper_regression_requires_stopped_runtime_boundary(self):
        with self.assertRaisesRegex(ValueError, "legacy reaper"):
            self.engine.guarded_release_qa_recover(
                credential_dir=self.private, evidence_dir=self.evidence,
                baseline=self._snapshot(), actor="fixture")
        self._recover()
        self.now[0] = 1050.0
        with self.assertRaisesRegex(sqlite3.IntegrityError, "protected"):
            _legacy_reap_supervisors(self.engine, actor="synthetic-old-runtime")
        changed = self.engine.reap_supervisors(actor="synthetic-new-runtime")
        self.assertEqual(["unrelated", CORE_OWNER], [item["supervisor_id"] for item in changed])
        self.assertEqual("active", self.engine.supervisor_status(TARGET)["lifecycle"])

    def test_canonical_handoff_and_approved_baseline_fail_closed(self):
        baseline = self._snapshot()
        with self.assertRaisesRegex(ValueError, "canonical operator-state"):
            self.engine.guarded_release_qa_recover(
                credential_dir=self.evidence, evidence_dir=self.private,
                baseline=baseline, old_runtime_stopped_reviewed=True, actor="fixture")
        alternate = self.root / "alternate" / "operator-state"
        alternate.parent.mkdir(mode=0o700)
        alternate.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "approved preimage"):
            self.engine.guarded_release_qa_recover(
                credential_dir=alternate, evidence_dir=self.evidence,
                baseline=baseline, old_runtime_stopped_reviewed=True, actor="fixture")
        os.unlink(self.evidence / "old-credential.token")
        with self.assertRaisesRegex(ValueError, "old credential backup"):
            self._recover()
        self.assertFalse(list(self.evidence.glob("receipt-*.json")))
        (self.evidence / "old-credential.token").write_text(self.second + "\n")
        os.chmod(self.evidence / "old-credential.token", 0o600)
        wrong = self._snapshot()
        wrong["tables"]["tasks"]["rows"] += 1
        with self.assertRaisesRegex(ValueError, "baseline differs"):
            self.engine.guarded_release_qa_recover(
                credential_dir=self.private, evidence_dir=self.evidence,
                baseline=wrong, old_runtime_stopped_reviewed=True, actor="fixture")
        self.assertFalse(list(self.evidence.glob("receipt-*.json")))
        (self.private / TOKEN_NAME).unlink()
        result = self._recover()
        self.assertEqual("bound", result["state"])
        self.assertEqual(3, self.engine.supervisor_status(TARGET)["generation"])

    def test_transaction_checks_global_lease_task_preimage_and_stop(self):
        self.engine.db.execute("INSERT INTO execution_lease_heads VALUES(?,?,?,?,?)",
                               ("unrelated", 1, 1, "other-live", 1030.0))
        with self.assertRaisesRegex(ValueError, "global execution lease"):
            self._recover()
        self.assertFalse(list(self.evidence.glob("receipt-*.json")))
        self.engine.db.execute("DELETE FROM execution_lease_heads WHERE supervisor_id='unrelated'")
        approved = self._snapshot()
        self.engine.db.execute("UPDATE tasks SET intention='changed' WHERE id=?", (self.task,))
        with self.assertRaisesRegex(ValueError, "baseline differs"):
            self.engine.guarded_release_qa_recover(
                credential_dir=self.private, evidence_dir=self.evidence,
                baseline=approved, old_runtime_stopped_reviewed=True, actor="fixture")
        self.engine.stop(True)
        with self.assertRaisesRegex(ValueError, "emergency-stop"):
            self._recover()
        self.assertFalse(list(self.evidence.glob("receipt-*.json")))

    def test_approved_preimage_with_nonterminal_task_still_rejects(self):
        self.engine.db.execute("UPDATE tasks SET status='needs_review' WHERE id=?", (self.task,))
        approved = self._snapshot()
        with self.assertRaisesRegex(ValueError, "nonterminal task"):
            self.engine.guarded_release_qa_recover(
                credential_dir=self.private, evidence_dir=self.evidence,
                baseline=approved, old_runtime_stopped_reviewed=True, actor="fixture")
        self.assertEqual(2, self.engine.supervisor_status(TARGET)["generation"])
        self.assertFalse(list(self.evidence.glob("receipt-*.json")))
        self.assertEqual(self.second + "\n", (self.private / TOKEN_NAME).read_text())

    def test_wrong_core_key_and_claim_shape_reject_approved_preimages(self):
        wrong_grant = dict(CORE_GRANT, work_key="work:fixture:core")
        baseline = snapshot_baseline(self.engine.db, core_grant=wrong_grant,
                                     operator_state_dir=self.private, evidence_dir=self.evidence)
        with self.assertRaisesRegex(ValueError, "approved frozen baseline"):
            self.engine.guarded_release_qa_recover(
                credential_dir=self.private, evidence_dir=self.evidence,
                baseline=baseline, old_runtime_stopped_reviewed=True, actor="fixture")
        self.engine.db.execute("UPDATE supervisor_pool_action_claims SET owner_generation=1 WHERE owner_id=?",
                               (CORE_OWNER,))
        with self.assertRaisesRegex(ValueError, "exact Epic 26"):
            self.engine.guarded_release_qa_recover(
                credential_dir=self.private, evidence_dir=self.evidence,
                baseline=self._snapshot(), old_runtime_stopped_reviewed=True, actor="fixture")
        self.assertFalse(list(self.evidence.glob("receipt-*.json")))

    def test_unexpected_active_claim_actor_fence_or_expiry_rejected(self):
        conn = self.engine.db
        key = CORE_WORK_KEY + "::action:unresolved-62"
        # Even independently approved table hashes cannot waive the shape gate.
        cases = (("supervisor_id", CORE_OWNER), ("generation", 3),
                 ("execution_fence", "synthetic-run-61:61"),
                 ("execution_fence", "synthetic-run-62:97"),
                 ("expires", 1030.0), ("work_key", "work:fixture:wrong"))
        for column, value in cases:
            with self.subTest(column=column, value=value):
                previous = conn.execute(f"SELECT {column} FROM supervisor_pool_action_claims WHERE action_key=?", (key,)).fetchone()[0]
                conn.execute(f"UPDATE supervisor_pool_action_claims SET {column}=? WHERE action_key=?", (value, key))
                with self.assertRaisesRegex(ValueError, "exact Epic 26"):
                    self._recover()
                conn.execute(f"UPDATE supervisor_pool_action_claims SET {column}=? WHERE action_key=?", (previous, key))
        conn.execute("UPDATE supervisor_pool_action_claims SET state='active' WHERE action_key='work:fixture:unrelated::action:review'")
        with self.assertRaisesRegex(ValueError, "exact Epic 26"):
            self._recover()
        self.assertFalse(list(self.evidence.glob("receipt-*.json")))
        self.assertEqual(self.second + "\n", (self.private / TOKEN_NAME).read_text())

    def test_missing_quarantine_append_only_trigger_rejects_approved_preimage(self):
        self.engine.db.execute("DROP TRIGGER supervisor_pool_action_quarantine_no_update")
        with self.assertRaisesRegex(ValueError, "append-only triggers"):
            self.engine.guarded_release_qa_recover(
                credential_dir=self.private, evidence_dir=self.evidence,
                baseline=self._snapshot(), old_runtime_stopped_reviewed=True, actor="fixture")
        self.assertFalse(list(self.evidence.glob("receipt-*.json")))


if __name__ == "__main__":
    unittest.main()
