"""Synthetic two-supervisor shared-pool continuation through fresh CLI processes."""
import hashlib
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from lido_orchestrator.engine import Engine
from lido_orchestrator import execution_lease, supervisor_pool


class SupervisorPoolTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "fixture.sqlite3"
        self.tokens = {"owner": "synthetic-owner-token-" + "x" * 32,
                       "delegate": "synthetic-delegate-token-" + "y" * 32,
                       "delegate-next": "synthetic-next-token-" + "z" * 32,
                       "ungranted": "synthetic-ungranted-token-" + "u" * 32}
        now = time.time()
        engine = Engine(self.db)
        try:
            engine.db.execute("INSERT INTO projects VALUES(?,?,?,?)",
                              ("pool-project", str(self.root), json.dumps({"read_only": True}), now))
            engine.db.execute("INSERT INTO projects VALUES(?,?,?,?)",
                              ("delegate-project", str(self.root / "delegate"), json.dumps({"read_only": True}), now))
            for sid, token in self.tokens.items():
                project_id = "delegate-project" if sid in ("delegate", "delegate-next", "ungranted") else "pool-project"
                engine.db.execute("""INSERT INTO supervisors
                  (id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since)
                  VALUES(?,?,?, ?,?,NULL,1,?,'active',?)""",
                  (sid, project_id, "label-is-not-authority", hashlib.sha256(token.encode()).hexdigest(), now, now, now))
            work_key = "work:pool-project:fixture-work"
            engine.db.execute("INSERT INTO responsibilities(supervisor_id,generation,work_key,description,created,updated) VALUES(?,?,?,?,?,?)",
                              ("owner", 1, work_key, "Synthetic pool work", now, now))
            engine.db.execute("INSERT INTO responsibility_owners VALUES(?,?,?,?)",
                              (work_key, "owner", 1, now))
            self.work_key = work_key
            self.tasks = [engine.submit("pool-project", "synthetic read-only pool task",
                                        read_only=True, responsibility_work_key=work_key) for _ in range(3)]
            for task_id in self.tasks:
                engine.approve(task_id, actor="synthetic-operator")
        finally:
            engine.close()

    def tearDown(self):
        self.temp.cleanup()

    def invoke(self, sid, operation, lease=None, *args):
        command = [sys.executable, "-m", "lido_orchestrator.supervisor_memory_cli",
                   "--db", str(self.db), operation, "--supervisor", sid, "--generation", "1"]
        if lease is not None:
            command += ["--lease-file", str(lease)]
        command += list(map(str, args))
        result = subprocess.run(command, input=self.tokens[sid] + "\n", text=True, capture_output=True,
                                cwd=Path(__file__).resolve().parents[1], timeout=15)
        if result.returncode:
            self.fail(f"{operation} failed: {result.stderr}")
        return json.loads(result.stdout)

    def save(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def begin(self, sid, stem):
        result = self.invoke(sid, "begin")
        path = self.save(stem + "-lease.json", result["lease"])
        return path

    def link_task_cli(self, sid, task_id):
        command = [sys.executable, "-m", "lido_orchestrator", "--db", str(self.db),
                   "supervisor", "link-task", sid, task_id, self.work_key, "--generation", "1"]
        result = subprocess.run(command, input=self.tokens[sid] + "\n", text=True, capture_output=True,
                                cwd=Path(__file__).resolve().parents[1], timeout=15)
        if result.returncode:
            self.fail(f"link-task failed: {result.stderr}")
        return json.loads(result.stdout)

    def test_cross_project_delegate_continues_and_advances_only_granted_work(self):
        owner_lease = self.begin("owner", "owner-a")
        own_pool = self.invoke("owner", "pool", owner_lease)
        self.assertEqual("owner", own_pool["items"][0]["role"])
        self.assertEqual(self.tasks, [item["task_id"] for item in own_pool["eligible_tasks"]])
        delegated = self.invoke("owner", "delegate", owner_lease, "--work-key", self.work_key,
                                "--delegate", "delegate", "--delegate-generation", "1")
        self.assertEqual("delegate", delegated["delegated_to"])
        second_grant = self.invoke("owner", "delegate", owner_lease, "--work-key", self.work_key,
                                   "--delegate", "delegate-next", "--delegate-generation", "1")
        self.assertEqual("delegate-next", second_grant["delegated_to"])
        other_work_key = "work:pool-project:ungranted-fixture"
        engine = Engine(self.db)
        try:
            now = time.time()
            engine.db.execute("INSERT INTO responsibilities(supervisor_id,generation,work_key,description,created,updated) VALUES(?,?,?,?,?,?)",
                              ("owner", 1, other_work_key, "Unshared synthetic work", now, now))
            engine.db.execute("INSERT INTO responsibility_owners VALUES(?,?,?,?)",
                              (other_work_key, "owner", 1, now))
            ungranted_task = engine.submit("pool-project", "unapproved synthetic task",
                                           read_only=True, responsibility_work_key=other_work_key)
            with self.assertRaisesRegex(ValueError, "explicitly delegated"):
                engine.link_supervisor_task("delegate", 1, self.tokens["delegate"],
                                            ungranted_task, other_work_key)
            self.assertEqual("awaiting_approval", engine.get_task(ungranted_task)["status"])
        finally:
            engine.close()
        initial = self.save("owner-checkpoint.json", {"facts": ["owner initialized synthetic task context"]})
        summary = self.root / "owner-summary.txt"
        summary.write_text("Owner recorded a factual synthetic checkpoint.", encoding="utf-8")
        owner_saved = self.invoke("owner", "pool-checkpoint", owner_lease, "--work-key", self.work_key,
                                  "--expected-revision", "none", "--checkpoint-file", initial,
                                  "--summary-file", summary)
        self.assertEqual(1, owner_saved["revision"])
        owner_shared_view = self.invoke("owner", "pool", owner_lease)
        self.assertEqual(1, owner_shared_view["items"][0]["checkpoint"]["revision"])
        self.assertEqual({"delegate", "delegate-next"},
                         {item["id"] for item in owner_shared_view["items"][0]["delegates"]})
        self.invoke("owner", "end", owner_lease)
        owner_link = self.link_task_cli("owner", self.tasks[0])
        self.assertEqual("owner", owner_link["linked_by"])

        actor_lease = self.begin("delegate", "delegate-a")
        eligible = self.invoke("delegate", "pool", actor_lease, "--limit", "10")
        self.assertEqual([self.work_key], [item["work_key"] for item in eligible["items"]])
        self.assertEqual("owner", eligible["items"][0]["owner"])
        self.assertEqual([self.tasks[1],self.tasks[2]], [item["task_id"] for item in eligible["eligible_tasks"]])
        self.assertEqual(1, eligible["items"][0]["checkpoint"]["revision"])
        self.assertEqual({"delegate", "delegate-next"},
                         {item["id"] for item in eligible["items"][0]["delegates"]})
        revision_two = self.save("delegate-read-checkpoint.json", {"step": "pool listed task B and task C"})
        revision_two_summary = self.root / "delegate-read-summary.txt"
        revision_two_summary.write_text("Delegate recorded its read-only pool view.", encoding="utf-8")
        saved_two = self.invoke("delegate", "pool-checkpoint", actor_lease,
                                "--work-key", self.work_key, "--expected-revision", "1",
                                "--checkpoint-file", revision_two,
                                "--summary-file", revision_two_summary)
        self.assertEqual(2, saved_two["revision"])
        self.invoke("delegate", "end", actor_lease)

        second_lease = self.begin("delegate-next", "delegate-next-a")
        second_view = self.invoke("delegate-next", "pool", second_lease)
        self.assertEqual([self.tasks[1],self.tasks[2]],
                         [item["task_id"] for item in second_view["eligible_tasks"]])
        self.assertEqual(2, second_view["items"][0]["checkpoint"]["revision"])
        self.assertEqual({"delegate", "delegate-next"},
                         {item["id"] for item in second_view["items"][0]["delegates"]})
        self.invoke("delegate-next", "end", second_lease)

        # No pool lease remains active while link-task acquires its own #19
        # lease. Verify the exact task is still eligible before invoking it.
        engine = Engine(self.db)
        try:
            self.assertEqual(("ready", 0), tuple(engine.db.execute(
                "SELECT status,attempts FROM tasks WHERE id=?", (self.tasks[1],)).fetchone()))
            self.assertEqual(0, engine.db.execute(
                "SELECT count(*) FROM supervisor_task_work_links WHERE task_id=?", (self.tasks[1],)).fetchone()[0])
        finally:
            engine.close()
        delegate_link = self.link_task_cli("delegate", self.tasks[1])
        self.assertTrue(delegate_link["linked"])
        self.assertEqual("delegate", delegate_link["linked_by"])
        self.assertEqual("owner", delegate_link["owner"])
        self.assertEqual(1, delegate_link["owner_generation"])
        self.assertEqual(1, delegate_link["linked_by_generation"])
        engine = Engine(self.db)
        try:
            self.assertEqual(("ready", 0), tuple(engine.db.execute(
                "SELECT status,attempts FROM tasks WHERE id=?", (self.tasks[1],)).fetchone()))
            self.assertEqual(0, engine.db.execute("SELECT count(*) FROM dispatch_intents WHERE task_id=?",
                                                  (self.tasks[1],)).fetchone()[0])
            linked = engine.db.execute("SELECT supervisor_id,generation,execution_fence FROM supervisor_task_work_links WHERE task_id=?",
                                       (self.tasks[1],)).fetchone()
            self.assertEqual(("owner", 1), tuple(linked[:2]))
            execution_id = linked["execution_fence"].rsplit(":", 1)[0]
            lease_owner = engine.db.execute("SELECT supervisor_id FROM execution_lease_runs WHERE execution_id=?",
                                            (execution_id,)).fetchone()[0]
            self.assertEqual("delegate", lease_owner)
        finally:
            engine.close()

        # A fresh lease continues after link-task has released its own lease.
        actor_lease = self.begin("delegate", "delegate-checkpoint")
        state = self.save("pool-checkpoint.json", {"next": "inspect synthetic work", "observed": ["fixture-a"]})
        summary = self.root / "pool-summary.txt"
        summary.write_text("Delegate continued the owner's factual checkpoint.", encoding="utf-8")
        saved = self.invoke("delegate", "pool-checkpoint", actor_lease, "--work-key", self.work_key,
                            "--expected-revision", "2", "--checkpoint-file", state, "--summary-file", summary)
        self.assertEqual(3, saved["revision"])
        self.invoke("delegate", "end", actor_lease)

        second_lease = self.begin("delegate-next", "delegate-next-b")
        second_view = self.invoke("delegate-next", "pool", second_lease)
        self.assertEqual([self.tasks[2]], [item["task_id"] for item in second_view["eligible_tasks"]])
        self.assertEqual(3, second_view["items"][0]["checkpoint"]["revision"])
        self.invoke("delegate-next", "end", second_lease)
        second_link = self.link_task_cli("delegate-next", self.tasks[2])
        self.assertEqual("delegate-next", second_link["linked_by"])
        second_lease = self.begin("delegate-next", "delegate-next-checkpoint")
        state2 = self.save("pool-checkpoint-2.json", {"next": "second delegate checked remaining task"})
        summary2 = self.root / "pool-summary-2.txt"
        summary2.write_text("Second delegate continued revision 2.", encoding="utf-8")
        saved2 = self.invoke("delegate-next", "pool-checkpoint", second_lease,
                             "--work-key", self.work_key, "--expected-revision", "3",
                             "--checkpoint-file", state2, "--summary-file", summary2)
        self.assertEqual(4, saved2["revision"])
        self.invoke("delegate-next", "end", second_lease)

        # A new process and lease continues from SQLite with only the pool ID.
        resumed_lease = self.begin("delegate", "delegate-b")
        resumed = self.invoke("delegate", "pool", resumed_lease)
        item = resumed["items"][0]
        self.assertEqual([], resumed["eligible_tasks"])
        self.assertEqual({"next": "second delegate checked remaining task"},
                         item["checkpoint"]["checkpoint"])
        self.assertEqual(4, item["checkpoint"]["revision"])
        self.assertEqual("delegate", item["delegate"])
        self.assertEqual("owner", item["owner"])
        self.invoke("delegate", "end", resumed_lease)

        owner_b = self.begin("owner", "owner-b")
        owner_view = self.invoke("owner", "pool", owner_b)
        self.assertEqual("owner", owner_view["items"][0]["role"])
        self.assertEqual(4, owner_view["items"][0]["checkpoint"]["revision"])
        self.assertEqual({"delegate", "delegate-next"},
                         {item["id"] for item in owner_view["items"][0]["delegates"]})
        revoked = self.invoke("owner", "pool-revoke", owner_b, "--work-key", self.work_key,
                              "--actor", "synthetic-operator", "--delegate", "delegate",
                              "--delegate-generation", "1")
        self.assertTrue(revoked["revoked"])
        owner_after_revoke = self.invoke("owner", "pool", owner_b)
        self.assertEqual("owner", owner_after_revoke["items"][0]["role"])
        self.assertEqual(["delegate-next"],
                         [item["id"] for item in owner_after_revoke["items"][0]["delegates"]])
        self.invoke("owner", "end", owner_b)
        revoked_lease = self.begin("delegate", "delegate-revoked")
        self.assertEqual([], self.invoke("delegate", "pool", revoked_lease)["items"])
        self.invoke("delegate", "end", revoked_lease)

        # Drive the already approved, linked fixtures through the existing
        # engine launch and callback fences. This adapter is deliberately
        # in-memory and process-free: it records a harmless synthetic action
        # and performs no filesystem, network, provider, or worker launch.
        class RecordingSyntheticWorker:
            process_free = True

            def __init__(self):
                self.calls = []

            def dispatch(self, task):
                self.calls.append(dict(task))

        worker = RecordingSyntheticWorker()
        engine = Engine(self.db, dry_run=False, worker=worker, max_concurrency=3)
        try:
            self.assertEqual(set(self.tasks), set(engine.reconcile()))
            self.assertEqual("awaiting_approval", engine.get_task(ungranted_task)["status"])
            self.assertEqual(set(self.tasks), {call["id"] for call in worker.calls})
            for call in worker.calls:
                self.assertTrue(call["read_only"])
                self.assertEqual("pool-project", call["project_id"])
                self.assertFalse(call["write_authorized"])
                self.assertEqual(1, call["attempt"])
                self.assertTrue(engine.ingest_event(
                    "synthetic-complete-" + call["id"], call["id"], "completed",
                    {"attempt": call["attempt"], "decision": "stop",
                     "summary": "synthetic fixture action recorded"}, reconcile=False))
                self.assertEqual("succeeded", engine.get_task(call["id"])["status"])
                self.assertEqual("delivered", engine.db.execute(
                    "SELECT state FROM dispatch_intents WHERE task_id=?", (call["id"],)).fetchone()[0])
                self.assertEqual("process_free", engine.db.execute(
                    "SELECT classification FROM worker_attempt_execution WHERE task_id=? AND attempt=1",
                    (call["id"],)).fetchone()[0])
        finally:
            engine.close()

    def test_owner_cannot_delegate_its_own_work_to_itself(self):
        owner_lease = self.begin("owner", "owner-self")
        command = [sys.executable, "-m", "lido_orchestrator.supervisor_memory_cli", "--db", str(self.db),
                   "delegate", "--supervisor", "owner", "--generation", "1", "--lease-file", str(owner_lease),
                   "--work-key", self.work_key, "--delegate", "owner", "--delegate-generation", "1"]
        result = subprocess.run(command, input=self.tokens["owner"] + "\n", text=True, capture_output=True,
                                cwd=Path(__file__).resolve().parents[1], timeout=15)
        self.assertEqual(2, result.returncode)

    def test_registered_same_project_supervisor_without_delegation_cannot_link(self):
        engine = Engine(self.db)
        try:
            with self.assertRaisesRegex(ValueError, "explicitly delegated"):
                engine.link_supervisor_task("delegate-next", 1, self.tokens["delegate-next"],
                                            self.tasks[0], self.work_key)
            self.assertEqual(0, engine.db.execute(
                "SELECT count(*) FROM supervisor_task_work_links WHERE task_id=?", (self.tasks[0],)).fetchone()[0])
        finally:
            engine.close()

    def test_cross_project_supervisor_without_exact_grant_cannot_link(self):
        engine = Engine(self.db)
        try:
            with self.assertRaisesRegex(ValueError, "explicitly delegated"):
                engine.link_supervisor_task("ungranted", 1, self.tokens["ungranted"],
                                            self.tasks[0], self.work_key)
            self.assertEqual(0, engine.db.execute(
                "SELECT count(*) FROM supervisor_task_work_links WHERE task_id=?",
                (self.tasks[0],)).fetchone()[0])
        finally:
            engine.close()

    def test_scoped_action_claim_inspect_renew_and_terminal_release(self):
        action_key = self.work_key + "::action:fixture-read-001"
        owner_lease = self.begin("owner", "action-owner")
        self.invoke("owner", "delegate", owner_lease, "--work-key", self.work_key,
                    "--delegate", "delegate", "--delegate-generation", "1")
        claimed = self.invoke("owner", "action-claim", owner_lease,
                              "--work-key", self.work_key, "--action-key", action_key)
        self.assertTrue(claimed["claimed"])
        self.assertAlmostEqual(1800, claimed["expires"] - time.time(), delta=2)

        delegate_lease = self.begin("delegate", "action-delegate")
        visible = self.invoke("delegate", "action-list", delegate_lease,
                              "--work-key", self.work_key)
        self.assertEqual("owner", visible["items"][0]["supervisor"])
        self.assertEqual(1, visible["items"][0]["generation"])
        self.assertEqual(action_key, visible["items"][0]["action_key"])
        self.assertLess(visible["items"][0]["started"], visible["items"][0]["expires"])
        self.assertEqual(visible["items"][0]["started"], visible["items"][0]["last_activity"])
        occupied = self.invoke("delegate", "action-claim", delegate_lease,
                               "--work-key", self.work_key, "--action-key", action_key)
        self.assertFalse(occupied["claimed"])
        self.assertEqual("active", occupied["state"])
        self.invoke("delegate", "end", delegate_lease)

        renewed = self.invoke("owner", "action-renew", owner_lease,
                              "--work-key", self.work_key, "--action-key", action_key)
        self.assertTrue(renewed["renewed"])
        self.assertAlmostEqual(1800, renewed["expires"] - time.time(), delta=2)
        result_file = self.save("action-result.json", {"outcome":"completed",
            "verification":"synthetic read-only fixture metadata inspected"})
        released = self.invoke("owner", "action-release", owner_lease,
                               "--work-key", self.work_key, "--action-key", action_key,
                               "--result-file", result_file)
        self.assertTrue(released["released"])
        self.assertEqual("released", released["state"])
        self.invoke("owner", "end", owner_lease)

        resumed = self.begin("delegate", "action-delegate-resume")
        replay = self.invoke("delegate", "action-claim", resumed,
                             "--work-key", self.work_key, "--action-key", action_key)
        self.assertFalse(replay["claimed"])
        self.assertEqual("released", replay["state"])
        self.invoke("delegate", "end", resumed)

        outsider = self.begin("ungranted", "action-outsider")
        with self.assertRaisesRegex(ValueError, "not actively owned or explicitly delegated"):
            engine = Engine(self.db)
            try:
                lease_value = json.loads(outsider.read_text())
                lease = execution_lease.ExecutionLease(**lease_value)
                supervisor_pool.action_claim(engine.db,"ungranted",1,self.tokens["ungranted"],
                    self.work_key,action_key,lease=lease)
            finally:
                engine.close()
        self.invoke("ungranted", "end", outsider)

    def test_expired_action_claim_is_durable_needs_review_and_never_reclaimed(self):
        action_key = self.work_key + "::action:fixture-read-expiring"
        owner_lease = self.begin("owner", "action-expiring-grant")
        self.invoke("owner", "delegate", owner_lease, "--work-key", self.work_key,
                    "--delegate", "delegate", "--delegate-generation", "1")
        self.invoke("owner", "delegate", owner_lease, "--work-key", self.work_key,
                    "--delegate", "delegate-next", "--delegate-generation", "1")
        self.invoke("owner", "end", owner_lease)
        first = self.begin("delegate", "action-expiring")
        claimed = self.invoke("delegate", "action-claim", first,
                              "--work-key", self.work_key, "--action-key", action_key)
        self.assertTrue(claimed["claimed"])
        self.invoke("delegate", "end", first)
        engine = Engine(self.db)
        try:
            engine.db.execute("UPDATE supervisor_pool_action_claims SET expires=? WHERE action_key=?",
                              (time.time()-1,action_key))
        finally:
            engine.close()

        resumed = self.begin("delegate-next", "action-expired-observer")
        expired = self.invoke("delegate-next", "action-claim", resumed,
                              "--work-key", self.work_key, "--action-key", action_key)
        self.assertFalse(expired["claimed"])
        self.assertEqual("needs_review", expired["state"])
        attempted_release = self.save("expired-action-result.json", {"outcome":"completed"})
        cannot_release = self.invoke("delegate-next", "action-release", resumed,
                                     "--work-key", self.work_key, "--action-key", action_key,
                                     "--result-file", attempted_release)
        self.assertFalse(cannot_release["released"])
        self.assertEqual("needs_review", cannot_release["state"])
        listing = self.invoke("delegate-next", "action-list", resumed,
                              "--work-key", self.work_key)
        self.assertEqual("needs_review", listing["items"][0]["state"])
        self.invoke("delegate-next", "end", resumed)

        retry = self.begin("owner", "action-expired-owner")
        cannot_replay = self.invoke("owner", "action-claim", retry,
                                    "--work-key", self.work_key, "--action-key", action_key)
        self.assertFalse(cannot_replay["claimed"])
        self.assertEqual("needs_review", cannot_replay["state"])
        self.invoke("owner", "end", retry)

    def test_simultaneous_scoped_claims_have_one_atomic_winner(self):
        action_key = self.work_key + "::action:fixture-read-race"
        owner_lease = self.begin("owner", "action-race-grant")
        for delegate_id in ("delegate", "delegate-next"):
            self.invoke("owner", "delegate", owner_lease, "--work-key", self.work_key,
                        "--delegate", delegate_id, "--delegate-generation", "1")
        self.invoke("owner", "end", owner_lease)
        leases = {sid:self.begin(sid,"action-race-"+sid) for sid in ("delegate","delegate-next")}
        barrier=threading.Barrier(2)

        def claim(sid):
            barrier.wait(timeout=5)
            return self.invoke(sid,"action-claim",leases[sid],"--work-key",self.work_key,
                               "--action-key",action_key)

        with ThreadPoolExecutor(max_workers=2) as executor:
            results=list(executor.map(claim,("delegate","delegate-next")))
        self.assertEqual(1,sum(result["claimed"] for result in results))
        self.assertEqual({"active"},{result["state"] for result in results})
        for sid,lease in leases.items():
            self.invoke(sid,"end",lease)


if __name__ == "__main__":
    unittest.main()
