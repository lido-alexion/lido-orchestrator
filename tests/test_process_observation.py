"""Synthetic-only tests for exact registered process/session observation."""
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from lido_orchestrator import execution_lease
from lido_orchestrator.engine import Engine
from unittest.mock import patch


class ProcessObservationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.dbpath = Path(self.temp.name) / "fixture.sqlite3"
        self.now = [50_000.0]
        self.engine = Engine(self.dbpath, clock=lambda: self.now[0])
        self.token = "process-observer-fixture-token-0123456789"
        self.supervisor = "process-fixture"
        self.generation = 4
        self.engine.db.execute("INSERT INTO projects VALUES(?,?,?,?)",
            ("process-project",self.temp.name,json.dumps({"read_only":True}),self.now[0]))
        self.engine.db.execute("""INSERT INTO supervisors
          (id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since)
          VALUES(?,?,?,?,?,NULL,?,?,'active',?)""",
          (self.supervisor,"process-project","label-is-not-authority",
           hashlib.sha256(self.token.encode()).hexdigest(),self.now[0],self.generation,self.now[0],self.now[0]))
        self.task_id = self.engine.submit("process-project","synthetic process task",approval_required=False,read_only=True)
        self.engine.db.execute("UPDATE tasks SET supervisor_id=?,supervisor_generation=?,status='running',attempts=1 WHERE id=?",
                               (self.supervisor,self.generation,self.task_id))

    def tearDown(self):
        self.engine.close()
        self.temp.cleanup()

    def register_process(self, *, dispatch="delivered", pgid=4242, boot="boot-fixture", ticks=111, pid=4242):
        self.engine.db.execute("INSERT INTO dispatch_intents(task_id,intent_key,state,created,delivered) VALUES(?,?,?,?,?)",
            (self.task_id,"intent-fixture",dispatch,self.now[0],self.now[0] if dispatch=="delivered" else None))
        self.engine.db.execute("INSERT INTO worker_attempt_execution VALUES(?,?,?,?,?,?)",
            (self.task_id,1,self.generation,"launched",self.now[0],"fixture"))
        self.engine.db.execute("INSERT INTO worker_process_attempts(task_id,attempt,generation,pid,pgid,boot_id,start_ticks,recorded) VALUES(?,?,?,?,?,?,?,?)",
            (self.task_id,1,self.generation,pid,pgid,boot,ticks,self.now[0]))
        return {"boot_id":boot,"start_ticks":ticks,"pgid":pgid,"session":pgid}

    def observe(self, reader):
        with patch("lido_orchestrator.process_observation.linux_identity",side_effect=reader):
            return self.engine.observe_supervisor_processes(self.supervisor,self.generation,self.token)

    def test_observer_reads_only_registered_pid_and_restart_preserves_exact_session_evidence(self):
        identity = self.register_process()
        seen = []
        report = self.observe(lambda pid: seen.append(pid) or identity)
        self.assertEqual([4242],seen)
        self.assertEqual("known",report["state"])
        self.assertEqual("present",report["observations"][0]["state"])
        self.assertEqual("present_for_leader",report["observations"][0]["session"])
        self.assertEqual("leader_present_members_unknown",
            self.engine.classify_supervisor_obligations(self.supervisor,self.generation)["process_observations"][0]["session"])
        self.engine.close()
        self.engine = Engine(self.dbpath,clock=lambda:self.now[0])
        result = self.engine.classify_supervisor_obligations(self.supervisor,self.generation)
        self.assertEqual("present",result["process_observations"][0]["state"])
        self.assertEqual(1,self.engine.db.execute("SELECT count(*) FROM worker_process_observations").fetchone()[0])

    def test_pid_reuse_is_identity_mismatch_obligation_and_never_liveness(self):
        identity = self.register_process()
        reused = dict(identity,start_ticks=identity["start_ticks"]+1)
        report = self.observe(lambda pid: reused)
        self.assertEqual("pid_reused",report["observations"][0]["state"])
        snapshot = self.engine.classify_supervisor_obligations(self.supervisor,self.generation)
        mismatch = [x for x in snapshot["obligations"] if x["kind"]=="registered_process_identity_mismatch"]
        self.assertEqual(1,len(mismatch))
        self.assertNotEqual("present",snapshot["process_observations"][0]["state"])
        self.assertEqual("launched",self.engine.db.execute("SELECT classification FROM worker_attempt_execution WHERE task_id=?",
                         (self.task_id,)).fetchone()[0])
        self.engine.db.execute("UPDATE tasks SET status='succeeded' WHERE id=?",(self.task_id,))
        terminal=self.engine.classify_supervisor_obligations(self.supervisor,self.generation)
        self.assertTrue(any(x["kind"]=="registered_process_identity_mismatch" for x in terminal["obligations"]))
        self.assertEqual("partial",terminal["state"])

    def test_invocation_scan_surfaces_process_identity_alert_through_existing_alert_store(self):
        identity=self.register_process()
        reused=dict(identity,start_ticks=identity["start_ticks"]+9)
        with patch("lido_orchestrator.process_observation.linux_identity",side_effect=lambda pid:reused):
            report=self.engine.invoke_supervisor_operations(self.supervisor,self.generation,self.token,
                deadline_seconds=30,lease_seconds=20)
        self.assertEqual("pid_reused",report["process_observation"]["observations"][0]["state"])
        self.assertTrue(any(x["kind"]=="registered_process_identity_mismatch"
                            for x in report["snapshot"]["obligations"]))
        stored=self.engine.supervisor_alerts(self.supervisor,self.generation)
        self.assertTrue(any(x["kind"]=="registered_process_identity_mismatch" for x in stored["alerts"]))
        self.assertTrue(any(x["kind"]=="registered_process_identity_mismatch"
                            for x in report["alert_readback"]["alerts"]))
        self.engine.db.execute("UPDATE tasks SET status='succeeded' WHERE id=?",(self.task_id,))
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("terminal-process-event",self.task_id,"completed",
             json.dumps({"attempt":1,"generation":self.generation}),self.now[0]))
        self.engine.db.execute("UPDATE worker_process_attempts SET exited=?,exit_code=0 WHERE task_id=? AND attempt=1 AND generation=? AND pid=4242",
                               (self.now[0],self.task_id,self.generation))
        self.now[0]+=1
        resolved=self.engine.invoke_supervisor_operations(self.supervisor,self.generation,self.token,
            deadline_seconds=30,lease_seconds=20)
        self.assertTrue(any(x["key"].startswith("process-identity-mismatch:") and x["state"]=="resolved"
                            for x in resolved["alert_readback"]["alerts"]))

    def test_ambiguous_dispatch_is_rejected_before_any_pid_read(self):
        self.register_process(dispatch="ambiguous")
        seen=[]
        report=self.observe(lambda pid: seen.append(pid) or {})
        self.assertEqual([],seen)
        self.assertEqual("unknown",report["observations"][0]["state"])
        self.assertIn("delivered_dispatch",report["observations"][0]["reason"])

    def test_missing_historical_and_session_mismatch_stay_unknown(self):
        self.register_process()
        missing=self.observe(lambda pid: (_ for _ in ()).throw(FileNotFoundError(pid)))
        self.assertEqual("not_observed",missing["observations"][0]["state"])
        self.now[0]+=1
        old_boot={"boot_id":"different-boot","start_ticks":111,"pgid":4242,"session":4242}
        historical=self.observe(lambda pid: old_boot)
        self.assertEqual("historical",historical["observations"][0]["state"])
        historical_snapshot=self.engine.classify_supervisor_obligations(self.supervisor,self.generation)
        self.assertEqual("partial",historical_snapshot["state"])
        self.assertTrue(any("historical" in item for item in historical_snapshot["unknown"]))
        self.now[0]+=1
        wrong_session={"boot_id":"boot-fixture","start_ticks":111,"pgid":4242,"session":7}
        session=self.observe(lambda pid: wrong_session)
        self.assertEqual("session_mismatch",session["observations"][0]["state"])
        classified=self.engine.classify_supervisor_obligations(self.supervisor,self.generation)
        self.assertTrue(any(x["kind"]=="registered_process_identity_mismatch" for x in classified["obligations"]))
        self.assertNotEqual("present",classified["process_observations"][0]["state"])

    def test_stale_generation_and_unregistered_missing_rows_never_call_reader(self):
        self.register_process()
        seen=[]
        with patch("lido_orchestrator.process_observation.linux_identity",side_effect=lambda pid: seen.append(pid) or {}):
            with self.assertRaisesRegex(ValueError,"heartbeat rejected"):
                self.engine.observe_supervisor_processes(self.supervisor,self.generation-1,self.token)
        self.assertEqual([],seen)
        other = self.engine.submit("process-project","no process row",approval_required=False,read_only=True)
        self.engine.db.execute("UPDATE tasks SET supervisor_id=?,supervisor_generation=?,status='running',attempts=1 WHERE id=?",
                               (self.supervisor,self.generation,other))
        self.engine.db.execute("INSERT INTO dispatch_intents(task_id,intent_key,state,created,delivered) VALUES(?,?,?,?,?)",
                               (other,"intent-missing","ambiguous",self.now[0],None))
        report=self.observe(lambda pid: seen.append(pid) or {})
        self.assertEqual([4242],seen)
        self.assertTrue(any(item["task_id"]==other and item["state"]=="unknown" for item in report["observations"]))

    def test_additive_migration_recreates_tables_without_backfilling_claims(self):
        self.register_process()
        self.observe(lambda pid: {"boot_id":"boot-fixture","start_ticks":111,"pgid":4242,"session":4242})
        self.engine.close()
        raw=sqlite3.connect(self.dbpath)
        raw.execute("DROP TABLE worker_process_observations")
        raw.execute("DROP TABLE supervisor_task_work_links")
        raw.commit()
        raw.close()
        self.engine=Engine(self.dbpath,clock=lambda:self.now[0])
        self.assertIsNotNone(self.engine.db.execute("SELECT 1 FROM sqlite_master WHERE name='worker_process_observations'").fetchone())
        self.assertEqual(0,self.engine.db.execute("SELECT count(*) FROM supervisor_task_work_links").fetchone()[0])
        result=self.engine.classify_supervisor_obligations(self.supervisor,self.generation)
        self.assertEqual("partial",result["state"])
        self.assertTrue(any(x.startswith("process_observation_stale_or_absent:") for x in result["unknown"]))

    def test_observation_history_capacity_stops_reads_and_preserves_unknown(self):
        identity=self.register_process()
        with patch("lido_orchestrator.process_observation.MAX_OBSERVATION_ROWS_PER_SUPERVISOR",1):
            self.observe(lambda pid:identity)
            self.now[0]+=1
            seen=[]
            bounded=self.observe(lambda pid:seen.append(pid) or identity)
        self.assertTrue(bounded["history_capacity_reached"])
        self.assertTrue(bounded["truncated"])
        self.assertEqual([],seen)
        self.assertEqual(1,self.engine.db.execute("SELECT count(*) FROM worker_process_observations").fetchone()[0])


if __name__ == "__main__":
    unittest.main()
