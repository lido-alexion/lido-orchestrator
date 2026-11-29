import json
import hashlib
import io
import sqlite3
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stdout
from pathlib import Path

from lido_orchestrator.status_collector import collect_status
from lido_orchestrator.engine import Engine
from lido_orchestrator.status_collector import main as collector_main


class StatusCollectorTests(unittest.TestCase):
    def test_current_engine_schema_idle_health_and_privacy(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"state.db"
            db=sqlite3.connect(path)
            db.executescript("""
              CREATE TABLE projects(id TEXT,root TEXT);
              CREATE TABLE supervisors(id TEXT,project_id TEXT,worker_id TEXT,token_hash TEXT,created REAL,revoked REAL,generation INTEGER,heartbeat REAL,lifecycle TEXT);
              CREATE TABLE tasks(id TEXT,project_id TEXT,intention TEXT,status TEXT,supervisor_id TEXT,supervisor_generation INTEGER,attempts INTEGER,updated REAL);
              CREATE TABLE dispatch_intents(task_id TEXT,intent_key TEXT,state TEXT);
              CREATE TABLE responsibilities(id INTEGER,supervisor_id TEXT,generation INTEGER,work_key TEXT,description TEXT);
              CREATE TABLE responsibility_owners(work_key TEXT,supervisor_id TEXT,generation INTEGER);
              CREATE TABLE responsibility_legacy(supervisor_id TEXT,inventory_state TEXT);
              CREATE TABLE events(id TEXT,received REAL);
              INSERT INTO projects VALUES('demo','/private/root');
              INSERT INTO supervisors VALUES('sup-a','demo','private-worker','private-token-hash',900,NULL,2,990,'active');
              INSERT INTO supervisors VALUES('sup-empty','demo','hidden-label','secret',800,NULL,1,800,'active');
              INSERT INTO tasks VALUES('raw-task-secret','demo','payload secret','running','sup-a',1,99,999);
              INSERT INTO tasks VALUES('raw-task-current','demo','payload','running','sup-a',2,0,999);
              INSERT INTO dispatch_intents VALUES('raw-task-current','secret-intent','ambiguous');
              INSERT INTO responsibility_owners VALUES('work:demo:issue-452','sup-a',2);
              INSERT INTO responsibility_legacy VALUES('sup-empty','unmapped');
            """)
            db.commit(); db.close()
            status=collect_status(path,{"state":"healthy","boot_enabled":True,"observed_at":999},
                reconciliation_observation={"state":"healthy","observed_at":999,"last_success_at":998,"cycle_count":4,"version":"0.1.2"},
                boot_observation={"state":"healthy","observed_at":999,"enabled":True},now=1000)
            self.assertEqual(2,status["schema_version"])
            self.assertEqual("healthy",status["service"]["state"])
            self.assertEqual("healthy",status["reconciliation"]["state"])
            self.assertEqual("fresh",status["boot"]["freshness"])
            self.assertEqual("issue-452",status["supervisors"][0]["responsibilities"][0]["work_id"])
            self.assertEqual(1,status["supervisors"][0]["task_evidence"]["running"])
            self.assertEqual(0,status["supervisors"][0]["task_evidence"]["attempted"])
            self.assertEqual("unknown",status["supervisors"][0]["task_evidence"]["process_liveness"])
            empty=next(s for s in status["supervisors"] if s["supervisor_id"]=="sup-empty")
            self.assertEqual([],empty["responsibilities"])
            self.assertTrue(empty["legacy_unmapped"])
            self.assertEqual("not_implemented",status["event_integration"])
            text=json.dumps(status)
            for secret in ("private-token-hash","secret-intent","private-worker","hidden-label","/private/root","raw-task-secret","payload secret"):
                self.assertNotIn(secret,text)

    def test_old_schema_partial_and_invalid_observations_are_unknown(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"old.db"; db=sqlite3.connect(path)
            db.executescript("CREATE TABLE supervisors(id TEXT); CREATE TABLE tasks(id TEXT,status TEXT);")
            db.commit(); db.close()
            s=collect_status(path,{"state":"active","boot_enabled":"yes","observed_at":True},now=1000)
            self.assertNotIn("database_schema_unsupported",s["errors"])
            self.assertEqual("unknown",s["service"]["state"])
            self.assertIsNone(s["service"]["boot_enabled"])
            self.assertEqual("unknown",s["reconciliation"]["state"])
            self.assertIsNone(s["database"]["last_mutation_at"])
            missing=collect_status(Path(td)/"missing.db",None,now=1000)
            self.assertIn("database_unavailable",missing["errors"])

    def test_actual_engine_schema_idle_has_unknown_runtime_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"engine.db"
            engine=Engine(path); engine.close()
            s=collect_status(path,{"state":"unknown","boot_enabled":None,"observed_at":1000},now=1000)
            self.assertEqual("unknown",s["service"]["state"])
            self.assertEqual("unknown",s["reconciliation"]["state"])
            self.assertEqual("unknown",s["boot"]["state"])
            self.assertEqual("not_implemented",s["event_integration"])
            self.assertEqual([],s["supervisors"])

    def test_actual_engine_claim_shapes_generation_and_colon_ids(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"engine.db"
            engine=Engine(path, clock=lambda: 1000)
            engine.register_project("demo", td)
            engine.register_supervisor("sup-a", "demo", "label", token_hash=hashlib.sha256(b"x").hexdigest(), responsibilities=[
                {"repository":"https://github.com/Org/Repo.git", "issue":42, "description":"private"},
                {"project":"demo", "work_id":"part:sub", "description":"private"}])
            claims=collect_status(path, now=1000)["supervisors"][0]["responsibilities"]
            self.assertEqual({"kind":"issue","repository":"github.com/org/repo","issue":42,"generation":1,"conflict":False}, claims[0])
            self.assertEqual("part:sub", claims[1]["work_id"])
            # Simulate stale-generation ledger residue: it must not be presented
            # as a current owner claim even if the durable owner row exists.
            engine.db.execute("UPDATE responsibility_owners SET generation=0 WHERE work_key LIKE 'work:%'")
            fenced=collect_status(path, now=1000)["supervisors"][0]["responsibilities"]
            self.assertEqual(1, len(fenced))
            engine.close()

    def test_cross_project_claims_resolve_registered_identity_and_ambiguous_keys_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"engine.db"
            engine=Engine(path, clock=lambda: 1000)
            for project in ("demo", "other", "other:sub"):
                engine.register_project(project, td)
            engine.register_supervisor("sup-a", "demo", "label", token_hash=hashlib.sha256(b"a").hexdigest(), responsibilities=[
                {"project":"other", "work_id":"task-42", "description":"private cross-project claim"},
                {"project":"other", "work_id":"sub:ambiguous", "description":"private ambiguous claim"}])
            result=collect_status(path, now=1000)
            claims=result["supervisors"][0]["responsibilities"]
            self.assertEqual([("other", "task-42")], [(c["project"], c["work_id"]) for c in claims])
            self.assertIn("responsibility_identifier_unmapped", result["errors"])
            # Authenticated description edits preserve the same normalized key
            # and its declared cross-project identity.
            token="a" * 40
            engine.db.execute("UPDATE supervisors SET token_hash=? WHERE id='sup-a'", (hashlib.sha256(token.encode()).hexdigest(),))
            engine.change_responsibility("sup-a", token=token, generation=1, action="update",
                responsibility={"project":"other", "work_id":"task-42", "description":"updated private description"})
            claims=collect_status(path, now=1000)["supervisors"][0]["responsibilities"]
            self.assertEqual(("other", "task-42"), (claims[0]["project"], claims[0]["work_id"]))
            self.assertNotIn("private", json.dumps(collect_status(path, now=1000)))
            engine.close()

    def test_cli_accepts_generic_reconciliation_and_effective_boot_observations(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"engine.db"; Engine(path).close()
            payload={"service":{"state":"active","boot_enabled":True,"observed_at":1000},
                     "reconciliation":{"state":"healthy","observed_at":1000,"last_success_at":800,"cycle_count":2},
                     "boot":{"state":"healthy","observed_at":1000,"enabled":True}}
            output=io.StringIO()
            with mock.patch("sys.stdin", io.StringIO(json.dumps(payload))), redirect_stdout(output):
                collector_main_args = collector_main
                # Exercise the actual CLI parser and stdin contract.
                with mock.patch("sys.argv", ["status_collector", "--db", str(path), "--observation-stdin"]):
                    collector_main_args()
            result=json.loads(output.getvalue())
            self.assertEqual("unknown", result["reconciliation"]["state"])
            self.assertIn("reconciliation_success_stale", result["errors"])
            self.assertTrue(result["boot"]["enabled"])

    def test_stale_and_failed_observations_are_independent_of_db_activity(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"db"; db=sqlite3.connect(p)
            db.executescript("CREATE TABLE supervisors(id TEXT); CREATE TABLE tasks(id TEXT,status TEXT,updated REAL); INSERT INTO tasks VALUES('x','running',999);")
            db.commit(); db.close()
            s=collect_status(p,{"state":"failed","boot_enabled":False,"observed_at":900},reconciliation_observation={"state":"failed","observed_at":900},now=1000,stale_after_seconds=50)
            self.assertEqual("failed",s["service"]["state"])
            self.assertEqual("stale",s["service"]["freshness"])
            self.assertEqual("failed",s["reconciliation"]["state"])
            self.assertEqual(999,s["database"]["last_mutation_at"])
            self.assertIn("service_stale",s["errors"])
            self.assertIsNone(s["boot"]["enabled"])


if __name__=="__main__": unittest.main()
