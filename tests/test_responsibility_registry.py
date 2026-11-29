import hashlib
import tempfile
import threading
import unittest
import contextlib
import io
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

from lido_orchestrator.engine import Engine


class ResponsibilityRegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "fixture.sqlite3")
        self.project = Path(self.tmp.name) / "project"
        self.project.mkdir()
        self.e = Engine(self.db, clock=lambda: 1000.0)
        self.e.register_project("p", str(self.project))

    def tearDown(self):
        self.e.close()
        self.tmp.cleanup()

    def enroll(self, sid, token, declarations):
        self.e.register_supervisor(sid, "p", sid, token_hash=hashlib.sha256(token.encode()).hexdigest(), responsibilities=declarations)

    def test_normalized_aliases_and_multi_work(self):
        self.enroll("one", "a" * 40, [
            {"repository": "https://GitHub.com/Org/Repo.git/", "issue": "0042", "description": "Issue"},
            {"project": "Alpha", "work_id": "Release-X", "description": "Release"},
        ])
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.enroll("two", "b" * 40, [{"repository": "https://github.com/org/repo", "issue": 42, "description": "Alias"}])
        self.assertEqual(len(self.e.list_responsibilities()), 2)

    def test_invalid_or_ambiguous_declaration_shapes_fail_closed(self):
        invalid = [
            {"project":"p","work_id":"bad id","description":"bad"},
            {"project":"p","work_id":"work","description":"bad","repository":"https://github.com/a/b"},
            {"repository":"https://github.com/a/repo?redirect=1","issue":1,"description":"bad"},
            {"repository":"https://user:pass@github.com/a/repo","issue":1,"description":"bad"},
            {"repository":"https://github.com/a/repo","issue":0,"description":"bad"},
        ]
        for declaration in invalid:
            with self.subTest(declaration=declaration), self.assertRaises(ValueError):
                self.e.normalize_responsibility(declaration)

    def test_partial_conflict_rolls_back_registration_and_all_claims(self):
        d1 = {"project": "p", "work_id": "one", "description": "one"}
        d2 = {"project": "p", "work_id": "two", "description": "two"}
        self.enroll("one", "a" * 40, [d1])
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.enroll("two", "b" * 40, [d2, d1])
        self.assertIsNone(self.e.db.execute("SELECT 1 FROM supervisors WHERE id='two'").fetchone())
        self.assertEqual([r["work_key"] for r in self.e.list_responsibilities()], ["work:p:one"])

    def test_concurrent_claims_have_single_winner(self):
        second = Engine(self.db, clock=lambda: 1000.0)
        barrier = threading.Barrier(2)
        results = []
        item = [{"project": "p", "work_id": "same", "description": "same"}]

        def run(engine, sid, token):
            barrier.wait()
            try:
                engine.register_supervisor(sid, "p", sid, token_hash=hashlib.sha256(token.encode()).hexdigest(), responsibilities=item)
                results.append("ok")
            except ValueError:
                results.append("conflict")

        a = threading.Thread(target=run, args=(self.e, "a", "a" * 40))
        b = threading.Thread(target=run, args=(second, "b", "b" * 40))
        a.start(); b.start(); a.join(); b.join(); second.close()
        self.assertCountEqual(results, ["ok", "conflict"])
        self.assertEqual(len(self.e.list_responsibilities()), 1)

    def test_legacy_inventory_and_explicit_transfer(self):
        self.e.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since) VALUES('legacy','p','legacy',?,1000,NULL,1,1000,'active',1000)", (hashlib.sha256(b"l" * 40).hexdigest(),))
        self.e.db.execute("INSERT INTO responsibility_legacy(supervisor_id,note,created) VALUES('legacy','pre-change operator inventory',1000)")
        self.assertEqual(self.e.responsibility_inventory()["legacy_unmapped"][0]["supervisor_id"], "legacy")
        with self.assertRaisesRegex(ValueError, "backfill"):
            self.enroll("premature", "p" * 40, [{"project":"p","work_id":"premature","description":"new"}])
        with self.assertRaisesRegex(ValueError, "every and only"):
            self.e.backfill_responsibilities({}, actor="admin")
        self.e.backfill_responsibilities({"legacy":[{"project":"p","work_id":"old-work","description":"reviewed legacy"}]}, actor="admin")
        item = {"project": "p", "work_id": "recover", "description": "reviewed"}
        self.enroll("target", "t" * 40, [item])
        # Simulate a previously owned suspended responsibility; transfer is explicit and fenced.
        self.e.supervisor_lifecycle("legacy", action="suspend", actor="admin")
        key = "work:p:old-work"
        result = self.e.transfer_responsibility(key, "target", expected_owner="legacy", expected_generation=1, actor="admin")
        self.assertEqual(result["to"], "target")
        with self.assertRaisesRegex(ValueError, "stale"):
            self.e.transfer_responsibility(key, "target", expected_owner="legacy", expected_generation=1, actor="admin")
        self.assertEqual(self.e.db.execute("SELECT action FROM responsibility_history WHERE work_key=? ORDER BY id DESC LIMIT 1", (key,)).fetchone()[0], "transfer")

    def test_existing_database_migration_marks_legacy_without_guessing(self):
        token_hash = hashlib.sha256(b"m" * 40).hexdigest()
        self.e.register_supervisor("prechange", "p", "legacy-label", token_hash=token_hash, responsibilities=[{"project":"p","work_id":"prechange","description":"fixture"}])
        task = self.e.submit("p", "preserve existing task", supervisor_id="prechange")
        before_task = dict(self.e.db.execute("SELECT * FROM tasks WHERE id=?", (task,)).fetchone())
        before_audit = self.e.db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        self.e.db.execute("DELETE FROM responsibilities WHERE supervisor_id='prechange'")
        self.e.db.execute("DELETE FROM responsibility_owners WHERE supervisor_id='prechange'")
        self.e.db.execute("DELETE FROM responsibility_history WHERE supervisor_id='prechange'")
        self.e.db.execute("DELETE FROM responsibility_legacy WHERE supervisor_id='prechange'")
        self.e.close()
        self.e = Engine(self.db, clock=lambda: 1000.0)
        inventory = self.e.responsibility_inventory()
        self.assertEqual([r["supervisor_id"] for r in inventory["legacy_unmapped"]], ["prechange"])
        self.assertEqual(inventory["responsibilities"], [])
        sup = self.e.db.execute("SELECT token_hash,generation FROM supervisors WHERE id='prechange'").fetchone()
        self.assertEqual((token_hash, 1), (sup["token_hash"], sup["generation"]))
        self.assertEqual(before_task, dict(self.e.db.execute("SELECT * FROM tasks WHERE id=?", (task,)).fetchone()))
        self.assertEqual(before_audit, self.e.db.execute("SELECT COUNT(*) FROM audit").fetchone()[0])

    def test_disposable_legacy_mapping_workflow_through_real_cli(self):
        digest = hashlib.sha256(b"legacy-fixture-token" * 2).hexdigest()
        for sid in ("legacy-work", "legacy-empty"):
            self.e.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created,revoked) VALUES(?,?,?,?,1000,NULL)",
                              (sid, "p", "fixture-label", digest))
        self.e.close()
        cli = [sys.executable, "-m", "lido_orchestrator", "--db", self.db]
        inventory = subprocess.run(cli + ["supervisor", "responsibilities"], check=True,
                                   capture_output=True, text=True)
        self.assertEqual({"legacy-empty", "legacy-work"},
                         {row["supervisor_id"] for row in json.loads(inventory.stdout)["legacy_unmapped"]})
        mapping = '{"legacy-empty":[],"legacy-work":[{"project":"p","work_id":"reviewed-42","description":"Reviewed synthetic assignment"}]}'
        subprocess.run(cli + ["supervisor", "responsibility-backfill", "--actor", "fixture-admin",
                              "--mapping", mapping], check=True, capture_output=True, text=True)
        self.e = Engine(self.db, clock=lambda: 1000.0)
        inventory = self.e.responsibility_inventory()
        self.assertEqual([], inventory["legacy_unmapped"])
        self.assertEqual({"legacy-empty", "legacy-work"},
                         {row["supervisor_id"] for row in inventory["legacy_reviewed"]})
        self.assertEqual("legacy-work", inventory["responsibilities"][0]["owner_id"])

    def test_reopen_does_not_reclassify_declared_registration_as_legacy(self):
        self.enroll("declared", "d" * 40, [{"project":"p","work_id":"declared","description":"explicit"}])
        self.e.close()
        self.e = Engine(self.db, clock=lambda: 1000.0)
        self.assertEqual([], self.e.responsibility_inventory()["legacy_unmapped"])
        self.enroll("next", "n" * 40, [{"project":"p","work_id":"next","description":"explicit"}])
        self.assertEqual(2, len(self.e.list_responsibilities()))

    def test_generation_fenced_authenticated_change(self):
        token = "a" * 40
        self.enroll("one", token, [{"project":"p","work_id":"one","description":"initial"}])
        declaration = {"project":"p","work_id":"one","description":"changed"}
        with self.assertRaisesRegex(ValueError, "authentication or generation"):
            self.e.change_responsibility("one", token=token, generation=0, action="update", responsibility=declaration)
        self.e.change_responsibility("one", token=token, generation=1, action="update", responsibility=declaration)
        self.assertEqual(self.e.list_responsibilities()[0]["description"], "changed")

    def test_engine_api_rejects_missing_or_null_declarations(self):
        for declaration in (None, []):
            with self.assertRaisesRegex(ValueError, "declaration"):
                self.e.register_supervisor("missing", "p", "label", token_hash=hashlib.sha256(b"x" * 40).hexdigest(), responsibilities=declaration)
        self.assertIsNone(self.e.db.execute("SELECT 1 FROM supervisors WHERE id='missing'").fetchone())

    def test_authenticated_cli_registration_and_atomic_batch(self):
        from lido_orchestrator.cli import main
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            main(["--db", self.db, "supervisor", "register", "cli", "p", "cli-worker",
                  "--responsibilities", '[{"project":"p","work_id":"cli-one","description":"one"}]',
                  "--trusted-local"])
        registration = json.loads(output.getvalue())
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch("sys.stdin", io.StringIO(registration["route_token_once"] + "\n")):
            main(["--db", self.db, "supervisor", "responsibility-batch", "cli", "--generation", "1",
                  "--changes", '[{"action":"add","responsibility":{"project":"p","work_id":"cli-two","description":"two"}}]'])
        result = json.loads(output.getvalue())
        self.assertEqual("work:p:cli-two", result["changes"][0]["work_key"])
        self.assertEqual(2, len(self.e.db.execute("SELECT * FROM responsibilities WHERE supervisor_id='cli'").fetchall()))

    def test_takeover_rolls_registry_generation_and_fences_old_token(self):
        token = "q" * 40
        self.enroll("one", token, [{"project":"p","work_id":"owned","description":"owned"}])
        self.e.supervisor_lifecycle("one", action="takeover", actor="admin", token_hash=hashlib.sha256(b"r" * 40).hexdigest())
        row = self.e.list_responsibilities()[0]
        self.assertEqual((2, 2), (row["generation"], row["owner_generation"]))
        with self.assertRaisesRegex(ValueError, "authentication or generation"):
            self.e.change_responsibility("one", token=token, generation=1, action="update", responsibility={"project":"p","work_id":"owned","description":"stale"})

    def test_multi_work_changes_are_atomic_and_report_all_conflicts(self):
        token = "a" * 40
        self.enroll("one", token, [{"project":"p","work_id":"one","description":"one"}])
        self.enroll("two", "b" * 40, [
            {"project":"p","work_id":"two","description":"two"},
            {"project":"p","work_id":"three","description":"three"},
        ])
        changes = [
            {"action":"update","responsibility":{"project":"p","work_id":"one","description":"changed"}},
            {"action":"add","responsibility":{"project":"p","work_id":"two","description":"collision A"}},
            {"action":"add","responsibility":{"project":"p","work_id":"three","description":"collision B"}},
        ]
        with self.assertRaisesRegex(ValueError, "conflict") as caught:
            self.e.change_responsibilities("one", token=token, generation=1, changes=changes)
        self.assertIn("work:p:two", str(caught.exception))
        self.assertIn("work:p:three", str(caught.exception))
        self.assertEqual("one", next(r for r in self.e.list_responsibilities() if r["work_key"] == "work:p:one")["description"])

    def test_authenticated_release_keeps_history_and_allows_new_claim(self):
        token = "r" * 40
        item = {"project":"p","work_id":"released","description":"released"}
        self.enroll("one", token, [item])
        self.e.change_responsibility("one", token=token, generation=1, action="remove", responsibility=item)
        self.assertIsNone(self.e.db.execute("SELECT 1 FROM responsibility_owners WHERE work_key='work:p:released'").fetchone())
        self.assertEqual("remove", self.e.db.execute("SELECT action FROM responsibility_history WHERE supervisor_id='one' ORDER BY id DESC LIMIT 1").fetchone()[0])
        self.enroll("two", "t" * 40, [item])

    def test_completion_retains_claim_and_blocks_implicit_reassignment(self):
        token = "c" * 40
        self.enroll("completed", token, [{"project":"p","work_id":"retained","description":"Still owned"}])
        self.e.supervisor_lifecycle("completed", action="complete", actor="admin")
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.enroll("replacement", "x" * 40, [{"project":"p","work_id":"retained","description":"Must not take over"}])
        with self.assertRaisesRegex(ValueError, "active supervisor lease"):
            self.e.change_responsibility("completed", token=token, generation=1, action="remove",
                responsibility={"project":"p","work_id":"retained","description":"release"})
        self.assertEqual("completed", self.e.responsibility_inventory()["responsibilities"][0]["lifecycle"])

    def test_transfer_requires_effectively_expired_source_and_live_target(self):
        self.enroll("source", "s" * 40, [{"project":"p","work_id":"owned","description":"owned"}])
        self.enroll("target", "t" * 40, [{"project":"p","work_id":"other","description":"other"}])
        with self.assertRaisesRegex(ValueError, "can still renew"):
            self.e.transfer_responsibility("work:p:owned", "target", expected_owner="source", expected_generation=1, actor="admin")
        self.e.clock = lambda: 1000.0 + self.e.supervisor_stale_seconds + 1
        self.e.supervisor_heartbeat("target", token="t" * 40, generation=1)
        with self.assertRaisesRegex(ValueError, "can still renew"):
            self.e.transfer_responsibility("work:p:owned", "target", expected_owner="source", expected_generation=1, actor="admin")
        self.e.clock = lambda: 1000.0 + self.e.supervisor_inactive_seconds + 1
        self.e.supervisor_heartbeat("target", token="t" * 40, generation=1)
        self.e.transfer_responsibility("work:p:owned", "target", expected_owner="source", expected_generation=1, actor="admin")

    def test_backfill_is_atomic_on_collision_and_reopen_does_not_duplicate(self):
        for sid in ("legacy-a", "legacy-b"):
            self.e.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since) VALUES(?, 'p', ?, ?, 1000,NULL,1,1000,'active',1000)", (sid,sid,hashlib.sha256(sid.encode()).hexdigest()))
            self.e.db.execute("INSERT INTO responsibility_legacy(supervisor_id,note,created) VALUES(?,'legacy',1000)", (sid,))
        declaration = [{"project":"p","work_id":"same","description":"same"}]
        with self.assertRaisesRegex(ValueError, "overlapping"):
            self.e.backfill_responsibilities({"legacy-a":declaration,"legacy-b":declaration}, actor="admin")
        self.assertEqual(0, self.e.db.execute("SELECT COUNT(*) FROM responsibility_owners").fetchone()[0])
        self.e.close()
        self.e = Engine(self.db, clock=lambda: 1000.0)
        self.assertEqual(2, self.e.db.execute("SELECT COUNT(*) FROM responsibility_legacy WHERE inventory_state='unmapped'").fetchone()[0])


if __name__ == "__main__":
    unittest.main()
