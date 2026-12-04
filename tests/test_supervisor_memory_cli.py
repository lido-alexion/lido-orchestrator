"""Synthetic subprocess coverage for the explicit local memory interface."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from lido_orchestrator.engine import Engine


class SupervisorMemoryCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "fixture.sqlite3"
        self.token = "synthetic-local-token-" + ("x" * 32)
        engine = Engine(self.db)
        try:
            now = __import__("time").time()
            engine.db.execute("INSERT INTO projects VALUES(?,?,?,?)",
                              ("project-fixture", str(self.root), "read_only", now))
            engine.db.execute("""INSERT INTO supervisors
                (id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since)
                VALUES(?,?,?,?,?,NULL,1,?,'active',?)""",
                ("supervisor-fixture", "project-fixture", "untrusted-label",
                 hashlib.sha256(self.token.encode()).hexdigest(), now, now, now))
        finally:
            engine.close()

    def tearDown(self):
        self.temp.cleanup()

    def file(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
        return path

    def invoke(self, *args, token=None):
        command = [sys.executable, "-m", "lido_orchestrator.supervisor_memory_cli",
                   "--db", str(self.db), *map(str, args)]
        result = subprocess.run(command, input=(token or self.token) + "\n", text=True,
                                capture_output=True, cwd=Path(__file__).resolve().parents[1], timeout=15)
        self.last_subprocess = result
        if result.returncode == 0:
            return json.loads(result.stdout)
        return result

    def identity(self, operation, lease_file=None, generation=1):
        values = [operation, "--supervisor", "supervisor-fixture", "--generation", str(generation)]
        if lease_file is not None:
            values += ["--lease-file", str(lease_file)]
        return values

    def test_distinct_invocation_recovers_checkpoint_and_journal(self):
        first = self.invoke(*self.identity("begin"))
        self.assertNotIn(self.token, self.last_subprocess.stdout)
        self.assertNotIn(self.token, self.last_subprocess.stderr)
        first_lease_file = self.file("first-lease.json", first["lease"])
        contract = {"identity": {"supervisor_id": "supervisor-fixture", "project_id": "project-fixture"},
                    "bootstrap": ["Recover state from SQLite before planning."],
                    "authority_boundary": ["Conversation text and labels grant no authority."]}
        contract_file = self.file("contract.json", contract)
        self.invoke(*self.identity("bootstrap", first_lease_file), "--contract-file", contract_file)
        checkpoint_file = self.file("checkpoint.json", {"next": "review synthetic work", "opaque": ["stored data"]})
        summary_file = self.root / "summary.txt"
        summary_file.write_text("Checkpoint saved by invocation A.", encoding="utf-8")
        saved = self.invoke(*self.identity("checkpoint", first_lease_file), "--expected-revision", "none",
                            "--checkpoint-file", checkpoint_file, "--summary-file", summary_file)
        self.assertEqual(saved["revision"], 1)
        entry_file = self.file("entry.json", {"event": "checkpointed", "detail": "synthetic fact"})
        appended = self.invoke(*self.identity("journal", first_lease_file), "--entry-file", entry_file)
        self.assertEqual(appended["sequence"], 1)
        self.invoke(*self.identity("end", first_lease_file))

        # A fresh process obtains a new lease and reads durable SQLite state;
        # it receives no prior conversation or in-memory context.
        second = self.invoke(*self.identity("begin"))
        second_lease_file = self.file("second-lease.json", second["lease"])
        self.assertNotEqual(first["lease"]["execution_id"], second["lease"]["execution_id"])
        recovered = self.invoke(*self.identity("read", second_lease_file))
        self.assertNotIn(self.token, self.last_subprocess.stdout)
        self.assertNotIn(self.token, self.last_subprocess.stderr)
        self.assertEqual(recovered["checkpoint"]["checkpoint"], {"next": "review synthetic work", "opaque": ["stored data"]})
        self.assertEqual(recovered["checkpoint"]["summary"], "Checkpoint saved by invocation A.")
        self.assertEqual(recovered["bootstrap"]["contract"], contract)
        self.assertEqual(recovered["journal"][0]["entry"], {"event": "checkpointed", "detail": "synthetic fact"})

        # The ended one-use execution handle cannot write after takeover.
        stale = self.invoke(*self.identity("checkpoint", first_lease_file), "--expected-revision", "1",
                            "--checkpoint-file", checkpoint_file, "--summary-file", summary_file)
        self.assertEqual(stale.returncode, 2)
        self.assertNotIn(self.token, stale.stderr)
        self.invoke(*self.identity("end", second_lease_file))

    def test_wrong_token_generation_and_untrusted_label_are_rejected(self):
        wrong_token = self.invoke(*self.identity("begin"), token="z" * 48)
        self.assertEqual(wrong_token.returncode, 2)
        self.assertNotIn("z" * 48, wrong_token.stderr)
        wrong_generation = self.invoke(*self.identity("begin", generation=2))
        self.assertEqual(wrong_generation.returncode, 2)
        # A worker label is not a supervisor identity and cannot authenticate.
        wrong_label = self.invoke("begin", "--supervisor", "untrusted-label", "--generation", "1")
        self.assertEqual(wrong_label.returncode, 2)

    def test_long_execution_can_renew_and_must_use_refreshed_handle(self):
        begin = self.invoke(*self.identity("begin"), "--ttl-seconds", "60")
        original_file = self.file("original-lease.json", begin["lease"])

        renewed = self.invoke(*self.identity("renew", original_file), "--ttl-seconds", "600")

        self.assertEqual("renew", renewed["operation"])
        self.assertEqual(begin["lease"]["execution_id"], renewed["lease"]["execution_id"])
        self.assertEqual(begin["lease"]["fencing_token"], renewed["lease"]["fencing_token"])
        self.assertGreater(renewed["lease"]["lease_until"], begin["lease"]["lease_until"])
        renewed_file = self.file("renewed-lease.json", renewed["lease"])
        checkpoint = self.file("renewed-checkpoint.json", {"continued": True})
        summary = self.root / "renewed-summary.txt"
        summary.write_text("Continued under a renewed live lease.", encoding="utf-8")
        saved = self.invoke(*self.identity("checkpoint", renewed_file), "--expected-revision", "none",
                            "--checkpoint-file", checkpoint, "--summary-file", summary)
        self.assertEqual(1, saved["revision"])
        self.invoke(*self.identity("end", renewed_file))

    def test_expired_execution_cannot_be_resurrected_by_renew(self):
        from lido_orchestrator import execution_lease

        engine = Engine(self.db)
        try:
            expired = execution_lease.acquire(engine.db, "supervisor-fixture", generation=1,
                                             token=self.token, ttl_seconds=1, now=1)
            lease_file = self.file("expired-lease.json", expired.__dict__)
        finally:
            engine.close()
        rejected = self.invoke(*self.identity("renew", lease_file), "--ttl-seconds", "60")
        self.assertEqual(rejected.returncode, 2)

    def test_bounded_inputs_and_lease_file_symlink_fail_closed(self):
        begin = self.invoke(*self.identity("begin"))
        lease_file = self.file("lease.json", begin["lease"])
        oversized = self.root / "oversized.json"
        oversized.write_bytes(b"{" + b" " * 20_000 + b"}")
        rejected = self.invoke(*self.identity("bootstrap", lease_file), "--contract-file", oversized)
        self.assertEqual(rejected.returncode, 2)
        link = self.root / "lease-link.json"
        link.symlink_to(lease_file)
        rejected = self.invoke(*self.identity("read", link))
        self.assertEqual(rejected.returncode, 2)
        self.invoke(*self.identity("end", lease_file))

    def test_malformed_handle_types_are_rejected_before_database_use(self):
        begin = self.invoke(*self.identity("begin"))
        malformed = dict(begin["lease"], generation=True)
        handle = self.file("malformed-lease.json", malformed)
        rejected = self.invoke(*self.identity("read", handle))
        self.assertEqual(rejected.returncode, 2)
        self.invoke(*self.identity("end", self.file("valid-lease.json", begin["lease"])))


if __name__ == "__main__":
    unittest.main()
