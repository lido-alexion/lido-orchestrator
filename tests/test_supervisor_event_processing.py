"""Synthetic evidence tests for consumed-event to approved-successor completion."""
from __future__ import annotations

import hashlib
import contextlib
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from lido_orchestrator.cli import main
from lido_orchestrator.engine import Engine


SUPERVISOR = "fixture-beta"
GENERATION = 1
RECIPIENT = "beta+fixture@example.invalid"
TOKEN = "synthetic-processing-route-token-0000001"
SOURCE_EVENT = "fixture-original-wake-event-001"


class SupervisorEventProcessingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="lido-processing-evidence-")
        self.root = Path(self.temp.name)
        self.db = self.root / "fixture.sqlite3"
        self.now = time.time()
        self.engine = self._open()
        self.engine.register_project("fixture-project", str(self.root), read_only=True)
        self.engine.register_supervisor(SUPERVISOR, "fixture-project", "fixture-worker",
            token_hash=hashlib.sha256(TOKEN.encode()).hexdigest(), responsibilities=[
                {"repository": "https://github.com/synthetic-999999/fixture-999999",
                 "issue": 42, "description": "synthetic responsibility"}])
        self.engine.bind_supervisor_recipient(SUPERVISOR, RECIPIENT, actor="fixture-operator")
        self.source_task = self.engine.submit("fixture-project", "Synthetic source worker task.",
            approval_required=False, read_only=True, max_attempts=1, supervisor_id=SUPERVISOR,
            workflow_budget=4, workflow_max_depth=2)
        self._running(self.source_task, 1)
        self.assertTrue(self.engine.ingest_event(SOURCE_EVENT, self.source_task, "completed",
            {"attempt": 1, "decision": "continue"}, reconcile=False))
        self._deliver(SOURCE_EVENT)
        self.engine.consume_supervisor_worker_event(SUPERVISOR, SOURCE_EVENT,
            generation=GENERATION, recipient=RECIPIENT, token=TOKEN)

    def tearDown(self):
        self.engine.close()
        self.temp.cleanup()

    def _open(self):
        return Engine(self.db, dry_run=True, clock=lambda: self.now,
            supervisor_stale_seconds=3600, supervisor_inactive_seconds=7200,
            supervisor_orphan_seconds=14400)

    def _running(self, task_id, attempt):
        self.engine.db.execute("UPDATE tasks SET status='running',attempts=?,lease_owner='fixture',lease_until=? WHERE id=?",
                               (attempt, self.now + 300, task_id))

    def _deliver(self, event_id):
        self.engine.db.execute("UPDATE outbox SET delivered=?,delivered_recipient=?,attempts=1 WHERE id=?",
            (self.now, RECIPIENT, "worker:" + event_id))

    def _successor(self, *, approve=True, actor="fixture-independent-reviewer"):
        task_id = self.engine.submit("fixture-project", "Synthetic harmless successor inspection.",
            approval_required=True, read_only=True, max_attempts=1, parent_task_id=self.source_task)
        if approve:
            self.engine.approve(task_id, actor=actor)
        self._running(task_id, 1)
        callback_id = "fixture-successor-callback-" + task_id
        self.assertTrue(self.engine.ingest_event(callback_id, task_id, "completed",
            {"attempt": 1, "decision": "continue"}, reconcile=False))
        return task_id, callback_id

    def _confirm(self, event=SOURCE_EVENT, successor=None, *, generation=GENERATION,
                 recipient=RECIPIENT, token=TOKEN):
        return self.engine.confirm_supervisor_event_processing(SUPERVISOR, event, successor,
            generation=generation, recipient=recipient, token=token)

    def test_records_exact_original_event_approved_child_attempt_and_inbox_readback(self):
        child, callback = self._successor()
        self.assertEqual(0, self.engine.db.execute(
            "SELECT count(*) FROM consumed_receipt_events WHERE event_id=?", (callback,)).fetchone()[0],
            "the successor event has not been separately consumed")
        before_approvals = self.engine.db.execute(
            "SELECT count(*) FROM audit WHERE action='task_approved'").fetchone()[0]
        before_intents = self.engine.db.execute("SELECT count(*) FROM dispatch_intents").fetchone()[0]
        result = self._confirm(successor=child)
        self.assertEqual({"state": "confirmed", "event_id": SOURCE_EVENT,
            "supervisor_id": SUPERVISOR, "generation": GENERATION,
            "successor_task_id": child, "callback_event_id": callback, "attempt": 1,
            "approval_audit_present": True, "outcome": "completed",
            "recorded": self.now, "provider_authenticated": False, "task_authority": False}, result)
        self.assertEqual(before_approvals, self.engine.db.execute(
            "SELECT count(*) FROM audit WHERE action='task_approved'").fetchone()[0])
        self.assertEqual(before_intents, self.engine.db.execute(
            "SELECT count(*) FROM dispatch_intents").fetchone()[0])
        self.assertEqual(1, self.engine.db.execute(
            "SELECT count(*) FROM supervisor_event_processing WHERE event_id=?", (SOURCE_EVENT,)).fetchone()[0])
        inbox = self.engine.supervisor_notification_inbox(SUPERVISOR, generation=GENERATION,
            token=TOKEN, limit=20)
        original = next(n for n in inbox["notifications"] if n.get("event_id") == SOURCE_EVENT)
        self.assertTrue(original["processing_confirmed"])
        self.assertEqual({"successor_task_id": child, "callback_event_id": callback,
            "attempt": 1, "outcome": "completed",
            "recorded": self.now}, original["processing_outcome"])
        self.assertFalse(inbox["task_authority"])
        self.assertFalse(inbox["processing_confirmed"])
        self.assertNotIn("approver", json.dumps(original["processing_outcome"]))

    def test_confirmation_is_idempotent_but_cannot_rebind_original_event(self):
        child, _ = self._successor()
        first = self._confirm(successor=child)
        second = self._confirm(successor=child)
        self.assertEqual("confirmed", first["state"])
        self.assertEqual("already_confirmed", second["state"])
        other = self.engine.submit("fixture-project", "Another independently approved child.",
            approval_required=True, read_only=True, parent_task_id=self.source_task)
        self.engine.approve(other, actor="fixture-independent-reviewer")
        self._running(other, 1)
        self.engine.ingest_event("fixture-successor-callback-" + other, other, "completed",
            {"attempt": 1, "decision": "continue"}, reconcile=False)
        with self.assertRaisesRegex(ValueError, "different processing evidence"):
            self._confirm(successor=other)

    def test_wrong_generation_recipient_identity_and_parent_are_rejected(self):
        child, _ = self._successor()
        for args in ({"generation": GENERATION + 1},
                     {"recipient": "beta+decoy@example.invalid"},
                     {"token": "wrong-route-token-with-valid-length-00000"}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self._confirm(successor=child, **args)
        wrong_parent = self.engine.submit("fixture-project", "Unrelated synthetic task.",
            approval_required=True, read_only=True, supervisor_id=SUPERVISOR)
        self.engine.approve(wrong_parent, actor="fixture-independent-reviewer")
        self._running(wrong_parent, 1)
        self.engine.ingest_event("fixture-unrelated-callback-001", wrong_parent, "completed",
            {"attempt": 1, "decision": "stop"}, reconcile=False)
        with self.assertRaisesRegex(ValueError, "completed child"):
            self._confirm(successor=wrong_parent)
        self.assertEqual(0, self.engine.db.execute(
            "SELECT count(*) FROM supervisor_event_processing").fetchone()[0])

    def test_requires_consumption_and_separate_audited_approval(self):
        child, _ = self._successor()
        self.engine.db.execute("DELETE FROM consumed_receipt_events WHERE event_id=?", (SOURCE_EVENT,))
        with self.assertRaisesRegex(ValueError, "not consumed"):
            self._confirm(successor=child)
        self.engine.db.execute("INSERT INTO consumed_receipt_events VALUES(?,?)", (SOURCE_EVENT, self.now))
        unapproved, _ = self._successor(actor=SUPERVISOR)
        with self.assertRaisesRegex(ValueError, "separate audited approval"):
            self._confirm(successor=unapproved)

    def test_requires_unique_current_nonstale_terminal_callback(self):
        child, callback = self._successor()
        self.engine.ingest_event("fixture-stale-successor-callback", child, "completed",
            {"attempt": 1, "decision": "continue"}, reconcile=False)
        stale = json.dumps({"event_id": "fixture-stale-successor-callback",
                            "kind": "completed", "attempt": 1, "current_attempt": 1})
        self.engine.db.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
            (self.now, "worker_event_stale", child, stale))
        self.assertEqual("confirmed", self._confirm(successor=child)["state"])
        self.assertEqual(callback, self.engine.db.execute(
            "SELECT callback_event_id FROM supervisor_event_processing WHERE event_id=?",
            (SOURCE_EVENT,)).fetchone()[0])

    def test_approval_must_precede_terminal_callback(self):
        child, _ = self._successor()
        self.engine.db.execute("UPDATE audit SET at=? WHERE action='task_approved' AND entity_id=?",
                               (self.now + 1, child))
        with self.assertRaisesRegex(ValueError, "approval does not precede"):
            self._confirm(successor=child)

    def test_failed_or_needs_review_successor_never_confirms_completion(self):
        child = self.engine.submit("fixture-project", "Synthetic failing successor.",
            approval_required=True, read_only=True, max_attempts=1, parent_task_id=self.source_task)
        self.engine.approve(child, actor="fixture-independent-reviewer")
        self._running(child, 1)
        self.engine.ingest_event("fixture-successor-failure", child, "failed",
            {"attempt": 1, "error": "synthetic failure"}, reconcile=False)
        self.assertEqual("needs_review", self.engine.get_task(child)["status"])
        with self.assertRaisesRegex(ValueError, "completed child"):
            self._confirm(successor=child)
        self.assertEqual(0, self.engine.db.execute(
            "SELECT count(*) FROM supervisor_event_processing").fetchone()[0])

    def test_cli_reads_token_from_stdin_and_returns_only_sanitized_evidence(self):
        child, _ = self._successor()
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), patch("sys.stdin", io.StringIO(TOKEN + "\n")):
            main(["--db", str(self.db), "supervisor", "confirm-processing", SUPERVISOR,
                  SOURCE_EVENT, child, "--generation", str(GENERATION), "--recipient", RECIPIENT])
        output = stdout.getvalue()
        self.assertIn('"state": "confirmed"', output)
        self.assertIn(SOURCE_EVENT, output)
        self.assertNotIn(TOKEN, output)
        self.assertNotIn("Synthetic harmless successor", output)
        self.assertNotIn("fixture-independent-reviewer", output)

    def test_ambiguous_duplicate_completion_callbacks_fail_closed(self):
        child, _ = self._successor()
        self.engine.db.execute("INSERT INTO events VALUES(?,?,?,?,?)",
            ("fixture-ambiguous-callback", child, "completed",
             json.dumps({"attempt": 1, "decision": "continue"}), self.now))
        with self.assertRaisesRegex(ValueError, "unique accepted terminal"):
            self._confirm(successor=child)
        self.assertEqual(0, self.engine.db.execute(
            "SELECT count(*) FROM supervisor_event_processing").fetchone()[0])

    def test_two_connections_racing_record_one_durable_identical_outcome(self):
        child, _ = self._successor()
        barrier = threading.Barrier(2)
        def confirm(_):
            engine = self._open()
            try:
                barrier.wait(timeout=5)
                return engine.confirm_supervisor_event_processing(SUPERVISOR, SOURCE_EVENT, child,
                    generation=GENERATION, recipient=RECIPIENT, token=TOKEN)["state"]
            finally:
                engine.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            states = list(pool.map(confirm, range(2)))
        self.assertCountEqual(["confirmed", "already_confirmed"], states)
        self.assertEqual(1, self.engine.db.execute(
            "SELECT count(*) FROM supervisor_event_processing WHERE event_id=?", (SOURCE_EVENT,)).fetchone()[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
