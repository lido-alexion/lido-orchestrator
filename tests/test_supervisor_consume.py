"""Synthetic tests for authenticated, one-use local worker-event consumption."""
from __future__ import annotations

import contextlib
import hashlib
import hmac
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
from lido_orchestrator.smtp_delivery import make_receipt


SUPERVISOR = "fixture-beta"
GENERATION = 1
RECIPIENT = "beta+fixture@example.invalid"
TOKEN = "synthetic-route-token-for-consume-tests-0001"
EVENT_ID = "fixture-worker-event-0001"


class SupervisorConsumeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="lido-supervisor-consume-")
        self.root = Path(self.temp.name)
        self.db = self.root / "fixture.sqlite3"
        self.now = time.time()
        self.engine = self._open_engine()
        self.engine.register_project("fixture-project", str(self.root), read_only=True)
        self.engine.register_supervisor(SUPERVISOR, "fixture-project", "fixture-worker",
            token_hash=hashlib.sha256(TOKEN.encode()).hexdigest(), responsibilities=[
                {"repository": "https://github.com/synthetic-999999/fixture-999999",
                 "issue": 42, "description": "synthetic responsibility"}])
        self.engine.bind_supervisor_recipient(SUPERVISOR, RECIPIENT, actor="fixture-operator")
        self.task_id = self.engine.submit("fixture-project", "Inspect harmless synthetic fixture metadata.",
            approval_required=False, read_only=True, max_attempts=1,
            supervisor_id=SUPERVISOR, workflow_budget=1, workflow_max_depth=0)
        self.engine.db.execute("UPDATE tasks SET status='running',attempts=1,lease_owner='fixture',lease_until=? WHERE id=?",
                               (self.now + 300, self.task_id))
        self.assertTrue(self.engine.ingest_event(EVENT_ID, self.task_id, "completed",
            {"attempt": 1, "decision": "stop", "summary": "synthetic only"}, reconcile=False))
        self.engine.db.execute("UPDATE outbox SET delivered=?,delivered_recipient=?,attempts=1 WHERE id=?",
                               (self.now, RECIPIENT, "worker:" + EVENT_ID))

    def tearDown(self):
        self.engine.close()
        self.temp.cleanup()

    def _open_engine(self):
        return Engine(self.db, dry_run=True, clock=lambda: self.now,
                      supervisor_stale_seconds=3600,
                      supervisor_inactive_seconds=7200,
                      supervisor_orphan_seconds=14400)

    def _consume(self, *, supervisor=SUPERVISOR, event=EVENT_ID,
                 generation=GENERATION, recipient=RECIPIENT, token=TOKEN):
        return self.engine.consume_supervisor_worker_event(supervisor, event,
            generation=generation, recipient=recipient, token=token)

    def test_consumes_exact_delivered_event_and_returns_no_payload_or_secret(self):
        result = self._consume()
        self.assertEqual({"state": "consumed", "supervisor_id": SUPERVISOR,
            "generation": GENERATION, "event_id": EVENT_ID,
            "event_type": "worker.supervisor_decision", "task_id": self.task_id,
            "callback_kind": "completed", "attempt": 1, "task_status": "succeeded",
            "recipient": RECIPIENT, "provider_authenticated": False,
            "task_authority": False, "task_approved": False}, result)
        serialized = json.dumps(result)
        self.assertNotIn(TOKEN, serialized)
        self.assertNotIn("synthetic only", serialized)
        with self.assertRaisesRegex(ValueError, "replay"):
            self._consume()
        self.assertEqual(1, self.engine.db.execute(
            "SELECT COUNT(*) FROM consumed_receipt_events WHERE event_id=?", (EVENT_ID,)).fetchone()[0])
        self.assertEqual("succeeded", self.engine.get_task(self.task_id)["status"])
        self.assertEqual(0, self.engine.db.execute(
            "SELECT COUNT(*) FROM dispatch_intents WHERE task_id=?", (self.task_id,)).fetchone()[0])
        self.assertEqual(1, self.engine.db.execute(
            "SELECT COUNT(*) FROM tasks WHERE project_id='fixture-project'").fetchone()[0])

    def test_wrong_identity_generation_and_recipient_fail_without_consuming(self):
        for values in (
            {"supervisor": "fixture-alpha"},
            {"generation": GENERATION + 1},
            {"recipient": "alpha+fixture@example.invalid"},
            {"token": "wrong-route-token-with-valid-length-00000"},
        ):
            with self.subTest(values=values), self.assertRaises(ValueError):
                self._consume(**values)
        self.assertEqual(0, self.engine.db.execute(
            "SELECT COUNT(*) FROM consumed_receipt_events WHERE event_id=?", (EVENT_ID,)).fetchone()[0])

    def test_pending_wrong_recipient_rejects_and_explicit_secondary_binding_works(self):
        self.engine.db.execute("UPDATE outbox SET delivered=NULL WHERE id=?", ("worker:" + EVENT_ID,))
        with self.assertRaisesRegex(ValueError, "outbox delivery"):
            self._consume()
        self.engine.db.execute("UPDATE outbox SET delivered=?,delivered_recipient=? WHERE id=?",
            (self.now, "alpha+fixture@example.invalid", "worker:" + EVENT_ID))
        with self.assertRaisesRegex(ValueError, "outbox delivery"):
            self._consume()
        self.engine.db.execute("UPDATE outbox SET delivered_recipient=? WHERE id=?",
            (RECIPIENT, "worker:" + EVENT_ID))
        secondary = "beta+second@example.invalid"
        self.engine.bind_supervisor_recipient(SUPERVISOR, secondary, actor="fixture")
        with self.assertRaisesRegex(ValueError, "outbox delivery"):
            self._consume(recipient=secondary)
        self.assertEqual("consumed", self._consume()["state"])

    def test_failed_worker_callback_consumes_as_escalation(self):
        failed_task = self.engine.submit("fixture-project", "Synthetic failing callback.",
            approval_required=False, read_only=True, max_attempts=1,
            supervisor_id=SUPERVISOR, workflow_budget=1, workflow_max_depth=0)
        self.engine.db.execute("UPDATE tasks SET status='running',attempts=1,lease_owner='fixture',lease_until=? WHERE id=?",
                               (self.now + 300, failed_task))
        failed_event = "fixture-worker-failure-0001"
        self.assertTrue(self.engine.ingest_event(failed_event, failed_task, "failed",
            {"attempt": 1, "error": "synthetic failure"}, reconcile=False))
        self.engine.db.execute("UPDATE outbox SET delivered=?,delivered_recipient=?,attempts=1 WHERE id=?",
                               (self.now, RECIPIENT, "worker:" + failed_event))
        result = self.engine.consume_supervisor_worker_event(SUPERVISOR, failed_event,
            generation=GENERATION, recipient=RECIPIENT, token=TOKEN)
        self.assertEqual(("worker.escalation", "failed", 1, "needs_review"),
            (result["event_type"], result["callback_kind"], result["attempt"], result["task_status"]))
        self.assertFalse(result["task_authority"])

    def test_stale_callback_attempt_and_terminal_state_fail_closed(self):
        self.engine.db.execute("UPDATE events SET received=? WHERE id=?", (self.now - 901, EVENT_ID))
        with self.assertRaisesRegex(ValueError, "freshness"):
            self._consume()
        self.engine.db.execute("UPDATE events SET received=?,payload=? WHERE id=?",
            (self.now, json.dumps({"attempt": 2, "decision": "stop"}), EVENT_ID))
        with self.assertRaisesRegex(ValueError, "attempt"):
            self._consume()
        self.engine.db.execute("UPDATE events SET payload=? WHERE id=?",
            (json.dumps({"attempt": 1, "decision": "stop"}), EVENT_ID))
        self.engine.db.execute("UPDATE tasks SET status='needs_review' WHERE id=?", (self.task_id,))
        with self.assertRaisesRegex(ValueError, "terminal task state"):
            self._consume()

    def test_wrong_outbox_target_and_malformed_callback_decision_reject(self):
        self.engine.db.execute("UPDATE outbox SET target_recipient=? WHERE id=?",
            ("alpha+fixture@example.invalid", "worker:" + EVENT_ID))
        with self.assertRaisesRegex(ValueError, "outbox delivery"):
            self._consume()
        self.engine.db.execute("UPDATE outbox SET target_recipient=NULL WHERE id=?",
            ("worker:" + EVENT_ID,))
        self.engine.db.execute("UPDATE events SET payload=? WHERE id=?",
            (json.dumps({"attempt": 1, "decision": "dispatch-anyway"}), EVENT_ID))
        with self.assertRaisesRegex(ValueError, "decision is invalid"):
            self._consume()
        self.assertEqual(0, self.engine.db.execute(
            "SELECT COUNT(*) FROM consumed_receipt_events WHERE event_id=?", (EVENT_ID,)).fetchone()[0])

    def test_cli_uses_fixed_identity_arguments_and_route_token_only_on_stdin(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
             patch("sys.stdin", io.StringIO(TOKEN + "\n")):
            main(["--db", str(self.db), "supervisor", "consume", SUPERVISOR, EVENT_ID,
                  "--generation", str(GENERATION), "--recipient", RECIPIENT])
        output = stdout.getvalue()
        self.assertEqual("", stderr.getvalue())
        self.assertIn('"state": "consumed"', output)
        self.assertIn(EVENT_ID, output)
        self.assertNotIn(TOKEN, output)
        self.assertNotIn("synthetic only", output)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(["--db", str(self.db), "supervisor", "consume", SUPERVISOR, EVENT_ID,
                  "--generation", str(GENERATION), "--recipient", RECIPIENT])

    def test_two_concurrent_consumers_have_one_durable_winner(self):
        barrier = threading.Barrier(2)
        def consume_in_separate_engine(_):
            engine = self._open_engine()
            try:
                barrier.wait(timeout=5)
                return engine.consume_supervisor_worker_event(SUPERVISOR, EVENT_ID,
                    generation=GENERATION, recipient=RECIPIENT, token=TOKEN)["state"]
            except ValueError:
                return "rejected"
            finally:
                engine.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(consume_in_separate_engine, range(2)))
        self.assertCountEqual(["consumed", "rejected"], results)
        self.assertEqual(1, self.engine.db.execute(
            "SELECT COUNT(*) FROM consumed_receipt_events WHERE event_id=?", (EVENT_ID,)).fetchone()[0])

    def test_legacy_signed_receive_shares_the_same_event_replay_fence(self):
        self._consume()
        receipt_key = b"synthetic-receipt-key-for-tests-00001"[:32]
        issued = int(self.now)
        receipt = make_receipt(EVENT_ID, "worker.supervisor_decision", receipt_key,
                               recipient=RECIPIENT, now=issued)
        signature = hmac.new(TOKEN.encode(),
            f"{SUPERVISOR}\n{EVENT_ID}\nworker.supervisor_decision\n{issued}".encode(),
            hashlib.sha256).hexdigest()
        with self.assertRaisesRegex(ValueError, "replay"):
            self.engine.route_verified_supervisor_receipt(SUPERVISOR, EVENT_ID,
                recipient=RECIPIENT, receipt_token=receipt, receipt_key=receipt_key,
                issued=issued, signature=signature, token=TOKEN)


if __name__ == "__main__":
    unittest.main(verbosity=2)
