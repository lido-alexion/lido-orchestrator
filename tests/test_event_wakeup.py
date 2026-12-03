"""Offline integration of worker event, scoped SMTP receipt, and authorized follow-up."""
import hashlib
import hmac
import threading
import tempfile
import time
import unittest
import io
import json
import contextlib
import os
from email import message_from_string
from pathlib import Path
from unittest.mock import patch

from lido_orchestrator.engine import Engine
from lido_orchestrator.cli import _worker_event
from lido_orchestrator.smtp_delivery import SMTPOutboxAdapter, make_receipt, parse_config, verify_receipt


class EventWakeupIntegrationTests(unittest.TestCase):
    def test_callback_smtp_requires_explicit_codex_and_smtp_gates(self):
        from lido_orchestrator.cli import main
        config_text = "enabled=true\nhost=mail.synthetic.invalid\nport=587\nsender=sender@example.invalid\nrecipients=supervisor@example.invalid\nusername=fixture\npassword=fixture\ntimeout=2\nmin_interval=0\n"
        with tempfile.TemporaryDirectory() as temp:
            config=Path(temp)/"smtp.env"; key=Path(temp)/"receipt.key"
            config.write_text(config_text); config.chmod(0o600)
            key.write_text((b"x"*32).hex()+"\n"); key.chmod(0o600)
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                main(["--db",str(Path(temp)/"unused.sqlite"),"reconcile","--enable-smtp",
                      "--smtp-config",str(config),"--receipt-key-file",str(key)])

    def test_stale_duplicate_and_unknown_callbacks_do_not_notify_or_reconcile(self):
        with tempfile.TemporaryDirectory() as temp:
            class Worker:
                def dispatch(self, task): pass
            class Notifier:
                def __init__(self): self.events=[]
                def deliver_once(self, *, event_id): self.events.append(event_id); return 1
            engine = Engine(Path(temp) / "callbacks.sqlite", dry_run=False, worker=Worker())
            try:
                engine.register_project("project", temp)
                engine.register_supervisor("sup", "project", "worker",
                    token_hash=hashlib.sha256(b"callback-token-0123456789").hexdigest(),
                    responsibilities=[{"project":"project","work_id":"callback","description":"Synthetic callback"}])
                task = engine.submit("project", "callback", approval_required=False, supervisor_id="sup")
                engine.reconcile()
                notifier=Notifier(); reconciles=[]
                engine.reconcile=lambda: reconciles.append(True)
                self.assertFalse(_worker_event(engine, notifier, "stale", task, "completed", {"attempt":99,"decision":"stop"}))
                self.assertEqual([], notifier.events)
                self.assertEqual([], reconciles)
                self.assertTrue(_worker_event(engine, notifier, "accepted", task, "completed", {"attempt":1,"decision":"stop"}))
                self.assertFalse(_worker_event(engine, notifier, "accepted", task, "completed", {"attempt":1,"decision":"stop"}))
                self.assertEqual(["worker:accepted"], notifier.events)
                self.assertEqual([True], reconciles)
                with self.assertRaisesRegex(ValueError, "unknown task"):
                    _worker_event(engine, notifier, "missing-task-event", "missing-task", "completed", {"attempt":1})
                self.assertEqual(["worker:accepted"], notifier.events)
                self.assertEqual([True], reconciles)
            finally:
                engine.close()

    def test_cli_codex_callback_sends_exact_outbox_before_return(self):
        from lido_orchestrator.cli import main
        key = b"c" * 32
        config_text = """enabled=true
host=mail.synthetic.invalid
port=587
sender=sender@example.invalid
recipients=supervisor@example.invalid
username=fixture
password=fixture
timeout=2
min_interval=0
"""

        class FakeSMTP:
            sent = []
            def __init__(self, *args, **kwargs): pass
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def ehlo(self): pass
            def starttls(self, **kwargs): pass
            def login(self, *args): pass
            def send_message(self, msg, **kwargs): self.sent.append(msg); return {}

        class FakeCodexWorker:
            def __init__(self, **kwargs):
                self.event_sink = kwargs["event_sink"]
                self.threads = []
            def dispatch(self, task):
                thread = threading.Thread(target=self.event_sink, args=("cli-callback", task["id"],
                    "completed", {"attempt": task["attempt"], "decision": "stop"}))
                self.threads.append(thread)
                thread.start()
            def wait(self):
                for thread in self.threads: thread.join(5)
            def close(self): self.wait()

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "state.sqlite"
            conf = Path(tmp) / "smtp.env"
            keyfile = Path(tmp) / "receipt.key"
            conf.write_text(config_text); conf.chmod(0o600)
            keyfile.write_text(key.hex() + "\n"); keyfile.chmod(0o600)
            seed = Engine(db, dry_run=False)
            try:
                seed.register_project("project", tmp)
                seed.register_supervisor("sup", "project", "worker",
                    token_hash=hashlib.sha256(b"fixture-route-token-0123456789").hexdigest(),
                    responsibilities=[{"project":"project","work_id":"cli-callback","description":"Synthetic callback fixture"}])
                seed.bind_supervisor_recipient("sup", "supervisor@example.invalid", actor="fixture")
                seed.submit("project", "fixture", approval_required=False, supervisor_id="sup", workflow_budget=1)
            finally:
                seed.close()
            FakeSMTP.sent.clear()
            with patch.dict(os.environ, {"LIDO_ENABLE_CODEX": "1"}), \
                 patch("lido_orchestrator.cli.CodexWorker", FakeCodexWorker), \
                 patch("lido_orchestrator.smtp_delivery.smtplib.SMTP", FakeSMTP), \
                 contextlib.redirect_stdout(io.StringIO()):
                main(["--db", str(db), "--codex", "reconcile", "--max-tasks", "1", "--enable-smtp",
                    "--smtp-config", str(conf), "--receipt-key-file", str(keyfile)])
            self.assertEqual(1, len(FakeSMTP.sent))
            self.assertIn("cli-callback", FakeSMTP.sent[0].get_content())
            verify = Engine(db, dry_run=False)
            try:
                self.assertEqual(1, verify.db.execute("select count(*) from outbox where id='worker:cli-callback' and delivered is not null").fetchone()[0])
            finally:
                verify.close()

    def test_failed_notification_retries_after_restart_without_task_dispatch(self):
        key = b"r" * 32
        now = [10_000.0]
        cfg = parse_config("""enabled=true
host=mail.synthetic.invalid
port=587
sender=sender@example.invalid
recipients=supervisor@example.invalid
username=fixture
password=fixture
timeout=2
min_interval=0
""")
        from dataclasses import replace
        cfg = replace(cfg, receipt_key=key)

        class FailingSMTP:
            def __init__(self, *args, **kwargs): pass
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def ehlo(self): pass
            def starttls(self, **kwargs): pass
            def login(self, *args): pass
            def send_message(self, *args, **kwargs): raise OSError("synthetic transport outage")

        class WorkingSMTP(FailingSMTP):
            sent = 0
            def send_message(self, *args, **kwargs):
                type(self).sent += 1
                return {}

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "state.sqlite"
            engine = Engine(db, clock=lambda: now[0], dry_run=False)
            engine.register_project("project", tmp)
            route_token = "route-token-fixture-0123456789"
            engine.register_supervisor("sup", "project", "worker",
                token_hash=hashlib.sha256(route_token.encode()).hexdigest(),
                responsibilities=[{"project":"project","work_id":"retry-callback","description":"Synthetic retry fixture"}])
            engine.bind_supervisor_recipient("sup", "supervisor@example.invalid", actor="fixture")
            task = engine.submit("project", "fixture", approval_required=False, supervisor_id="sup")
            engine.reconcile()
            adapter = SMTPOutboxAdapter(engine, cfg, clock=lambda: now[0], smtp_factory=FailingSMTP)
            self.assertTrue(_worker_event(engine, adapter, "retry-event", task, "failed", {"attempt": 1}))
            self.assertEqual("needs_review", engine.db.execute("select status from tasks where id=?", (task,)).fetchone()[0])
            self.assertIsNone(engine.db.execute("select delivered from outbox where id='worker:retry-event'").fetchone()[0])
            engine.close()

            # Outbox retry timing and ownership survive process/Engine restart.
            now[0] += 4
            restarted = Engine(db, clock=lambda: now[0], dry_run=False)
            try:
                self.assertEqual([], restarted.reconcile())
                self.assertEqual(1, SMTPOutboxAdapter(restarted, cfg, clock=lambda: now[0],
                    smtp_factory=WorkingSMTP).deliver_once())
                self.assertEqual("needs_review", restarted.db.execute("select status from tasks where id=?", (task,)).fetchone()[0])
                self.assertEqual(1, WorkingSMTP.sent)
            finally:
                restarted.close()

    def test_scoped_event_receipt_replay_race_and_approval_fence(self):
        now = [time.time()]
        key = b"k" * 32
        token_a, token_b = "a" * 48, "b" * 48
        cfg = parse_config("""enabled=true
host=mail.synthetic.invalid
port=587
sender=sender@example.invalid
recipients=supervisor-a@example.invalid
username=fixture
password=fixture
timeout=2
min_interval=0
""")
        from dataclasses import replace
        cfg = replace(cfg, receipt_key=key)

        class SMTP:
            sent = []
            def __init__(self, *args, **kwargs): pass
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def ehlo(self): pass
            def starttls(self, **kwargs): pass
            def login(self, *args): pass
            def send_message(self, msg, **kwargs): self.sent.append(msg); return {}

        with tempfile.TemporaryDirectory() as tmp:
            engine = Engine(Path(tmp) / "state.sqlite", clock=lambda: now[0], dry_run=False,
                            supervisor_stale_seconds=100, supervisor_inactive_seconds=200,
                            supervisor_orphan_seconds=400)
            try:
                engine.register_project("project", tmp)
                for sid, token in (("sup-a", token_a), ("sup-b", token_b)):
                    engine.register_supervisor(sid, "project", sid + "-worker",
                        token_hash=hashlib.sha256(token.encode()).hexdigest(),
                        responsibilities=[{"project":"project","work_id":sid,"description":"Synthetic event fixture"}])
                engine.bind_supervisor_recipient("sup-a", "supervisor-a@example.invalid", actor="fixture")
                parent = engine.submit("project", "first authorized task", approval_required=False, supervisor_id="sup-a",
                                       workflow_budget=3, workflow_max_depth=1)
                self.assertEqual([parent], engine.reconcile())
                payload = {"attempt": 1, "decision": "continue",
                           "next_steps": [{"intention": "follow-up", "approval_required": True}]}
                adapter = SMTPOutboxAdapter(engine, cfg, clock=lambda: now[0], smtp_factory=SMTP)
                with patch("lido_orchestrator.smtp_delivery.time.sleep"):
                    # Race event delivery against a periodic reconciliation; duplicate
                    # callback delivery is rejected by event identity and outbox key.
                    barrier = threading.Barrier(4)
                    results = []
                    def event():
                        barrier.wait(); results.append(_worker_event(engine, adapter, "wake-event", parent, "completed", payload))
                    def hourly():
                        barrier.wait(); engine.reconcile()
                    threads = [threading.Thread(target=event), threading.Thread(target=event), threading.Thread(target=hourly)]
                    for thread in threads: thread.start()
                    barrier.wait()
                    for thread in threads: thread.join(5)
                    self.assertTrue(all(not thread.is_alive() for thread in threads))
                self.assertEqual(1, sum(results))
                self.assertEqual(1, engine.db.execute("select count(*) from outbox where id='worker:wake-event'").fetchone()[0])
                self.assertEqual(1, len(SMTP.sent))
                body = SMTP.sent[0].get_content()
                self.assertIn("Event identifier: worker:wake-event", body)
                self.assertNotIn("Receipt:", body)
                self.assertNotIn(key.hex(), body)
                # A separately managed local receipt fixture exercises the
                # authenticated receive/replay path; SMTP carries no token.
                receipt_token = make_receipt("wake-event", "worker.supervisor_decision", key,
                    recipient="supervisor-a@example.invalid", now=int(now[0]))
                self.assertNotIn(receipt_token, body)
                receipt = verify_receipt(receipt_token, key, now=int(now[0]))
                issued = int(now[0])
                def sig(sid, token):
                    return hmac.new(token.encode(), f"{sid}\nwake-event\n{receipt['event_type']}\n{issued}".encode(), hashlib.sha256).hexdigest()
                with self.assertRaisesRegex(ValueError, "recipient is not bound"):
                    engine.route_verified_supervisor_receipt("sup-b", "wake-event", recipient="supervisor-a@example.invalid",
                        receipt_token=receipt_token, receipt_key=key, issued=issued, signature=sig("sup-b", token_b), token=token_b)
                # Exercise the actual CLI stdin path: neither route token nor
                # receipt is placed in argv or the printed output.
                from lido_orchestrator.cli import main
                keyfile = Path(tmp) / "receipt.key"
                keyfile.write_text(key.hex() + "\n")
                keyfile.chmod(0o600)
                output = io.StringIO()
                with patch("sys.stdin", io.StringIO(token_a + "\n" + receipt_token + "\n")), contextlib.redirect_stdout(output):
                    main(["--db", str(Path(tmp) / "state.sqlite"), "supervisor", "receive", "sup-a", "wake-event",
                        "--recipient", "supervisor-a@example.invalid", "--receipt-key-file", str(keyfile)])
                received = json.loads(output.getvalue())
                self.assertEqual(parent, received["task_id"])
                self.assertNotIn(token_a, output.getvalue())
                self.assertNotIn(receipt_token, output.getvalue())
                with self.assertRaisesRegex(ValueError, "replay"):
                    engine.route_verified_supervisor_receipt("sup-a", "wake-event", recipient="supervisor-a@example.invalid",
                        receipt_token=receipt_token, receipt_key=key, issued=issued, signature=sig("sup-a", token_a), token=token_a)
                child = engine.db.execute("select id,status,approval_required from tasks where parent_task_id=?", (parent,)).fetchone()
                self.assertEqual(("awaiting_approval", 1), (child["status"], child["approval_required"]))
                self.assertEqual([], engine.reconcile())
                engine.approve(child["id"], actor="fixture-reviewer")
                self.assertEqual([child["id"]], engine.reconcile())
            finally:
                engine.close()


if __name__ == "__main__":
    unittest.main()
