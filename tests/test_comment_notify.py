import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lido_orchestrator.cli import main
from lido_orchestrator.engine import Engine
from lido_orchestrator.smtp_delivery import SMTPOutboxAdapter, parse_config


ALPHA = "synthetic-alpha-route-token-0123456789abcdef"
BETA = "synthetic-beta-route-token-0123456789abcdef"
ISSUE = "https://github.com/Acme/Widget/issues/42"
COMMENT_URL = ISSUE + "#issuecomment-876"
REFERENCE = "story18-handoff-2026-12-03"
SMTP_TEXT = """enabled=true
host=mail.synthetic.invalid
port=465
security=smtps
sender=lido@example.invalid
recipients=shared+beta@example.invalid
username=synthetic-user
password=synthetic-password
timeout=5
min_interval=0
subject_prefix=[LIDO-BETA]
"""


class FakeSMTP:
    sent = []
    fail = False

    def __init__(self, host, port, timeout, *, context): self.context = context
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def ehlo(self): pass
    def login(self, username, password): pass
    def send_message(self, msg, **kwargs):
        if type(self).fail: raise OSError("synthetic SMTP failure")
        type(self).sent.append((msg, kwargs))
        return None


class CommentNotifyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.engine = Engine(Path(self.temp.name) / "fixture.sqlite3", dry_run=True)
        self.engine.register_project("fixture", self.temp.name)
        self.engine.register_supervisor("alpha", "fixture", "label-alpha",
            token_hash=hashlib.sha256(ALPHA.encode()).hexdigest(), responsibilities=[
                {"project": "fixture", "work_id": "coordination", "description": "synthetic sender"}])
        self.engine.register_supervisor("beta", "fixture", "label-beta",
            token_hash=hashlib.sha256(BETA.encode()).hexdigest(), responsibilities=[
                {"repository": "https://github.com/acme/widget", "issue": 42,
                 "description": "synthetic issue owner"}])
        self.engine.bind_supervisor_recipient("alpha", "shared+alpha@example.invalid", actor="fixture-admin")
        self.engine.bind_supervisor_recipient("beta", "shared+beta@example.invalid", actor="fixture-admin")
        self.config = parse_config(SMTP_TEXT)
        FakeSMTP.sent.clear()
        FakeSMTP.fail = False

    def tearDown(self):
        self.engine.close()
        self.temp.cleanup()

    def raise_notification(self, **updates):
        args = dict(sender_id="alpha", sender_generation=1, token=ALPHA,
            target_id="beta", target_generation=1, issue_url=ISSUE, comment_url=COMMENT_URL,
            reference=REFERENCE, smtp_recipient="shared+beta@example.invalid", smtp_enabled=True)
        args.update(updates)
        return self.engine.raise_supervisor_comment_notification(**args)

    def test_authenticated_sender_queues_existing_comment_pointer_and_shared_smtp(self):
        queued = self.raise_notification()
        self.assertEqual("queued", queued["state"])
        self.assertFalse(queued["provider_verified"])
        self.assertEqual("supervisor.comment_notification", self.engine.db.execute(
            "SELECT event_type FROM outbox WHERE id=?", (queued["outbox_id"],)).fetchone()[0])
        self.assertEqual(("beta", 1), tuple(self.engine.db.execute(
            "SELECT target_supervisor_id,target_generation FROM outbox WHERE id=?",
            (queued["outbox_id"],)).fetchone()))

        wrong = parse_config(SMTP_TEXT.replace("shared+beta@example.invalid", "wrong@example.invalid"))
        self.assertEqual(0, SMTPOutboxAdapter(self.engine, wrong, smtp_ssl_factory=FakeSMTP)
                         .deliver_once(event_id=queued["outbox_id"]))
        self.assertEqual(1, SMTPOutboxAdapter(self.engine, self.config, smtp_ssl_factory=FakeSMTP)
                         .deliver_once(event_id=queued["outbox_id"]))
        message, delivery = FakeSMTP.sent[0]
        self.assertEqual("shared+beta@example.invalid", message["To"])
        self.assertEqual("[LIDO-BETA] supervisor.comment_notification", message["Subject"])
        self.assertIn("Untrusted wake hint only", message.get_content())
        self.assertIn(COMMENT_URL, message.get_content())
        self.assertNotIn("verified", message.get_content().lower())
        self.assertEqual(["shared+beta@example.invalid"], delivery["to_addrs"])
        self.assertEqual(0, self.engine.db.execute("SELECT COUNT(*) FROM tasks").fetchone()[0])
        status = self.engine.supervisor_comment_handoff_status("alpha", generation=1,
            token=ALPHA, issue_url=ISSUE, reference=REFERENCE)
        self.assertEqual("queued", status["state"])
        self.assertFalse(status["provider_verified"])
        self.assertTrue(status["smtp_accepted"])
        with self.assertRaisesRegex(ValueError, "already notified"):
            self.raise_notification()

    def test_authentication_owner_generation_stop_and_recipient_are_fenced(self):
        bad_calls = [
            {"token": "wrong-route-token"}, {"sender_generation": 2},
            {"target_generation": 2}, {"target_id": "alpha"},
            {"issue_url": "https://github.com/acme/other/issues/42"},
            {"smtp_recipient": "decoy@example.invalid"}, {"smtp_enabled": False},
        ]
        for update in bad_calls:
            with self.subTest(update=update), self.assertRaises(ValueError):
                self.raise_notification(**update)
        self.engine.stop(True)
        with self.assertRaisesRegex(ValueError, "emergency stop"):
            self.raise_notification()
        self.assertEqual(0, self.engine.db.execute("SELECT COUNT(*) FROM supervisor_comment_handoffs").fetchone()[0])
        self.assertEqual(0, self.engine.db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0])

    def test_comment_url_is_syntax_checked_pointer_and_reference_deduplicates(self):
        bad_urls = [
            ISSUE, ISSUE + "#issuecomment-0", ISSUE + "#issuecomment-abc",
            ISSUE + "#issuecomment-876?x=y", ISSUE.replace("github.com", "github.com.evil") + "#issuecomment-876",
            "https://github.com/Acme/Other/issues/42#issuecomment-876",
        ]
        for url in bad_urls:
            with self.subTest(url=url), self.assertRaises(ValueError):
                self.raise_notification(comment_url=url)
        self.raise_notification()
        with self.assertRaisesRegex(ValueError, "already notified"):
            self.raise_notification(comment_url=ISSUE + "#issuecomment-877")
        with self.assertRaisesRegex(ValueError, "already notified"):
            self.raise_notification(reference=REFERENCE + "-different")
        self.assertEqual(1, self.engine.db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0])

    def test_smtp_failure_retries_only_existing_outbox_item(self):
        queued = self.raise_notification()
        FakeSMTP.fail = True
        adapter = SMTPOutboxAdapter(self.engine, self.config, smtp_ssl_factory=FakeSMTP)
        self.assertEqual(0, adapter.deliver_once(event_id=queued["outbox_id"]))
        self.assertEqual(1, self.engine.db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0])
        self.assertEqual("queued", self.engine.db.execute(
            "SELECT state FROM supervisor_comment_handoffs WHERE reference=?", (REFERENCE,)).fetchone()[0])
        self.assertEqual(0, adapter.deliver_once(event_id=queued["outbox_id"]))

    def test_owner_change_before_delivery_blocks_stale_notification(self):
        queued = self.raise_notification()
        self.engine.change_responsibility("beta", token=BETA, generation=1, action="remove",
            responsibility={"repository": "https://github.com/acme/widget", "issue": 42,
                            "description": "synthetic ownership transfer"})
        self.assertEqual(0, SMTPOutboxAdapter(self.engine, self.config, smtp_ssl_factory=FakeSMTP)
                         .deliver_once(event_id=queued["outbox_id"]))
        self.assertEqual([], FakeSMTP.sent)

    def test_recipient_inbox_recovers_worker_and_comment_events_without_authority(self):
        class NoopWorker:
            def dispatch(self, task): pass

        # Simulate locally accepted callbacks from two independently scoped workers.
        self.engine.dry_run = False
        self.engine.worker = NoopWorker()
        alpha_task = self.engine.submit("fixture", "synthetic alpha task", approval_required=False,
                                        supervisor_id="alpha")
        beta_task = self.engine.submit("fixture", "synthetic beta task", approval_required=False,
                                       supervisor_id="beta")
        self.engine.reconcile()
        self.engine.ingest_event("synthetic-alpha-complete", alpha_task, "completed",
            {"attempt": 1, "decision": "stop"}, reconcile=False)
        self.engine.ingest_event("synthetic-beta-failure", beta_task, "failed",
            {"attempt": 1, "error": "synthetic fixture failure"}, reconcile=False)
        comment = self.raise_notification()

        # Lost SMTP does not erase either durable local notification. Inbox auth is
        # the recipient's own exact route credential and generation.
        alpha_inbox = self.engine.supervisor_notification_inbox("alpha", generation=1,
            token=ALPHA, limit=1)
        self.assertFalse(alpha_inbox["has_more"])
        self.assertEqual(["synthetic-alpha-complete"],
                         [item["event_id"] for item in alpha_inbox["notifications"]])
        beta_page = self.engine.supervisor_notification_inbox("beta", generation=1,
            token=BETA, limit=1)
        self.assertTrue(beta_page["has_more"])
        beta_inbox = self.engine.supervisor_notification_inbox("beta", generation=1,
            token=BETA, limit=1, offset=1)
        beta_items = beta_page["notifications"] + beta_inbox["notifications"]
        self.assertEqual({"synthetic-beta-failure", comment["outbox_id"]},
                         {item.get("event_id", item["outbox_id"]) for item in beta_items})
        failed = next(item for item in beta_items if item.get("event_id") == "synthetic-beta-failure")
        self.assertEqual(("failed", "needs_review"), (failed["callback_kind"], failed["task_status"]))
        pointer = next(item for item in beta_items if item["notification_kind"] == "comment")
        self.assertEqual(COMMENT_URL, pointer["comment_url"])
        self.assertFalse(pointer["provider_verified"])
        self.assertFalse(beta_inbox["processing_confirmed"])
        self.assertFalse(beta_inbox["task_authority"])
        with self.assertRaises(ValueError):
            self.engine.supervisor_notification_inbox("beta", generation=2, token=BETA)
        with self.assertRaises(ValueError):
            self.engine.supervisor_notification_inbox("beta", generation=1, token=ALPHA)

        # The two aliases can route to the same mailbox with separate exact
        # recipient fences and distinct subject prefixes.
        alpha_cfg = parse_config(SMTP_TEXT.replace("shared+beta@example.invalid", "shared+alpha@example.invalid")
                                 .replace("[LIDO-BETA]", "[LIDO-ALPHA]"))
        beta_cfg = self.config
        self.assertEqual(1, SMTPOutboxAdapter(self.engine, alpha_cfg, smtp_ssl_factory=FakeSMTP)
                         .deliver_once(event_id="worker:synthetic-alpha-complete"))
        self.assertEqual(1, SMTPOutboxAdapter(self.engine, beta_cfg, smtp_ssl_factory=FakeSMTP)
                         .deliver_once(event_id="worker:synthetic-beta-failure"))
        self.assertEqual(1, SMTPOutboxAdapter(self.engine, beta_cfg, smtp_ssl_factory=FakeSMTP)
                         .deliver_once(event_id=comment["outbox_id"]))
        routed = {(message["To"], message["Subject"]) for message, _ in FakeSMTP.sent}
        self.assertIn(("shared+alpha@example.invalid", "[LIDO-ALPHA] worker.supervisor_decision"), routed)
        self.assertIn(("shared+beta@example.invalid", "[LIDO-BETA] worker.escalation"), routed)
        self.assertIn(("shared+beta@example.invalid", "[LIDO-BETA] supervisor.comment_notification"), routed)
        reconciled = self.engine.supervisor_notification_inbox("beta", generation=1,
            token=BETA, limit=10)["notifications"]
        self.assertEqual(2, len({item["outbox_id"] for item in reconciled}))
        self.assertTrue(all(item["delivery_state"] == "smtp_accepted" for item in reconciled))
        self.assertEqual({"shared+beta@example.invalid"},
                         {item["delivered_recipient"] for item in reconciled})
        self.assertEqual(0, self.engine.db.execute("SELECT COUNT(*) FROM tasks WHERE intention LIKE '%approved from inbox%'").fetchone()[0])

    def test_send_time_rechecks_stop_and_original_comment_alias(self):
        queued = self.raise_notification()

        class StopBeforeSendAdapter(SMTPOutboxAdapter):
            def _send(inner_self, item):
                self.engine.stop(True)
                super()._send(item)

        self.assertEqual(0, StopBeforeSendAdapter(self.engine, self.config, smtp_ssl_factory=FakeSMTP)
                         .deliver_once(event_id=queued["outbox_id"]))
        self.assertEqual([], FakeSMTP.sent)
        self.assertEqual(1, self.engine.db.execute("SELECT attempts FROM outbox WHERE id=?",
                                                   (queued["outbox_id"],)).fetchone()[0])

        self.engine.stop(False)
        self.engine.db.execute("UPDATE outbox SET available_at=0 WHERE id=?", (queued["outbox_id"],))
        self.engine.unbind_supervisor_recipient("shared+beta@example.invalid", actor="fixture-admin")
        self.engine.bind_supervisor_recipient("beta", "other+beta@example.invalid", actor="fixture-admin")
        self.assertEqual(0, SMTPOutboxAdapter(self.engine, self.config, smtp_ssl_factory=FakeSMTP)
                         .deliver_once(event_id=queued["outbox_id"]))
        self.assertEqual([], FakeSMTP.sent)

    def test_cli_needs_only_local_route_token_and_never_calls_github(self):
        db_path = Path(self.temp.name) / "fixture.sqlite3"
        self.engine.close()
        config_path = Path(self.temp.name) / "smtp.conf"
        config_path.write_text(SMTP_TEXT)
        config_path.chmod(0o600)
        args = ["--db", str(db_path), "supervisor", "comment-notify", "alpha",
            "--generation", "1", "--target-supervisor", "beta", "--target-generation", "1",
            "--issue-url", ISSUE, "--comment-url", COMMENT_URL, "--reference", REFERENCE,
            "--smtp-config", str(config_path), "--enable-smtp"]
        stdout = io.StringIO()
        with patch("lido_orchestrator.smtp_delivery.smtplib.SMTP_SSL", FakeSMTP), \
             patch("urllib.request.OpenerDirector.open", side_effect=AssertionError("network forbidden")), \
             patch("sys.stdin", io.StringIO(ALPHA + "\n")), contextlib.redirect_stdout(stdout):
            main(args)
        output = json.loads(stdout.getvalue())
        self.assertEqual("smtp_accepted", output["smtp_notification"])
        self.assertFalse(output["provider_verified"])
        self.assertNotIn(ALPHA, stdout.getvalue())
        self.assertNotIn("token", stdout.getvalue().lower())

        inbox_stdout = io.StringIO()
        with patch("urllib.request.OpenerDirector.open", side_effect=AssertionError("network forbidden")), \
             patch("sys.stdin", io.StringIO(BETA + "\n")), contextlib.redirect_stdout(inbox_stdout):
            main(["--db", str(db_path), "supervisor", "inbox", "beta", "--generation", "1"])
        inbox = json.loads(inbox_stdout.getvalue())
        self.assertTrue(inbox["inspection_only"])
        self.assertFalse(inbox["processing_confirmed"])
        self.assertEqual(COMMENT_URL, inbox["notifications"][0]["comment_url"])


if __name__ == "__main__":
    unittest.main()
