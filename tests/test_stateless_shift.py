"""Synthetic end-to-end proof for additive stateless scheduled shifts."""
import hashlib
import io
import json
import concurrent.futures
import sqlite3
import subprocess
import sys
import threading
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from lido_orchestrator.engine import Engine
from lido_orchestrator import stateless_shift
from lido_orchestrator import supervisor_memory_cli


class StatelessShiftTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.engine = Engine(self.root / "fixture.sqlite3")
        now = time.time()
        self.engine.db.execute("INSERT INTO projects VALUES(?,?,?,?)",
                               ("shift-project", str(self.root), json.dumps({"read_only": True}), now))
        self.work = "work:shift-project:epic26-fixture"

    def tearDown(self):
        self.engine.close()
        self.tmp.cleanup()

    def provision(self, who, role="supervisor", work_keys=None):
        return stateless_shift.provision(self.engine.db, who, "shift-project", role,
                                         work_keys or [self.work], actor="synthetic-operator", now=100)

    def under_writer_contention(self, callback, times):
        holder = sqlite3.connect(self.engine.db_path, timeout=5, isolation_level=None,
                                 check_same_thread=False)
        holder.execute("BEGIN IMMEDIATE")
        unlocked = threading.Event()

        def unlock():
            holder.execute("COMMIT")
            unlocked.set()

        timer = threading.Timer(0.05, unlock)
        timer.start()
        samples = iter(times)
        seen = []

        def clock():
            self.assertTrue(unlocked.is_set(), "clock sampled before BEGIN IMMEDIATE acquired the writer lock")
            value = next(samples)
            seen.append(value)
            return value

        try:
            result = callback(clock)
            self.assertEqual(seen, times)
            return result
        finally:
            timer.join(timeout=5)
            holder.close()

    def clocked_cli(self, clock, *args, token=""):
        """Exercise the parser, token input, result writer, and real SQLite backend."""
        output = io.BytesIO()
        stdout = io.TextIOWrapper(output, encoding="utf-8", write_through=True)
        stderr = io.StringIO()
        with (mock.patch.object(supervisor_memory_cli, "Engine",
                                side_effect=lambda path: Engine(path, clock=clock)),
              mock.patch.object(sys, "stdin", io.StringIO(token + "\n" if token else "")),
              mock.patch.object(sys, "stdout", stdout),
              mock.patch.object(sys, "stderr", stderr)):
            status = supervisor_memory_cli.main(["--db", str(self.engine.db_path), *args])
        return status, output.getvalue().decode("utf-8"), stderr.getvalue()

    def handle_file(self, invocation, name="handle.json"):
        path = self.root / name
        path.write_text(json.dumps(invocation.__dict__), encoding="utf-8")
        return str(path)

    def test_two_stateless_shifts_fence_old_handles_and_dedupe_conflicting_claims(self):
        token_a = self.provision("shift-a")
        token_b = self.provision("shift-b")
        # There is no legacy supervisor row or heartbeat prerequisite.
        self.assertEqual(self.engine.db.execute("SELECT count(*) FROM supervisors").fetchone()[0], 0)
        shift_a = stateless_shift.begin(self.engine.db, "shift-a", token_a,
                                        lease_seconds=30, budget_seconds=30, now=100)
        first = stateless_shift.checkpoint(self.engine.db, "shift-a", token_a, shift_a,
                                           self.work, None, {"handoff": "review exact fixture"},
                                           "Shift A recorded factual handoff", now=101)
        self.assertEqual(first["revision"], 1)
        claim = stateless_shift.claim_action(self.engine.db, "shift-a", token_a, shift_a,
                                             self.work, self.work + "::action:supervisor:fixture-review-1",
                                             now=102)
        self.assertTrue(claim["claimed"])

        # A distinct scheduled invocation after expiry advances the durable fence.
        shift_b = stateless_shift.begin(self.engine.db, "shift-b", token_b,
                                        lease_seconds=30, budget_seconds=30, now=103)
        handoff = stateless_shift.checkpoint(self.engine.db, "shift-b", token_b, shift_b,
                                             self.work, 1, {"handoff": "continue after review"},
                                             "Shift B read the shared checkpoint", now=104)
        self.assertEqual(handoff["revision"], 2)
        observed = stateless_shift.read_checkpoint(self.engine.db, "shift-b", token_b, shift_b,
                                                   self.work, now=104)
        self.assertEqual(observed["writer_identity"], "shift-b")
        self.assertEqual(observed["checkpoint"]["handoff"], "continue after review")
        conflict = stateless_shift.claim_action(self.engine.db, "shift-b", token_b, shift_b,
                                                 self.work, self.work + "::action:supervisor:fixture-review-1",
                                                 now=105)
        self.assertFalse(conflict["claimed"])
        self.assertEqual(conflict["state"], "active")
        # A later run of the same identity receives a higher fence and also
        # invalidates the previous execution handle.
        next_a = stateless_shift.begin(self.engine.db, "shift-a", token_a,
                                       lease_seconds=30, budget_seconds=30, now=131)
        with self.assertRaises(stateless_shift.ShiftRejected):
            stateless_shift.read_checkpoint(self.engine.db, "shift-a", token_a, shift_a,
                                            self.work, now=132)
        later_a = stateless_shift.begin(self.engine.db, "shift-a", token_a,
                                        lease_seconds=30, budget_seconds=30, now=2000)
        expired = stateless_shift.claim_action(self.engine.db, "shift-a", token_a, later_a,
                                               self.work, self.work + "::action:supervisor:fixture-review-1",
                                               now=2000)
        self.assertFalse(expired["claimed"])
        self.assertEqual(expired["state"], "needs_review")

    def test_role_separation_revocation_stop_and_budget_fail_closed(self):
        qa_token = self.provision("qa-shift", "qa")
        release_token = self.provision("release-shift", "release")
        qa_run = stateless_shift.begin(self.engine.db, "qa-shift", qa_token, now=200)
        release_run = stateless_shift.begin(self.engine.db, "release-shift", release_token, now=200)
        with self.assertRaises(stateless_shift.ShiftRejected):
            stateless_shift.read_checkpoint(self.engine.db, "qa-shift", qa_token, qa_run,
                                            self.work + ":unassigned", now=201)
        with self.assertRaises(stateless_shift.ShiftRejected):
            stateless_shift.claim_action(self.engine.db, "qa-shift", qa_token, qa_run,
                                        self.work, self.work + "::action:release:approval", now=201)
        release_claim = stateless_shift.claim_action(
            self.engine.db, "release-shift", release_token, release_run,
            self.work, self.work + "::action:release:approval", now=201)
        self.assertTrue(release_claim["claimed"])
        released = stateless_shift.release_action(
            self.engine.db, "release-shift", release_token, release_run, self.work,
            self.work + "::action:release:approval", {"outcome": "not_started", "evidence": "fixture"}, now=202)
        self.assertTrue(released["released"])
        replay = stateless_shift.claim_action(self.engine.db, "release-shift", release_token, release_run,
                                              self.work, self.work + "::action:release:approval", now=203)
        self.assertFalse(replay["claimed"])
        self.assertEqual(replay["state"], "released")
        with self.assertRaises(stateless_shift.ShiftRejected):
            stateless_shift.begin(self.engine.db, "qa-shift", qa_token, budget_seconds=901, now=202)

        self.assertTrue(stateless_shift.revoke(self.engine.db, "qa-shift", actor="fixture-operator", now=203))
        with self.assertRaises(stateless_shift.ShiftRejected):
            stateless_shift.checkpoint(self.engine.db, "qa-shift", qa_token, qa_run,
                                       self.work, None, {"x": 1}, "revoked", now=204)
        with self.assertRaises(stateless_shift.ShiftRejected):
            stateless_shift.begin(self.engine.db, "qa-shift", qa_token, now=204)

        self.engine.db.execute("UPDATE control SET value='1' WHERE key='emergency_stop'")
        with self.assertRaises(stateless_shift.ShiftRejected):
            stateless_shift.begin(self.engine.db, "release-shift", release_token, now=205)

    def test_additive_migration_and_failed_enrollment_preserve_legacy_history(self):
        now = time.time()
        self.engine.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created,revoked,generation,heartbeat,lifecycle,lifecycle_since) VALUES(?,?,?,?,?,NULL,1,?,'active',?)",
                               ("legacy", "shift-project", "worker-label", hashlib.sha256(b"legacy-token").hexdigest(), now, now, now))
        self.engine.db.execute("INSERT INTO responsibility_history(work_key,supervisor_id,generation,action,description,actor,at) VALUES(?,?,?,?,?,?,?)",
                               (self.work, "legacy", 1, "fixture", "pre-migration", "fixture-operator", now))
        self.engine.db.execute("INSERT INTO audit(at,action,entity_id,details) VALUES(?,?,?,?)",
                               (now, "legacy_fixture_audit", "legacy", "{}"))
        before = (self.engine.db.execute("SELECT count(*) FROM responsibility_history").fetchone()[0],
                  self.engine.db.execute("SELECT count(*) FROM audit WHERE action='legacy_fixture_audit'").fetchone()[0])
        stateless_shift.initialize(self.engine.db)
        stateless_shift.initialize(self.engine.db)
        self.assertEqual(before, (self.engine.db.execute("SELECT count(*) FROM responsibility_history").fetchone()[0],
                                  self.engine.db.execute("SELECT count(*) FROM audit WHERE action='legacy_fixture_audit'").fetchone()[0]))
        with self.assertRaises(stateless_shift.ShiftRejected):
            stateless_shift.provision(self.engine.db, "invalid-project", "missing", "qa", [self.work],
                                      actor="synthetic-operator", now=300)
        self.assertEqual(before, (self.engine.db.execute("SELECT count(*) FROM responsibility_history").fetchone()[0],
                                  self.engine.db.execute("SELECT count(*) FROM audit WHERE action='legacy_fixture_audit'").fetchone()[0]))
        self.assertEqual(self.engine.db.execute("SELECT count(*) FROM stateless_shift_identities").fetchone()[0], 0)

    def test_cli_provision_and_one_authenticated_invocation(self):
        def cli(*args, token=None):
            return subprocess.run([sys.executable, "-m", "lido_orchestrator.supervisor_memory_cli",
                                   "--db", str(self.engine.db_path), *args],
                                  input=(token + "\n") if token else "", text=True,
                                  capture_output=True, cwd=Path(__file__).resolve().parents[1], timeout=15)

        provisioned = cli("stateless-provision", "--identity", "cli-shift", "--project", "shift-project",
                          "--role", "supervisor", "--work-keys", json.dumps([self.work]),
                          "--actor", "synthetic-operator", "--trusted-local")
        self.assertEqual(provisioned.returncode, 0, provisioned.stderr)
        token = json.loads(provisioned.stdout)["token_once"]
        begun = cli("shift-begin", "--identity", "cli-shift", "--lease-seconds", "60",
                    "--budget-seconds", "60", token=token)
        self.assertEqual(begun.returncode, 0, begun.stderr)
        handle = self.root / "invocation.json"
        handle.write_text(json.dumps(json.loads(begun.stdout)["invocation"]), encoding="utf-8")
        value = self.root / "checkpoint.json"
        value.write_text(json.dumps({"handoff": "fixture only"}), encoding="utf-8")
        summary = self.root / "summary.txt"
        summary.write_text("synthetic CLI handoff", encoding="utf-8")
        written = cli("shift-checkpoint", "--identity", "cli-shift", "--invocation-file", str(handle),
                      "--work-key", self.work, "--expected-revision", "none",
                      "--checkpoint-file", str(value), "--summary-file", str(summary), token=token)
        self.assertEqual(written.returncode, 0, written.stderr)
        self.assertEqual(json.loads(written.stdout)["revision"], 1)

    def test_neutral_cli_role_is_exact_and_revocable_during_invocation(self):
        def cli(*args, token=""):
            return subprocess.run([sys.executable, "-m", "lido_orchestrator.supervisor_memory_cli",
                                   "--db", str(self.engine.db_path), *args],
                                  input=token + "\n" if token else "", text=True,
                                  capture_output=True, cwd=Path(__file__).resolve().parents[1], timeout=15)

        enrolled = cli("stateless-provision", "--identity", "neutral-fixture",
                       "--project", "shift-project", "--role", "neutral",
                       "--work-keys", json.dumps([self.work]), "--actor", "operator",
                       "--trusted-local")
        self.assertEqual(enrolled.returncode, 0, enrolled.stderr)
        token = json.loads(enrolled.stdout)["token_once"]
        common = ("shift-begin", "--identity", "neutral-fixture", "--work-key", self.work)
        self.assertEqual(cli(*common, "--role", "qa", token=token).returncode, 2)
        granted = cli("stateless-role-grant", "--identity", "neutral-fixture",
                      "--work-key", self.work, "--role", "qa", "--actor", "operator",
                      "--trusted-local")
        self.assertEqual(granted.returncode, 0, granted.stderr)
        self.assertEqual(cli(*common, "--role", "release", token=token).returncode, 2)
        begun = cli(*common, "--role", "qa", token=token)
        self.assertEqual(begun.returncode, 0, begun.stderr)
        invocation = json.loads(begun.stdout)["invocation"]
        self.assertEqual(invocation["role"], "qa")
        handle = self.handle_file(stateless_shift.Invocation(**invocation))
        read = cli("shift-read", "--identity", "neutral-fixture", "--invocation-file",
                   handle, "--work-key", self.work, token=token)
        self.assertEqual(read.returncode, 0, read.stderr)
        self.assertIsNone(json.loads(read.stdout)["checkpoint"])
        revoked = cli("stateless-role-revoke", "--identity", "neutral-fixture",
                      "--work-key", self.work, "--role", "qa", "--actor", "operator",
                      "--trusted-local")
        self.assertEqual(revoked.returncode, 0, revoked.stderr)
        self.assertEqual(cli("shift-read", "--identity", "neutral-fixture",
                             "--invocation-file", handle, "--work-key", self.work,
                             token=token).returncode, 2)
        self.assertEqual(cli("stateless-role-grant", "--identity", "neutral-fixture",
                             "--work-key", self.work, "--role", "qa", "--actor", "operator",
                             "--trusted-local").returncode, 0)
        self.assertEqual(cli("shift-read", "--identity", "neutral-fixture",
                             "--invocation-file", handle, "--work-key", self.work,
                             token=token).returncode, 2)

    def test_cross_contract_checkpoint_and_action_keys_have_one_writer(self):
        token = self.provision("new-shift")
        run = stateless_shift.begin(self.engine.db, "new-shift", token, now=100)
        action = self.work + "::action:supervisor:once"
        stateless_shift.checkpoint(self.engine.db, "new-shift", token, run,
                                   self.work, None, {"fact": "new"}, "new", now=101)
        stateless_shift.claim_action(self.engine.db, "new-shift", token, run,
                                     self.work, action, now=102)
        self.engine.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created) "
                               "VALUES(?,?,?,?,?)", ("legacy-owner", "shift-project", "label", "digest", 1))
        raw = '{"fact":"legacy"}'
        with self.assertRaises(sqlite3.IntegrityError):
            self.engine.db.execute("""INSERT INTO supervisor_pool_checkpoints
                (work_key,revision,checkpoint_json,checkpoint_sha256,summary,writer_id,
                 writer_generation,execution_fence,updated) VALUES(?,?,?,?,?,?,?,?,?)""",
                (self.work, 1, raw, hashlib.sha256(raw.encode()).hexdigest(), "old",
                 "legacy-owner", 1, "fence", 1))
        with self.assertRaises(sqlite3.IntegrityError):
            self.engine.db.execute("""INSERT INTO supervisor_pool_action_claims
                (action_key,work_key,owner_id,owner_generation,supervisor_id,generation,
                 state,started,last_activity,expires,execution_fence)
                VALUES(?,?,?,?,?,?,'active',?,?,?,?)""",
                (action, self.work, "legacy-owner", 1, "legacy-owner", 1, 1, 1, 100, "fence"))
        legacy_action = self.work + "::action:supervisor:old-first"
        self.engine.db.execute("""INSERT INTO supervisor_pool_action_claims
            (action_key,work_key,owner_id,owner_generation,supervisor_id,generation,
             state,started,last_activity,expires,execution_fence)
            VALUES(?,?,?,?,?,?,'active',?,?,?,?)""",
            (legacy_action, self.work, "legacy-owner", 1, "legacy-owner", 1, 1, 1, 100, "fence"))
        result = stateless_shift.claim_action(self.engine.db, "new-shift", token, run,
                                              self.work, legacy_action, now=103)
        self.assertFalse(result["claimed"])
        self.assertEqual(result["source"], "supervisor_pool_action_claims")

    def test_cli_reads_legacy_canonical_checkpoint_and_rejects_second_writer(self):
        token = self.provision("reader")
        run = stateless_shift.begin(self.engine.db, "reader", token,
                                    lease_seconds=300, budget_seconds=300, now=100)
        handle = self.handle_file(run)
        self.engine.db.execute("INSERT INTO supervisors(id,project_id,worker_id,token_hash,created) "
                               "VALUES(?,?,?,?,?)", ("legacy-owner", "shift-project", "label", "digest", 1))
        raw = '{"handoff":"legacy"}'
        self.engine.db.execute("""INSERT INTO supervisor_pool_checkpoints
            (work_key,revision,checkpoint_json,checkpoint_sha256,summary,writer_id,
             writer_generation,execution_fence,updated) VALUES(?,?,?,?,?,?,?,?,?)""",
            (self.work, 7, raw, hashlib.sha256(raw.encode()).hexdigest(), "reviewed",
             "legacy-owner", 1, "fence", 1))
        common = ("--identity", "reader", "--invocation-file", handle, "--work-key", self.work)
        status, output, error = self.clocked_cli(lambda: 110, "shift-read", *common, token=token)
        self.assertEqual(status, 0, error)
        observed = json.loads(output)["checkpoint"]
        self.assertEqual((observed["source"], observed["revision"], observed["checkpoint"]),
                         ("supervisor_pool_checkpoints", 7, {"handoff": "legacy"}))
        value = self.root / "attempted.json"
        value.write_text('{"handoff":"fork"}', encoding="utf-8")
        summary = self.root / "summary.txt"
        summary.write_text("fork", encoding="utf-8")
        status, _, _ = self.clocked_cli(lambda: 111, "shift-checkpoint", *common,
            "--expected-revision", "7", "--checkpoint-file", str(value),
            "--summary-file", str(summary), token=token)
        self.assertEqual(status, 2)
        self.assertEqual(self.engine.db.execute("SELECT revision FROM supervisor_pool_checkpoints "
                                                "WHERE work_key=?", (self.work,)).fetchone()[0], 7)
        self.assertIsNone(self.engine.db.execute("SELECT 1 FROM stateless_shift_checkpoints "
                                                   "WHERE work_key=?", (self.work,)).fetchone())

    def test_begin_checkpoint_claim_and_release_recheck_fresh_precommit_clock(self):
        token = self.provision("clock-shift")
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.under_writer_contention(
                lambda clock: stateless_shift.begin(self.engine.db, "clock-shift", token,
                    lease_seconds=5, budget_seconds=5, clock=clock), [1000, 1006])
        self.assertEqual(self.engine.db.execute(
            "SELECT fencing_token FROM stateless_shift_heads WHERE identity_id='clock-shift'").fetchone()[0], 0)
        self.assertEqual(self.engine.db.execute(
            "SELECT count(*) FROM stateless_shift_runs WHERE identity_id='clock-shift'").fetchone()[0], 0)

        invocation = stateless_shift.begin(self.engine.db, "clock-shift", token,
                                           lease_seconds=50, budget_seconds=50, now=100)
        for operation in (
            lambda clock: stateless_shift.checkpoint(self.engine.db, "clock-shift", token, invocation,
                self.work, None, {"late": True}, "must roll back", clock=clock),
            lambda clock: stateless_shift.claim_action(self.engine.db, "clock-shift", token, invocation,
                self.work, self.work + "::action:supervisor:late-claim", clock=clock),
        ):
            with self.assertRaises(stateless_shift.ShiftRejected):
                self.under_writer_contention(operation, [140, 151])
        self.assertEqual(self.engine.db.execute(
            "SELECT count(*) FROM stateless_shift_checkpoints WHERE work_key=?", (self.work,)).fetchone()[0], 0)
        self.assertEqual(self.engine.db.execute(
            "SELECT count(*) FROM stateless_shift_action_claims WHERE action_key LIKE '%late-claim'").fetchone()[0], 0)

        action_key = self.work + "::action:supervisor:release-at-deadline"
        stateless_shift.claim_action(self.engine.db, "clock-shift", token, invocation,
                                     self.work, action_key, now=110)
        with self.assertRaises(stateless_shift.ShiftRejected):
            self.under_writer_contention(lambda clock: stateless_shift.release_action(
                self.engine.db, "clock-shift", token, invocation, self.work, action_key,
                {"outcome": "completed"}, clock=clock), [140, 151])
        claim = self.engine.db.execute("SELECT state,result_json,released FROM stateless_shift_action_claims WHERE action_key=?",
                                       (action_key,)).fetchone()
        self.assertEqual(tuple(claim), ("active", None, None))

    def test_revocation_timestamps_after_lock_and_duplicate_enrollment_is_serialized(self):
        self.under_writer_contention(lambda clock: stateless_shift.provision(
            self.engine.db, "provision-under-lock", "shift-project", "qa", [self.work],
            actor="fixture-operator", clock=clock), [105, 115])
        created = self.engine.db.execute(
            "SELECT created FROM stateless_shift_identities WHERE identity_id='provision-under-lock'").fetchone()[0]
        created_audit = self.engine.db.execute(
            "SELECT at FROM audit WHERE action='stateless_shift_identity_provisioned' AND entity_id='provision-under-lock'").fetchone()[0]
        self.assertEqual((created, created_audit), (115, 115))

        token = self.provision("revoke-under-lock")
        self.under_writer_contention(lambda clock: stateless_shift.revoke(
            self.engine.db, "revoke-under-lock", actor="fixture-operator", clock=clock), [110, 120])
        revoked = self.engine.db.execute(
            "SELECT revoked FROM stateless_shift_identities WHERE identity_id='revoke-under-lock'").fetchone()[0]
        self.assertEqual(revoked, 120)
        with self.assertRaises(stateless_shift.ShiftRejected):
            stateless_shift.begin(self.engine.db, "revoke-under-lock", token, now=121)

        barrier = threading.Barrier(2)

        def enroll():
            conn = sqlite3.connect(self.engine.db_path, timeout=5, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=5000")
            try:
                barrier.wait(timeout=5)
                return stateless_shift.provision(conn, "same-id", "shift-project", "qa", [self.work],
                                                 actor="fixture-operator", clock=time.time)
            except stateless_shift.ShiftRejected:
                return None
            finally:
                conn.close()

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            tokens = list(pool.map(lambda _: enroll(), range(2)))
        self.assertEqual(sum(token is not None for token in tokens), 1)
        self.assertEqual(self.engine.db.execute(
            "SELECT count(*) FROM stateless_shift_identities WHERE identity_id='same-id'").fetchone()[0], 1)

    def test_concurrent_claimants_cannot_both_win_one_action_key(self):
        identities = []
        for identity_id in ("contender-a", "contender-b"):
            token = self.provision(identity_id)
            invocation = stateless_shift.begin(self.engine.db, identity_id, token,
                                               lease_seconds=300, budget_seconds=300, now=100)
            identities.append((identity_id, token, invocation))
        barrier = threading.Barrier(2)
        action_key = self.work + "::action:supervisor:concurrent-one"

        def contend(values):
            identity_id, token, invocation = values
            conn = sqlite3.connect(self.engine.db_path, timeout=5, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=5000")
            try:
                barrier.wait(timeout=5)
                return stateless_shift.claim_action(conn, identity_id, token, invocation,
                                                   self.work, action_key, now=101)
            finally:
                conn.close()

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(contend, identities))
        self.assertEqual(sum(result["claimed"] for result in results), 1)
        self.assertCountEqual([result["state"] for result in results], ["active", "active"])
        self.assertEqual(self.engine.db.execute(
            "SELECT count(*) FROM stateless_shift_action_claims WHERE action_key=?", (action_key,)).fetchone()[0], 1)

    def test_precommit_expiry_audit_identifies_original_claim_owner(self):
        first_token = self.provision("claim-owner")
        second_token = self.provision("claim-observer")
        first_run = stateless_shift.begin(self.engine.db, "claim-owner", first_token,
                                          lease_seconds=300, budget_seconds=300, now=100)
        second_run = stateless_shift.begin(self.engine.db, "claim-observer", second_token,
                                           lease_seconds=300, budget_seconds=300, now=100)
        action_key = self.work + "::action:supervisor:audit-owner"
        stateless_shift.claim_action(self.engine.db, "claim-owner", first_token, first_run,
                                     self.work, action_key, now=110)
        self.engine.db.execute("UPDATE stateless_shift_action_claims SET expires=? WHERE action_key=?",
                               (150.5, action_key))
        samples = iter((150, 151))
        result = stateless_shift.claim_action(self.engine.db, "claim-observer", second_token,
                                              second_run, self.work, action_key, clock=lambda: next(samples))
        self.assertEqual((result["claimed"], result["state"]), (False, "needs_review"))
        audit = self.engine.db.execute(
            "SELECT details FROM audit WHERE action='stateless_shift_action_expired' AND entity_id=?",
            (action_key,)).fetchone()
        self.assertEqual(json.loads(audit[0]),
                         {"identity": "claim-owner", "execution_id": first_run.execution_id})

    def test_cli_all_stateless_paths_sample_after_contention_and_at_precommit(self):
        def command(times, *args, token=""):
            return self.under_writer_contention(
                lambda clock: self.clocked_cli(clock, *args, token=token), times)

        status, result, error = command([105, 115], "stateless-provision", "--identity", "cli-clock",
            "--project", "shift-project", "--role", "supervisor", "--work-keys", json.dumps([self.work]),
            "--actor", "fixture-operator", "--trusted-local")
        self.assertEqual(status, 0, error)
        token = json.loads(result)["token_once"]
        self.assertEqual(self.engine.db.execute(
            "SELECT created FROM stateless_shift_identities WHERE identity_id='cli-clock'").fetchone()[0], 115)
        self.assertEqual(self.engine.db.execute(
            "SELECT at FROM audit WHERE action='stateless_shift_identity_provisioned' "
            "AND entity_id='cli-clock'").fetchone()[0], 115)

        status, _, _ = command([120, 126], "shift-begin", "--identity", "cli-clock",
            "--lease-seconds", "5", "--budget-seconds", "5", token=token)
        self.assertEqual(status, 2)
        self.assertEqual(self.engine.db.execute(
            "SELECT fencing_token FROM stateless_shift_heads WHERE identity_id='cli-clock'").fetchone()[0], 0)
        self.assertEqual(self.engine.db.execute(
            "SELECT count(*) FROM stateless_shift_runs WHERE identity_id='cli-clock'").fetchone()[0], 0)

        invocation = stateless_shift.begin(self.engine.db, "cli-clock", token,
                                           lease_seconds=50, budget_seconds=50, now=126)
        handle = self.handle_file(invocation)
        value = self.root / "value.json"
        value.write_text('{"fixture":true}', encoding="utf-8")
        summary = self.root / "summary.txt"
        summary.write_text("fixture handoff", encoding="utf-8")
        result_file = self.root / "result.json"
        result_file.write_text('{"outcome":"completed"}', encoding="utf-8")
        action_key = self.work + "::action:supervisor:cli-clock"
        stateless_shift.claim_action(self.engine.db, "cli-clock", token, invocation,
                                     self.work, action_key, now=136)
        common = ("--identity", "cli-clock", "--invocation-file", handle, "--work-key", self.work)
        for operation, extra in (
            ("shift-read", ()),
            ("shift-checkpoint", ("--expected-revision", "none", "--checkpoint-file", str(value),
                                  "--summary-file", str(summary))),
            ("shift-action-claim", ("--action-key", self.work + "::action:supervisor:late-cli")),
            ("shift-action-release", ("--action-key", action_key, "--result-file", str(result_file))),
        ):
            with self.subTest(operation=operation):
                status, result, error = command([165, 177], operation, *common, *extra, token=token)
                self.assertEqual(status, 2, (result, error))
        self.assertEqual(self.engine.db.execute(
            "SELECT count(*) FROM stateless_shift_checkpoints WHERE work_key=?", (self.work,)).fetchone()[0], 0)
        self.assertEqual(self.engine.db.execute(
            "SELECT count(*) FROM stateless_shift_action_claims WHERE action_key LIKE '%late-cli'").fetchone()[0], 0)
        self.assertEqual(tuple(self.engine.db.execute(
            "SELECT state,result_json,released FROM stateless_shift_action_claims WHERE action_key=?",
            (action_key,)).fetchone()), ("active", None, None))

        revoked_token = self.provision("cli-revoke")
        revoked_run = stateless_shift.begin(self.engine.db, "cli-revoke", revoked_token,
                                            lease_seconds=50, budget_seconds=50, now=200)
        revoked_handle = self.handle_file(revoked_run, "revoked-handle.json")
        status, result, error = command([210, 220], "stateless-revoke", "--identity", "cli-revoke",
            "--actor", "fixture-operator", "--trusted-local")
        self.assertEqual(status, 0, error)
        self.assertTrue(json.loads(result)["revoked"])
        self.assertEqual(self.engine.db.execute(
            "SELECT revoked FROM stateless_shift_identities WHERE identity_id='cli-revoke'").fetchone()[0], 220)
        self.assertEqual(self.engine.db.execute(
            "SELECT ended FROM stateless_shift_runs WHERE execution_id=?", (revoked_run.execution_id,)).fetchone()[0], 220)
        revoked_common = ("--identity", "cli-revoke", "--invocation-file", revoked_handle, "--work-key", self.work)
        for operation, extra in (("shift-read", revoked_common), ("shift-begin", ("--identity", "cli-revoke"))):
            with self.subTest(revoked_operation=operation):
                status, _, _ = self.clocked_cli(lambda: 221, operation, *extra, token=revoked_token)
                self.assertEqual(status, 2)


if __name__ == "__main__":
    unittest.main()
