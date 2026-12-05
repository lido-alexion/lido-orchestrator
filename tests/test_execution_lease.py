import os
import hashlib
import sqlite3
import tempfile
import threading
import unittest

from lido_orchestrator.engine import Engine
from lido_orchestrator.execution_lease import (
    ExecutionLeaseBusy,
    ExecutionLeaseLost,
    acquire,
    assert_current,
    initialize,
    release,
    renew,
)

TOKEN = "synthetic-supervisor-token-0000000000000000"
TOKEN_HASH = hashlib.sha256(TOKEN.encode()).hexdigest()


class ExecutionLeaseTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tempdir.name, "leases.sqlite3")
        with self.connect() as conn:
            conn.execute("""CREATE TABLE supervisors(
                id TEXT PRIMARY KEY, token_hash TEXT NOT NULL, created REAL NOT NULL,
                revoked REAL, generation INTEGER NOT NULL, heartbeat REAL,
                lifecycle TEXT NOT NULL)""")
            conn.execute("INSERT INTO supervisors VALUES('logical-alpha',?,1,NULL,1,1,'active')", (TOKEN_HASH,))
            conn.commit()
            initialize(conn)

    def auth(self):
        return {"generation": 1, "token": TOKEN}

    def tearDown(self):
        self.tempdir.cleanup()

    def connect(self):
        conn = sqlite3.connect(self.path, timeout=5)
        conn.execute("PRAGMA busy_timeout = 5000")
        return conn

    def test_competing_acquirers_serialize_to_one_execution(self):
        barrier = threading.Barrier(2)
        outcomes = []
        lock = threading.Lock()

        def contender():
            conn = self.connect()
            try:
                barrier.wait()
                result = acquire(conn, "logical-alpha", ttl_seconds=30, now=1000, **self.auth())
                outcome = ("won", result)
            except ExecutionLeaseBusy:
                outcome = ("busy", None)
            finally:
                conn.close()
            with lock:
                outcomes.append(outcome)

        threads = [threading.Thread(target=contender) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(["busy", "won"], sorted(kind for kind, _ in outcomes))
        winner = next(value for kind, value in outcomes if kind == "won")
        with self.connect() as conn:
            row = conn.execute(
                "SELECT execution_id, fencing_token FROM execution_lease_heads WHERE supervisor_id = ?",
                ("logical-alpha",),
            ).fetchone()
            runs = conn.execute("SELECT COUNT(*) FROM execution_lease_runs").fetchone()[0]
        self.assertEqual((winner.execution_id, winner.fencing_token), row)
        self.assertEqual(1, runs)

    def test_acquire_samples_clock_after_lock_and_rolls_back_if_lease_expires_before_commit(self):
        conn = sqlite3.connect(self.path, timeout=5, check_same_thread=False)
        conn.execute("PRAGMA busy_timeout = 5000")
        blocker = self.connect()
        try:
            blocker.execute("BEGIN IMMEDIATE")
            attempted = threading.Event()
            conn.set_trace_callback(lambda sql: attempted.set() if sql.upper().startswith("BEGIN IMMEDIATE") else None)
            now = [1.0]
            outcome = []
            thread = threading.Thread(target=lambda: self._capture_acquire(conn, now, outcome, stale_seconds=10))
            thread.start()
            self.assertTrue(attempted.wait(5))
            now[0] = 20.0
            blocker.commit()
            thread.join(5)
            self.assertFalse(thread.is_alive())
            self.assertIsInstance(outcome[0], ExecutionLeaseLost)
            self.assertEqual((0, 0), conn.execute(
                "SELECT (SELECT count(*) FROM execution_lease_runs), "
                "(SELECT count(*) FROM execution_lease_heads)").fetchone())

            # The heartbeat is current here, but the injected clock crosses
            # the five second lease after writes and before the final fence.
            now[0] = 1.0
            ticks = iter((1.0, 10.0))
            with self.assertRaises(ExecutionLeaseLost):
                acquire(conn, "logical-alpha", ttl_seconds=5, clock=lambda: next(ticks),
                        stale_seconds=100, **self.auth())
            self.assertEqual((0, 0), conn.execute(
                "SELECT (SELECT count(*) FROM execution_lease_runs), "
                "(SELECT count(*) FROM execution_lease_heads)").fetchone())
            self.assertFalse(conn.in_transaction)
        finally:
            conn.set_trace_callback(None)
            if blocker.in_transaction:
                blocker.rollback()
            conn.close()
            blocker.close()

    def test_acquire_deadline_expiring_during_real_lock_wait_leaves_no_lease(self):
        conn = sqlite3.connect(self.path, timeout=5, check_same_thread=False)
        conn.execute("PRAGMA busy_timeout = 5000")
        blocker = self.connect()
        try:
            blocker.execute("BEGIN IMMEDIATE")
            attempted = threading.Event()
            conn.set_trace_callback(lambda sql: attempted.set() if sql.upper().startswith("BEGIN IMMEDIATE") else None)
            monotonic_now = [1.0]
            outcome = []

            def run():
                try:
                    outcome.append(acquire(conn, "logical-alpha", ttl_seconds=30,
                        now=2.0, deadline_monotonic=5.0,
                        monotonic=lambda: monotonic_now[0], **self.auth()))
                except Exception as exc:
                    outcome.append(exc)

            thread = threading.Thread(target=run)
            thread.start()
            self.assertTrue(attempted.wait(5))
            monotonic_now[0] = 6.0
            blocker.commit()
            thread.join(5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(1, len(outcome))
            self.assertIsInstance(outcome[0], TimeoutError)
            self.assertEqual((0, 0), conn.execute(
                "SELECT (SELECT count(*) FROM execution_lease_runs), "
                "(SELECT count(*) FROM execution_lease_heads)").fetchone())
            self.assertFalse(conn.in_transaction)
        finally:
            conn.set_trace_callback(None)
            if blocker.in_transaction:
                blocker.rollback()
            conn.close()
            blocker.close()

    def test_renew_release_lock_wait_and_precommit_expiry_fail_closed(self):
        conn = sqlite3.connect(self.path, timeout=5, check_same_thread=False)
        conn.execute("PRAGMA busy_timeout = 5000")
        blocker = self.connect()
        now = [10.0]
        try:
            lease = acquire(conn, "logical-alpha", ttl_seconds=5, now=now[0], **self.auth())

            def contend(operation, advanced_time):
                blocker.execute("BEGIN IMMEDIATE")
                attempted = threading.Event()
                conn.set_trace_callback(lambda sql: attempted.set() if sql.upper().startswith("BEGIN IMMEDIATE") else None)
                outcome = []
                def run():
                    try:
                        outcome.append(operation())
                    except Exception as exc:
                        outcome.append(exc)
                thread = threading.Thread(target=run)
                thread.start()
                self.assertTrue(attempted.wait(5))
                now[0] = advanced_time
                blocker.commit()
                thread.join(5)
                conn.set_trace_callback(None)
                self.assertFalse(thread.is_alive())
                self.assertEqual(1, len(outcome))
                self.assertIsInstance(outcome[0], ExecutionLeaseLost)

            contend(lambda: renew(conn, lease, token=TOKEN, ttl_seconds=50,
                                  clock=lambda: now[0]), 16.0)
            row = conn.execute("SELECT lease_until FROM execution_lease_heads WHERE supervisor_id='logical-alpha'").fetchone()
            self.assertEqual(15.0, row[0])

            now[0] = 20.0
            lease = acquire(conn, "logical-alpha", ttl_seconds=5, now=now[0], **self.auth())
            contend(lambda: release(conn, lease, token=TOKEN, clock=lambda: now[0]), 26.0)
            state = conn.execute("""SELECT h.lease_until,r.state FROM execution_lease_heads h
                JOIN execution_lease_runs r ON r.execution_id=h.execution_id
                WHERE h.supervisor_id='logical-alpha'""").fetchone()
            self.assertEqual((25.0, "active"), state)

            now[0] = 30.0
            lease = acquire(conn, "logical-alpha", ttl_seconds=5, now=now[0], **self.auth())
            ticks = iter((30.0, 41.0))
            with self.assertRaises(ExecutionLeaseLost):
                renew(conn, lease, token=TOKEN, ttl_seconds=10, clock=lambda: next(ticks))
            row = conn.execute("SELECT lease_until FROM execution_lease_heads WHERE supervisor_id='logical-alpha'").fetchone()
            self.assertEqual(35.0, row[0], "failed renewal rolls its extension back")

            now[0] = 50.0
            lease = acquire(conn, "logical-alpha", ttl_seconds=5, now=now[0], **self.auth())
            ticks = iter((50.0, 56.0))
            with self.assertRaises(ExecutionLeaseLost):
                release(conn, lease, token=TOKEN, clock=lambda: next(ticks))
            state = conn.execute("""SELECT h.lease_until,r.state FROM execution_lease_heads h
                JOIN execution_lease_runs r ON r.execution_id=h.execution_id
                WHERE h.supervisor_id='logical-alpha'""").fetchone()
            self.assertEqual((55.0, "active"), state, "failed release rolls back its state change")
            self.assertFalse(conn.in_transaction)
        finally:
            conn.set_trace_callback(None)
            if blocker.in_transaction:
                blocker.rollback()
            conn.close()
            blocker.close()

    def _capture_acquire(self, conn, now, outcome, *, stale_seconds):
        try:
            outcome.append(acquire(conn, "logical-alpha", ttl_seconds=5, clock=lambda: now[0],
                                   stale_seconds=stale_seconds, **self.auth()))
        except Exception as exc:
            outcome.append(exc)

    def test_expired_lease_recovers_with_new_execution_and_fence(self):
        with self.connect() as conn:
            first = acquire(conn, "logical-alpha", ttl_seconds=5, now=100, **self.auth())
            self.assertEqual(1, first.fencing_token)
            second = acquire(conn, "logical-alpha", ttl_seconds=5, now=105, **self.auth())
            self.assertNotEqual(first.execution_id, second.execution_id)
            self.assertEqual(first.fencing_token + 1, second.fencing_token)
            states = conn.execute(
                "SELECT state FROM execution_lease_runs ORDER BY fencing_token"
            ).fetchall()
            self.assertEqual([("recovered",), ("active",)], states)
            with self.assertRaises(ExecutionLeaseLost):
                renew(conn, first, now=105, token=TOKEN)
            with self.assertRaises(ExecutionLeaseLost):
                release(conn, first, now=105, token=TOKEN)
            conn.execute("BEGIN IMMEDIATE")
            assert_current(conn, second, now=105, token=TOKEN)
            conn.rollback()

    def test_stale_writer_cannot_commit_checkpoint_after_recovery(self):
        with self.connect() as conn:
            conn.execute("CREATE TABLE checkpoints (supervisor_id TEXT PRIMARY KEY, body TEXT NOT NULL)")
            old = acquire(conn, "logical-alpha", ttl_seconds=2, now=10, **self.auth())
        with self.connect() as conn:
            new = acquire(conn, "logical-alpha", ttl_seconds=20, now=12, **self.auth())
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            with self.assertRaises(ExecutionLeaseLost):
                assert_current(conn, old, now=12, token=TOKEN)
            conn.rollback()

            conn.execute("BEGIN IMMEDIATE")
            assert_current(conn, new, now=12, token=TOKEN)
            conn.execute(
                "INSERT INTO checkpoints VALUES (?, ?) "
                "ON CONFLICT(supervisor_id) DO UPDATE SET body = excluded.body",
                (new.supervisor_id, "new execution checkpoint"),
            )
            conn.commit()
            row = conn.execute("SELECT body FROM checkpoints WHERE supervisor_id = ?", ("logical-alpha",)).fetchone()
        self.assertEqual(("new execution checkpoint",), row)

    def test_renew_release_and_unique_execution_history(self):
        with self.connect() as conn:
            lease = acquire(conn, "logical-alpha", ttl_seconds=10, now=50, **self.auth())
            extended = renew(conn, lease, ttl_seconds=20, now=55, token=TOKEN)
            self.assertEqual(75, extended.lease_until)
            not_shortened = renew(conn, extended, ttl_seconds=1, now=56, token=TOKEN)
            self.assertEqual(75, not_shortened.lease_until)
            release(conn, not_shortened, now=60, token=TOKEN)
            next_lease = acquire(conn, "logical-alpha", ttl_seconds=10, now=60, **self.auth())
            self.assertGreater(next_lease.fencing_token, not_shortened.fencing_token)
        self.assertNotEqual(next_lease.execution_id, not_shortened.execution_id)

    def test_engine_schema_lifecycle_initializes_both_additive_stores(self):
        path = os.path.join(self.tempdir.name, "engine.sqlite3")
        engine = Engine(path)
        try:
            tables = {row[0] for row in engine.db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue({"execution_lease_heads", "execution_lease_runs",
                             "supervisor_bootstrap_contracts", "supervisor_checkpoints",
                             "supervisor_journal"} <= tables)
        finally:
            engine.close()


if __name__ == "__main__":
    unittest.main()
