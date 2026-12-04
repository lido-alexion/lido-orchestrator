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
