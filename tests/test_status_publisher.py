import json
import io
import fcntl
import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from lido_orchestrator.status_collector import collect_status
from lido_orchestrator.status_publisher import (
    LOCK_NAME, MAX_SNAPSHOT_BYTES, SNAPSHOT_NAME, SnapshotDurabilityUncertain,
    SnapshotPublicationError, SnapshotReadError, publish_snapshot, read_snapshot,
)
from lido_orchestrator import status_publisher
from lido_orchestrator.status_collector import main as collector_main


class StatusPublisherTests(unittest.TestCase):
    def snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "synthetic.sqlite3"
            conn = sqlite3.connect(db)
            conn.executescript("CREATE TABLE tasks(id TEXT,status TEXT); CREATE TABLE supervisors(id TEXT);")
            conn.commit()
            conn.close()
            return collect_status(db, {"state": "unknown", "observed_at": 1000}, now=1000)

    def test_atomic_publication_is_opt_in_and_preserves_sanitized_v3(self):
        snapshot = self.snapshot()
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td) / "state"
            directory.mkdir(mode=0o750)
            target = directory / SNAPSHOT_NAME
            original_umask = os.umask(0o022)
            os.umask(original_umask)
            try:
                for requested_umask in (0o022, 0o077):
                    prior_umask = os.umask(requested_umask)
                    try:
                        size = publish_snapshot(snapshot, directory)
                    finally:
                        os.umask(prior_umask)
                    content = target.read_bytes()
                    self.assertEqual(size, len(content))
                    self.assertLessEqual(size, MAX_SNAPSHOT_BYTES)
                    self.assertEqual(snapshot, json.loads(content))
                    self.assertEqual(0o600, target.stat().st_mode & 0o777)
                    snapshot = json.loads(content)
                    snapshot["observed_at"] += 1
            finally:
                os.umask(original_umask)
            self.assertEqual([], list(directory.glob("*.tmp")))
            self.assertEqual("unknown", json.loads(content)["service"]["state"])

    def test_rejects_extra_fields_invalid_types_and_oversize_without_replacing(self):
        snapshot = self.snapshot()
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            target = directory / SNAPSHOT_NAME
            publish_snapshot(snapshot, directory)
            before = target.read_bytes()
            bad = json.loads(json.dumps(snapshot))
            bad["private_path"] = "/synthetic/secret"
            with self.assertRaises(SnapshotPublicationError):
                publish_snapshot(bad, directory)
            malformed = json.loads(json.dumps(snapshot))
            malformed["service"]["state"] = []
            with self.assertRaises(SnapshotPublicationError):
                publish_snapshot(malformed, directory)
            with mock.patch("lido_orchestrator.status_publisher.MAX_SNAPSHOT_BYTES", 1):
                with self.assertRaises(SnapshotPublicationError):
                    publish_snapshot(snapshot, directory)
            self.assertEqual(before, target.read_bytes())

    def test_stale_observations_publish_stale_unknown_evidence_explicitly(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "synthetic.sqlite3"
            conn = sqlite3.connect(db)
            conn.executescript("CREATE TABLE tasks(id TEXT,status TEXT); CREATE TABLE supervisors(id TEXT);")
            conn.commit()
            conn.close()
            snapshot = collect_status(
                db,
                {"state": "active", "observed_at": 100, "boot_enabled": True},
                reconciliation_observation={"state": "healthy", "observed_at": 100, "last_success_at": 100},
                boot_observation={"state": "healthy", "observed_at": 100, "enabled": True},
                now=1000,
                stale_after_seconds=60,
            )
            with tempfile.TemporaryDirectory() as out:
                publish_snapshot(snapshot, out)
                published = json.loads((Path(out) / SNAPSHOT_NAME).read_text())
            self.assertEqual("stale", published["service"]["freshness"])
            self.assertEqual("unknown", published["reconciliation"]["state"])
            self.assertEqual("stale", published["boot"]["freshness"])
            self.assertIn("service_stale", published["errors"])

    def test_cli_publication_requires_explicit_option(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "synthetic.sqlite3"
            conn = sqlite3.connect(db)
            conn.executescript("CREATE TABLE tasks(id TEXT,status TEXT); CREATE TABLE supervisors(id TEXT);")
            conn.commit()
            conn.close()
            output_dir = root / "state"
            output_dir.mkdir()
            output_dir.chmod(0o750)
            observation = json.dumps({"service": {"state": "unknown", "observed_at": 1000}})
            with mock.patch("sys.argv", ["status_collector", "--db", str(db), "--observation-stdin"]), \
                    mock.patch("sys.stdin", io.StringIO(observation)), mock.patch("sys.stdout", new_callable=io.StringIO):
                collector_main()
            self.assertFalse((output_dir / SNAPSHOT_NAME).exists())
            with mock.patch("sys.argv", ["status_collector", "--db", str(db), "--observation-stdin",
                                         "--publish-directory", str(output_dir)]), \
                    mock.patch("sys.stdin", io.StringIO(observation)), mock.patch("sys.stdout", new_callable=io.StringIO):
                collector_main()
            self.assertEqual(3, json.loads((output_dir / SNAPSHOT_NAME).read_text())["schema_version"])

    def test_cli_reports_post_replace_durability_uncertainty_without_success_stdout(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "synthetic.sqlite3"
            conn = sqlite3.connect(db)
            conn.executescript("CREATE TABLE tasks(id TEXT,status TEXT); CREATE TABLE supervisors(id TEXT);")
            conn.commit()
            conn.close()
            output_dir = root / "state"
            output_dir.mkdir(mode=0o750)
            publish_snapshot(self.snapshot(), output_dir)
            observation = json.dumps({"service": {"state": "unknown", "observed_at": 1000}})
            stdout, stderr = io.StringIO(), io.StringIO()
            argv = ["status_collector", "--db", str(db), "--observation-stdin",
                    "--publish-directory", str(output_dir)]
            with mock.patch("sys.argv", argv), mock.patch("sys.stdin", io.StringIO(observation)), \
                    mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr), \
                    mock.patch("lido_orchestrator.status_publisher.os.fsync",
                               side_effect=[None, OSError("synthetic directory fsync failure")]):
                with self.assertRaises(SystemExit) as exit_info:
                    collector_main()
            self.assertEqual(3, exit_info.exception.code)
            self.assertIn("uncertain", stderr.getvalue())
            self.assertIn("retry", stderr.getvalue())
            self.assertEqual("", stdout.getvalue())
            self.assertGreater(json.loads((output_dir / SNAPSHOT_NAME).read_text())["observed_at"], 1000)

    def test_rejects_symlink_directory_components_and_existing_target(self):
        snapshot = self.snapshot()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real"
            real.mkdir()
            alias = root / "alias"
            alias.symlink_to(real, target_is_directory=True)
            with self.assertRaises((SnapshotPublicationError, OSError)):
                publish_snapshot(snapshot, alias)
            target = real / SNAPSHOT_NAME
            target.symlink_to(root / "outside")
            with self.assertRaises(SnapshotPublicationError):
                publish_snapshot(snapshot, real)
            self.assertFalse((root / "outside").exists())

    def test_rejects_group_or_world_writable_destination(self):
        snapshot = self.snapshot()
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            directory.chmod(0o770)
            with self.assertRaises(SnapshotPublicationError):
                publish_snapshot(snapshot, directory)

    def test_pins_ancestors_with_opath_but_keeps_leaf_readable_for_fsync(self):
        self.assertTrue(hasattr(os, "O_PATH"), "O_PATH traversal is Linux-specific")
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td) / "search-only"
            leaf = parent / "exchange"
            parent.mkdir(mode=0o700)
            leaf.mkdir(mode=0o700)
            parent.chmod(0o300)
            try:
                opened = []
                real_open = os.open

                def track(path, flags, mode=0o777, *, dir_fd=None):
                    opened.append((path, flags, dir_fd is not None))
                    return real_open(path, flags, mode, dir_fd=dir_fd) if dir_fd is not None else real_open(path, flags, mode)

                with mock.patch.object(status_publisher.os, "open", side_effect=track):
                    dfd = status_publisher._open_directory(leaf)
                    os.close(dfd)
                self.assertEqual(os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, opened[0][1])
                self.assertTrue(all(flags & os.O_PATH for _, flags, relative in opened[1:-1] if relative))
                self.assertEqual(os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, opened[-1][1])
                self.assertTrue(opened[-1][2])
                dfd = status_publisher._open_directory(leaf)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            finally:
                parent.chmod(0o700)

    def test_opath_traversal_still_requires_readable_exact_leaf(self):
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td) / "search-only"
            leaf = parent / "exchange"
            parent.mkdir(mode=0o700)
            leaf.mkdir(mode=0o700)
            parent.chmod(0o300)
            leaf.chmod(0o300)
            try:
                with self.assertRaises(SnapshotPublicationError):
                    publish_snapshot(self.snapshot(), leaf)
                leaf.chmod(0o700)
                self.assertEqual([], list(leaf.iterdir()))
            finally:
                parent.chmod(0o700)

    def test_post_replace_directory_fsync_failure_is_durability_uncertain(self):
        old = self.snapshot()
        new = json.loads(json.dumps(old))
        new["observed_at"] = 1001
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            publish_snapshot(old, directory)
            with mock.patch("lido_orchestrator.status_publisher.os.fsync",
                            side_effect=[None, OSError("synthetic directory fsync failure")]):
                with self.assertRaises(SnapshotDurabilityUncertain) as error:
                    publish_snapshot(new, directory)
            self.assertEqual("durability_uncertain", error.exception.replacement_state)
            published = read_snapshot(directory, now=1001, max_age_seconds=1)
            self.assertEqual(1001, published["observed_at"])
            with self.assertRaises(SnapshotPublicationError):
                publish_snapshot(old, directory)

    def test_replace_that_commits_then_reports_error_is_classified_uncertain(self):
        old = self.snapshot()
        newer = json.loads(json.dumps(old))
        newer["observed_at"] = 1001
        real_replace = os.replace

        def replace_then_error(*args, **kwargs):
            real_replace(*args, **kwargs)
            raise OSError("synthetic post-commit error")

        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            publish_snapshot(old, directory)
            with mock.patch("lido_orchestrator.status_publisher.os.replace", side_effect=replace_then_error):
                with self.assertRaises(SnapshotDurabilityUncertain) as error:
                    publish_snapshot(newer, directory)
            self.assertEqual("durability_uncertain", error.exception.replacement_state)
            self.assertEqual(1001, read_snapshot(directory, now=1001, max_age_seconds=1)["observed_at"])

    def test_reader_rejects_stale_future_repeated_and_malformed_snapshots(self):
        snapshot = self.snapshot()
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            publish_snapshot(snapshot, directory)
            self.assertEqual(snapshot, read_snapshot(directory, now=1000, max_age_seconds=0))
            with self.assertRaises(SnapshotReadError):
                read_snapshot(directory, now=1001, max_age_seconds=0)
            with self.assertRaises(SnapshotReadError):
                read_snapshot(directory, now=999, max_age_seconds=10)
            with self.assertRaises(SnapshotReadError):
                read_snapshot(directory, now=1000, max_age_seconds=10, after_observed_at=1000)
            with self.assertRaises(SnapshotReadError):
                read_snapshot(directory, now=1000, max_age_seconds=3601)
            (directory / SNAPSHOT_NAME).write_text('{"schema_version":3,"schema_version":3}')
            with self.assertRaises(SnapshotReadError):
                read_snapshot(directory, now=1000, max_age_seconds=10)

    def test_concurrent_publications_cannot_overwrite_newer_observation(self):
        older = self.snapshot()
        newer = json.loads(json.dumps(older))
        older["observed_at"] = 1001
        newer["observed_at"] = 1002
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            barrier = threading.Barrier(3)
            outcomes = []

            def publish(value):
                barrier.wait()
                try:
                    publish_snapshot(value, directory)
                    outcomes.append("published")
                except SnapshotPublicationError:
                    outcomes.append("older-refused")

            threads = [threading.Thread(target=publish, args=(value,)) for value in (older, newer)]
            for thread in threads:
                thread.start()
            barrier.wait()
            for thread in threads:
                thread.join()
            self.assertEqual(1002, read_snapshot(directory, now=1002, max_age_seconds=1)["observed_at"])
            self.assertIn("published", outcomes)
            self.assertEqual(2, len(outcomes))

    def test_held_writer_lock_fails_closed_after_bounded_wait(self):
        old = self.snapshot()
        newer = json.loads(json.dumps(old))
        newer["observed_at"] = 1001
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            publish_snapshot(old, directory)
            before = (directory / SNAPSHOT_NAME).read_bytes()
            with (directory / LOCK_NAME).open("r+b") as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
                with mock.patch("lido_orchestrator.status_publisher.LOCK_WAIT_SECONDS", 0):
                    with self.assertRaises(SnapshotPublicationError):
                        publish_snapshot(newer, directory)
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            self.assertEqual(before, (directory / SNAPSHOT_NAME).read_bytes())

    def test_collector_outputs_with_many_valid_counts_and_errors_remain_publishable(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "synthetic.sqlite3"
            conn = sqlite3.connect(db)
            conn.executescript("""
              CREATE TABLE tasks(id TEXT, status TEXT);
              CREATE TABLE supervisors(id TEXT, project_id TEXT, worker_id TEXT, token_hash TEXT,
                created REAL, revoked REAL, generation INTEGER, heartbeat REAL, lifecycle TEXT);
              CREATE TABLE responsibility_owners(work_key TEXT, supervisor_id TEXT, generation INTEGER);
              INSERT INTO supervisors VALUES('sup-a','demo','worker','hash',900,NULL,1,990,'active');
            """)
            conn.executemany("INSERT INTO tasks VALUES(?,?)", [(f"task-{i}", f"status-{i}") for i in range(70)])
            conn.executemany("INSERT INTO responsibility_owners VALUES(?,?,1)",
                             [(f"work:unregistered:claim-{i}", "sup-a") for i in range(300)])
            conn.commit()
            conn.close()
            snapshot = collect_status(db, {"state": "unknown", "observed_at": 1000}, now=1000)
            self.assertGreater(len(snapshot["pending_counts"]), 64)
            self.assertGreater(len(snapshot["errors"]), 256)
            with tempfile.TemporaryDirectory() as out:
                publish_snapshot(snapshot, out)
                reread = read_snapshot(out, now=1000, max_age_seconds=0)
            self.assertEqual(snapshot, reread)

    def test_real_collector_issue_claim_shape_is_publishable(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "synthetic.sqlite3"
            conn = sqlite3.connect(db)
            conn.executescript("""
              CREATE TABLE projects(id TEXT, root TEXT);
              CREATE TABLE supervisors(id TEXT, project_id TEXT, worker_id TEXT, token_hash TEXT,
                created REAL, revoked REAL, generation INTEGER, heartbeat REAL, lifecycle TEXT);
              CREATE TABLE tasks(id TEXT, status TEXT, supervisor_id TEXT, supervisor_generation INTEGER,
                attempts INTEGER, updated REAL);
              CREATE TABLE responsibility_owners(work_key TEXT, supervisor_id TEXT, generation INTEGER);
              CREATE TABLE responsibilities(work_key TEXT, supervisor_id TEXT);
              CREATE TABLE responsibility_legacy(supervisor_id TEXT, inventory_state TEXT);
              INSERT INTO projects VALUES('demo','/synthetic/root');
              INSERT INTO supervisors VALUES('sup-a','demo','private-worker','synthetic-token-hash',900,NULL,1,990,'active');
              INSERT INTO tasks VALUES('synthetic-task-id','ready','sup-a',1,0,999);
              INSERT INTO responsibility_owners VALUES('repo:github.com/example/repo#issue:452','sup-a',1);
              INSERT INTO responsibilities VALUES('repo:github.com/example/repo#issue:452','sup-a');
            """)
            conn.commit()
            conn.close()
            snapshot = collect_status(db, {"state": "active", "observed_at": 999}, now=1000)
            with tempfile.TemporaryDirectory() as out:
                publish_snapshot(snapshot, out)
                published = read_snapshot(out, now=1000, max_age_seconds=0)
            self.assertEqual("issue", published["supervisors"][0]["responsibilities"][0]["kind"])
            self.assertEqual(452, published["supervisors"][0]["responsibilities"][0]["issue"])
            self.assertNotIn("synthetic-task-id", json.dumps(published))
            self.assertNotIn("synthetic-token-hash", json.dumps(published))

    def test_failed_replace_leaves_previous_snapshot_complete_and_cleans_temp(self):
        snapshot = self.snapshot()
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            target = directory / SNAPSHOT_NAME
            publish_snapshot(snapshot, directory)
            before = target.read_bytes()
            with mock.patch("lido_orchestrator.status_publisher.os.replace", side_effect=OSError("synthetic failure")):
                with self.assertRaises(SnapshotPublicationError):
                    publish_snapshot(snapshot, directory)
            self.assertEqual(before, target.read_bytes())
            self.assertEqual([".lido-status-v3.lock", SNAPSHOT_NAME], sorted(path.name for path in directory.iterdir()))

    def test_pre_replace_file_fsync_failure_is_not_replaced(self):
        old = self.snapshot()
        newer = json.loads(json.dumps(old))
        newer["observed_at"] = 1001
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            target = directory / SNAPSHOT_NAME
            publish_snapshot(old, directory)
            before = target.read_bytes()
            with mock.patch("lido_orchestrator.status_publisher.os.fsync", side_effect=OSError("synthetic file fsync failure")):
                with self.assertRaises(SnapshotPublicationError) as error:
                    publish_snapshot(newer, directory)
            self.assertNotIsInstance(error.exception, SnapshotDurabilityUncertain)
            self.assertEqual(before, target.read_bytes())


if __name__ == "__main__":
    unittest.main()
