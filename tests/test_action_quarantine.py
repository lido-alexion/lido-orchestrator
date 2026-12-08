"""Disposable evidence for the one-time legacy ambiguity disposition."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from lido_orchestrator import action_quarantine, execution_lease, shift_migration, stateless_shift, supervisor_pool
from lido_orchestrator.engine import Engine


class ActionQuarantineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = Engine(self.root / "fixture.sqlite3")
        self.db = self.engine.db
        self.now = time.time()
        self.tokens = {name: name + "-token-" + "x" * 32
                       for name in ("owner", "delegate", "other")}
        self.db.execute("INSERT INTO projects VALUES(?,?,?,?)",
                        ("fixture", str(self.root), '{"read_only":true}', self.now))
        for name, token in self.tokens.items():
            self.db.execute("""INSERT INTO supervisors
              (id,project_id,worker_id,token_hash,created,generation,heartbeat,lifecycle,lifecycle_since)
              VALUES(?,?,?,?,?,1,?,'active',?)""",
              (name, "fixture", "label", hashlib.sha256(token.encode()).hexdigest(),
               self.now, self.now, self.now))
        self.keys = [f"work:fixture:{index}" for index in range(2)]
        self.originals = []
        for index, key in enumerate(self.keys):
            self.db.execute("INSERT INTO responsibilities(supervisor_id,generation,work_key,description,created,updated) VALUES(?,?,?,?,?,?)",
                            ("owner", 1, key, "fixture", self.now, self.now))
            self.db.execute("INSERT INTO responsibility_owners VALUES(?,?,?,?)",
                            (key, "owner", 1, self.now))
            action = key + "::action:legacy"
            self.db.execute("""INSERT INTO supervisor_pool_action_claims
              (action_key,work_key,owner_id,owner_generation,supervisor_id,generation,state,
               started,last_activity,expires,execution_fence,result_json,released)
              VALUES(?,?,'owner',1,'owner',1,?,?,?,?,?,NULL,NULL)""",
              (action, key, "needs_review" if index else "active", self.now - 100,
               self.now - 90, self.now - 10, "old:1"))
            self.originals.append(dict(self.db.execute(
                "SELECT * FROM supervisor_pool_action_claims WHERE action_key=?", (action,)).fetchone()))
        self.lease = execution_lease.acquire(self.db, "owner", generation=1,
                                             token=self.tokens["owner"], now=self.now)
        self.manifest = {"schema_version": 1,
                         "authorization": {"reference": "ADMIN-REVIEW-26-001", "reviewed": True,
                                           "reason": "Independent review found no qualifying terminal record."},
                         "claims": copy.deepcopy(self.originals)}

    def tearDown(self):
        self.engine.close()
        self.temp.cleanup()

    def run_batch(self, manifest=None, *, actor="owner", lease=None, now=None, execute=True):
        manifest = manifest or self.manifest
        return action_quarantine.execute(self.db, actor, 1, self.tokens[actor],
            lease=lease or self.lease, manifest=manifest,
            approved_manifest_sha256=action_quarantine.validate_manifest(manifest)[1] if execute else None,
            execute=execute, clock=lambda: self.now if now is None else now)

    def counts(self):
        return (self.db.execute("SELECT COUNT(*) FROM supervisor_pool_action_quarantine").fetchone()[0],
                self.db.execute("SELECT COUNT(*) FROM audit WHERE action=?",
                                (action_quarantine.AUDIT_ACTION,)).fetchone()[0])

    def test_batch_is_append_only_idempotent_and_leaves_claims_occupied(self):
        before = [tuple(self.db.execute("SELECT * FROM supervisor_pool_action_claims WHERE action_key=?",
                 (row["action_key"],)).fetchone()) for row in self.originals]
        preview = self.run_batch(execute=False)
        self.assertEqual((False, 2), (preview["execute"], preview["quarantine_count"]))
        self.assertEqual((0, 0), self.counts())
        done = self.run_batch()
        self.assertTrue(done["quarantined"])
        self.assertEqual((2, 2), self.counts())
        columns = {item[1] for item in self.db.execute(
            "PRAGMA table_info(supervisor_pool_action_quarantine)")}
        self.assertFalse({"outcome", "terminal_outcome", "evidence_sha256", "result_json"} & columns)
        self.assertFalse(self.run_batch()["quarantined"])
        self.assertEqual((2, 2), self.counts())
        after = [tuple(self.db.execute("SELECT * FROM supervisor_pool_action_claims WHERE action_key=?",
                (row["action_key"],)).fetchone()) for row in self.originals]
        self.assertEqual(before, after)
        claim = supervisor_pool.action_claim(self.db, "owner", 1, self.tokens["owner"],
            self.keys[0], self.originals[0]["action_key"], lease=self.lease, clock=lambda: self.now)
        self.assertFalse(claim["claimed"])
        self.assertEqual("needs_review", claim["state"])
        renewal = supervisor_pool.action_renew(self.db, "owner", 1, self.tokens["owner"],
            self.keys[0], self.originals[0]["action_key"], lease=self.lease, clock=lambda: self.now)
        self.assertFalse(renewal["renewed"])
        release = supervisor_pool.action_release(self.db, "owner", 1, self.tokens["owner"],
            self.keys[0], self.originals[0]["action_key"], {"outcome": "failed"},
            lease=self.lease, clock=lambda: self.now)
        self.assertFalse(release["released"])
        self.assertEqual(before, [tuple(self.db.execute(
            "SELECT * FROM supervisor_pool_action_claims WHERE action_key=?",
            (row["action_key"],)).fetchone()) for row in self.originals])
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE supervisor_pool_action_quarantine SET reason_code='x'")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM supervisor_pool_action_quarantine")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT OR REPLACE INTO supervisor_pool_action_quarantine "
                            "SELECT * FROM supervisor_pool_action_quarantine WHERE action_key=?",
                            (self.originals[0]["action_key"],))

    def test_conflicting_manifest_and_changed_claim_reject(self):
        self.run_batch()
        altered = copy.deepcopy(self.manifest)
        altered["authorization"]["reference"] = "ADMIN-REVIEW-26-002"
        with self.assertRaises(ValueError):
            self.run_batch(altered)
        self.db.execute("UPDATE supervisor_pool_action_claims SET last_activity=last_activity+1 WHERE action_key=?",
                        (self.originals[0]["action_key"],))
        with self.assertRaises(ValueError):
            self.run_batch()
        self.assertFalse(action_quarantine.matching_record(self.db, self.db.execute(
            "SELECT * FROM supervisor_pool_action_claims WHERE action_key=?",
            (self.originals[0]["action_key"],)).fetchone()))
        self.assertEqual((2, 2), self.counts())

    def test_exact_execution_fence_is_bound_on_retry(self):
        self.run_batch()
        next_lease = execution_lease.acquire(self.db, "owner", generation=1,
            token=self.tokens["owner"], now=self.now + 301)
        with self.assertRaises(ValueError):
            self.run_batch(lease=next_lease, now=self.now + 301)
        with self.assertRaises(execution_lease.ExecutionLeaseLost):
            self.run_batch(now=self.now + 301)
        self.assertEqual((2, 2), self.counts())

    def test_batch_rejects_cross_work_without_scope_and_is_atomic(self):
        self.db.execute("DELETE FROM responsibility_owners WHERE work_key=?", (self.keys[1],))
        with self.assertRaises(ValueError):
            self.run_batch()
        self.assertEqual((0, 0), self.counts())
        self.db.execute("INSERT INTO responsibility_owners VALUES(?,?,?,?)",
                        (self.keys[1], "owner", 1, self.now))
        self.db.execute("INSERT INTO supervisor_pool_grants VALUES(?,?,?,?,?,?,'active',NULL,NULL)",
                        (self.keys[0], "owner", 1, "delegate", 1, self.now))
        delegate_lease = execution_lease.acquire(self.db, "delegate", generation=1,
            token=self.tokens["delegate"], now=self.now)
        with self.assertRaises(ValueError):
            self.run_batch(actor="delegate", lease=delegate_lease)
        self.assertEqual((0, 0), self.counts())
        self.db.execute("INSERT INTO supervisor_pool_grants VALUES(?,?,?,?,?,?,'active',NULL,NULL)",
                        (self.keys[1], "owner", 1, "delegate", 1, self.now))
        done = self.run_batch(actor="delegate", lease=delegate_lease)
        self.assertEqual(2, done["quarantine_count"])
        self.assertEqual((2, 2), self.counts())

    def test_authority_stop_lease_and_commit_scope_recheck(self):
        with self.assertRaises(ValueError):
            self.run_batch(actor="other")
        with self.assertRaises(ValueError):
            self.run_batch(lease=execution_lease.ExecutionLease("owner", 2, "wrong", 1, self.now + 300))
        self.db.execute("UPDATE control SET value='1' WHERE key='emergency_stop'")
        with self.assertRaises(ValueError):
            self.run_batch()
        self.db.execute("UPDATE control SET value='0' WHERE key='emergency_stop'")
        ticks = iter((self.now, self.now + 10_801))
        with self.assertRaises(ValueError):
            action_quarantine.execute(self.db, "owner", 1, self.tokens["owner"],
                lease=self.lease, manifest=self.manifest, execute=True,
                approved_manifest_sha256=action_quarantine.validate_manifest(self.manifest)[1],
                clock=lambda: next(ticks))
        self.assertEqual((0, 0), self.counts())

    def test_commit_time_scope_and_stop_changes_roll_back(self):
        for sql in ("DELETE FROM responsibility_owners WHERE work_key=?",
                    "UPDATE control SET value='1' WHERE key='emergency_stop'"):
            calls = 0
            def clock():
                nonlocal calls
                calls += 1
                if calls == 2:
                    self.db.execute(sql, (self.keys[1],) if "responsibility_owners" in sql else ())
                return self.now
            with self.assertRaises(ValueError):
                action_quarantine.execute(self.db, "owner", 1, self.tokens["owner"],
                    lease=self.lease, manifest=self.manifest, execute=True,
                    approved_manifest_sha256=action_quarantine.validate_manifest(self.manifest)[1],
                    clock=clock)
            self.assertEqual((0, 0), self.counts())
            self.assertEqual("0", self.db.execute(
                "SELECT value FROM control WHERE key='emergency_stop'").fetchone()[0])
            self.assertIsNotNone(self.db.execute(
                "SELECT 1 FROM responsibility_owners WHERE work_key=?", (self.keys[1],)).fetchone())

    def test_stale_unexpired_result_released_and_partial_batch_reject(self):
        for field, value in (("expires", self.now + 30), ("result_json", '"unknown"'),
                             ("released", self.now)):
            self.db.execute(f"UPDATE supervisor_pool_action_claims SET {field}=? WHERE action_key=?",
                            (value, self.originals[1]["action_key"]))
            with self.assertRaises(ValueError):
                self.run_batch()
            self.assertEqual((0, 0), self.counts())
            self.db.execute(f"UPDATE supervisor_pool_action_claims SET {field}=? WHERE action_key=?",
                            (self.originals[1][field], self.originals[1]["action_key"]))
        single = copy.deepcopy(self.manifest)
        single["claims"] = single["claims"][:1]
        self.run_batch(single)
        with self.assertRaises(ValueError):
            self.run_batch()
        self.assertEqual((1, 1), self.counts())

    def test_manifest_validation_and_protected_file(self):
        for change in (lambda m: m["claims"].append(copy.deepcopy(m["claims"][0])),
                       lambda m: m["authorization"].update(reference="x"),
                       lambda m: m["authorization"].update(reviewed=False),
                       lambda m: m["claims"][0].update(state="released"),
                       lambda m: m["claims"][0].update(result_json="{}"),
                       lambda m: m["claims"].extend(copy.deepcopy(m["claims"]) * 51)):
            manifest = copy.deepcopy(self.manifest)
            change(manifest)
            with self.assertRaises(ValueError):
                action_quarantine.validate_manifest(manifest)
        path = self.root / "manifest.json"
        path.write_text(json.dumps(self.manifest))
        path.chmod(0o600)
        self.assertEqual(self.manifest, action_quarantine.read_manifest(str(path)))
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            action_quarantine.read_manifest(str(path))
        path.chmod(0o600)
        self.root.chmod(0o750)
        with self.assertRaises(ValueError):
            action_quarantine.read_manifest(str(path))
        self.root.chmod(0o700)
        link = self.root / "link.json"
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            action_quarantine.read_manifest(str(link))
        path.write_text('{"schema_version":1,"schema_version":1}')
        with self.assertRaises(ValueError):
            action_quarantine.read_manifest(str(path))

    def test_opened_manifest_rechecks_mode_parent_and_content(self):
        path = self.root / "manifest.json"
        path.write_text(json.dumps(self.manifest), encoding="utf-8")
        path.chmod(0o600)
        original_open = os.open

        def race_open(name, flags, *args, **kwargs):
            if name == path.name and "dir_fd" in kwargs:
                path.chmod(0o644)
            return original_open(name, flags, *args, **kwargs)

        with mock.patch.object(action_quarantine.os, "open", side_effect=race_open):
            with self.assertRaises(ValueError):
                action_quarantine.read_manifest(str(path))
        path.chmod(0o600)

        def race_parent(name, flags, *args, **kwargs):
            if name == path.name and "dir_fd" in kwargs:
                self.root.chmod(0o750)
            return original_open(name, flags, *args, **kwargs)

        with mock.patch.object(action_quarantine.os, "open", side_effect=race_parent):
            with self.assertRaises(ValueError):
                action_quarantine.read_manifest(str(path))
        self.root.chmod(0o700)

        changed = copy.deepcopy(self.manifest)
        changed["authorization"]["reason"] += " Reviewed amendment."
        original_read = os.read
        touched = False

        def race_read(fd, count):
            nonlocal touched
            chunk = original_read(fd, count)
            if not touched:
                touched = True
                path.write_text(json.dumps(changed), encoding="utf-8")
            return chunk

        with mock.patch.object(action_quarantine.os, "read", side_effect=race_read):
            with self.assertRaises(ValueError):
                action_quarantine.read_manifest(str(path))
        path.write_text(json.dumps(self.manifest), encoding="utf-8")
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            action_quarantine.read_manifest(str(alias / path.name))
        hardlink = self.root / "hardlink.json"
        os.link(path, hardlink)
        with self.assertRaises(ValueError):
            action_quarantine.read_manifest(str(path))
        hardlink.unlink()

    def test_approved_digest_is_required_and_binds_frozen_manifest(self):
        approved = action_quarantine.validate_manifest(self.manifest)[1]
        with self.assertRaises(ValueError):
            action_quarantine.execute(self.db, "owner", 1, self.tokens["owner"],
                lease=self.lease, manifest=self.manifest, execute=True, clock=lambda: self.now)
        with self.assertRaises(ValueError):
            action_quarantine.execute(self.db, "owner", 1, self.tokens["owner"],
                lease=self.lease, manifest=self.manifest, execute=True,
                approved_manifest_sha256="0" * 64, clock=lambda: self.now)
        changed = copy.deepcopy(self.manifest)
        changed["authorization"]["reason"] += " Reviewed amendment."
        with self.assertRaises(ValueError):
            action_quarantine.execute(self.db, "owner", 1, self.tokens["owner"],
                lease=self.lease, manifest=changed, execute=True,
                approved_manifest_sha256=approved, clock=lambda: self.now)
        self.assertEqual((0, 0), self.counts())
        calls = 0
        def mutate_after_digest():
            nonlocal calls
            calls += 1
            if calls == 1:
                self.manifest["authorization"]["reason"] = "A different later valid administrator reason."
            return self.now
        action_quarantine.execute(self.db, "owner", 1, self.tokens["owner"],
            lease=self.lease, manifest=self.manifest, execute=True,
            approved_manifest_sha256=approved, clock=mutate_after_digest)
        recorded = self.db.execute("SELECT authorization_reason FROM supervisor_pool_action_quarantine LIMIT 1").fetchone()[0]
        self.assertEqual("Independent review found no qualifying terminal record.", recorded)

    def test_audit_failure_rolls_back_all_records(self):
        self.db.execute("""CREATE TRIGGER fixture_audit_fail BEFORE INSERT ON audit
          WHEN NEW.action='supervisor_pool_action_ambiguity_quarantined'
          BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.run_batch()
        self.assertEqual((0, 0), self.counts())

    def test_audit_tamper_blocks_cutover_match(self):
        self.run_batch()
        key = self.originals[0]["action_key"]
        self.db.execute("UPDATE audit SET details='{}' WHERE action=? AND entity_id=?",
                        (action_quarantine.AUDIT_ACTION, key))
        row = self.db.execute("SELECT * FROM supervisor_pool_action_claims WHERE action_key=?",
                              (key,)).fetchone()
        self.assertFalse(action_quarantine.matching_record(self.db, row))
        with self.assertRaises(ValueError):
            self.run_batch()

    def test_cli_manifest_preview_and_execution(self):
        manifest_path = self.root / "manifest.json"
        manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
        manifest_path.chmod(0o600)
        lease_path = self.root / "lease.json"
        lease_path.write_text(json.dumps(self.lease.__dict__), encoding="utf-8")
        lease_path.chmod(0o600)
        base = [sys.executable, "-m", "lido_orchestrator.supervisor_memory_cli",
                "--db", str(self.engine.db_path), "action-quarantine-legacy",
                "--supervisor", "owner", "--generation", "1",
                "--lease-file", str(lease_path), "--manifest-file", str(manifest_path)]
        def run(extra):
            return subprocess.run(base + extra, input=self.tokens["owner"] + "\n",
                text=True, capture_output=True, cwd=Path(__file__).resolve().parents[1], timeout=15)
        preview = run([])
        self.assertEqual(0, preview.returncode, preview.stderr)
        self.assertFalse(json.loads(preview.stdout)["execute"])
        self.assertEqual((0, 0), self.counts())
        absent_db = self.root / "absent.sqlite3"
        dry_base = base.copy()
        dry_base[4] = str(absent_db)
        dry = subprocess.run(dry_base, input=self.tokens["owner"] + "\n",
            text=True, capture_output=True, cwd=Path(__file__).resolve().parents[1], timeout=15)
        self.assertEqual(0, dry.returncode, dry.stderr)
        self.assertFalse(absent_db.exists())
        missing_digest = run(["--execute"])
        self.assertNotEqual(0, missing_digest.returncode)
        changed = copy.deepcopy(self.manifest)
        changed["authorization"]["reason"] += " Reviewed amendment."
        manifest_path.write_text(json.dumps(changed), encoding="utf-8")
        rejected = run(["--execute", "--approved-manifest-sha256",
                        json.loads(preview.stdout)["manifest_sha256"]])
        self.assertNotEqual(0, rejected.returncode)
        self.assertEqual((0, 0), self.counts())
        manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
        done = run(["--execute", "--approved-manifest-sha256",
                    json.loads(preview.stdout)["manifest_sha256"]])
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual(2, json.loads(done.stdout)["quarantine_count"])
        self.assertEqual((2, 2), self.counts())

    def cutover_fixture(self):
        manifest = []
        for index in range(27):
            key = f"work:fixture:{index}"
            raw = json.dumps({"index": index}, sort_keys=True, separators=(",", ":"))
            digest = hashlib.sha256(raw.encode()).hexdigest()
            self.db.execute("INSERT INTO supervisor_pool_checkpoints VALUES(?,?,?,?,?,?,?,?,?)",
                            (key, 1, raw, digest, "fixture", "owner", 1, "old:1", self.now))
            manifest.append({"work_key": key, "revision": 1, "checkpoint_sha256": digest})
            if index >= 2:
                self.db.execute("INSERT INTO responsibilities(supervisor_id,generation,work_key,description,created,updated) VALUES(?,?,?,?,?,?)",
                                ("owner", 1, key, "fixture", self.now, self.now))
                self.db.execute("INSERT INTO responsibility_owners VALUES(?,?,?,?)",
                                (key, "owner", 1, self.now))
        shift_migration.migrate(self.db, manifest, actor="fixture", trusted_local=True, now=self.now)
        stateless_shift.provision(self.db, "new", "fixture", "supervisor",
                                  [item["work_key"] for item in manifest], actor="fixture", now=self.now)
        projects = {item["work_key"]: "fixture" for item in manifest}
        return manifest, projects

    def assert_cutover_blocked(self, manifest, projects):
        with self.assertRaises(ValueError):
            shift_migration.cutover(self.db, manifest, projects, actor="fixture", trusted_local=True)
        self.assertEqual(0, self.db.execute("SELECT COUNT(*) FROM shift_checkpoint_cutovers").fetchone()[0])

    def test_cutover_accepts_only_exact_quarantine_and_reports_it(self):
        manifest, projects = self.cutover_fixture()
        with self.assertRaises(ValueError):
            shift_migration.cutover(self.db, manifest, projects, actor="fixture", trusted_local=True)
        self.run_batch()
        self.db.execute("UPDATE supervisor_pool_action_claims SET state='needs_review' WHERE action_key=?",
                        (self.originals[0]["action_key"],))
        with self.assertRaises(ValueError):
            shift_migration.cutover(self.db, manifest, projects, actor="fixture", trusted_local=True)
        self.db.execute("UPDATE supervisor_pool_action_claims SET state='active' WHERE action_key=?",
                        (self.originals[0]["action_key"],))
        self.db.execute("UPDATE supervisor_pool_action_claims SET last_activity=last_activity+1 WHERE action_key=?",
                        (self.originals[0]["action_key"],))
        with self.assertRaises(ValueError):
            shift_migration.cutover(self.db, manifest, projects, actor="fixture", trusted_local=True)
        self.db.execute("UPDATE supervisor_pool_action_claims SET last_activity=? WHERE action_key=?",
                        (self.originals[0]["last_activity"], self.originals[0]["action_key"]))
        result = shift_migration.cutover(self.db, manifest, projects, actor="fixture", trusted_local=True)
        self.assertEqual(2, result["quarantined_action_count"])
        self.assertEqual(sorted(row["action_key"] for row in self.originals),
                         result["quarantined_action_keys"])

    def test_cutover_blocks_deleted_quarantined_originals(self):
        manifest, projects = self.cutover_fixture()
        self.run_batch()
        self.db.execute("DELETE FROM supervisor_pool_action_claims")
        self.assertEqual((2, 2), self.counts())
        self.assert_cutover_blocked(manifest, projects)

    def test_cutover_blocks_quarantined_original_changed_to_released(self):
        manifest, projects = self.cutover_fixture()
        self.run_batch()
        self.db.execute("""UPDATE supervisor_pool_action_claims
            SET state='released',result_json='{}',released=? WHERE action_key=?""",
            (self.now, self.originals[0]["action_key"]))
        self.assert_cutover_blocked(manifest, projects)

    def test_cutover_keeps_ordinary_unquarantined_released_claims(self):
        manifest, projects = self.cutover_fixture()
        self.db.execute("""UPDATE supervisor_pool_action_claims
            SET state='released',result_json='{}',released=?""", (self.now,))
        result = shift_migration.cutover(self.db, manifest, projects,
                                         actor="fixture", trusted_local=True)
        self.assertEqual((0, []), (result["quarantined_action_count"],
                                   result["quarantined_action_keys"]))

    def test_cutover_blocks_orphan_quarantine_record(self):
        manifest, projects = self.cutover_fixture()
        self.run_batch()
        self.db.execute("""INSERT INTO supervisor_pool_action_quarantine
            SELECT ?,work_key,owner_id,owner_generation,resolver_id,resolver_generation,
                   resolver_execution_fence,original_json,original_sha256,authorization_ref,
                   authorization_reason,reason_code,quarantined_at,manifest_sha256
            FROM supervisor_pool_action_quarantine WHERE action_key=?""",
            (self.keys[0] + "::action:orphan", self.originals[0]["action_key"]))
        self.assert_cutover_blocked(manifest, projects)

    def test_cutover_blocks_quarantine_with_unexpected_work_mapping(self):
        manifest, projects = self.cutover_fixture()
        self.run_batch()
        self.db.execute("""INSERT INTO supervisor_pool_action_quarantine
            SELECT ?,?,owner_id,owner_generation,resolver_id,resolver_generation,
                   resolver_execution_fence,original_json,original_sha256,authorization_ref,
                   authorization_reason,reason_code,quarantined_at,manifest_sha256
            FROM supervisor_pool_action_quarantine WHERE action_key=?""",
            ("work:outside:1::action:wrong-work", "work:outside:1",
             self.originals[0]["action_key"]))
        self.assert_cutover_blocked(manifest, projects)


if __name__ == "__main__":
    unittest.main()
