"""Synthetic, side-effect-free tests for the identity-neutral inventory."""
import copy
import hashlib
import json
import unittest

from lido_orchestrator.neutral_inventory import (
    PORTFOLIO_KEY_COUNT,
    inventory_portfolio,
    policy_content_digest,
)


class NeutralInventoryTests(unittest.TestCase):
    def setUp(self):
        self.keys = [f"fixture:portfolio:{number:02d}" for number in range(PORTFOLIO_KEY_COUNT)]
        policy = {
            "project_id": "fixture-project",
            "policy_id": "fixture-policy-v1",
            "version": "1",
            "neutral_inventory_allowed": True,
            "allowed_classifications": ["public", "internal", "restricted"],
            "read_only_inventory": True,
        }
        policy["sha256"] = policy_content_digest(policy)
        policy["signature"] = "synthetic-signature:" + policy["sha256"]
        self.policy = policy
        self.policies = {"fixture-project": policy}
        self.records = [self.record(key, index) for index, key in enumerate(self.keys)]

    def record(self, key, index=0, **kwargs):
        row = {
            "work_key": key,
            "project_id": "fixture-project",
            "policy_id": "fixture-policy-v1",
            "policy_sha256": self.policy["sha256"] if hasattr(self, "policy") else "",
            "classification": "internal",
            "eligible": True,
            "phase": (
                "incident_ambiguity", "independent_qa_code_review", "release",
                "completed_worker_dependencies", "existing_new_implementation", "monitoring",
            )[index % 6],
            "priority": index % 100,
            "readiness": (index * 3) % 100,
            "impact": (index * 7) % 100,
            "wait_seconds": index * 10,
        }
        row.update(kwargs)
        if "source_attestation" not in kwargs:
            row["source_attestation"] = self.attestation(row)
        return row

    @staticmethod
    def verifier(policy):
        return policy.get("signature") == "synthetic-signature:" + policy.get("sha256", "")

    @staticmethod
    def attestation(row):
        fields = ("work_key", "project_id", "policy_id", "policy_sha256",
                  "classification", "eligible", "phase", "priority", "readiness",
                  "impact", "wait_seconds", "blockers")
        content = json.dumps({key: row.get(key) for key in fields}, sort_keys=True)
        return "synthetic-record:" + hashlib.sha256(content.encode()).hexdigest()

    @classmethod
    def verify_record(cls, row, policy):
        return (
            row["policy_id"] == policy["policy_id"]
            and row["policy_sha256"] == policy["sha256"]
            and row["source_attestation"] == cls.attestation(row)
        )

    def inventory(self, records=None, policies=None, verifier=None):
        return inventory_portfolio(
            self.keys,
            self.records if records is None else records,
            self.policies if policies is None else policies,
            policy_verifier=self.verifier if verifier is None else verifier,
            record_verifier=self.verify_record,
        )

    def test_complete_27_key_inventory_is_ranked_and_neutral_to_identity_history(self):
        identity_a = [dict(row, identity="fixture-a", creator="prior-a", owner="prior-owner-a",
                           last_actor="prior-actor-a") for row in self.records]
        identity_b = [dict(row, identity="fixture-b", creator="prior-b", owner="prior-owner-b",
                           last_actor="prior-actor-b") for row in self.records]

        first = self.inventory(identity_a)
        second = self.inventory(identity_b)
        self.assertEqual(first, second)
        self.assertEqual(PORTFOLIO_KEY_COUNT, first["coverage"]["total_keys"])
        self.assertEqual(PORTFOLIO_KEY_COUNT, first["coverage"]["ranked_keys"])
        self.assertEqual(PORTFOLIO_KEY_COUNT, first["coverage"]["accounted_keys"])
        self.assertEqual([], first["skipped"])
        self.assertEqual("fixture:portfolio:24", first["ranked"][0]["work_key"])

    def test_policy_provenance_digest_and_record_binding_fail_closed(self):
        cases = []

        altered = copy.deepcopy(self.policy)
        altered["neutral_inventory_allowed"] = False
        cases.append((altered, self.records, "policy_digest_mismatch"))

        unsigned = copy.deepcopy(self.policy)
        unsigned["signature"] = "not-verified"
        cases.append((unsigned, self.records, "policy_unverified"))

        denied = copy.deepcopy(self.policy)
        denied["neutral_inventory_allowed"] = False
        denied["sha256"] = policy_content_digest(denied)
        denied["signature"] = "synthetic-signature:" + denied["sha256"]
        denied_records = copy.deepcopy(self.records)
        for row in denied_records:
            row["policy_sha256"] = denied["sha256"]
            row["source_attestation"] = self.attestation(row)
        cases.append((denied, denied_records, "policy_denied"))

        bound_records = copy.deepcopy(self.records)
        bound_records[0]["policy_sha256"] = "0" * 64
        result = self.inventory(bound_records)
        skipped = {item["work_key"]: item["skip_reason"] for item in result["skipped"]}
        self.assertEqual("policy_binding_mismatch", skipped[self.keys[0]])
        self.assertEqual(PORTFOLIO_KEY_COUNT, result["coverage"]["accounted_keys"])

        for policy, records, expected_reason in cases:
            with self.subTest(expected_reason=expected_reason):
                result = self.inventory(records, {"fixture-project": policy})
                self.assertEqual(expected_reason,
                                 next(item["skip_reason"] for item in result["skipped"]
                                      if item["work_key"] == self.keys[0]))
                self.assertEqual(PORTFOLIO_KEY_COUNT, result["coverage"]["accounted_keys"])

    def test_confidentiality_policy_eligibility_and_blockers_are_enforced(self):
        rows = copy.deepcopy(self.records)
        rows[0]["classification"] = "restricted"
        rows[1]["classification"] = "secret"
        rows[2]["eligible"] = False
        rows[3]["blockers"] = ["emergency_stop"]
        rows[4]["task_text"] = "PRIVATE TASK CONTENT"
        rows[5]["credential"] = "SYNTHETIC-SECRET"
        rows[6]["wait_seconds"] = 8 * 24 * 60 * 60
        rows[0]["source_attestation"] = self.attestation(rows[0])
        rows[1]["source_attestation"] = self.attestation(rows[1])
        rows[2]["source_attestation"] = self.attestation(rows[2])
        rows[3]["source_attestation"] = self.attestation(rows[3])
        rows[6]["source_attestation"] = self.attestation(rows[6])
        result = self.inventory(rows)
        reasons = {item["work_key"]: item["skip_reason"] for item in result["skipped"]}

        self.assertEqual("confidentiality_restricted", reasons[self.keys[0]])
        self.assertEqual("confidentiality_restricted", reasons[self.keys[1]])
        self.assertEqual("ineligible", reasons[self.keys[2]])
        self.assertEqual("blocked", reasons[self.keys[3]])
        self.assertIn("emergency_stop", next(item["blockers"] for item in result["skipped"]
                                               if item["work_key"] == self.keys[3]))
        self.assertEqual(PORTFOLIO_KEY_COUNT, result["coverage"]["accounted_keys"])
        rendered = repr(result)
        self.assertNotIn("PRIVATE TASK CONTENT", rendered)
        self.assertNotIn("SYNTHETIC-SECRET", rendered)
        self.assertTrue(result["coverage"]["starvation_risk_keys"])

    def test_missing_duplicate_records_and_untrusted_policy_callback_are_visible(self):
        rows = [row for row in self.records if row["work_key"] != self.keys[0]]
        rows.extend([self.records[1], copy.deepcopy(self.records[1])])
        result = self.inventory(rows, verifier=lambda _policy: False)
        reasons = {item["work_key"]: item["skip_reason"] for item in result["skipped"]}
        self.assertEqual("no_eligible_record", reasons[self.keys[0]])
        self.assertEqual("duplicate_records", reasons[self.keys[1]])
        self.assertEqual("policy_unverified", reasons[self.keys[2]])
        self.assertEqual(PORTFOLIO_KEY_COUNT, result["coverage"]["accounted_keys"])

    def test_candidate_eligibility_and_confidentiality_evidence_is_required(self):
        rows = copy.deepcopy(self.records)
        rows[0]["source_attestation"] = "untrusted"
        result = self.inventory(rows)
        self.assertEqual("record_unverified", result["skipped"][0]["skip_reason"])
        self.assertEqual(self.keys[0], result["skipped"][0]["work_key"])
        self.assertEqual(PORTFOLIO_KEY_COUNT, result["coverage"]["accounted_keys"])

    def test_inventory_accepts_complete_generic_catalog_and_rejects_duplicates(self):
        result = inventory_portfolio(self.keys[:-1], self.records, self.policies,
                                     policy_verifier=self.verifier, record_verifier=self.verify_record)
        self.assertEqual(26, result["coverage"]["accounted_keys"])
        with self.assertRaisesRegex(ValueError, "1 to 10000"):
            inventory_portfolio([], self.records, self.policies,
                                policy_verifier=self.verifier, record_verifier=self.verify_record)
        with self.assertRaisesRegex(ValueError, "unique"):
            inventory_portfolio(self.keys[:-1] + [self.keys[0]], self.records, self.policies,
                                policy_verifier=self.verifier, record_verifier=self.verify_record)


if __name__ == "__main__":
    unittest.main()
