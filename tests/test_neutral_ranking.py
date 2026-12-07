"""Synthetic tests for the standalone neutral portfolio ranking contract."""
import copy
import unittest

from lido_orchestrator.neutral_ranking import PHASE_ORDER, rank_inventory


class NeutralRankingTests(unittest.TestCase):
    def record(self, key, phase="existing_new_implementation", **kwargs):
        value = {
            "work_key": key,
            "eligible": True,
            "phase": phase,
            "priority": 50,
            "readiness": 50,
            "impact": 50,
            "wait_seconds": 0,
        }
        value.update(kwargs)
        return value

    def test_all_27_keys_are_covered_and_phases_follow_qa_first_contract(self):
        keys = [f"fixture:work:{index:02}" for index in range(27)]
        records = [self.record(key, PHASE_ORDER[index % len(PHASE_ORDER)])
                   for index, key in enumerate(keys)]
        records[13]["blockers"] = ["approval_required"]
        result = rank_inventory(keys, records)

        self.assertEqual(27, result["coverage"]["total_keys"])
        self.assertEqual(27, result["coverage"]["accounted_keys"])
        self.assertEqual(26, result["coverage"]["ranked_keys"])
        self.assertEqual(1, result["coverage"]["skipped_keys"])
        self.assertEqual({"work_key": keys[13], "skip_reason": "blocked",
                          "blockers": ["approval_required"]}, result["skipped"][0])
        expected = sorted((row for row in records if row["work_key"] != keys[13]),
                          key=lambda row: (PHASE_ORDER.index(row["phase"]), row["work_key"]))
        self.assertEqual([row["work_key"] for row in expected],
                         [item["work_key"] for item in result["ranked"]])

    def test_order_is_identity_independent_and_ignores_historical_attribution(self):
        keys = ["work:b", "work:a", "work:c"]
        canonical = [
            self.record("work:a", "independent_qa_code_review", priority=80),
            self.record("work:b", "incident_ambiguity", priority=1),
            self.record("work:c", "release", priority=100),
        ]
        actor_a = [dict(row, current_identity="neutral-A", creator="old-user-1",
                        owner="old-owner-1", last_actor="old-actor-1") for row in canonical]
        actor_b = [dict(row, current_identity="neutral-B", creator="old-user-2",
                        owner="old-owner-2", last_actor="old-actor-2") for row in canonical]

        first = rank_inventory(keys, actor_a)
        second = rank_inventory(keys, actor_b)
        self.assertEqual(first, second)
        self.assertEqual(["work:b", "work:a", "work:c"],
                         [item["work_key"] for item in first["ranked"]])

    def test_phase_then_priority_readiness_impact_wait_and_key_are_stable_ties(self):
        keys = ["z", "c", "b", "a"]
        records = [
            self.record("z", "monitoring", priority=100),
            self.record("c", "incident_ambiguity", priority=90, readiness=90, impact=90, wait_seconds=9),
            self.record("b", "incident_ambiguity", priority=90, readiness=90, impact=90, wait_seconds=10),
            self.record("a", "incident_ambiguity", priority=90, readiness=90, impact=90, wait_seconds=10),
        ]
        result = rank_inventory(keys, records, starvation_seconds=10)
        self.assertEqual(["a", "b", "c", "z"], [item["work_key"] for item in result["ranked"]])
        self.assertEqual(["a", "b"], result["coverage"]["starvation_risk_keys"])
        self.assertIn("priority=90", result["ranked"][0]["reason"])
        self.assertIn("wait_seconds=10", result["ranked"][0]["reason"])

    def test_priority_readiness_impact_and_wait_break_ties_in_order(self):
        rows = [
            self.record("priority", "release", priority=81, readiness=1, impact=1, wait_seconds=1),
            self.record("readiness", "release", priority=80, readiness=81, impact=1, wait_seconds=1),
            self.record("impact", "release", priority=80, readiness=80, impact=81, wait_seconds=1),
            self.record("wait", "release", priority=80, readiness=80, impact=80, wait_seconds=81),
            self.record("tie-z", "release", priority=80, readiness=80, impact=80, wait_seconds=80),
            self.record("tie-a", "release", priority=80, readiness=80, impact=80, wait_seconds=80),
        ]
        result = rank_inventory([row["work_key"] for row in rows], rows)
        self.assertEqual(["priority", "readiness", "impact", "wait", "tie-a", "tie-z"],
                         [item["work_key"] for item in result["ranked"]])

    def test_blocked_and_ineligible_items_are_skipped_with_safe_reasons(self):
        keys = ["blocked", "private", "ineligible", "missing", "duplicate"]
        records = [
            self.record("blocked", blockers=["approval_required", "ambiguous"],
                        task_text="PRIVATE TASK BODY"),
            self.record("private", blockers=["confidentiality_restricted"],
                        prompt="PRIVATE PROMPT"),
            self.record("ineligible", eligible=False, secret="DO NOT EMIT"),
            self.record("duplicate"),
            self.record("duplicate"),
        ]
        before = copy.deepcopy(records)
        result = rank_inventory(keys, records)

        self.assertEqual(before, records)
        self.assertEqual({
            "blocked": ("blocked", ["ambiguous", "approval_required"]),
            "private": ("blocked", ["confidentiality_restricted"]),
            "ineligible": ("ineligible", None),
            "missing": ("no_eligible_record", None),
            "duplicate": ("duplicate_records", None),
        }, {item["work_key"]: (item["skip_reason"], item.get("blockers"))
            for item in result["skipped"]})
        rendered = repr(result)
        for value in ("PRIVATE TASK BODY", "PRIVATE PROMPT", "DO NOT EMIT"):
            self.assertNotIn(value, rendered)
        self.assertEqual(5, result["coverage"]["accounted_keys"])

    def test_invalid_or_unknown_ranking_metadata_fails_closed(self):
        result = rank_inventory(
            ["bad-score", "bad-phase"],
            [self.record("bad-score", priority=101),
             self.record("bad-phase", phase="unknown"),
             self.record("outside-inventory")],
        )
        self.assertEqual({"bad-score": "invalid_ranking_metadata", "bad-phase": "invalid_phase"},
                         {item["work_key"]: item["skip_reason"] for item in result["skipped"]})
        self.assertEqual(2, result["coverage"]["accounted_keys"])

    def test_blocked_starvation_is_visible_without_ranking_blocked_work(self):
        result = rank_inventory(["waiting", "ready"], [
            self.record("waiting", blockers=["approval_required"], wait_seconds=20),
            self.record("ready", wait_seconds=20),
        ], starvation_seconds=10)
        self.assertEqual(["waiting"], result["coverage"]["blocked_starvation_risk_keys"])
        self.assertEqual(["ready"], result["coverage"]["starvation_risk_keys"])


if __name__ == "__main__":
    unittest.main()
