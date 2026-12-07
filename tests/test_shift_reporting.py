"""Synthetic checks for the pure common portfolio report."""
import unittest

from lido_orchestrator.neutral_ranking import rank_inventory
from lido_orchestrator.shift_reporting import summarize_portfolio


class ShiftReportingTests(unittest.TestCase):
    def test_27_key_qa_first_and_concentration(self):
        keys = [f"synthetic:{index:02d}" for index in range(27)]
        rows = [{"work_key": key, "eligible": True,
                 "phase": "independent_qa_code_review" if index < 20 else "release",
                 "priority": index, "readiness": 50, "impact": 50,
                 "wait_seconds": 10 if index == 0 else 0,
                 "blockers": ["approval_required"] if index == 1 else []}
                for index, key in enumerate(keys)]
        inventory = rank_inventory(keys, rows, starvation_seconds=10)
        result = summarize_portfolio(inventory, project_by_key={
            key: "synthetic-a" if index < 20 else "synthetic-b"
            for index, key in enumerate(keys)
        })
        self.assertEqual(27, result["total_keys"])
        self.assertEqual("independent_qa_code_review", result["next_phase"])
        self.assertEqual(20, result["concentration"]["by_project"][0]["keys"])
        self.assertEqual([keys[0]], result["starvation"]["risk_keys"])
        self.assertEqual(1, result["skipped_keys"])
        self.assertNotIn("identity", repr(result))

    def test_inconsistent_coverage_and_project_map_fail_closed(self):
        inventory = rank_inventory(["synthetic"], [{"work_key": "synthetic", "eligible": True,
            "phase": "release", "priority": 1, "readiness": 1, "impact": 1,
            "wait_seconds": 0}])
        with self.assertRaisesRegex(ValueError, "project map"):
            summarize_portfolio(inventory, project_by_key={})
        inventory["coverage"]["total_keys"] = 2
        with self.assertRaisesRegex(ValueError, "coverage"):
            summarize_portfolio(inventory)


if __name__ == "__main__":
    unittest.main()
