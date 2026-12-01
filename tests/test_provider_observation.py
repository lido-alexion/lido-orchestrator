import unittest
import sqlite3
import tempfile
import os
import copy
import contextlib
import io
import json
import base64
import threading
from lido_orchestrator import cli

from lido_orchestrator.provider_observation import FixtureObservationTransport, GitHubReadOnlyObservationAdapter, ObservationFailure, _check_result, _review_state
from lido_orchestrator.release_coordinator import ReleaseCoordinator


class Response:
    def __init__(self, body, status=200, headers=None):
        self.body, self.status_code, self.headers = body, status, headers or {}

    def json(self):
        return self.body


class GitHubObservationAdversarialTests(unittest.TestCase):
    def setUp(self):
        self.expected = {"item_id":"item-1", "attempt":2, "generation":3, "project_id":"proj-1",
            "repository":"acme/widget", "pr_number":17, "pr_identity":"acme/widget#17", "head_sha":"b"*40,
            "head_ref":"feature", "base_ref":"main",
            "base_sha":"a"*40, "candidate_sha":"c"*40, "policy_version":"policy-4", "run_id":"99",
            "run_attempt":1, "run_event":"pull_request", "run_target_sha":"b"*40,
            "run_attempt":1, "deployment_id":"77", "required_checks":["build", "unit"], "required_approvals":1, "hold":False,
            "deployment_environment":"production", "run_event":"pull_request", "run_target_sha":"b"*40, "required_action_checks":["build","unit"],
            "required_workflows":[{"path":".github/workflows/ci.yml","checks":["build","unit"]}]}
        self.responses = {
            "/repos/acme/widget": {"full_name":"acme/widget","owner":{"login":"acme","type":"Organization"},"private":False,"visibility":"public"},
            "/repos/acme/widget/contents/.github/workflows/ci.yml?ref="+"a"*40: {"type":"file","encoding":"base64","content":base64.b64encode(b"name: CI\non:\n  pull_request:\n  merge_group:\njobs:\n  test:\n    runs-on: ubuntu-latest\n").decode()},
            "/repos/acme/widget/pulls/17": {"number":17,"head":{"sha":"b"*40,"ref":"feature"},"base":{"sha":"a"*40,"ref":"main","repo":{"full_name":"acme/widget"}},"draft":False,"merged":False,"merge_commit_sha":None},
            "/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1": {"check_runs":[{"id":10,"name":"build","head_sha":"b"*40,"status":"completed","conclusion":"success"}]},
            "/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=2": {"check_runs":[{"id":11,"name":"unit","head_sha":"b"*40,"status":"completed","conclusion":"success"}]},
            "/repos/acme/widget/commits/"+"b"*40+"/statuses?per_page=100&page=1": [],
            "/repos/acme/widget/pulls/17/reviews?per_page=100&page=1": [{"user":{"id":1},"state":"APPROVED","commit_id":"b"*40,"submitted_at":"2026-01-01T00:00:00Z"}],
            "/repos/acme/widget/actions/runs/99": {"id":99,"run_attempt":1,"head_sha":"b"*40,"head_branch":"feature","event":"pull_request","status":"completed","conclusion":"success","repository":{"full_name":"acme/widget"},"pull_requests":[{"number":17}]},
            "/repos/acme/widget/actions/runs/99/attempts/1/jobs?per_page=100&page=1": {"jobs":[
                {"id":101,"run_id":99,"head_sha":"b"*40,"name":"build","status":"completed","conclusion":"success","check_run_url":"https://api.github.com/repos/acme/widget/check-runs/10"},
                {"id":102,"run_id":99,"head_sha":"b"*40,"name":"unit","status":"completed","conclusion":"success","check_run_url":"https://api.github.com/repos/acme/widget/check-runs/11"}]},
            "/repos/acme/widget/deployments/77": {"id":77,"sha":"c"*40,"environment":"production"},
            "/repos/acme/widget/deployments/77/statuses?per_page=100&page=1": [{"id":1,"state":"success","created_at":"2026-01-01T00:00:00Z","deployment_url":"https://api.github.com/repos/acme/widget/deployments/77","environment_url":"https://example.invalid"}],
            "/repos/acme/widget/branches/main/protection": {"required_status_checks":{"contexts":["build"]}},
            "/repos/acme/widget/rulesets?includes_parents=true&per_page=100&page=1": [{"id":12,"name":"main-policy","source_type":"Repository","source":"acme/widget","enforcement":"enabled","node_id":"RRS_example","_links":{"self":{"href":"https://api.github.com/repos/acme/widget/rulesets/12"}}}],
            "/repos/acme/widget/rules/branches/main?per_page=100&page=1": [{"type":"required_status_checks","ruleset_source_type":"Repository","ruleset_source":"acme/widget","ruleset_id":12,"parameters":{"required_status_checks":[{"context":"build"}]}}],
            "/repos/acme/widget/rulesets/12?includes_parents=true": {"id":12,"name":"main-policy","target":"branch","source_type":"Repository","source":"acme/widget","enforcement":"active","conditions":{"ref_name":{"include":["refs/heads/main"]}},"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"build"}]}}]},
        }
        self.responses["/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"] = Response(self.responses["/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"], headers={"Link": f'<https://api.github.com/repos/acme/widget/commits/{"b"*40}/check-runs?per_page=100&page=2>; rel="next"'})
        self.responses["/repos/acme/widget/commits/"+"c"*40+"/check-runs?per_page=100&page=1"] = {"check_runs":[
            {"id":20,"name":"build","head_sha":"c"*40,"status":"completed","conclusion":"success"},
            {"id":21,"name":"unit","head_sha":"c"*40,"status":"completed","conclusion":"success"}]}
        self.responses["/repos/acme/widget/commits/"+"c"*40+"/statuses?per_page=100&page=1"] = []

    def observe(self, mutate=None, *, clock=None, max_pages=20, max_items=2000):
        calls = []
        responses = copy.deepcopy(self.responses)
        if mutate: mutate(responses)
        def get(path, *, timeout_seconds):
            calls.append((path, timeout_seconds))
            value = responses.get(path)
            if value is None: return Response({}, 404)
            return value if isinstance(value, Response) else Response(value)
        adapter = GitHubReadOnlyObservationAdapter(get, clock=clock or (lambda:0), max_pages=max_pages, max_items=max_items)
        result = adapter.observe(self.expected)
        self.assertTrue(all(path.startswith(("/repos/", "/orgs/")) for path, _ in calls))
        self.assertTrue(all(timeout > 0 for _, timeout in calls))
        self.assertFalse(result["provider_write_authorized"])
        self.assertFalse(result["locks_may_be_released"])
        return result

    def test_rest_pagination_and_actual_shapes_map_to_advisory(self):
        result = self.observe()
        self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed", result["classification"])
        self.assertEqual("success", result["checks"]["state"])
        self.assertEqual("satisfied", result["reviews"]["state"])
        self.assertEqual("success", result["deployment"]["state"])
        self.assertEqual("injected_authenticated_get", result["provenance"]["transport"])
        self.assertEqual(1, result["schema_version"])
        self.assertTrue(result["pagination_complete"])
        self.assertEqual("observed_inventory", result["enforcement"]["state"])
        self.assertFalse(result["enforcement"]["policy_compliance_inferred"])
        self.assertEqual(1, len(result["enforcement"]["rulesets"]["items"]))
        self.assertEqual("unknown", result["enforcement"]["rulesets"]["items"][0]["applicability"])
        self.assertEqual("observed", result["enforcement"]["effective_branch_rules"]["state"])
        self.assertEqual("unavailable_write_access_required", result["enforcement"]["rulesets"]["items"][0]["bypass_actors_state"])
        self.assertEqual("eligible", result["merge_queue_eligibility"]["state"])
        self.assertEqual("supported", result["workflow_merge_group_compatibility"]["state"])
        self.assertEqual("eligible", result["merge_group_readiness"]["state"])
        self.assertFalse(result["merge_group_readiness"]["strict_freshness_relaxed"])

    def test_explicit_zero_project_review_policy_is_separate_from_branch_inventory(self):
        expected = copy.deepcopy(self.expected)
        expected["required_approvals"] = 0
        def no_reviews(rows):
            rows["/repos/acme/widget/pulls/17/reviews?per_page=100&page=1"] = []
            rows["/repos/acme/widget/branches/main/protection"] = {
                "required_pull_request_reviews": {"required_approving_review_count": 0}}
        self.expected = expected
        result = self.observe(no_reviews)
        self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed", result["classification"])
        self.assertEqual({"approvals": 0, "required": 0},
                         {key: result["reviews"][key] for key in ("approvals", "required")})
        self.assertEqual(0, result["enforcement"]["branch_protection"]["settings"]
                         ["required_pull_request_reviews"]["required_approving_review_count"])
        self.assertFalse(result["enforcement"]["policy_compliance_inferred"])

        # Zero must be explicit and an integer. A bool is not an integer policy
        # value, and malformed evidence cannot be interpreted as zero.
        expected["required_approvals"] = True
        malformed = GitHubReadOnlyObservationAdapter(lambda *_args, **_kwargs: None).observe(expected)
        self.assertEqual("malformed_identity", malformed["classification"])

        fixture_expected = copy.deepcopy(self.expected)
        fixture_expected["attempt"] = 1
        fixture_expected["required_approvals"] = 0
        fixture_snapshot = {key: fixture_expected[key] for key in (
            "item_id", "attempt", "generation", "project_id", "repository", "pr_identity",
            "head_sha", "base_sha", "candidate_sha", "policy_version", "run_id", "run_attempt", "run_event", "run_target_sha",
            "required_checks", "required_approvals")}
        fixture_snapshot.update({"pagination_complete": True, "checks": {"build": "success", "unit": "success"},
                                 "reviews": {"approvals": 0, "reviewers": 0, "complete": True,
                                             "conflicts": 0, "malformed": 0, "changes_requested": False},
                                 "merged": False, "draft": False,
                                 "hold": False, "status": "success", "final": True})
        fixture_snapshot["attempt"] = True  # bool compares equal to integer 1 in Python
        typed_mismatch = FixtureObservationTransport().observe(fixture_expected, fixture_snapshot)
        self.assertEqual("identity_mismatch", typed_mismatch["classification"])
        self.assertIn("attempt", typed_mismatch["mismatches"])

        held = copy.deepcopy(expected)
        held["required_approvals"] = 0
        held["hold"] = True
        self.expected = held
        held_result = self.observe(no_reviews)
        self.assertEqual("draft_or_hold", held_result["classification"])

    def test_review_evidence_shape_and_skipped_checks_fail_closed(self):
        expected = copy.deepcopy(self.expected)
        expected["required_approvals"] = 0
        snapshot = {key: expected[key] for key in (
            "item_id", "attempt", "generation", "project_id", "repository", "pr_identity",
            "head_sha", "base_sha", "candidate_sha", "policy_version", "run_id", "run_attempt", "run_event", "run_target_sha",
            "required_checks", "required_approvals")}
        snapshot.update({"pagination_complete": True, "checks": {"build": "success", "unit": "success"},
                         "reviews": {"approvals": 0, "reviewers": 0, "complete": True,
                                     "conflicts": 0, "malformed": 0, "changes_requested": False},
                         "merged": False, "draft": False, "hold": False, "status": "success", "final": True})
        transport = FixtureObservationTransport()
        self.assertEqual("satisfied", transport.observe(expected, snapshot)["reviews"]["state"])
        for field, wrong in (("run_id", "100"), ("run_attempt", 2), ("run_event", "push"), ("run_target_sha", "c"*40)):
            result = transport.observe(expected, {**snapshot, field: wrong})
            self.assertEqual("identity_mismatch", result["classification"], field)
        bad_reviews = [
            {"approvals": 2, "complete": True, "reviewers": 0, "conflicts": 0, "malformed": 0, "changes_requested": False},
            {"approvals": 0, "complete": False, "reviewers": 0, "conflicts": 0, "malformed": 0, "changes_requested": False},
            {"approvals": 0, "complete": True, "reviewers": 0, "conflicts": 0, "malformed": 0},
            {"approvals": 0, "complete": True, "reviewers": 0, "conflicts": 0, "malformed": 0, "changes_requested": "false"},
            {"approvals": True, "complete": True, "reviewers": 0, "conflicts": 0, "malformed": 0, "changes_requested": False},
            {"approvals": 0, "complete": True, "reviewers": 0, "conflicts": 1, "malformed": 0, "changes_requested": False},
        ]
        for review in bad_reviews:
            result = transport.observe(expected, {**snapshot, "reviews": review})
            self.assertEqual("unknown", result["reviews"]["state"], review)

        self.assertEqual("unknown", _review_state(None, 0)["state"])
        self.assertEqual("unknown", _review_state("bad", 0)["state"])
        contradictory = _review_state({"approvals": 2, "complete": True, "reviewers": 0,
                                       "conflicts": 0, "malformed": 0, "changes_requested": False}, 2)
        self.assertEqual("unknown", contradictory["state"])

        rest = GitHubReadOnlyObservationAdapter
        rows = [None]
        mapped = rest._map_reviews(rows, {}, expected)
        self.assertFalse(mapped["complete"])
        self.assertGreater(mapped["malformed"], 0)
        missing_reviewer = [{"state": "CHANGES_REQUESTED", "submitted_at": "2026-01-01T00:00:00Z",
                             "commit_id": "b" * 40}]
        mapped = rest._map_reviews(missing_reviewer, {}, expected)
        self.assertFalse(mapped["complete"])
        self.assertEqual("unknown", _review_state(mapped, 0)["state"])
        unknown_state = [{"user": {"id": 2}, "state": "FUTURE_DECISION",
                          "submitted_at": "2026-01-01T00:00:00Z"}]
        self.assertFalse(rest._map_reviews(unknown_state, {}, expected)["complete"])
        malformed_state = [{"user": {"id": 2}, "state": ["APPROVED"],
                            "submitted_at": "2026-01-01T00:00:00Z"}]
        self.assertFalse(rest._map_reviews(malformed_state, {}, expected)["complete"])
        self.assertEqual("unknown", _review_state(rest._map_reviews(None, {}, expected), 0)["state"])
        self.assertEqual("pending", _check_result("skipped"))
        self.assertEqual("success", _check_result("success"))

    def test_rest_malformed_review_rows_and_missing_reviewer_do_not_satisfy_zero_policy(self):
        expected = copy.deepcopy(self.expected)
        expected["required_approvals"] = 0
        def malformed(rows):
            rows["/repos/acme/widget/pulls/17/reviews?per_page=100&page=1"] = [None]
        self.expected = expected
        result = self.observe(malformed)
        self.assertEqual("malformed_data", result["classification"])
        self.assertNotEqual("candidate_checks_and_reviews_ready_merge_not_observed", result["classification"])

        def missing_identity(rows):
            rows["/repos/acme/widget/pulls/17/reviews?per_page=100&page=1"] = [
                {"state":"CHANGES_REQUESTED", "submitted_at":"2026-01-01T00:00:00Z", "commit_id":"b"*40}]
        result = self.observe(missing_identity)
        self.assertEqual("malformed_data", result["classification"])
        self.assertNotEqual("candidate_checks_and_reviews_ready_merge_not_observed", result["classification"])

    def test_merge_queue_eligibility_fails_closed_for_personal_private_unknown_owner_and_plan(self):
        def personal(rows):
            rows["/repos/acme/widget"].update(owner={"login":"acme","type":"User"}, private=False)
        result = self.observe(personal)
        self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed", result["classification"])
        self.assertEqual("ineligible", result["merge_queue_eligibility"]["state"])
        self.assertEqual("ineligible", result["merge_group_readiness"]["state"])

        def private_enterprise(rows):
            rows["/repos/acme/widget"].update(private=True, visibility="private")
            rows["/orgs/acme"] = {"plan":{"name":"enterprise"}}
        self.assertEqual("eligible", self.observe(private_enterprise)["merge_queue_eligibility"]["state"])

        def private_unknown_plan(rows):
            rows["/repos/acme/widget"].update(private=True, visibility="private")
        unknown_plan = self.observe(private_unknown_plan)
        self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed", unknown_plan["classification"])
        self.assertEqual("unknown", unknown_plan["merge_queue_eligibility"]["state"])
        self.assertEqual("unknown", unknown_plan["merge_group_readiness"]["state"])

        def private_team(rows):
            rows["/repos/acme/widget"].update(private=True, visibility="private")
            rows["/orgs/acme"] = {"plan":{"name":"team"}}
        self.assertEqual("ineligible", self.observe(private_team)["merge_queue_eligibility"]["state"])

        def unknown_owner(rows):
            rows["/repos/acme/widget"].pop("owner")
        self.assertEqual("unknown", self.observe(unknown_owner)["merge_queue_eligibility"]["state"])

    def test_workflow_merge_group_trigger_is_required_and_unknown_never_relaxes_freshness(self):
        path="/repos/acme/widget/contents/.github/workflows/ci.yml?ref="+"a"*40
        def incompatible(rows):
            rows[path]["content"] = base64.b64encode(b"name: CI\non:\n  pull_request:\njobs:\n  test:\n    runs-on: ubuntu-latest\n").decode()
        result=self.observe(incompatible)
        self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed", result["classification"])
        self.assertEqual("unsupported", result["workflow_merge_group_compatibility"]["state"])
        self.assertEqual("ineligible", result["merge_group_readiness"]["state"])
        self.assertFalse(result["merge_group_readiness"]["strict_freshness_relaxed"])

        def malformed(rows):
            rows[path]["content"] = "not base64!"
        unknown=self.observe(malformed)
        self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed", unknown["classification"])
        self.assertEqual("unknown", unknown["workflow_merge_group_compatibility"]["state"])
        self.assertEqual("unknown", unknown["merge_group_readiness"]["state"])
        self.assertFalse(unknown["merge_group_readiness"]["strict_freshness_relaxed"])

        saved=self.expected.pop("required_workflows")
        unmapped=self.observe()
        self.expected["required_workflows"]=saved
        self.assertEqual("unknown", unmapped["workflow_merge_group_compatibility"]["state"])
        self.assertEqual("unknown", unmapped["merge_group_readiness"]["state"])

    def test_github_workflow_response_shapes_and_unfamiliar_trigger_syntax(self):
        path="/repos/acme/widget/contents/.github/workflows/ci.yml?ref="+"a"*40
        supported = (
            b"name: CI\non: [push, pull_request, merge_group]\njobs: {}\n",
            b"name: CI\non: {push: {}, pull_request: {}, merge_group: {}}\njobs: {}\n",
            b"name: CI\non:\n  pull_request:\n    branches: [main]\n  merge_group:\njobs: {}\n",
        )
        for source in supported:
            def replace(rows, source=source):
                # GitHub Contents commonly returns base64 with 76-column line wraps.
                encoded=base64.b64encode(source).decode()
                rows[path]["content"]="\n".join(encoded[i:i+20] for i in range(0,len(encoded),20))+"\n"
            result=self.observe(replace)
            self.assertEqual("supported",result["workflow_merge_group_compatibility"]["state"])
        def nested_push_filter(rows):
            rows[path]["content"]=base64.b64encode(b"name: CI\non: {push: {branches: [merge_group]}}\njobs: {}\n").decode()
        nested=self.observe(nested_push_filter)
        self.assertEqual("unknown",nested["workflow_merge_group_compatibility"]["state"])
        self.assertEqual("unknown",nested["merge_group_readiness"]["state"])
        self.assertFalse(nested["merge_group_readiness"]["strict_freshness_relaxed"])
        def unfamiliar_anchor(rows):
            rows[path]["content"]=base64.b64encode(b"name: CI\non:\n  <<: *events\n  merge_group:\njobs: {}\n").decode()
        anchored=self.observe(unfamiliar_anchor)
        self.assertEqual("unknown",anchored["workflow_merge_group_compatibility"]["state"])
        def malformed_wrapped(rows):
            rows[path]["content"]="bmFtZTogQ0k=\v"
        malformed=self.observe(malformed_wrapped)
        self.assertEqual("unknown",malformed["workflow_merge_group_compatibility"]["state"])

    def test_inaccessible_enforcement_is_unknown_not_absent(self):
        def inaccessible(rows):
            rows.pop("/repos/acme/widget/branches/main/protection")
            rows["/repos/acme/widget/rulesets?includes_parents=true&per_page=100&page=1"] = Response({}, 403)
        result = self.observe(inaccessible)
        self.assertEqual("unknown", result["enforcement"]["branch_protection"]["state"])
        self.assertEqual("incomplete_unknown", result["enforcement"]["state"])
        self.assertNotIn("absent", json.dumps(result["enforcement"]))

    def test_ruleset_details_use_documented_get_and_effective_rules_are_authoritative(self):
        result = self.observe()
        self.assertEqual("observed_inventory", result["enforcement"]["state"])
        self.assertEqual("unknown", result["enforcement"]["rulesets"]["items"][0]["applicability"])
        self.assertEqual("Repository", result["enforcement"]["effective_branch_rules"]["items"][0]["ruleset_source_type"])

    def test_missing_effective_rules_keeps_enforcement_incomplete(self):
        result = self.observe(lambda rows: rows.pop("/repos/acme/widget/rules/branches/main?per_page=100&page=1"))
        self.assertEqual("unknown", result["enforcement"]["effective_branch_rules"]["state"])
        self.assertEqual("incomplete_unknown", result["enforcement"]["state"])

    def test_ruleset_read_failure_is_unknown_without_write_access(self):
        result = self.observe(lambda rows: rows.__setitem__("/repos/acme/widget/rulesets/12?includes_parents=true", Response({}, 403)))
        self.assertEqual("unknown", result["enforcement"]["rulesets"]["state"])

    def test_ruleset_pagination_preserves_includes_parents_query(self):
        page1="/repos/acme/widget/rulesets?includes_parents=true&per_page=1&page=1"
        page2="/repos/acme/widget/rulesets?includes_parents=true&per_page=1&page=2"
        responses={page1:Response([{"id":1}],headers={"Link":f'<https://api.github.com{page2}>; rel="next"'}),page2:Response([])}
        adapter=GitHubReadOnlyObservationAdapter(lambda path,timeout_seconds:responses[path],per_page=1)
        adapter._started=adapter.clock()
        self.assertEqual([{"id":1}],adapter._pages("/repos/acme/widget/rulesets?includes_parents=true",collection=None))

    def test_draft_and_hold_precede_passing_evidence_and_report_observed_merge_separately(self):
        def change(rows):
            rows["/repos/acme/widget/pulls/17"]["body"] = ""
            rows["/repos/acme/widget/pulls/17"]["draft"] = True
            rows["/repos/acme/widget/pulls/17"]["merged"] = True
            rows["/repos/acme/widget/pulls/17"]["merge_commit_sha"] = "c"*40
        result = self.observe(change)
        self.assertEqual("draft_or_hold", result["classification"])
        self.assertTrue(result["merge_observed"])
        self.assertFalse(result["accepted"])

    def test_candidate_merge_with_failed_check_is_never_presented_as_clean_observation(self):
        def change(rows):
            pr = rows["/repos/acme/widget/pulls/17"]
            pr.update(merged=True, merge_commit_sha="c"*40)
            rows["/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=2"]["check_runs"][0]["conclusion"] = "failure"
        result = self.observe(change)
        self.assertEqual("candidate_merge_observed_with_gate_failure", result["classification"])
        self.assertTrue(result["candidate_merge_observed"])
        self.assertEqual("failure", result["checks"]["state"])

    def test_external_merge_and_review_identity_drift_are_separate(self):
        def external(rows):
            rows["/repos/acme/widget/pulls/17"].update(merged=True, merge_commit_sha="d"*40)
        self.assertEqual("external_merge_observed", self.observe(external)["classification"])
        def wrong_review(rows):
            rows["/repos/acme/widget/pulls/17/reviews?per_page=100&page=1"][0]["commit_id"] = "e"*40
        self.assertEqual("required_gate_unknown", self.observe(wrong_review)["classification"])

    def test_commit_status_without_sha_review_dismissal_and_run_provenance(self):
        def status_without_sha(rows):
            rows["/repos/acme/widget/commits/"+"b"*40+"/statuses?per_page=100&page=1"] = [{"context":"legacy","state":"success"}]
        self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed", self.observe(status_without_sha)["classification"])
        def later_comment(rows):
            rows["/repos/acme/widget/pulls/17/reviews?per_page=100&page=1"].append({"user":{"id":1},"state":"COMMENTED","commit_id":"b"*40,"submitted_at":"2026-02-01T00:00:00Z"})
        # COMMENTED is not a dismissal: it does not supersede the reviewer's
        # earlier approval. A later DISMISSED decision does.
        self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed", self.observe(later_comment)["classification"])
        def later_dismissal(rows):
            rows["/repos/acme/widget/pulls/17/reviews?per_page=100&page=1"].append({"user":{"id":1},"state":"DISMISSED","commit_id":"b"*40,"submitted_at":"2026-03-01T00:00:00Z"})
        self.assertEqual("required_gate_unknown", self.observe(later_dismissal)["classification"])
        def conflicting_review(rows):
            rows["/repos/acme/widget/pulls/17/reviews?per_page=100&page=1"].append({"user":{"id":1},"state":"DISMISSED","commit_id":"b"*40,"submitted_at":"2026-01-01T00:00:00Z"})
        self.assertEqual("required_gate_unknown", self.observe(conflicting_review)["classification"])
        def wrong_event(rows):
            run=rows["/repos/acme/widget/actions/runs/99"]
            run.update(event="push", head_sha="c"*40, head_branch="main", pull_requests=[])
            rows["/repos/acme/widget/pulls/17"].update(merged=True, merge_commit_sha="c"*40)
        # A post-merge run is classified separately, never treated as the PR candidate run.
        self.expected["run_event"] = "push"
        self.expected["run_target_sha"] = "c"*40
        result=self.observe(wrong_event)
        self.expected["run_event"] = "pull_request"
        self.expected["run_target_sha"] = "b"*40
        self.assertEqual("natural_post_merge_push_run_with_unknown_gates", result["classification"])
        self.assertFalse(result["accepted"])

    def test_natural_push_uses_separate_exact_candidate_check_evidence(self):
        self.expected["run_event"] = "push"
        self.expected["run_target_sha"] = "c"*40
        def push(rows):
            rows["/repos/acme/widget/actions/runs/99"].update(event="push", head_sha="c"*40, head_branch="main", pull_requests=[])
            rows["/repos/acme/widget/pulls/17"].update(merged=True, merge_commit_sha="c"*40)
            rows["/repos/acme/widget/actions/runs/99/attempts/1/jobs?per_page=100&page=1"]["jobs"] = [
                {"id":201,"run_id":99,"head_sha":"c"*40,"name":"build","status":"completed","conclusion":"success","check_run_url":"https://api.github.com/repos/acme/widget/check-runs/20"},
                {"id":202,"run_id":99,"head_sha":"c"*40,"name":"unit","status":"completed","conclusion":"success","check_run_url":"https://api.github.com/repos/acme/widget/check-runs/21"}]
        result = self.observe(push)
        self.assertEqual("natural_post_merge_push_run_observed", result["classification"])
        self.assertEqual("success", result["checks"]["state"])
        self.assertEqual("success", result["post_merge_checks"]["state"])
        self.assertEqual("proven", result["post_merge_attempt_attribution"]["state"])

        def failed_candidate(rows):
            push(rows)
            rows["/repos/acme/widget/commits/"+"c"*40+"/check-runs?per_page=100&page=1"]["check_runs"][1]["conclusion"] = "failure"
        failed = self.observe(failed_candidate)
        self.assertEqual("candidate_merge_observed_with_gate_failure", failed["classification"])
        self.assertEqual("failure", failed["post_merge_checks"]["state"])

        def held_failure(rows):
            failed_candidate(rows)
            self.expected["hold"] = True
        held = self.observe(held_failure)
        self.expected["hold"] = False
        self.assertEqual("candidate_merge_observed_with_gate_failure", held["classification"])
        self.assertTrue(held["hold"])
        self.assertTrue(held["gate_failure_observed"])

        def mismatched_candidate(rows):
            push(rows)
            rows["/repos/acme/widget/commits/"+"c"*40+"/check-runs?per_page=100&page=1"]["check_runs"][0]["head_sha"] = "d"*40
        self.assertEqual("identity_mismatch", self.observe(mismatched_candidate)["classification"])

        def missing_candidate(rows):
            push(rows)
            rows.pop("/repos/acme/widget/commits/"+"c"*40+"/check-runs?per_page=100&page=1")
        self.assertEqual("missing_data", self.observe(missing_candidate)["classification"])

        # Re-reading the same immutable historical run identity is stable and
        # remains advisory; it cannot become acceptance or grant authority.
        replay = self.observe(push)
        self.assertEqual(result["snapshot_sha256"], replay["snapshot_sha256"])
        self.assertFalse(replay["authoritative_acceptance"])

    def test_post_merge_required_check_source_is_enforced_and_attempt_proof_stays_unknown(self):
        self.expected["run_event"] = "push"
        self.expected["run_target_sha"] = "c"*40
        self.expected["required_check_sources"] = {"build":{"id":10,"slug":"trusted-ci"}}
        def push(rows):
            rows["/repos/acme/widget/actions/runs/99"].update(event="push", head_sha="c"*40, head_branch="main", pull_requests=[])
            rows["/repos/acme/widget/pulls/17"].update(merged=True, merge_commit_sha="c"*40)
            rows["/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"].body["check_runs"][0]["app"]={"id":10,"slug":"trusted-ci"}
            rows["/repos/acme/widget/actions/runs/99/attempts/1/jobs?per_page=100&page=1"]["jobs"] = [
                {"id":201,"run_id":99,"head_sha":"c"*40,"name":"build","status":"completed","conclusion":"success","check_run_url":"https://api.github.com/repos/acme/widget/check-runs/20"},
                {"id":202,"run_id":99,"head_sha":"c"*40,"name":"unit","status":"completed","conclusion":"success","check_run_url":"https://api.github.com/repos/acme/widget/check-runs/21"}]
        def untrusted_candidate(rows):
            push(rows)
            rows["/repos/acme/widget/commits/"+"c"*40+"/check-runs?per_page=100&page=1"]["check_runs"][0]["app"]={"id":999,"slug":"untrusted-ci"}
        mismatched=self.observe(untrusted_candidate)
        self.assertEqual("identity_mismatch", mismatched["classification"])
        self.assertIn("check_run_source", mismatched["mismatches"])

        def trusted_candidate(rows):
            untrusted_candidate(rows)
            rows["/repos/acme/widget/commits/"+"c"*40+"/check-runs?per_page=100&page=1"]["check_runs"][0]["app"]={"id":10,"slug":"trusted-ci"}
        observed=self.observe(trusted_candidate)
        self.assertEqual("success", observed["post_merge_checks"]["state"])
        self.assertEqual("proven", observed["post_merge_attempt_attribution"]["state"])
        self.assertEqual("natural_post_merge_push_run_observed", observed["classification"])

    def test_attempt_jobs_linkage_is_exact_and_missing_or_ambiguous_evidence_stays_unknown(self):
        self.assertIn("/repos/acme/widget/actions/runs/99/attempts/1/jobs?per_page=100&page=1",
                      self.observe_with_calls()[1])

    def test_attempt_jobs_page_duplicates_and_bad_next_link_do_not_prove_linkage(self):
        path="/repos/acme/widget/actions/runs/99/attempts/1/jobs"
        first=f"{path}?per_page=1&page=1"; second=f"{path}?per_page=1&page=2"; third=f"{path}?per_page=1&page=3"
        job={"id":101,"run_id":99,"head_sha":"b"*40,"name":"build","status":"completed","conclusion":"success","check_run_url":"https://api.github.com/repos/acme/widget/check-runs/10"}
        calls=[]
        def get(request, *, timeout_seconds):
            calls.append(request)
            if request==first:
                return Response({"jobs":[job]},headers={"Link":f'<https://api.github.com{second}>; rel="next"'})
            if request==second:
                return Response({"jobs":[dict(job)]},headers={"Link":f'<https://api.github.com{third}>; rel="next"'})
            if request==third:
                return Response({"jobs":[]})
            raise AssertionError(request)
        adapter=GitHubReadOnlyObservationAdapter(get,clock=lambda:0,per_page=1)
        jobs=adapter._pages(path,collection="jobs")
        attribution=adapter._attribute_attempt_checks(
            [{"id":10,"name":"build","head_sha":"b"*40}],jobs,self.expected,None)
        self.assertEqual("unknown",attribution["state"])
        self.assertEqual([first,second,third],calls)

        def bad_link(request, *, timeout_seconds):
            if request==first:
                return Response({"jobs":[job]},headers={"Link":'<https://api.github.com/repos/acme/widget/actions/runs/99/attempts/1/jobs?per_page=1&page=3>; rel="next"'})
            raise AssertionError(request)
        adapter=GitHubReadOnlyObservationAdapter(bad_link,clock=lambda:0,per_page=1)
        with self.assertRaises(ObservationFailure):
            adapter._pages(path,collection="jobs")

    def observe_with_calls(self, mutate=None):
        calls=[]; rows=copy.deepcopy(self.responses)
        if mutate: mutate(rows)
        def get(path, *, timeout_seconds):
            calls.append(path); value=rows.get(path)
            return value if isinstance(value,Response) else Response(value) if value is not None else Response({},404)
        result=GitHubReadOnlyObservationAdapter(get,clock=lambda:0).observe(self.expected)
        return result,calls

    def test_wrong_job_attempt_sha_link_and_job_conclusion_never_make_readiness_positive(self):
        path="/repos/acme/widget/actions/runs/99/attempts/1/jobs?per_page=100&page=1"
        mutations=(
            lambda rows: rows[path]["jobs"][0].update(run_attempt=2),
            lambda rows: rows[path]["jobs"][0].update(head_sha="d"*40),
            lambda rows: rows[path]["jobs"][0].update(check_run_url="https://api.github.com/repos/other/repo/check-runs/10"),
            lambda rows: rows[path]["jobs"][0].update(check_run_url="https://api.github.com/repos/acme/widget/check-runs/11"),
            lambda rows: rows[path]["jobs"][0].update(conclusion="skipped"),
        )
        for mutate in mutations:
            result,_=self.observe_with_calls(mutate)
            self.assertNotEqual("candidate_checks_and_reviews_ready_merge_not_observed",result["classification"])
            self.assertNotEqual("candidate_merge_observed",result["classification"])
        def duplicate_job(rows): rows[path]["jobs"].append(copy.deepcopy(rows[path]["jobs"][0]))
        result,_=self.observe_with_calls(duplicate_job)
        self.assertEqual("required_gate_unknown",result["classification"])
        def no_jobs(rows): rows.pop(path)
        result,_=self.observe_with_calls(no_jobs)
        self.assertEqual("required_gate_unknown",result["classification"])

    def test_required_check_attribution_requires_exact_job_name_binding(self):
        jobs_path="/repos/acme/widget/actions/runs/99/attempts/1/jobs?per_page=100&page=1"
        check_path="/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"

        def renamed_linked_job(rows):
            rows[jobs_path]["jobs"][0]["name"]="unrelated"

        result=self.observe(renamed_linked_job)
        self.assertEqual("required_gate_unknown",result["classification"])
        self.assertEqual("unknown",result["check_attempt_attribution"]["state"])

    def test_missing_pr_run_association_is_unknown_but_explicit_other_pr_conflicts(self):
        def missing(rows):
            rows["/repos/acme/widget/actions/runs/99"].pop("pull_requests")
        result=self.observe(missing)
        self.assertEqual("required_gate_unknown",result["classification"])
        self.assertEqual(["run_pull_request"],result["identity_unknowns"])
        self.assertNotIn("run_pull_request",result.get("mismatches", []))

        def empty(rows):
            rows["/repos/acme/widget/actions/runs/99"]["pull_requests"]=[]
        result=self.observe(empty)
        self.assertEqual("required_gate_unknown",result["classification"])
        self.assertEqual(["run_pull_request"],result["identity_unknowns"])

        def conflicting(rows):
            rows["/repos/acme/widget/actions/runs/99"]["pull_requests"]=[{"number":18}]
        result=self.observe(conflicting)
        self.assertEqual("identity_mismatch",result["classification"])
        self.assertIn("run_pull_request",result["mismatches"])

        for malformed_number in (17.0, True, "17", None):
            def malformed(rows, number=malformed_number):
                rows["/repos/acme/widget/actions/runs/99"]["pull_requests"]=[{"number":number}]
            result=self.observe(malformed)
            self.assertEqual("required_gate_unknown",result["classification"],repr(malformed_number))
            self.assertEqual(["run_pull_request"],result["identity_unknowns"])
            self.assertNotIn("run_pull_request",result.get("mismatches", []))

        def expected_plus_malformed(rows):
            rows["/repos/acme/widget/actions/runs/99"]["pull_requests"]=[{"number":17},{"number":17.0}]
        result=self.observe(expected_plus_malformed)
        self.assertEqual("required_gate_unknown",result["classification"])

        pr={"number":1,"head":{"sha":"b"*40,"ref":"feature"},
            "base":{"sha":"a"*40,"ref":"main","repo":{"full_name":"acme/widget"}}}
        run={"id":99,"run_attempt":1,"head_sha":"b"*40,"head_branch":"feature",
            "event":"pull_request","repository":{"full_name":"acme/widget"},
            "pull_requests":[{"number":True}]}
        expected={"pr_number":1,"head_sha":"b"*40,"base_sha":"a"*40,
            "head_ref":"feature","base_ref":"main","repository":"acme/widget",
            "run_id":99,"run_attempt":1,"candidate_sha":"c"*40}
        unknowns=[]
        mismatches=GitHubReadOnlyObservationAdapter._identity(pr,run,None,expected,unknowns)
        self.assertEqual(["run_pull_request"],unknowns)
        self.assertEqual([],mismatches)

        jobs_path="/repos/acme/widget/actions/runs/99/attempts/1/jobs?per_page=100&page=1"
        check_path="/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"

        def duplicate_named_check_linked_to_unrelated_job(rows):
            rows[check_path].body["check_runs"].append({"id":12,"name":"build","head_sha":"b"*40,"status":"completed","conclusion":"success"})
            rows[jobs_path]["jobs"].append({"id":103,"run_id":99,"head_sha":"b"*40,"name":"unrelated","status":"completed","conclusion":"success","check_run_url":"https://api.github.com/repos/acme/widget/check-runs/12"})

        result=self.observe(duplicate_named_check_linked_to_unrelated_job)
        self.assertEqual("required_gate_unknown",result["classification"])
        self.assertEqual("unknown",result["check_attempt_attribution"]["state"])

    def test_natural_push_requires_exact_post_merge_job_name_binding(self):
        self.expected["run_event"]="push"
        self.expected["run_target_sha"]="c"*40
        def push_with_renamed_job(rows):
            rows["/repos/acme/widget/actions/runs/99"].update(event="push",head_sha="c"*40,head_branch="main",pull_requests=[])
            rows["/repos/acme/widget/pulls/17"].update(merged=True,merge_commit_sha="c"*40)
            rows["/repos/acme/widget/actions/runs/99/attempts/1/jobs?per_page=100&page=1"]["jobs"]=[
                {"id":201,"run_id":99,"head_sha":"c"*40,"name":"unrelated","status":"completed","conclusion":"success","check_run_url":"https://api.github.com/repos/acme/widget/check-runs/20"},
                {"id":202,"run_id":99,"head_sha":"c"*40,"name":"unit","status":"completed","conclusion":"success","check_run_url":"https://api.github.com/repos/acme/widget/check-runs/21"}]
        result=self.observe(push_with_renamed_job)
        self.assertEqual("natural_post_merge_push_run_with_unknown_gates",result["classification"])
        self.assertEqual("unknown",result["post_merge_attempt_attribution"]["state"])

    def test_skipped_required_check_has_a_distinct_fail_closed_diagnostic(self):
        path="/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"
        def skip_build(rows):
            rows[path].body["check_runs"][0].update(status="completed",conclusion="skipped")
        result=self.observe(skip_build)
        self.assertEqual("required_gate_unknown",result["classification"])
        self.assertEqual("required_check_run_skipped",result["check_attempt_attribution"]["reason"])
        self.assertEqual(2,result["check_attempt_attribution"]["required_check_count"])
        self.assertEqual(0,result["check_attempt_attribution"]["linked_check_count"])

    def test_duplicate_required_check_rows_do_not_inflate_linked_count(self):
        path="/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"
        def duplicate(rows):
            duplicate_row=dict(rows[path].body["check_runs"][0])
            duplicate_row["id"]=99
            rows[path].body["check_runs"].append(duplicate_row)
        result=self.observe(duplicate)
        attribution=result["check_attempt_attribution"]
        self.assertEqual("required_gate_unknown",result["classification"])
        self.assertEqual("required_check_run_missing_or_ambiguous",attribution["reason"])
        self.assertEqual(0,attribution["linked_check_count"])
        self.assertEqual(2,attribution["required_check_count"])

    def test_conflicting_duplicate_check_still_fails_aggregate_gate_and_attribution(self):
        path="/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"
        self.expected["hold"] = True
        def stale_failure(rows):
            old=dict(rows[path].body["check_runs"][0])
            old.update(id=90,status="completed",conclusion="failure")
            rows[path].body["check_runs"].append(old)
        result=self.observe(stale_failure)
        self.assertEqual("failure",result["checks"]["state"])
        self.assertEqual("unknown",result["check_attempt_attribution"]["state"])
        self.assertEqual("required_gate_failure",result["classification"])
        self.assertFalse(result["authoritative_acceptance"])
        self.assertFalse(result["provider_write_authorized"])

    def test_two_failed_exact_attempt_links_do_not_hide_conflicting_required_row(self):
        check_path="/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"
        jobs_path="/repos/acme/widget/actions/runs/99/attempts/1/jobs?per_page=100&page=1"
        def conflicting_links(rows):
            rows[check_path].body["check_runs"].append({"id":90,"name":"build","head_sha":"b"*40,"status":"completed","conclusion":"failure"})
            for jid in (103,104):
                rows[jobs_path]["jobs"].append({"id":jid,"run_id":99,"head_sha":"b"*40,"name":"build","status":"completed","conclusion":"failure","check_run_url":"https://api.github.com/repos/acme/widget/check-runs/90"})
        result=self.observe(conflicting_links)
        self.assertEqual("failure",result["checks"]["state"])
        self.assertEqual("required_gate_failure",result["classification"])
        self.assertEqual("unknown",result["check_attempt_attribution"]["state"])
        self.assertEqual("required_check_run_missing_or_ambiguous",result["check_attempt_attribution"]["reason"])
        self.assertEqual(2,result["check_attempt_attribution"]["duplicate_check_run_count"])
        self.assertEqual(2,result["check_attempt_attribution"]["attempt_linked_check_run_count"])

    def test_unbound_failing_legacy_status_remains_in_aggregate_gate(self):
        path="/repos/acme/widget/commits/"+"b"*40+"/statuses?per_page=100&page=1"
        self.expected["required_check_sources"]={"build":{"id":1,"slug":"actions"}}
        def failing_status(rows):
            check_path="/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"
            rows[check_path].body["check_runs"][0]["app"]={"id":1,"slug":"actions"}
            rows[path].append({"context":"build","state":"failure","sha":"b"*40})
        result=self.observe(failing_status)
        self.assertEqual("failure",result["checks"]["state"])
        self.assertEqual("required_gate_failure",result["classification"])

    def test_two_attempt_linked_same_name_checks_remain_ambiguous(self):
        check_path="/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"
        jobs_path="/repos/acme/widget/actions/runs/99/attempts/1/jobs?per_page=100&page=1"
        def two_links(rows):
            rows[check_path].body["check_runs"].append({"id":12,"name":"build","head_sha":"b"*40,"status":"completed","conclusion":"success"})
            rows[jobs_path]["jobs"].append({"id":103,"run_id":99,"head_sha":"b"*40,"name":"build","status":"completed","conclusion":"success","check_run_url":"https://api.github.com/repos/acme/widget/check-runs/12"})
        result=self.observe(two_links)
        self.assertEqual("required_gate_unknown",result["classification"])
        self.assertEqual("required_check_run_missing_or_ambiguous",result["check_attempt_attribution"]["reason"])
        self.assertEqual(2,result["check_attempt_attribution"]["attempt_linked_check_run_count"])

    def test_merge_queue_gate_is_separate_from_candidate_readiness(self):
        self.expected.pop("required_workflows")
        result=self.observe()
        self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed",result["classification"])
        self.assertEqual("unknown",result["merge_group_readiness"]["state"])
        self.assertFalse(result["merge_group_readiness"]["provider_write_authorized"])

    def test_natural_push_conflicts_with_explicit_unmerged_pr(self):
        self.expected["run_event"] = "push"
        self.expected["run_target_sha"] = "c"*40
        def push(rows):
            rows["/repos/acme/widget/actions/runs/99"].update(event="push", head_sha="c"*40, head_branch="main", pull_requests=[])
        result = self.observe(push)
        self.assertEqual("contradictory_merge_and_post_merge_run", result["classification"])
        self.assertFalse(result["merge_observed"])

    def test_malformed_review_timestamp_cannot_count_as_approval(self):
        def malformed(rows):
            rows["/repos/acme/widget/pulls/17/reviews?per_page=100&page=1"][0]["submitted_at"] = "not-a-date"
        result = self.observe(malformed)
        self.assertEqual("malformed_data", result["classification"])
        self.assertEqual(0, result["reviews"]["approvals"])
        self.assertEqual(1, result["reviews"]["malformed"])

    def test_skipped_workflow_and_wrong_push_branch_never_look_successful(self):
        def skipped(rows): rows["/repos/acme/widget/actions/runs/99"]["conclusion"] = "skipped"
        self.assertEqual("required_gate_unknown", self.observe(skipped)["classification"])
        def wrong_branch(rows):
            rows["/repos/acme/widget/actions/runs/99"].update(event="push", head_sha="c"*40, head_branch="staging", pull_requests=[])
        result = self.observe(wrong_branch)
        self.assertEqual("identity_mismatch", result["classification"])
        self.assertIn("run_head_ref", result["mismatches"])

    def test_deployment_environment_is_provenance_and_deployments_api_is_optional(self):
        def merged_staging(rows):
            rows["/repos/acme/widget/pulls/17"].update(merged=True, merge_commit_sha="c"*40)
            rows["/repos/acme/widget/deployments/77"]["environment"] = "staging"
        result = self.observe(merged_staging)
        self.assertEqual("unknown", result["deployment"]["state"])
        self.assertEqual("staging", result["deployment"]["environment"])
        self.expected.pop("deployment_id")
        self.expected.pop("deployment_environment")
        def no_deployment_fetch(path, *, timeout_seconds):
            if "/deployments/" in path:
                raise AssertionError("deployment endpoints must be skipped when not configured")
            value = self.responses.get(path)
            if value is None: return Response({}, 404)
            return value if isinstance(value, Response) else Response(value)
        result = GitHubReadOnlyObservationAdapter(no_deployment_fetch).observe(self.expected)
        self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed", result["classification"])
        self.assertEqual("not_configured", result["deployment"]["observation"])

    def test_staging_status_cannot_satisfy_production_deployment(self):
        def staging_status(rows):
            rows["/repos/acme/widget/deployments/77/statuses?per_page=100&page=1"][0]["environment"] = "staging"
        result = self.observe(staging_status)
        self.assertEqual("unknown", result["deployment"]["state"])
        self.assertEqual("production", result["deployment"]["environment"])
        self.assertFalse(result["authoritative_acceptance"])

    def test_invalid_or_ambiguous_deployment_status_timestamps_fail_closed(self):
        path = "/repos/acme/widget/deployments/77/statuses?per_page=100&page=1"
        def invalid_created_at(rows):
            rows[path][0]["created_at"] = "invalid"
        result = self.observe(invalid_created_at)
        self.assertEqual("unknown", result["deployment"]["state"])

        def invalid_updated_at(rows):
            rows[path][0]["updated_at"] = "not-a-date"
        self.assertEqual("unknown", self.observe(invalid_updated_at)["deployment"]["state"])

        def equivalent_times_conflict(rows):
            rows[path].append({"id":2,"state":"failure","created_at":"2025-12-31T19:00:00-05:00"})
        self.assertEqual("unknown", self.observe(equivalent_times_conflict)["deployment"]["state"])

        def malformed_state(rows):
            rows[path][0]["state"] = ["success"]
        self.assertEqual("unknown", self.observe(malformed_state)["deployment"]["state"])

    def test_deployment_statuses_order_by_parsed_utc_time_not_string(self):
        path = "/repos/acme/widget/deployments/77/statuses?per_page=100&page=1"
        def reverse_offset_order(rows):
            rows[path] = [
                {"id":1,"state":"failure","created_at":"2026-01-01T00:30:00+01:00"},
                {"id":2,"state":"success","created_at":"2025-12-31T23:45:00Z"},
            ]
        self.assertEqual("success", self.observe(reverse_offset_order)["deployment"]["state"])

    def test_source_bound_required_check_cannot_be_satisfied_by_legacy_status(self):
        self.expected["required_check_sources"] = {"build":{"id":10,"slug":"trusted-ci"}}
        self.responses["/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"].body["check_runs"] = []
        self.responses["/repos/acme/widget/commits/"+"b"*40+"/statuses?per_page=100&page=1"] = [{"context":"build","state":"success"}]
        result = self.observe()
        self.assertEqual("required_gate_unknown", result["classification"])
        self.assertEqual("missing", result["checks"]["required"]["build"])

    def test_refs_run_identity_and_deployment_failure_are_enforced(self):
        def wrong_ref(rows): rows["/repos/acme/widget/pulls/17"]["base"]["ref"] = "release"
        result = self.observe(wrong_ref)
        self.assertEqual("identity_mismatch", result["classification"])
        self.assertIn("base_ref", result["mismatches"])
        def wrong_run(rows): rows["/repos/acme/widget/actions/runs/99"]["id"] = 100
        self.assertIn("run_id", self.observe(wrong_run)["mismatches"])
        def wrong_attempt(rows): rows["/repos/acme/widget/actions/runs/99"]["run_attempt"] = 2
        self.assertIn("run_attempt", self.observe(wrong_attempt)["mismatches"])
        def failed_deployment(rows): rows["/repos/acme/widget/deployments/77/statuses?per_page=100&page=1"][0]["state"] = "failure"
        result = self.observe(failed_deployment)
        self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed", result["classification"])
        self.assertEqual("failure", result["deployment"]["state"])
        def wrong_environment(rows): rows["/repos/acme/widget/deployments/77"]["environment"]="staging"
        result = self.observe(wrong_environment)
        self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed", result["classification"])
        self.assertEqual("unknown", result["deployment"]["state"])
        expected=self.expected.pop("deployment_environment")
        deployment_id=self.expected.pop("deployment_id")
        def merged(rows): rows["/repos/acme/widget/pulls/17"].update(merged=True,merge_commit_sha="c"*40)
        result=self.observe(merged)
        self.assertEqual("candidate_merge_observed",result["classification"])
        self.expected["deployment_environment"]=expected
        self.expected["deployment_id"]=deployment_id

    def test_configured_check_source_mismatch_fails_identity(self):
        self.expected["required_check_sources"]={"build":{"id":10,"slug":"trusted-ci"}}
        result=self.observe()
        self.assertEqual("identity_mismatch",result["classification"])
        self.assertIn("check_run_source",result["mismatches"])
        def trusted_source(rows):
            rows["/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"].body["check_runs"][0]["app"]={"id":10,"slug":"trusted-ci"}
        self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed", self.observe(trusted_source)["classification"])

    def test_duplicate_checks_cannot_hide_failure_and_missing_check_is_unknown(self):
        def duplicate(rows):
            path = "/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=2"
            rows[path]["check_runs"][0].update(status="completed", conclusion="failure", name="build")
        self.assertEqual("required_gate_failure", self.observe(duplicate)["classification"])
        def missing(rows):
            rows["/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=2"]["check_runs"] = []
        self.assertEqual("required_gate_unknown", self.observe(missing)["classification"])

    def test_rate_limit_missing_malformed_pagination_and_page_limit_fail_closed(self):
        def limited(rows): rows["/repos/acme/widget/pulls/17"] = Response({}, 403, {"X-RateLimit-Remaining":"0"})
        self.assertEqual("rate_limited", self.observe(limited)["classification"])
        def missing(rows): rows["/repos/acme/widget/actions/runs/99"] = Response({},404)
        self.assertEqual("missing_data", self.observe(missing)["classification"])
        def bad_link(rows): rows["/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"] = Response({"check_runs":[]},headers={"Link":"<https://evil.invalid/steal?page=2>; rel=next"})
        self.assertEqual("malformed_pagination", self.observe(bad_link)["classification"])
        def full_page_without_next(rows):
            path="/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"
            rows[path] = Response({"check_runs":[{"name":"build","head_sha":"b"*40,"status":"completed","conclusion":"success"}] * 100})
        self.assertEqual("malformed_pagination", self.observe(full_page_without_next)["classification"])
        self.assertEqual("limit_exceeded", self.observe(max_pages=1)["classification"])

    def test_deadline_is_shared_across_reads(self):
        now = [0.0]
        def clock(): return now[0]
        calls = []
        def get(path, *, timeout_seconds):
            calls.append(path); now[0] += 4
            value = self.responses.get(path, {})
            return value if isinstance(value, Response) else Response(value)
        adapter = GitHubReadOnlyObservationAdapter(get, clock=clock, timeout_seconds=10)
        result = adapter.observe(self.expected)
        self.assertEqual("deadline_exceeded", result["classification"])
        self.assertLessEqual(len(calls), 3)


class DryRunSchedulerRestartTests(unittest.TestCase):
    @staticmethod
    def _observer_result():
        return {"classification":"missing_data","pagination_complete":False,"snapshot_sha256":"a"*64,
                "provenance":{"transport":"injected_authenticated_get"},"enforcement":{"state":"incomplete_unknown",
                "branch_protection":{"state":"unknown"},"effective_branch_rules":{"state":"unknown"},"rulesets":{"state":"unknown","items":[]}},
                "merge_queue_eligibility":{"state":"unknown","reason":"organization_plan_unknown"},
                "workflow_merge_group_compatibility":{"state":"unknown","reason":"workflow_evidence_unavailable",
                    "workflows":[{"path":".github/workflows/private-ci.yml","checks":["synthetic-check"],"state":"unknown"}]},
                "merge_group_readiness":{"state":"unknown","provider_write_authorized":False,"strict_freshness_relaxed":False},
                "authoritative_acceptance":False,"provider_write_authorized":False,"locks_may_be_released":False}

    def test_capture_normalization_preserves_attribution_and_downgrades_unproven_positive(self):
        with tempfile.TemporaryDirectory() as directory:
            db=sqlite3.connect(os.path.join(directory,"capture.sqlite3"),isolation_level=None)
            rc=ReleaseCoordinator(db,enabled=True)
            result={"classification":"candidate_checks_and_reviews_ready_merge_not_observed",
                    "pagination_complete":True,"snapshot_sha256":"a"*64,
                    "checks":{"state":"success"},"reviews":{"state":"satisfied"},
                    "check_attempt_attribution":{"state":"unknown","reason":"unlinked"},
                    "post_merge_attempt_attribution":{"state":"not_applicable"}}
            captured=rc.record_observation_capture(result,source="synthetic",observer="test",
                captured_at="2026-01-01T00:00:00Z",authentication="fixture",input_sha256="b"*64)
            self.assertEqual("required_gate_unknown",captured["classification"])
            self.assertEqual("unknown",captured["summary"]["check_attempt_attribution"]["state"])
            stored=json.loads(db.execute("SELECT result FROM release_observation_captures").fetchone()[0])
            self.assertEqual(captured["classification"],stored["classification"])
            self.assertEqual("success",stored["checks"]["state"])
            self.assertEqual("satisfied",stored["reviews"]["state"])
            self.assertFalse(stored["authoritative_acceptance"])
            forged={**result,"check_attempt_attribution":{"state":"proven"}}
            downgraded=rc.record_observation_capture(forged,source="synthetic",observer="forged",
                captured_at="2026-01-01T00:01:00Z",authentication="fixture",input_sha256="c"*64)
            self.assertEqual("required_gate_unknown",downgraded["classification"])

    def test_capture_keeps_allowlisted_mismatch_and_attribution_diagnostics_only(self):
        with tempfile.TemporaryDirectory() as directory:
            db=sqlite3.connect(os.path.join(directory,"capture.sqlite3"),isolation_level=None)
            rc=ReleaseCoordinator(db,enabled=True)
            result={"classification":"identity_mismatch","pagination_complete":True,
                "mismatches":["base_ref","run_target_sha","private-provider-value"],
                "check_attempt_attribution":{"state":"unknown","reason":"required_check_job_name_mismatch",
                    "required_check_count":5,"linked_check_count":2,"checks":[{"name":"private check"}]},
                "reviews":{"state":"unknown","approvals":2,"reviewers":3,"conflicts":1,"malformed":0,"complete":True},
                "post_merge_attempt_attribution":{"state":"unknown","reason":"required_check_run_skipped",
                    "required_check_count":5,"linked_check_count":3,"skipped_check_run_count":1},
                "provenance":{"transport":"injected_authenticated_get","source":"injected_get_callable"}}
            captured=rc.record_observation_capture(result,source="synthetic",observer="test",
                captured_at="2026-01-01T00:00:00Z",authentication="fixture",input_sha256="d"*64)
            summary=captured["summary"]
            self.assertEqual(2,summary["schema_version"])
            self.assertEqual(["base_ref","run_target_sha"],summary["identity_mismatches"])
            self.assertEqual("required_check_job_name_mismatch",summary["check_attempt_attribution"]["reason"])
            self.assertEqual(2,summary["check_attempt_attribution"]["linked_check_count"])
            self.assertEqual("conflicting_review_records",summary["reviews"]["reason"])
            self.assertEqual(1,summary["reviews"]["conflicts"])
            self.assertEqual("required_check_run_skipped",summary["post_merge_attempt_attribution"]["reason"])
            encoded=json.dumps(summary)
            self.assertNotIn("private-provider-value",encoded)
            self.assertNotIn("private check",encoded)
            falsely_ready={**result,"classification":"candidate_checks_and_reviews_ready_merge_not_observed",
                "identity_unknowns":["run_pull_request"]}
            guarded=rc.record_observation_capture(falsely_ready,source="synthetic",observer="identity-unknown",
                captured_at="2026-01-01T00:01:00Z",authentication="fixture",input_sha256="f"*64)
            self.assertEqual("required_gate_unknown",guarded["summary"]["classification"])
            self.assertEqual(["run_pull_request"],guarded["summary"]["identity_unknowns"])
            malformed={**result,"check_attempt_attribution":{"state":[],"reason":{},"required_check_count":True}}
            safe=rc.record_observation_capture(malformed,source="synthetic",observer="malformed",
                captured_at="2026-01-01T00:02:00Z",authentication="fixture",input_sha256="e"*64)
            self.assertEqual({"state":"unknown"},safe["summary"]["check_attempt_attribution"])
            self.assertEqual("conflicting_review_records",safe["summary"]["reviews"]["reason"])
            no_reviews=dict(malformed); no_reviews.pop("reviews")
            unavailable=rc.record_observation_capture(no_reviews,source="synthetic",observer="review-unavailable",
                captured_at="2026-01-01T00:03:00Z",authentication="fixture",input_sha256="a"*64)
            self.assertEqual({"state":"unknown","reason":"review_records_unavailable"},unavailable["summary"]["reviews"])

    def test_live_observation_schedule_persists_capture_and_deduplicates_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path=os.path.join(directory,"observe.sqlite3"); calls=[]; sleeps=[]
            db=sqlite3.connect(path,isolation_level=None)
            rc=ReleaseCoordinator(db,enabled=True,fallback_seconds=300,sleep=sleeps.append)
            def observe(): calls.append("get"); return self._observer_result()
            def capture(result,index):
                return rc.record_observation_capture(result,source="mocked-schedule",observer=f"tick-{index}",
                    captured_at=f"2026-01-01T00:0{index}:00+00:00",authentication="operator_asserted_read_only",input_sha256=result["snapshot_sha256"])
            result=rc.run_scheduled_live_observations(schedule_id="pilot",expected_sha256="b"*64,observe=observe,capture=capture,ticks=2,limit=10)
            self.assertEqual(2,len(calls)); self.assertEqual([300],sleeps)
            self.assertEqual(2,db.execute("SELECT COUNT(*) FROM release_observation_captures").fetchone()[0])
            self.assertEqual(2,db.execute("SELECT COUNT(*) FROM release_observation_schedule_receipts").fetchone()[0])
            self.assertFalse(result["provider_writes_performed"])
            summary=rc.metrics()["latest_observation"]["summary"]
            self.assertEqual({"repository_eligibility":"unknown","workflow_compatibility":"unknown","readiness":"unknown",
                "provider_write_authorized":False,"strict_freshness_relaxed":False},summary["merge_group_assessment"])
            self.assertNotIn(".github",json.dumps(summary))
            db.close()
            db=sqlite3.connect(path,isolation_level=None); reopened=ReleaseCoordinator(db,enabled=True,fallback_seconds=300,sleep=sleeps.append)
            duplicate=reopened.run_scheduled_live_observations(schedule_id="pilot",expected_sha256="b"*64,
                observe=lambda: calls.append("unexpected") or self._observer_result(),capture=capture,ticks=2,limit=10)
            self.assertTrue(duplicate["duplicate"]); self.assertEqual(2,len(calls))
            with self.assertRaises(ValueError):
                reopened.run_scheduled_live_observations(schedule_id="pilot",expected_sha256="c"*64,observe=observe,capture=capture,ticks=2,limit=10)
            db.close()

    def test_live_observation_schedule_resumes_after_failure_and_captures_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            path=os.path.join(directory,"resume.sqlite3"); calls=[]; sleeps=[]
            db=sqlite3.connect(path,isolation_level=None); rc=ReleaseCoordinator(db,enabled=True,fallback_seconds=300,sleep=sleeps.append)
            def capture(result,index):
                return rc.record_observation_capture(result,source="mocked-resume",observer=f"tick-{index}",
                    captured_at=f"2026-01-02T00:0{index}:00+00:00",authentication="operator_asserted_read_only",input_sha256=result["snapshot_sha256"])
            def broken():
                calls.append("get")
                if len(calls)==2: raise RuntimeError("mock timeout before response")
                return self._observer_result()
            with self.assertRaisesRegex(RuntimeError,"mock timeout"):
                rc.run_scheduled_live_observations(schedule_id="resume",expected_sha256="d"*64,observe=broken,capture=capture,ticks=3,limit=10)
            self.assertEqual(1,db.execute("SELECT completed_ticks FROM release_observation_schedule_runs WHERE schedule_id='resume'").fetchone()[0])
            reopened=ReleaseCoordinator(db,enabled=True,fallback_seconds=300,sleep=sleeps.append)
            with self.assertRaisesRegex(ValueError,"unresolved in-flight claim"):
                reopened.run_scheduled_live_observations(schedule_id="resume",expected_sha256="d"*64,
                    observe=lambda: calls.append("unexpected") or self._observer_result(),capture=capture,ticks=3,limit=10)
            self.assertEqual(2,len(calls))
            self.assertEqual(1,db.execute("SELECT COUNT(*) FROM release_observation_captures WHERE classification='missing_data'").fetchone()[0])
            self.assertEqual(1,db.execute("SELECT COUNT(*) FROM release_observation_schedule_receipts WHERE schedule_id='resume'").fetchone()[0])
            db.close()

    def test_schedule_claim_fences_concurrent_same_id_fetches(self):
        with tempfile.TemporaryDirectory() as directory:
            path=os.path.join(directory,"claim-race.sqlite3")
            ReleaseCoordinator(sqlite3.connect(path,isolation_level=None))
            entered=threading.Event(); release=threading.Event(); calls=[]; outcomes=[]
            result=self._observer_result()
            def invoke():
                db=sqlite3.connect(path,isolation_level=None,timeout=5)
                rc=ReleaseCoordinator(db,enabled=True)
                def observe():
                    calls.append(1); entered.set(); release.wait(2); return result
                def capture(value,index):
                    return rc.record_observation_capture(value,source="race",observer="tick",captured_at="2026-02-01T00:00:00Z",authentication="operator_asserted_read_only",input_sha256=value["snapshot_sha256"])
                try: outcomes.append(rc.run_scheduled_live_observations(schedule_id="same",expected_sha256="e"*64,observe=observe,capture=capture,ticks=1,limit=10))
                except Exception as exc: outcomes.append(exc)
                db.close()
            first=threading.Thread(target=invoke); first.start(); self.assertTrue(entered.wait(2))
            second=threading.Thread(target=invoke); second.start(); second.join(2)
            release.set(); first.join(3)
            self.assertEqual(1,len(calls)); self.assertEqual(1,len([x for x in outcomes if isinstance(x,dict)]))
            self.assertEqual(1,sqlite3.connect(path).execute("SELECT COUNT(*) FROM release_observation_schedule_receipts").fetchone()[0])

    def test_schedule_recovers_receipt_after_capture_id_was_fenced(self):
        with tempfile.TemporaryDirectory() as directory:
            db=sqlite3.connect(os.path.join(directory,"recover.sqlite3"),isolation_level=None)
            rc=ReleaseCoordinator(db,enabled=True); calls=[]
            result=self._observer_result()
            capture_ids=[]
            def capture(value,index):
                calls.append(index)
                saved=rc.record_observation_capture(value,source="recover",observer="tick",captured_at="2026-02-02T00:00:00Z",authentication="operator_asserted_read_only",input_sha256=value["snapshot_sha256"])
                capture_ids.append(saved["capture_id"])
                return saved
            db.execute("CREATE TRIGGER reject_receipt BEFORE INSERT ON release_observation_schedule_receipts BEGIN SELECT RAISE(ABORT,'simulated crash gap'); END")
            with self.assertRaisesRegex(sqlite3.IntegrityError,"simulated crash gap"):
                rc.run_scheduled_live_observations(schedule_id="recover",expected_sha256="f"*64,observe=lambda:result,capture=capture,ticks=1,limit=10)
            db.execute("DROP TRIGGER reject_receipt")
            calls.clear()
            recovered=rc.run_scheduled_live_observations(schedule_id="recover",expected_sha256="f"*64,observe=lambda:calls.append(1),capture=lambda *_:None,ticks=1,limit=10)
            self.assertEqual([],calls); self.assertEqual(capture_ids[0],recovered["results"][0]["capture_id"])
            self.assertEqual(1,db.execute("SELECT COUNT(*) FROM release_observation_captures").fetchone()[0])
            self.assertEqual(1,db.execute("SELECT COUNT(*) FROM release_observation_schedule_receipts").fetchone()[0])
            db.close()

    def test_original_finalizer_and_recovery_race_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            path=os.path.join(directory,"finalize-race.sqlite3")
            ReleaseCoordinator(sqlite3.connect(path,isolation_level=None))
            attached=threading.Event(); allow_original=threading.Event(); outcomes=[]; calls=[]
            result=self._observer_result()
            def original():
                db=sqlite3.connect(path,isolation_level=None,timeout=5); rc=ReleaseCoordinator(db,enabled=True)
                finalizer=rc._finalize_observation_tick
                def paused_finalizer(schedule_id,index):
                    attached.set(); allow_original.wait(3)
                    return finalizer(schedule_id,index)
                rc._finalize_observation_tick=paused_finalizer
                def capture(value,index):
                    saved=rc.record_observation_capture(value,source="race-finalize",observer="tick",captured_at="2026-02-04T00:00:00Z",authentication="operator_asserted_read_only",input_sha256=value["snapshot_sha256"])
                    return saved
                try: outcomes.append(rc.run_scheduled_live_observations(schedule_id="finalize",expected_sha256="2"*64,observe=lambda: calls.append("get") or result,capture=capture,ticks=1,limit=10))
                except Exception as exc: outcomes.append(exc)
                db.close()
            first=threading.Thread(target=original); first.start(); self.assertTrue(attached.wait(2))
            db=sqlite3.connect(path,isolation_level=None,timeout=5); recovery=ReleaseCoordinator(db,enabled=True)
            recovered=recovery.run_scheduled_live_observations(schedule_id="finalize",expected_sha256="2"*64,
                observe=lambda: calls.append("unexpected") or result,capture=lambda *_:None,ticks=1,limit=10)
            allow_original.set(); first.join(3)
            self.assertEqual(1,len(calls)); self.assertEqual(1,len([x for x in outcomes if isinstance(x,dict)]))
            self.assertEqual(recovered["results"],outcomes[0]["results"])
            self.assertEqual(1,db.execute("SELECT COUNT(*) FROM release_observation_schedule_receipts").fetchone()[0])
            self.assertEqual(1,db.execute("SELECT completed_ticks FROM release_observation_schedule_runs WHERE schedule_id='finalize'").fetchone()[0])
            db.close()

    def test_schedule_refuses_to_replay_claim_after_capture_receipt_gap(self):
        with tempfile.TemporaryDirectory() as directory:
            db=sqlite3.connect(os.path.join(directory,"ambiguous.sqlite3"),isolation_level=None)
            rc=ReleaseCoordinator(db,enabled=True); calls=[]
            def observe(): calls.append(1); return self._observer_result()
            def capture_after_commit(result,index):
                rc.record_observation_capture(result,source="ambiguous",observer="tick",captured_at="2026-02-03T00:00:00Z",authentication="operator_asserted_read_only",input_sha256=result["snapshot_sha256"])
                raise RuntimeError("simulated crash after capture commit")
            with self.assertRaisesRegex(RuntimeError,"simulated crash"):
                rc.run_scheduled_live_observations(schedule_id="ambiguous",expected_sha256="1"*64,observe=observe,capture=capture_after_commit,ticks=1,limit=10)
            with self.assertRaisesRegex(ValueError,"unresolved in-flight claim"):
                rc.run_scheduled_live_observations(schedule_id="ambiguous",expected_sha256="1"*64,observe=observe,capture=lambda *_:None,ticks=1,limit=10)
            self.assertEqual(1,len(calls)); db.close()

    def test_restart_recovers_tick_receipt_before_schedule_progress(self):
        with tempfile.TemporaryDirectory() as directory:
            db=sqlite3.connect(os.path.join(directory,"gap.sqlite3"),isolation_level=None)
            rc=ReleaseCoordinator(db,fallback_seconds=1,sleep=lambda _:None)
            now=rc.clock()
            db.execute("INSERT INTO release_schedule_runs(trigger_type,trigger_id,planned_ticks,scan_limit,fallback_seconds,created,updated) VALUES('poll','gap',1,10,1,?,?)",(now,now))
            original=rc.reconciliation_tick(limit=10,_receipt=("poll","gap",0))
            self.assertEqual(1,db.execute("SELECT COUNT(*) FROM release_schedule_tick_receipts").fetchone()[0])
            # Simulate a crash here: the tick is committed while schedule progress is still zero.
            result=rc.run_scheduled_dry_run(trigger_type="poll",trigger_id="gap",ticks=1,limit=10)
            self.assertTrue(result["results"][0]["duplicate_tick"])
            self.assertEqual(original["processed"],result["results"][0]["processed"])
            self.assertEqual(1,db.execute("SELECT completed_ticks FROM release_schedule_runs WHERE trigger_id='gap'").fetchone()[0])
            db.close()

    def test_concurrent_same_trigger_tick_is_atomically_fenced(self):
        with tempfile.TemporaryDirectory() as directory:
            path=os.path.join(directory,"race.sqlite3")
            ReleaseCoordinator(sqlite3.connect(path, isolation_level=None))
            barrier=threading.Barrier(2)
            results=[]; errors=[]
            def invoke():
                try:
                    db=sqlite3.connect(path, isolation_level=None, timeout=5)
                    rc=ReleaseCoordinator(db)
                    barrier.wait()
                    results.append(rc.run_scheduled_dry_run(trigger_type="manual",trigger_id="same",ticks=1,limit=10))
                    db.close()
                except BaseException as exc: errors.append(exc)
            threads=[threading.Thread(target=invoke) for _ in range(2)]
            for thread in threads: thread.start()
            for thread in threads: thread.join()
            self.assertEqual([],errors)
            self.assertEqual(2,len(results))
            receipts=sqlite3.connect(path).execute("SELECT COUNT(*) FROM release_schedule_tick_receipts WHERE trigger_type='manual' AND trigger_id='same' AND tick_index=0").fetchone()[0]
            self.assertEqual(1,receipts)

    def test_schedule_trigger_receipt_resumes_and_deduplicates_across_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "fixture.sqlite3")
            sleeps = []
            db = sqlite3.connect(path, isolation_level=None)
            rc = ReleaseCoordinator(db, fallback_seconds=300, sleep=sleeps.append)
            calls = [0]
            def interrupted(seconds):
                calls[0] += 1
                sleeps.append(seconds)
                if calls[0] == 1: raise RuntimeError("fixture interruption")
            rc.sleep = interrupted
            with self.assertRaises(RuntimeError):
                rc.run_scheduled_dry_run(trigger_type="event", trigger_id="evt-42", ticks=3, limit=5)
            row = db.execute("SELECT completed_ticks FROM release_schedule_runs WHERE trigger_type='event' AND trigger_id='evt-42'").fetchone()
            self.assertEqual(1, row[0])
            db.close()
            db = sqlite3.connect(path, isolation_level=None)
            reopened = ReleaseCoordinator(db, fallback_seconds=300, sleep=sleeps.append)
            result = reopened.run_scheduled_dry_run(trigger_type="event", trigger_id="evt-42", ticks=3, limit=5)
            self.assertEqual(3, result["passes"])
            self.assertEqual(3, len(result["results"]))
            self.assertEqual([300, 300, 300], sleeps)
            duplicate = reopened.run_scheduled_dry_run(trigger_type="event", trigger_id="evt-42", ticks=3, limit=5)
            self.assertTrue(duplicate["duplicate"])
            self.assertEqual(3, len(duplicate["results"]))
            self.assertFalse(duplicate["provider_fetch_performed"])
            with self.assertRaises(ValueError): reopened.run_scheduled_dry_run(trigger_type="event", trigger_id="evt-42", ticks=2, limit=5)
            db.close()


class MockedObservationCliTests(unittest.TestCase):
    def test_cli_observe_only_uses_supplied_json_and_emits_advisory_json(self):
        fixture = GitHubObservationAdversarialTests()
        fixture.setUp()
        try:
            with tempfile.TemporaryDirectory() as directory:
                fixtures = {}
                for path, value in fixture.responses.items():
                    if isinstance(value, Response):
                        fixtures[path] = {"status":value.status_code,"headers":value.headers,"body":value.body}
                    else:
                        fixtures[path] = {"status":200,"headers":{},"body":value}
                expected_path=os.path.join(directory,"expected.json")
                capture_path=os.path.join(directory,"captured-get-map.json")
                with open(expected_path,"w",encoding="utf-8") as stream: json.dump(fixture.expected,stream)
                with open(capture_path,"w",encoding="utf-8") as stream: json.dump({"responses":fixtures},stream)
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = cli.main(["--db", os.path.join(directory, "fixture.sqlite3"), "release", "observe",
                        "@"+expected_path, "@"+capture_path, "--fixture-only"])
                self.assertIsNone(code)
                result = json.loads(output.getvalue())
                self.assertEqual("candidate_checks_and_reviews_ready_merge_not_observed", result["classification"])
                self.assertEqual("fixture_mocked_get", result["provenance"]["transport"])
                self.assertFalse(result["provenance"]["authenticated"])
                self.assertFalse(result["authoritative_acceptance"])
        finally:
            fixture.doCleanups()


if __name__ == "__main__":
    unittest.main()
