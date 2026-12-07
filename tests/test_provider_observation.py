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

from lido_orchestrator.provider_observation import GitHubReadOnlyObservationAdapter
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
            "run_attempt":1, "deployment_id":"77", "required_checks":["build", "unit"], "required_approvals":1, "hold":False,
            "deployment_environment":"production", "run_event":"pull_request", "required_action_checks":["build","unit"],
            "required_workflows":[{"path":".github/workflows/ci.yml","checks":["build","unit"]}]}
        self.responses = {
            "/repos/acme/widget": {"full_name":"acme/widget","owner":{"login":"acme","type":"Organization"},"private":False,"visibility":"public"},
            "/repos/acme/widget/contents/.github/workflows/ci.yml?ref="+"a"*40: {"type":"file","encoding":"base64","content":base64.b64encode(b"name: CI\non:\n  pull_request:\n  merge_group:\njobs:\n  test:\n    runs-on: ubuntu-latest\n").decode()},
            "/repos/acme/widget/pulls/17": {"number":17,"head":{"sha":"b"*40,"ref":"feature"},"base":{"sha":"a"*40,"ref":"main","repo":{"full_name":"acme/widget"}},"draft":False,"merged":False,"merge_commit_sha":None},
            "/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1": {"check_runs":[{"name":"build","head_sha":"b"*40,"status":"completed","conclusion":"success"}]},
            "/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=2": {"check_runs":[{"name":"unit","head_sha":"b"*40,"status":"completed","conclusion":"success"}]},
            "/repos/acme/widget/commits/"+"b"*40+"/statuses?per_page=100&page=1": [],
            "/repos/acme/widget/pulls/17/reviews?per_page=100&page=1": [{"user":{"id":1},"state":"APPROVED","commit_id":"b"*40,"submitted_at":"2026-01-01T00:00:00Z"}],
            "/repos/acme/widget/actions/runs/99": {"id":99,"run_attempt":1,"head_sha":"b"*40,"head_branch":"feature","event":"pull_request","status":"completed","conclusion":"success","repository":{"full_name":"acme/widget"},"pull_requests":[{"number":17}]},
            "/repos/acme/widget/deployments/77": {"id":77,"sha":"c"*40,"environment":"production"},
            "/repos/acme/widget/deployments/77/statuses?per_page=100&page=1": [{"id":1,"state":"success","created_at":"2026-01-01T00:00:00Z","deployment_url":"https://api.github.com/repos/acme/widget/deployments/77","environment_url":"https://example.invalid"}],
            "/repos/acme/widget/branches/main/protection": {"required_status_checks":{"contexts":["build"]}},
            "/repos/acme/widget/rulesets?includes_parents=true&per_page=100&page=1": [{"id":12,"name":"main-policy","source_type":"Repository","source":"acme/widget","enforcement":"enabled","node_id":"RRS_example","_links":{"self":{"href":"https://api.github.com/repos/acme/widget/rulesets/12"}}}],
            "/repos/acme/widget/rules/branches/main?per_page=100&page=1": [{"type":"required_status_checks","ruleset_source_type":"Repository","ruleset_source":"acme/widget","ruleset_id":12,"parameters":{"required_status_checks":[{"context":"build"}]}}],
            "/repos/acme/widget/rulesets/12?includes_parents=true": {"id":12,"name":"main-policy","target":"branch","source_type":"Repository","source":"acme/widget","enforcement":"active","conditions":{"ref_name":{"include":["refs/heads/main"]}},"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"build"}]}}]},
        }
        self.responses["/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"] = Response(self.responses["/repos/acme/widget/commits/"+"b"*40+"/check-runs?per_page=100&page=1"], headers={"Link": f'<https://api.github.com/repos/acme/widget/commits/{"b"*40}/check-runs?per_page=100&page=2>; rel="next"'})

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

    def test_merge_queue_eligibility_fails_closed_for_personal_private_unknown_owner_and_plan(self):
        def personal(rows):
            rows["/repos/acme/widget"].update(owner={"login":"acme","type":"User"}, private=False)
        result = self.observe(personal)
        self.assertEqual("merge_queue_gate_ineligible", result["classification"])
        self.assertEqual("ineligible", result["merge_queue_eligibility"]["state"])
        self.assertEqual("ineligible", result["merge_group_readiness"]["state"])

        def private_enterprise(rows):
            rows["/repos/acme/widget"].update(private=True, visibility="private")
            rows["/orgs/acme"] = {"plan":{"name":"enterprise"}}
        self.assertEqual("eligible", self.observe(private_enterprise)["merge_queue_eligibility"]["state"])

        def private_unknown_plan(rows):
            rows["/repos/acme/widget"].update(private=True, visibility="private")
        unknown_plan = self.observe(private_unknown_plan)
        self.assertEqual("merge_queue_gate_unknown", unknown_plan["classification"])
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
        self.assertEqual("merge_queue_gate_ineligible", result["classification"])
        self.assertEqual("unsupported", result["workflow_merge_group_compatibility"]["state"])
        self.assertEqual("ineligible", result["merge_group_readiness"]["state"])
        self.assertFalse(result["merge_group_readiness"]["strict_freshness_relaxed"])

        def malformed(rows):
            rows[path]["content"] = "not base64!"
        unknown=self.observe(malformed)
        self.assertEqual("merge_queue_gate_unknown", unknown["classification"])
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
        result=self.observe(wrong_event)
        self.expected["run_event"] = "pull_request"
        self.assertEqual("natural_post_merge_push_run_observed", result["classification"])
        self.assertFalse(result["accepted"])

    def test_natural_push_conflicts_with_explicit_unmerged_pr(self):
        self.expected["run_event"] = "push"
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

    def test_denied_missing_and_explicitly_unsupported_reads_remain_distinct(self):
        for status, expected in ((403, "access_denied"), (404, "missing_data"), (410, "unsupported_endpoint")):
            result = self.observe(lambda rows, status=status: rows.__setitem__(
                "/repos/acme/widget/pulls/17", Response({}, status)))
            self.assertEqual(expected, result["classification"])
            self.assertFalse(result["authoritative_acceptance"])
            self.assertFalse(result["provider_write_authorized"])
            self.assertFalse(result["locks_may_be_released"])

    def test_malformed_repository_scope_is_rejected_before_any_get(self):
        expected = dict(self.expected, repository="acme/../other")
        calls = []
        result = GitHubReadOnlyObservationAdapter(
            lambda path, timeout_seconds: calls.append(path) or Response({}),
            clock=lambda: 0).observe(expected)
        self.assertEqual("malformed_identity", result["classification"])
        self.assertEqual([], calls)

    def test_capture_preserves_only_sanitized_denied_and_unsupported_reason_codes(self):
        def unavailable_controls(rows):
            rows["/repos/acme/widget/branches/main/protection"] = Response({}, 403)
            rows["/repos/acme/widget/rules/branches/main?per_page=100&page=1"] = Response({}, 410)
            rows["/repos/acme/widget/rulesets/12?includes_parents=true"] = Response({}, 403)
        result = self.observe(unavailable_controls)
        self.assertEqual("incomplete_unknown", result["enforcement"]["state"])
        self.assertEqual("access_denied", result["enforcement"]["branch_protection"]["reason"])
        self.assertEqual("unsupported_endpoint", result["enforcement"]["effective_branch_rules"]["reason"])
        with tempfile.TemporaryDirectory() as directory:
            db = sqlite3.connect(os.path.join(directory, "capture.sqlite3"), isolation_level=None)
            coordinator = ReleaseCoordinator(db, enabled=True)
            capture = coordinator.record_observation_capture(
                result, source="synthetic-contract", observer="fixture-observer",
                captured_at="2026-12-06T00:00:00Z", authentication="fixture",
                input_sha256=result["snapshot_sha256"])
            summary = capture["summary"]["enforcement"]
            self.assertEqual("access_denied", summary["branch_protection_reason"])
            self.assertEqual("unsupported_endpoint", summary["effective_branch_rules_reason"])
            self.assertEqual("access_denied", summary["rulesets_reason"])
            self.assertNotIn("settings", json.dumps(summary))
            self.assertFalse(capture["authoritative_acceptance"])
            self.assertFalse(capture["provider_write_authorized"])
            self.assertFalse(capture["locks_may_be_released"])
            db.close()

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
