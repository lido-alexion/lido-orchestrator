"""Read-only GitHub-shaped observation boundary.

The adapter receives an injected GET-only callable. It has no HTTP client,
credential handling, network setup, provider writes, or ledger access. This
keeps live transport and authentication outside the package while allowing a
reviewed operator integration to supply an authenticated read-only transport.
"""
from __future__ import annotations

import hashlib
import base64
import json
import math
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs, quote

from .provider_contract import SHA


def _digest(value):
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    except (TypeError, ValueError):
        encoded = b"<malformed-json-observation>"
    return hashlib.sha256(encoded).hexdigest()


class ObservationFailure(Exception):
    """Classified fail-closed transport/data failure."""
    def __init__(self, classification, message):
        super().__init__(message)
        self.classification = classification


class FixtureObservationTransport:
    """Validate an already-normalized complete provider-shaped fixture."""
    transport_kind = "fixture"

    def observe(self, expected: dict, snapshot: dict) -> dict:
        if type(expected) is not dict or type(snapshot) is not dict:
            return self._advisory("malformed_data", {"transport": self.transport_kind}, _digest(snapshot), pagination_complete=None)
        try:
            json.dumps(snapshot, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError):
            return self._advisory("malformed_data", {"transport": self.transport_kind, "source": "caller_supplied_fixture", "authenticated": False}, _digest(snapshot), pagination_complete=None)
        digest = _digest(snapshot)
        provenance = {"transport": self.transport_kind, "source": "caller_supplied_fixture", "authenticated": False}
        required = ("item_id", "attempt", "generation", "project_id", "repository", "pr_identity", "head_sha", "base_sha", "candidate_sha", "policy_version", "run_id", "run_attempt", "run_event", "run_target_sha", "required_checks", "required_approvals")
        if any(k not in expected for k in required) or any(k not in snapshot for k in ("item_id", "attempt", "generation", "project_id", "repository", "pr_identity", "head_sha", "base_sha", "candidate_sha", "policy_version", "run_id", "run_attempt", "run_event", "run_target_sha")):
            return self._advisory("missing_data", provenance, digest, pagination_complete=None)
        # Python considers True == 1; identity and policy bindings must retain
        # their JSON types as well as their values.
        mismatches = [k for k in required if type(snapshot.get(k)) is not type(expected[k])
                      or snapshot.get(k) != expected[k]]
        if mismatches:
            return self._advisory("identity_mismatch", provenance, digest, mismatches=mismatches, pagination_complete=snapshot.get("pagination_complete") is True)
        if not _valid_expected(expected):
            return self._advisory("malformed_identity", provenance, digest, pagination_complete=snapshot.get("pagination_complete") is True)
        if snapshot.get("pagination_complete") is not True:
            return self._advisory("incomplete_data", provenance, digest, pagination_complete=False)
        if type(snapshot.get("checks")) is not dict or type(snapshot.get("reviews")) is not dict:
            return self._advisory("missing_data", provenance, digest, pagination_complete=True)
        if "merged" not in snapshot or type(snapshot["merged"]) is not bool:
            return self._advisory("missing_data" if "merged" not in snapshot else "malformed_data", provenance, digest, pagination_complete=True)
        run_status = snapshot.get("status")
        if "draft" not in snapshot or "hold" not in snapshot:
            return self._advisory("missing_data", provenance, digest, pagination_complete=True)
        if type(snapshot["draft"]) is not bool or type(snapshot["hold"]) is not bool:
            return self._advisory("malformed_data", provenance, digest, pagination_complete=True)
        if snapshot["draft"] is True or snapshot["hold"] is True:
            return self._advisory("draft_or_hold", provenance, digest, merge_observed=snapshot.get("merged") is True,
                candidate_merge_observed=snapshot.get("merged") is True and snapshot.get("merged_sha") == expected["candidate_sha"],
                external_merge_observed=snapshot.get("merged") is True and snapshot.get("merged_sha") not in (None, expected["candidate_sha"]),
                checks_satisfied=False, reviews_satisfied=False)
        check_state = _check_state(expected["required_checks"], snapshot["checks"])
        review_state = _review_state(snapshot["reviews"], expected["required_approvals"])
        merged = snapshot.get("merged") is True
        candidate_merge = merged and snapshot.get("merged_sha") == expected["candidate_sha"]
        external_merge = merged and not candidate_merge
        if merged and snapshot.get("merged_sha") is None:
            return self._advisory("merge_sha_unknown", provenance, digest, merge_observed=True, candidate_merge_observed=False, external_merge_observed=False)
        if merged and (type(snapshot.get("merged_sha")) is not str or not SHA.fullmatch(snapshot["merged_sha"])):
            return self._advisory("malformed_data", provenance, digest, merge_observed=True, candidate_merge_observed=False, external_merge_observed=False)
        if external_merge:
            return self._advisory("external_merge_observed", provenance, digest, merge_observed=True, external_merge_observed=True,
                candidate_merge_observed=False, merged_sha=snapshot.get("merged_sha"), checks=check_state, reviews=review_state)
        final = snapshot.get("final") is True
        failed_run = type(run_status) is str and run_status in {"failure", "failed", "cancelled", "error"}
        if merged and candidate_merge:
            classification = "candidate_merge_observed_with_gate_failure" if check_state["state"] == "failure" or review_state["state"] == "failure" or failed_run else "candidate_merge_observed" if final and type(run_status) is str and run_status in {"success", "merged"} and check_state["state"] == "success" and review_state["state"] == "satisfied" else "candidate_merge_observed_with_unknown_gates"
        elif check_state["state"] == "failure" or review_state["state"] == "failure" or failed_run:
            classification = "required_gate_failure"
        elif check_state["state"] != "success" or review_state["state"] != "satisfied":
            classification = "required_gate_unknown"
        elif not final or type(run_status) is not str or run_status not in {"success", "merged"}:
            classification = "pending_or_nonfinal"
        else:
            classification = "checks_reviews_and_run_final"
        # Normalized fixtures cannot establish GitHub's documented job/check
        # relationship. Keep their historical result visible without calling
        # a positive gate classification attempt-verified.
        if classification == "candidate_checks_and_reviews_ready_merge_not_observed":
            classification = "required_gate_unknown"
        elif classification == "candidate_merge_observed":
            classification = "candidate_merge_observed_with_unknown_gates"
        return self._advisory(classification, provenance, digest, run_id=snapshot["run_id"], checks=check_state, reviews=review_state,
                              check_attempt_attribution={"state":"unknown","reason":"normalized_fixture_has_no_attempt_job_linkage"},
                              merge_observed=merged, candidate_merge_observed=candidate_merge, accepted=False)

    @staticmethod
    def _advisory(classification, provenance, digest, **details):
        return {"schema_version":1, "classification": classification, "authority": "advisory_shadow_only", "provenance": provenance,
                "snapshot_sha256": digest, "authoritative_acceptance": False, "provider_write_authorized": False,
                "locks_may_be_released": False, "pagination_complete":details.pop("pagination_complete", None),
                "merge_queue_eligibility":{"state":"unknown","reason":"not_observed"},
                "workflow_merge_group_compatibility":{"state":"unknown","reason":"not_observed","workflows":[]},
                "merge_group_readiness":{"state":"unknown","provider_write_authorized":False,"strict_freshness_relaxed":False}, **details}


class GitHubReadOnlyObservationAdapter:
    """Map actual GitHub REST v3 response shapes through an injected GET callable.

    ``get(path, timeout_seconds=...)`` returns an object with ``status_code``,
    ``headers`` and ``json()``. Authentication belongs to the injected
    transport. Only relative API paths are requested and pagination links are
    validated before they are followed. The adapter never sends a write.
    """
    transport_kind = "injected_authenticated_get"

    def __init__(self, get, *, clock=time.monotonic, timeout_seconds=10.0, max_pages=20, max_items=2000, per_page=100):
        if (not callable(get) or not callable(clock) or type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds)
                or not 0 < timeout_seconds <= 300 or type(max_pages) is not int or not 1 <= max_pages <= 100
                or type(max_items) is not int or not 1 <= max_items <= 10000 or type(per_page) is not int or not 1 <= per_page <= 100):
            raise ValueError("GET callable and observation limits within the hard bounds are required")
        self.get, self.clock, self.timeout_seconds = get, clock, float(timeout_seconds)
        self.max_pages, self.max_items, self.per_page = max_pages, max_items, per_page

    def observe(self, expected):
        """Fetch PR, checks, status, reviews, workflow run, and deployment status.

        expected must bind ``repository``, ``pr_number``, ``head_sha``,
        ``base_sha``, ``candidate_sha``, ``run_id``, ``deployment_id``,
        ``item_id``, ``attempt``, ``generation``, ``project_id``,
        ``policy_version``, required checks, and required approvals.
        """
        if not _valid_rest_expected(expected):
            return self._result("malformed_identity", {}, authenticated=None)
        self._started = self.clock()
        repo, number = expected["repository"], expected["pr_number"]
        root = f"/repos/{repo}"
        try:
            try:
                repository = self._one(root)
                merge_queue_eligibility = self._merge_queue_eligibility(root, repository)
            except ObservationFailure:
                repository = {}
                merge_queue_eligibility = {"state": "unknown", "reason": "repository_metadata_unavailable"}
            pr = self._one(f"{root}/pulls/{number}")
            run = self._one(f"{root}/actions/runs/{expected['run_id']}")
            # GitHub exposes jobs for one immutable run attempt. These rows can
            # link to check runs via check_run_url; they do not prove more than
            # that documented relationship and their own run/head identities.
            jobs = None
            jobs_error = None
            try:
                jobs = self._pages(f"{root}/actions/runs/{expected['run_id']}/attempts/{expected['run_attempt']}/jobs", collection="jobs")
            except ObservationFailure as exc:
                jobs_error = exc.classification
            # PR readiness always belongs to the captured PR head. For a
            # natural push run, collect a second, explicitly separate check
            # set from the exact merged candidate SHA; never let head checks
            # stand in for post-merge run checks.
            checks = self._pages(f"{root}/commits/{expected['head_sha']}/check-runs", collection="check_runs")
            statuses = self._pages(f"{root}/commits/{expected['head_sha']}/statuses", collection=None)
            natural_push_identity = (run.get("event") == "push" and
                run.get("head_sha") == expected["candidate_sha"] and run.get("head_branch") == expected["base_ref"])
            post_merge_checks = self._pages(f"{root}/commits/{expected['candidate_sha']}/check-runs", collection="check_runs") if natural_push_identity else []
            post_merge_statuses = self._pages(f"{root}/commits/{expected['candidate_sha']}/statuses", collection=None) if natural_push_identity else []
            reviews = self._pages(f"{root}/pulls/{number}/reviews", collection=None)
            workflow_compatibility = self._workflow_merge_group_compatibility(root, expected)
            enforcement = self._enforcement(root, expected["base_ref"])
            deployment = None
            deployments = []
            if expected.get("deployment_id") is not None:
                deployment = self._one(f"{root}/deployments/{expected['deployment_id']}")
                deployments = self._pages(f"{root}/deployments/{expected['deployment_id']}/statuses", collection=None)
        except ObservationFailure as exc:
            return self._result(exc.classification, {}, error=str(exc), authenticated=True, pagination_complete=False)
        raw = {"repository": repository, "pull_request": pr, "check_runs": checks, "statuses": statuses,
               "workflow_attempt_jobs": jobs, "workflow_attempt_jobs_error": jobs_error,
               "post_merge_check_runs": post_merge_checks, "post_merge_statuses": post_merge_statuses,
               "reviews": reviews, "workflow_run": run, "deployment": deployment,
               "deployment_statuses": deployments, "enforcement": enforcement,
               "merge_queue_eligibility": merge_queue_eligibility,
               "workflow_merge_group_compatibility": workflow_compatibility}
        digest = _digest(raw)
        if any(key not in pr for key in ("number", "head", "base", "draft", "merged")) or type(pr.get("head")) is not dict or type(pr.get("base")) is not dict:
            return self._result("missing_data", raw, digest=digest, pagination_complete=True)
        if type(pr["draft"]) is not bool or type(pr["merged"]) is not bool:
            return self._result("malformed_data", raw, digest=digest, pagination_complete=True)
        if type(pr["number"]) is not int:
            return self._result("malformed_data", raw, digest=digest, pagination_complete=True)
        if any(key not in run for key in ("id", "run_attempt", "head_sha", "head_branch", "event", "status", "conclusion", "repository")) or type(run.get("repository")) is not dict:
            return self._result("missing_data", raw, digest=digest, pagination_complete=True)
        if type(run["run_attempt"]) is not int or ("pull_requests" in run and (type(run["pull_requests"]) is not list or any(type(item) is not dict for item in run["pull_requests"]))):
            return self._result("malformed_data", raw, digest=digest, pagination_complete=True)
        if deployment is not None and any(key not in deployment for key in ("id", "sha")):
            return self._result("missing_data", raw, digest=digest, pagination_complete=True)
        identity_unknowns = []
        identity = self._identity(pr, run, deployment, expected, identity_unknowns)
        owner = repository.get("owner") if type(repository) is dict else None
        if type(repository.get("full_name")) is not str or repository["full_name"].casefold() != repo.casefold():
            identity.append("repository_full_name")
        if type(owner) is not dict or type(owner.get("login")) is not str or owner["login"].casefold() != repo.split("/", 1)[0].casefold():
            identity.append("repository_owner")
        if any(row.get("head_sha") != expected["head_sha"] for row in checks):
            identity.append("check_run_head_sha")
        if any("sha" in row and row.get("sha") != expected["head_sha"] for row in statuses):
            identity.append("commit_status_sha")
        sources = expected.get("required_check_sources", {})
        if type(sources) is dict:
            # Both lists are commit-level snapshots. Validate the configured
            # producer on every matching required check in both snapshots;
            # names and a matching SHA do not establish producer identity.
            for rows in (checks, post_merge_checks if natural_push_identity else []):
                for row in rows:
                    configured = sources.get(row.get("name"))
                    app = row.get("app")
                    if configured is not None and (type(configured) is not dict or type(app) is not dict or str(app.get("id")) != str(configured.get("id")) or app.get("slug") != configured.get("slug")):
                        identity.append("check_run_source")
        if natural_push_identity and any(row.get("head_sha") != expected["candidate_sha"] for row in post_merge_checks):
            identity.append("post_merge_check_run_head_sha")
        if natural_push_identity and any("sha" in row and row.get("sha") != expected["candidate_sha"] for row in post_merge_statuses):
            identity.append("post_merge_commit_status_sha")
        if identity:
            return self._result("identity_mismatch", raw, digest=digest, mismatches=identity, authenticated=True, pagination_complete=True)
        pre_attribution = self._attribute_attempt_checks(checks, jobs, expected, jobs_error)
        post_attribution = (self._attribute_attempt_checks(post_merge_checks, jobs, expected, jobs_error)
                            if natural_push_identity else {"state":"not_applicable"})
        mapped_checks = self._map_checks(checks, statuses, sources)
        mapped_post_merge_checks = self._map_checks(post_merge_checks, post_merge_statuses, sources) if natural_push_identity else None
        review_state = self._map_reviews(reviews, pr, expected)
        workflow = {"status": run.get("status"), "conclusion": run.get("conclusion"), "run_id": str(run.get("id", "")), "run_attempt":run.get("run_attempt"), "head_sha": run.get("head_sha"), "head_branch":run.get("head_branch")}
        workflow["event"] = run.get("event")
        natural_push = run.get("event") == "push" and run.get("head_sha") == expected["candidate_sha"] and run.get("head_branch") == expected["base_ref"]
        if expected.get("run_event") is not None and run.get("event") != expected["run_event"]:
            identity.append("run_event")
        if run.get("head_sha") != expected["run_target_sha"]:
            identity.append("run_target_sha")
        if identity:
            return self._result("identity_mismatch", raw, digest=digest, mismatches=identity, authenticated=True, pagination_complete=True)
        deployment = self._map_deployment(deployment, deployments, expected)
        merged = pr.get("merged") is True
        merged_sha = pr.get("merge_commit_sha")
        draft_or_hold = pr["draft"] is True or expected["hold"] is True
        check_state = _check_state(expected["required_checks"], mapped_checks)
        # Exact-attempt job links describe attribution only. They do not prove
        # that other current required-name check runs or legacy statuses have
        # been superseded, so aggregate gate state always uses the full snapshot.
        post_merge_check_state = (_check_state(expected["required_checks"], mapped_post_merge_checks)
                                  if natural_push_identity else {"state":"not_applicable", "required":{}})
        check_attempt_attribution = pre_attribution
        post_merge_attempt_attribution = post_attribution
        review_summary = _review_state(review_state, expected["required_approvals"])
        run_succeeded = workflow["status"] == "completed" and workflow["conclusion"] == "success"
        gate_failure_observed = (check_state["state"] == "failure" or review_summary["state"] == "failure" or
            workflow["conclusion"] in {"failure", "cancelled", "timed_out", "action_required"} or
            (natural_push and post_merge_check_state["state"] == "failure"))
        if gate_failure_observed:
            classification = "candidate_merge_observed_with_gate_failure" if merged and merged_sha == expected["candidate_sha"] else "required_gate_failure"
        elif draft_or_hold:
            classification = "draft_or_hold"
        elif review_summary.get("malformed", 0):
            classification = "malformed_data"
        elif merged and merged_sha is None:
            classification = "merge_sha_unknown"
        elif merged and (type(merged_sha) is not str or not SHA.fullmatch(merged_sha)):
            classification = "malformed_data"
        elif merged and merged_sha != expected["candidate_sha"]:
            classification = "external_merge_observed"
        elif natural_push and not merged:
            classification = "contradictory_merge_and_post_merge_run"
        elif natural_push:
            all_gate_states = (check_state["state"], review_summary["state"],
                               post_merge_check_state["state"])
            if "failure" in all_gate_states or workflow["conclusion"] in {"failure", "cancelled", "timed_out", "action_required"}:
                classification = "candidate_merge_observed_with_gate_failure"
            elif run_succeeded and all(state in {"success", "satisfied"} for state in all_gate_states) and post_merge_attempt_attribution["state"] == "proven" and not identity_unknowns:
                classification = "natural_post_merge_push_run_observed"
            else:
                classification = "natural_post_merge_push_run_with_unknown_gates"
        elif check_state["state"] == "failure" or review_summary["state"] == "failure" or workflow["conclusion"] in {"failure", "cancelled", "timed_out", "action_required"}:
            classification = "candidate_merge_observed_with_gate_failure" if merged else "required_gate_failure"
        elif merged and merged_sha == expected["candidate_sha"]:
            classification = "candidate_merge_observed" if run_succeeded and check_state["state"] == "success" and review_summary["state"] == "satisfied" and check_attempt_attribution["state"] == "proven" and not identity_unknowns else "candidate_merge_observed_with_unknown_gates"
        elif check_state["state"] != "success" or review_summary["state"] != "satisfied" or not run_succeeded or check_attempt_attribution["state"] != "proven" or identity_unknowns:
            classification = "required_gate_unknown"
        else:
            classification = "candidate_checks_and_reviews_ready_merge_not_observed"
        merge_group_readiness = self._merge_group_readiness(merge_queue_eligibility, workflow_compatibility)
        return self._result(classification, raw, digest=digest, pagination_complete=enforcement["state"] == "observed_inventory" and jobs is not None,
            item_id=expected["item_id"], attempt=expected["attempt"], generation=expected["generation"], project_id=expected["project_id"],
            repository=repo, pr_number=number, pr_identity=f"{repo}#{number}", head_ref=pr["head"]["ref"], base_ref=pr["base"]["ref"],
            head_sha=pr["head"]["sha"], base_sha=pr["base"]["sha"], merged_sha=merged_sha,
            candidate_sha=expected["candidate_sha"], policy_version=expected["policy_version"], run_id=str(run["id"]), checks=check_state,
            reviews=review_summary, workflow_run=workflow, post_merge_checks=post_merge_check_state,
            check_attempt_attribution=check_attempt_attribution,
            identity_unknowns=identity_unknowns,
            post_merge_attempt_attribution=post_merge_attempt_attribution,
            workflow_attempt_jobs={"state":"observed" if jobs is not None else "unknown", "count":len(jobs) if jobs is not None else None, "reason":jobs_error},
            deployment=deployment, merge_observed=merged,
            draft=pr["draft"], hold=expected["hold"], gate_failure_observed=gate_failure_observed,
            enforcement=enforcement, merge_queue_eligibility=merge_queue_eligibility,
            workflow_merge_group_compatibility=workflow_compatibility,
            merge_group_readiness=merge_group_readiness,
            candidate_merge_observed=merged and merged_sha == expected["candidate_sha"], accepted=False,
            external_merge_observed=merged and type(merged_sha) is str and bool(SHA.fullmatch(merged_sha)) and merged_sha != expected["candidate_sha"],
            advisory=True, provider_write_authorized=False, locks_may_be_released=False)

    @staticmethod
    def _eligibility_from_repo(repository):
        """Apply documented GitHub merge-queue ownership/plan eligibility fail-closed."""
        if type(repository) is not dict or type(repository.get("owner")) is not dict:
            return {"state": "unknown", "reason": "repository_owner_unavailable"}
        owner_type = repository["owner"].get("type")
        private = repository.get("private")
        visibility = repository.get("visibility")
        if visibility is not None and (type(visibility) is not str or visibility not in {"public", "private", "internal"}
                or (private is False and visibility != "public") or (private is True and visibility == "public")):
            return {"state": "unknown", "reason": "repository_visibility_conflict"}
        if owner_type == "User":
            return {"state": "ineligible", "reason": "personal_owned_repository"}
        if owner_type != "Organization" or type(private) is not bool:
            return {"state": "unknown", "reason": "repository_owner_or_visibility_unknown"}
        if private is False:
            return {"state": "eligible", "reason": "public_organization_repository"}
        plan = repository.get("_organization_plan")
        if type(plan) is not str:
            return {"state": "unknown", "reason": "organization_plan_unknown"}
        if plan.casefold() == "enterprise":
            return {"state": "eligible", "reason": "private_enterprise_cloud_organization_repository"}
        return {"state": "ineligible", "reason": "private_repository_requires_enterprise_cloud"}

    def _workflow_merge_group_compatibility(self, root, expected):
        workflows = expected.get("required_workflows")
        action_checks = expected.get("required_action_checks")
        if (type(workflows) is not list or not workflows or len(workflows) > 50 or type(action_checks) is not list or not action_checks
                or any(type(name) is not str or name not in expected.get("required_checks", []) for name in action_checks)
                or len(set(action_checks)) != len(action_checks)):
            return {"state": "unknown", "reason": "required_workflow_policy_unknown", "workflows": []}
        covered = set()
        for row in workflows:
            if (type(row) is not dict or type(row.get("path")) is not str or len(row["path"]) > 256
                    or not row["path"].startswith(".github/workflows/") or ".." in row["path"].split("/")
                    or type(row.get("checks")) is not list or not row["checks"]
                    or any(type(name) is not str for name in row["checks"]) or len(set(row["checks"])) != len(row["checks"])):
                return {"state": "unknown", "reason": "required_workflow_policy_malformed", "workflows": []}
            if any(type(name) is not str or name not in action_checks for name in row["checks"]):
                return {"state": "unknown", "reason": "required_workflow_check_mapping_unknown", "workflows": []}
            covered.update(row["checks"])
        if covered != set(action_checks) or len({row["path"] for row in workflows}) != len(workflows):
            return {"state": "unknown", "reason": "required_workflow_check_mapping_incomplete", "workflows": []}
        results = []
        for row in sorted(workflows, key=lambda item: item["path"]):
            path = row["path"]
            try:
                response = self._one(f"{root}/contents/{quote(path, safe='/')}?ref={quote(expected['base_sha'], safe='')}")
                if (type(response) is not dict or response.get("type") != "file" or response.get("encoding") != "base64" or type(response.get("content")) is not str):
                    raise ObservationFailure("malformed_data", "workflow content is incomplete")
                encoded = response["content"]
                # GitHub Contents responses may wrap base64 at line boundaries.
                # Remove only the ASCII whitespace permitted by that response
                # format; strict decoding still rejects malformed alphabet or
                # padding, and arbitrary whitespace is not normalized.
                encoded = re.sub(r"[ \t\r\n]", "", encoded)
                content = base64.b64decode(encoded, validate=True).decode("utf-8")
                supported = _workflow_supports_merge_group(content)
                results.append({"path": path, "checks": row["checks"], "state": "supported" if supported is True else "unsupported" if supported is False else "unknown"})
            except (ObservationFailure, ValueError, UnicodeDecodeError):
                results.append({"path": path, "checks": row["checks"], "state": "unknown"})
        states = {row["state"] for row in results}
        state = "unsupported" if "unsupported" in states else "unknown" if "unknown" in states else "supported"
        return {"state": state, "workflows": results}

    @staticmethod
    def _merge_group_readiness(eligibility, compatibility):
        if eligibility["state"] == "ineligible" or compatibility["state"] == "unsupported":
            state = "ineligible"
        elif eligibility["state"] != "eligible" or compatibility["state"] != "supported":
            state = "unknown"
        else:
            state = "eligible"
        return {"state": state, "provider_write_authorized": False, "strict_freshness_relaxed": False}

    def _merge_queue_eligibility(self, root, repository):
        owner = repository.get("owner") if type(repository) is dict else None
        if type(owner) is dict and owner.get("type") == "Organization" and repository.get("private") is True:
            try:
                org = self._one(f"/orgs/{quote(str(owner.get('login', '')), safe='')}")
            except ObservationFailure:
                return {"state": "unknown", "reason": "organization_plan_unknown"}
            if type(org) is dict and type(org.get("plan")) is dict and type(org["plan"].get("name")) is str:
                repository = dict(repository, _organization_plan=org["plan"]["name"])
        return self._eligibility_from_repo(repository)

    def _request(self, path):
        started = getattr(self, "_started", None)
        if started is None:
            started = self.clock()
        remaining = self.timeout_seconds - (self.clock() - started)
        if remaining <= 0:
            raise ObservationFailure("deadline_exceeded", "observation deadline exceeded")
        try:
            response = self.get(path, timeout_seconds=min(remaining, self.timeout_seconds))
        except TimeoutError as exc:
            raise ObservationFailure("deadline_exceeded", "injected GET timed out") from exc
        except Exception as exc:
            raise ObservationFailure("transport_failure", "injected GET failed") from exc
        if self.clock() - started >= self.timeout_seconds:
            raise ObservationFailure("deadline_exceeded", "injected GET exceeded observation deadline")
        status = getattr(response, "status_code", None)
        if status == 408:
            raise ObservationFailure("deadline_exceeded", "GitHub read timed out")
        if status == 599:
            raise ObservationFailure("transport_failure", "GitHub transport failed")
        response_headers = getattr(response, "headers", {}) or {}
        if not hasattr(response_headers, "items"):
            raise ObservationFailure("malformed_data", "GitHub response headers are malformed")
        headers = {str(k).lower(): v for k, v in response_headers.items()}
        if status == 429 or (status == 403 and (headers.get("x-ratelimit-remaining") == "0" or headers.get("retry-after") is not None)):
            raise ObservationFailure("rate_limited", "GitHub read returned a rate-limit response")
        if status in (401,):
            raise ObservationFailure("authentication_failure", "GitHub read authentication failed")
        if status == 403:
            raise ObservationFailure("access_denied", "GitHub read access was denied")
        if status == 404:
            raise ObservationFailure("missing_data", "GitHub resource was not found")
        if type(status) is not int or not 200 <= status < 300:
            raise ObservationFailure("provider_failure", "GitHub read returned an unsuccessful status")
        try:
            body = response.json()
        except Exception as exc:
            raise ObservationFailure("malformed_data", "GitHub response was not valid JSON") from exc
        if type(body) is dict and body.get("_transport_error"):
            raise ObservationFailure("malformed_data", "GitHub response exceeded transport validation")
        return body, headers

    def _one(self, path):
        body, _ = self._request(path)
        if type(body) is not dict:
            raise ObservationFailure("malformed_data", "expected a GitHub JSON object")
        return body

    def _pages(self, path, *, collection):
        page = 1
        records = []
        seen = set()
        while True:
            if page > self.max_pages:
                raise ObservationFailure("limit_exceeded", "GitHub pagination exceeded page limit")
            separator = "&" if "?" in path else "?"
            page_path = f"{path}{separator}per_page={self.per_page}&page={page}"
            body, headers = self._request(page_path)
            if collection is None:
                values = body if type(body) is list else None
            else:
                values = body.get(collection) if type(body) is dict else None
            if type(values) is not list:
                raise ObservationFailure("malformed_data", "GitHub paginated response has no expected list")
            if any(type(value) is not dict for value in values):
                raise ObservationFailure("malformed_data", "GitHub page contains a malformed record")
            if len(records) + len(values) > self.max_items:
                raise ObservationFailure("limit_exceeded", "GitHub pagination exceeded item limit")
            records.extend(values)
            link = headers.get("Link") or headers.get("link")
            next_page = self._next_page(link, path, per_page=self.per_page)
            if len(values) >= self.per_page and next_page is None:
                raise ObservationFailure("malformed_pagination", "full GitHub page has no verifiable next-page link")
            if next_page is None:
                return records
            if next_page in seen or next_page != page + 1:
                raise ObservationFailure("malformed_pagination", "GitHub pagination link is repeated or skips a page")
            seen.add(next_page)
            page = next_page

    def _enforcement(self, root, branch):
        """Collect enforcement configuration as inventory; never judge policy compliance."""
        result = {"state": "unknown", "branch_protection": {"state": "unknown"},
                  "effective_branch_rules": {"state": "unknown"}, "rulesets": {"state": "unknown"}}
        try:
            protection = self._one(f"{root}/branches/{quote(branch, safe='')}/protection")
            result["branch_protection"] = {"state": "observed", "settings": protection}
        except ObservationFailure as exc:
            result["branch_protection"] = {"state": "unknown", "reason": exc.classification}
        try:
            active_rules = self._pages(f"{root}/rules/branches/{quote(branch, safe='')}", collection=None)
            result["effective_branch_rules"] = {"state": "observed", "items": active_rules,
                                                 "pagination_complete": True, "authoritative_for_branch": True}
        except ObservationFailure as exc:
            result["effective_branch_rules"] = {"state": "unknown", "reason": exc.classification}
        try:
            rows = self._pages(f"{root}/rulesets?includes_parents=true", collection=None)
            summaries = []
            for row in rows:
                if type(row.get("id")) is not int or row["id"] <= 0:
                    raise ObservationFailure("malformed_data", "GitHub ruleset identity is malformed")
                detail = self._one(f"{root}/rulesets/{row['id']}?includes_parents=true")
                if detail.get("id") != row["id"] or type(detail.get("conditions")) is not dict or type(detail.get("rules")) is not list or any(type(rule) is not dict for rule in detail["rules"]):
                    raise ObservationFailure("malformed_data", "GitHub ruleset detail is incomplete or mismatched")
                bypass = detail.get("bypass_actors")
                if "bypass_actors" in detail and type(bypass) is not list:
                    raise ObservationFailure("malformed_data", "GitHub ruleset bypass actor data is malformed")
                summaries.append({"id": detail["id"], "name": detail.get("name", row.get("name")),
                                  "target": detail.get("target", row.get("target")),
                                  "source": detail.get("source", row.get("source")),
                                  "source_type": detail.get("source_type", row.get("source_type")),
                                  "enforcement": detail.get("enforcement", row.get("enforcement")),
                                  "bypass_actors": bypass if "bypass_actors" in detail else None,
                                  "bypass_actors_state": "observed" if "bypass_actors" in detail else "unavailable_write_access_required",
                                  "conditions": detail["conditions"], "applicability": "unknown",
                                  "rules": detail["rules"]})
            result["rulesets"] = {"state": "observed", "items": summaries, "pagination_complete": True,
                                  "applicability_state": "unknown"}
        except (ObservationFailure, KeyError) as exc:
            result["rulesets"] = {"state": "unknown", "reason": exc.classification if isinstance(exc, ObservationFailure) else "malformed_data"}
        result["state"] = "observed_inventory" if all(result[key]["state"] == "observed" for key in ("branch_protection", "effective_branch_rules", "rulesets")) else "incomplete_unknown"
        result["advisory_only"] = True
        result["policy_compliance_inferred"] = False
        return result

    @staticmethod
    def _next_page(link, path, *, per_page=100):
        if not link:
            return None
        if type(link) is not str:
            raise ObservationFailure("malformed_pagination", "GitHub Link header is malformed")
        for part in link.split(","):
            match = re.fullmatch(r'\s*<([^>]+)>\s*;\s*rel="?([^";]+)"?\s*', part)
            if not match:
                raise ObservationFailure("malformed_pagination", "GitHub Link header is malformed")
            url, rel = match.groups()
            if rel != "next":
                continue
            parsed = urlparse(url)
            if (parsed.scheme not in ("", "https") or parsed.netloc not in ("", "api.github.com") or
                    parsed.path != urlparse(path).path or parsed.fragment or parsed.username or parsed.password):
                raise ObservationFailure("malformed_pagination", "GitHub next link changed API origin or resource")
            query = parse_qs(parsed.query)
            try:
                expected_query = parse_qs(urlparse(path).query)
                if set(query) != set(expected_query) | {"page", "per_page"}:
                    raise ValueError
                if len(query.get("page", [])) != 1 or len(query.get("per_page", [])) != 1:
                    raise ValueError
                if query["per_page"][0] != str(per_page):
                    # The page size is validated by the caller's URL below;
                    # accepting a changed size could silently skip records.
                    raise ValueError
                if any(query.get(key) != value for key, value in expected_query.items()):
                    raise ValueError
                page = int(query["page"][0])
            except (KeyError, ValueError, IndexError):
                raise ObservationFailure("malformed_pagination", "GitHub next link has no valid page")
            return page
        return None

    @staticmethod
    def _identity(pr, run, deployment, expected, unknowns=None):
        mismatches = []
        unknowns = unknowns if unknowns is not None else []
        try:
            if pr.get("number") != expected["pr_number"]: mismatches.append("pr_number")
            if pr.get("head", {}).get("sha") != expected["head_sha"]: mismatches.append("head_sha")
            if pr.get("base", {}).get("sha") != expected["base_sha"]: mismatches.append("base_sha")
            if pr.get("head", {}).get("ref") != expected["head_ref"]: mismatches.append("head_ref")
            if pr.get("base", {}).get("ref") != expected["base_ref"]: mismatches.append("base_ref")
            if pr.get("base", {}).get("repo", {}).get("full_name", "").lower() != expected["repository"].lower(): mismatches.append("base_repository")
            if str(run.get("id")) != str(expected["run_id"]): mismatches.append("run_id")
            natural_push = (run.get("event") == "push" and run.get("head_sha") == expected["candidate_sha"]
                and run.get("head_branch") == expected["base_ref"])
            if run.get("head_sha") != (expected["candidate_sha"] if natural_push else expected["head_sha"]): mismatches.append("run_head_sha")
            if run.get("repository", {}).get("full_name", "").lower() != expected["repository"].lower(): mismatches.append("run_repository")
            if run.get("head_branch") != (expected["base_ref"] if natural_push else expected["head_ref"]): mismatches.append("run_head_ref")
            if run.get("run_attempt") != expected["run_attempt"]: mismatches.append("run_attempt")
            # A natural post-merge push run often has no associated PR object.
            # It is only admitted as a distinct observation when its target SHA
            # is the captured candidate; it cannot stand in for the PR run.
            natural_push = run.get("event") == "push" and run.get("head_sha") == expected["candidate_sha"]
            if not natural_push:
                associations = run.get("pull_requests")
                if type(associations) is not list or not associations:
                    unknowns.append("run_pull_request")
                elif not all(type(item) is dict and type(item.get("number")) is int for item in associations):
                    unknowns.append("run_pull_request")
                elif any(type(item) is dict and type(item.get("number")) is int
                         and type(expected["pr_number"]) is int
                         and item.get("number") == expected["pr_number"] for item in associations):
                    pass
                else:
                    mismatches.append("run_pull_request")
            if expected.get("deployment_id") is not None:
                if type(deployment) is not dict or str(deployment.get("id")) != str(expected["deployment_id"]): mismatches.append("deployment_id")
                if type(deployment) is not dict or deployment.get("sha") != expected["candidate_sha"]: mismatches.append("deployment_sha")
        except AttributeError:
            return ["malformed_pr_or_run_identity"]
        return mismatches

    @staticmethod
    def _map_checks(runs, statuses, required_sources=None):
        result = {}
        required_sources = required_sources or {}
        for row in runs:
            if type(row) is not dict or type(row.get("name")) is not str or not row["name"]:
                continue
            name = row["name"]
            conclusion = row.get("conclusion") if row.get("status") == "completed" else "pending"
            result[name] = _worse(result.get(name), _check_result(conclusion))
        for row in statuses:
            if type(row) is not dict or type(row.get("context")) is not str or not row["context"]:
                continue
            status_result = _check_result(row.get("state"))
            # A legacy status cannot establish a source-bound success, but a
            # failing or pending same-name status remains conflicting evidence.
            if row["context"] in required_sources and status_result == "success":
                continue
            result[row["context"]] = _worse(result.get(row["context"]), status_result)
        return result

    @staticmethod
    def _attribute_attempt_checks(check_runs, jobs, expected, jobs_error):
        """Prove only check-run/job links exposed by the exact-attempt jobs API."""
        if jobs is None:
            return {"state":"unknown", "reason":jobs_error or "attempt_jobs_unavailable",
                    "required_check_count":len(expected["required_checks"]), "linked_check_count":0}
        ids = set()
        job_by_check = {}
        for job in jobs:
            jid, run_id, sha = job.get("id"), job.get("run_id"), job.get("head_sha")
            if (type(jid) is not int or jid <= 0 or jid in ids or type(run_id) is not int or str(run_id) != str(expected["run_id"])
                    or sha != expected["run_target_sha"]):
                return {"state":"unknown", "reason":"malformed_or_mismatched_attempt_job_identity",
                        "required_check_count":len(expected["required_checks"]), "linked_check_count":0}
            ids.add(jid)
            if "run_attempt" in job and (type(job.get("run_attempt")) is not int or job.get("run_attempt") != expected["run_attempt"]):
                return {"state":"unknown", "reason":"attempt_job_attempt_mismatch",
                        "required_check_count":len(expected["required_checks"]), "linked_check_count":0}
            url = job.get("check_run_url")
            if type(url) is not str:
                return {"state":"unknown", "reason":"attempt_job_check_run_link_missing",
                        "required_check_count":len(expected["required_checks"]), "linked_check_count":0}
            parsed = urlparse(url)
            match = re.fullmatch(r"/repos/[^/]+/[^/]+/check-runs/(\d+)", parsed.path)
            expected_check_path = "/repos/" + expected["repository"] + "/check-runs/"
            if (parsed.scheme not in ("", "https") or parsed.netloc not in ("", "api.github.com")
                    or parsed.query or parsed.fragment or not match
                    or not parsed.path.casefold().startswith(expected_check_path.casefold())):
                return {"state":"unknown", "reason":"attempt_job_check_run_link_malformed",
                        "required_check_count":len(expected["required_checks"]), "linked_check_count":0}
            job_by_check.setdefault(int(match.group(1)), []).append(job)
        checks_by_id = {}
        for row in check_runs:
            cid = row.get("id")
            if type(cid) is not int or cid <= 0 or cid in checks_by_id:
                return {"state":"unknown", "reason":"check_run_identity_missing_or_duplicate",
                        "required_check_count":len(expected["required_checks"]), "linked_check_count":0}
            checks_by_id[cid] = row
        matched = []
        for name in expected["required_checks"]:
            rows = [row for row in check_runs if row.get("name") == name]
            if not rows:
                return {"state":"unknown", "reason":"required_check_run_missing", "checks":matched,
                        "required_check_count":len(expected["required_checks"]), "linked_check_count":len(matched)}
            linked_rows = [row for row in rows if job_by_check.get(row.get("id"))]
            if len(rows) != 1 or len(linked_rows) != 1 or len(job_by_check.get(linked_rows[0].get("id"), [])) != 1:
                return {"state":"unknown", "reason":"required_check_run_missing_or_ambiguous", "checks":matched,
                        "required_check_count":len(expected["required_checks"]), "linked_check_count":len(matched),
                        "duplicate_check_run_count":len(rows), "attempt_linked_check_run_count":len(linked_rows)}
            for row in linked_rows:
                if row.get("status") != "completed" or row.get("conclusion") != "success":
                    reason = ("required_check_run_skipped" if row.get("status") == "completed" and row.get("conclusion") == "skipped"
                              else "required_check_run_not_successful")
                    return {"state":"unknown", "reason":reason, "checks":matched,
                            "required_check_count":len(expected["required_checks"]), "linked_check_count":len(matched),
                            "skipped_check_run_count":sum(1 for item in rows if item.get("conclusion") == "skipped")}
                linked = job_by_check.get(row["id"], [])
                if len(linked) != 1:
                    return {"state":"unknown", "reason":"required_check_job_link_missing_or_ambiguous", "checks":matched,
                            "required_check_count":len(expected["required_checks"]), "linked_check_count":len(matched)}
                job = linked[0]
                # The URL binds the job to a check-run ID, but the API can
                # expose a mismatched name across those objects. Require the
                # exact name binding too; otherwise an unrelated successful
                # job could be attributed to a required check.
                if job.get("name") != row.get("name"):
                    return {"state":"unknown", "reason":"required_check_job_name_mismatch", "checks":matched,
                            "required_check_count":len(expected["required_checks"]), "linked_check_count":len(matched)}
                if job.get("status") != "completed" or job.get("conclusion") != "success":
                    return {"state":"unknown", "reason":"required_check_job_not_successful", "checks":matched,
                            "required_check_count":len(expected["required_checks"]), "linked_check_count":len(matched)}
                matched.append({"check_run_id":row["id"], "job_id":job["id"], "name":name})
        return {"state":"proven", "reason":"exact_attempt_jobs_linked_to_required_check_runs", "checks":matched,
                "required_check_count":len(expected["required_checks"]), "linked_check_count":len(matched)}

    @staticmethod
    def _map_reviews(rows, pr, expected):
        latest = {}
        conflicts = set()
        malformed_rows = 0
        valid_states = {"APPROVED", "CHANGES_REQUESTED", "DISMISSED", "COMMENTED"}
        if type(rows) is not list:
            return {"approvals": 0, "reviewers": 0, "changes_requested": False,
                    "complete": False, "conflicts": 0, "malformed": 1}
        for row in rows:
            if type(row) is not dict:
                malformed_rows += 1
                continue
            state = row.get("state")
            user = row.get("user")
            submitted = row.get("submitted_at")
            uid_value = user.get("id") if type(user) is dict else None
            valid_uid = ((type(uid_value) is int and uid_value > 0) or
                         (type(uid_value) is str and bool(uid_value.strip())))
            if (type(state) is not str or state not in valid_states or not valid_uid or not _valid_timestamp(submitted) or
                    (state in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"} and
                     (type(row.get("commit_id")) is not str or not SHA.fullmatch(row["commit_id"])) )):
                malformed_rows += 1
                continue
            uid = str(uid_value)
            submitted = _timestamp_key(submitted)
            # GitHub COMMENTED reviews are annotations, not a new approval
            # decision; they do not dismiss an earlier approval. DISMISSED
            # and CHANGES_REQUESTED remain effective review decisions.
            if state == "COMMENTED":
                continue
            current = latest.get(uid)
            if current is None or submitted > current[0]:
                latest[uid] = (submitted, state, row.get("commit_id"))
            elif submitted == current[0] and (state, row.get("commit_id")) != current[1:]:
                conflicts.add(uid)
        approvals = sum(1 for uid, (_, state, sha) in latest.items() if uid not in conflicts and state == "APPROVED" and sha == expected["head_sha"])
        return {"approvals": approvals, "reviewers": len(latest), "changes_requested": any(uid not in conflicts and state == "CHANGES_REQUESTED" for uid, (_, state, _) in latest.items()), "complete": malformed_rows == 0, "conflicts": len(conflicts), "malformed": malformed_rows}

    @staticmethod
    def _map_deployment(deployment, statuses, expected):
        if expected.get("deployment_id") is None:
            return {"state":"unknown", "deployment_id":None, "sha":None, "environment":None, "observation":"not_configured"}
        if type(deployment) is not dict or str(deployment.get("id")) != str(expected["deployment_id"]) or deployment.get("sha") != expected["candidate_sha"]:
            return {"state": "unknown", "deployment_id": expected["deployment_id"], "sha": deployment.get("sha") if type(deployment) is dict else None}
        if not statuses:
            return {"state": "unknown", "deployment_id": expected["deployment_id"], "sha": deployment.get("sha")}
        # Deployment status timestamps define which status is current. Validate
        # every row before ordering; silently skipping a malformed newer row
        # could turn stale success into a false current success.
        if any(type(row) is not dict or not _valid_timestamp(row.get("updated_at") or row.get("created_at")) for row in statuses):
            return {"state": "unknown", "deployment_id": expected["deployment_id"], "sha": deployment.get("sha")}
        timestamps = {id(row): _timestamp_key(row.get("updated_at") or row.get("created_at")) for row in statuses}
        latest_time = max(timestamps.values())
        tied = [row for row in statuses if timestamps[id(row)] == latest_time]
        state = tied[0].get("state")
        tied_values = [row.get("state") for row in tied]
        tied_states = set(tied_values) if all(type(value) is str for value in tied_values) else set()
        state = state if type(state) is str and state in {"success", "failure", "error", "inactive", "queued", "pending", "in_progress"} and len(tied_states) == 1 else "unknown"
        environment = deployment.get("environment")
        status_environments = {row.get("environment") for row in statuses if "environment" in row}
        if any(type(value) is not str or value != expected.get("deployment_environment") for value in status_environments) or len(status_environments) > 1:
            state = "unknown"
        if type(expected.get("deployment_environment")) is not str or environment != expected["deployment_environment"]:
            state = "unknown"
        return {"state": state, "deployment_id": expected["deployment_id"], "sha": deployment.get("sha"), "environment": environment}

    @staticmethod
    def _result(classification, raw, **details):
        details.pop("authenticated", None)
        return {"schema_version":1, "classification": classification, "authority": "advisory_shadow_only", "provenance": {"transport": GitHubReadOnlyObservationAdapter.transport_kind, "authentication": "delegated_to_injected_get; not independently verified", "source": "injected_get_callable"}, "snapshot_sha256": details.pop("digest", _digest(raw)), "authoritative_acceptance": False, "provider_write_authorized": False, "locks_may_be_released": False, "pagination_complete":details.pop("pagination_complete", None), "merge_queue_eligibility":{"state":"unknown","reason":"not_observed"}, "workflow_merge_group_compatibility":{"state":"unknown","reason":"not_observed","workflows":[]}, "merge_group_readiness":{"state":"unknown","provider_write_authorized":False,"strict_freshness_relaxed":False}, **details}


def _valid_expected(expected):
    if type(expected) is not dict: return False
    for key in ("head_sha", "base_sha", "candidate_sha"):
        if type(expected.get(key)) is not str or not SHA.fullmatch(expected[key]): return False
    return (type(expected.get("attempt")) is int and expected["attempt"] >= 1 and type(expected.get("generation")) is int and expected["generation"] >= 1
        and type(expected.get("required_checks")) is list and bool(expected["required_checks"]) and all(type(c) is str and c for c in expected["required_checks"]) and len(set(expected["required_checks"])) == len(expected["required_checks"])
        # This is the separately configured project/supervisor policy value.
        # Zero is valid only when explicitly present as an integer; callers
        # that omit it are malformed and the coordinator's default remains 1.
        and type(expected.get("required_approvals")) is int and expected["required_approvals"] >= 0
        and type(expected.get("run_id")) is str and bool(expected["run_id"])
        and type(expected.get("run_attempt")) is int and expected["run_attempt"] >= 1
        and type(expected.get("run_event")) is str and bool(expected["run_event"])
        and type(expected.get("run_target_sha")) is str and SHA.fullmatch(expected["run_target_sha"]))


def _workflow_supports_merge_group(text):
    """Read only simple explicit GitHub Actions `on` declarations; ambiguity is unknown."""
    lines = text.splitlines()
    headers = []
    for index, line in enumerate(lines):
        if line.startswith(("on:", '"on":', "'on':")):
            headers.append((index, line.split(":", 1)[1].strip()))
    if len(headers) != 1:
        return None
    index, inline = headers[0]
    if inline:
        if inline.startswith("[") and inline.endswith("]"):
            tokens = [part.strip().strip("\"'") for part in inline[1:-1].split(",")]
            if not tokens or any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", token) for token in tokens):
                return None
            return "merge_group" in tokens
        if inline.startswith("{") and inline.endswith("}"):
            # Accept only a flat event map. Nested `push` filters are not event
            # declarations; unfamiliar inline YAML stays unknown.
            entries = [part.strip() for part in inline[1:-1].split(",")]
            events = []
            for entry in entries:
                match = re.fullmatch(r"['\"]?([A-Za-z_][A-Za-z0-9_-]*)['\"]?\s*:\s*(?:\{\}|null)?", entry)
                if not match:
                    return None
                events.append(match.group(1))
            return "merge_group" in events
        return None
    events = []
    for line in lines[index + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            break
        match = re.fullmatch(r"\s{2}([A-Za-z_][A-Za-z0-9_-]*):(?:\s*(?:#.*)?)?", line)
        if match:
            events.append(match.group(1))
        elif re.match(r"\s{2}[^\s#].*", line):
            # Any unfamiliar immediate child can alter YAML event semantics
            # (anchors, aliases, flow fragments); do not classify it as safe.
            return None
    if not events:
        return None
    return "merge_group" in events


def _valid_rest_expected(e):
    deployment_identity_valid = (e.get("deployment_id") is None or
        (type(e.get("deployment_id")) is str and bool(re.fullmatch(r"[1-9][0-9]*", e["deployment_id"]))
         and type(e.get("deployment_environment")) is str and bool(e["deployment_environment"])))
    sources = e.get("required_check_sources", {})
    sources_valid = type(sources) is dict and all(type(name) is str and name and type(source) is dict
        and source.get("id") is not None and type(source.get("slug")) is str and source["slug"] for name, source in sources.items())
    return (_valid_expected(e) and deployment_identity_valid and sources_valid and all(type(e.get(k)) is str and e[k] for k in ("item_id", "project_id", "policy_version", "run_id", "run_event", "head_ref", "base_ref", "pr_identity"))
        and type(e.get("run_attempt")) is int and e["run_attempt"] >= 1
        and type(e.get("run_target_sha")) is str and SHA.fullmatch(e["run_target_sha"])
        and e["pr_identity"] == f"{e.get('repository')}#{e.get('pr_number')}" and type(e.get("hold")) is bool
        and re.fullmatch(r"[1-9][0-9]*", e["run_id"])
        and type(e.get("pr_number")) is int and e["pr_number"] > 0 and type(e.get("repository")) is str
        and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", e["repository"]) and all(part not in {".", ".."} for part in e["repository"].split("/")))


def _check_result(value):
    if type(value) is not str: return "pending"
    if value in {"success", "neutral"}: return "success"
    if value == "skipped": return "pending"
    if value in {"failure", "cancelled", "timed_out", "action_required", "error"}: return "failure"
    return "pending"


def _worse(a, b):
    rank = {None: 0, "success": 1, "pending": 2, "failure": 3}
    return a if rank[a] >= rank[b] else b


def _check_state(required, found):
    states = {name: found.get(name, "missing") for name in required}
    if any(v == "failure" for v in states.values()): state = "failure"
    elif any(v != "success" for v in states.values()): state = "unknown"
    else: state = "success"
    return {"state": state, "required": states}


def _review_state(reviews, required):
    if type(reviews) is not dict:
        return {"state": "unknown", "required": required}
    approvals = reviews.get("approvals") if type(reviews) is dict else None
    valid = (type(required) is int and required >= 0 and type(reviews) is dict and
             reviews.get("complete") is True and type(approvals) is int and approvals >= 0 and
             type(reviews.get("conflicts")) is int and reviews["conflicts"] >= 0 and
             type(reviews.get("malformed")) is int and reviews["malformed"] >= 0 and
             type(reviews.get("changes_requested")) is bool and
             type(reviews.get("reviewers")) is int and reviews["reviewers"] >= 0 and
             reviews["approvals"] <= reviews["reviewers"])
    state = "unknown" if not valid or reviews["conflicts"] or reviews["malformed"] else "failure" if reviews["changes_requested"] else "satisfied" if approvals >= required else "unknown"
    return {**reviews, "state": state, "required": required}


def _valid_timestamp(value):
    if type(value) is not str or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)", value):
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.tzinfo is not None and parsed.utcoffset() is not None
    except ValueError:
        return False


def _timestamp_key(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc).isoformat()
