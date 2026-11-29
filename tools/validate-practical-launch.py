#!/usr/bin/env python3.12
"""Exercise the bounded launch contract using only disposable SQLite state."""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lido_orchestrator.engine import Engine


class FixtureWorker:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def dispatch(self, task: dict) -> None:
        self.calls.append(task)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="lido-launch-fixture-") as temporary:
        root = Path(temporary)
        project_root = root / "empty-project"
        project_root.mkdir()
        worker = FixtureWorker()
        engine = Engine(root / "state.sqlite3", dry_run=False, worker=worker, max_concurrency=1)
        try:
            engine.register_project("pilot-fixture", str(project_root))
            engine.register_supervisor(
                "pilot-supervisor", "pilot-fixture", "fixture-worker",
                token_hash=hashlib.sha256(b"synthetic-only-token").hexdigest(),
                responsibilities=[{"project":"pilot-fixture","work_id":"launch-smoke","description":"Disposable launch fixture"}],
            )
            task_id = engine.submit(
                "pilot-fixture", "Synthetic read-only planning task",
                approval_required=True, read_only=True,
                supervisor_id="pilot-supervisor", workflow_budget=1,
                workflow_max_depth=0, workflow_timeout=300,
            )
            task = engine.get_task(task_id)
            assert task["status"] == "awaiting_approval"
            assert task["supervisor_id"] == "pilot-supervisor"
            assert task["supervisor_generation"] == 1
            assert task["attempts"] == 0
            assert engine.snapshot()["dispatch_intents"] == []

            assert engine.reconcile() == []
            assert worker.calls == []
            engine.approve(task_id, actor="fixture-operator")
            assert engine.reconcile() == [task_id]
            assert len(worker.calls) == 1
            dispatched = worker.calls[0]
            assert dispatched["id"] == task_id
            assert dispatched["attempt"] == 1
            dispatched_state = engine.get_task(task_id)
            assert dispatched_state["supervisor_id"] == "pilot-supervisor"
            assert dispatched_state["supervisor_generation"] == 1
            assert dispatched_state["attempts"] == 1

            # A repeated reconcile cannot create a duplicate while the attempt is unresolved.
            assert engine.reconcile() == []
            assert len(worker.calls) == 1
            engine.ingest_event(
                "fixture-completion", task_id, "completed",
                {"attempt": 1, "decision": "stop", "summary": "fixture complete", "next_steps": []},
            )
            assert engine.get_task(task_id)["status"] == "succeeded"
            assert engine.reconcile() == []
            assert len(worker.calls) == 1
            assert len(engine.snapshot()["tasks"]) == 1

            print(json.dumps({
                "result": "passed",
                "database": "temporary synthetic fixture",
                "task_id": task_id,
                "owner": "pilot-supervisor",
                "generation": 1,
                "approval_required": True,
                "attempts": 1,
                "dispatch_calls": len(worker.calls),
                "tasks": len(engine.snapshot()["tasks"]),
                "codex_invoked": False,
            }, indent=2, sort_keys=True))
        finally:
            engine.close()


if __name__ == "__main__":
    main()
