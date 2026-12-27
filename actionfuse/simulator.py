"""Realistic GitHub Actions webhook simulator for live ActionFuse demonstrations & testing."""

import time
from typing import Any, Dict, List

from actionfuse.engine import CircuitBreakerEngine


def _run_id(seed_offset: int) -> str:
    return str(int(time.time() * 1000) + seed_offset)


def simulate_ai_agent_pr_loop(engine: CircuitBreakerEngine) -> Dict[str, Any]:
    """Simulate the viral Dec 2026 Claude Code / Codex PR test-fix infinite retry loop."""
    results: List[Dict[str, Any]] = []
    commits = [
        "fix: resolve flaky auth test (Co-Authored-By: Claude <noreply@anthropic.com>)",
        "fix: retry lint and typecheck failure [claude-code]",
        "fix: adjust snapshot expectations after CI failure [claude-code]",
        "fix: attempt workaround for CI timeout [claude-code]",
    ]
    for i, msg in enumerate(commits):
        payload = {
            "repository": {"full_name": "acme-ai/core-platform"},
            "workflow_run": {
                "id": _run_id(i * 10 + 1),
                "name": "PR Full E2E & Test Suite",
                "path": ".github/workflows/ci-tests.yml",
                "head_branch": "claude/refactor-billing-engine",
                "event": "pull_request",
                "status": "completed",
                "conclusion": "failure",
                "triggering_actor": {"login": "claude-code[bot]"},
                "head_commit": {"message": msg},
                "pull_requests": [{"number": 412}],
            },
            "runner_label": "ubuntu-latest-16-cores",
            "job_count": 6,
            "duration_seconds": 540,  # 9 min × 6 jobs × $0.064 = $3.456/run
        }
        results.append(engine.process_webhook(payload))
    return {
        "scenario": "ai_agent_pr_loop",
        "title": "Claude Code / Codex PR Infinite Retry Loop",
        "events_processed": len(results),
        "final_decision": results[-1]["decision"],
        "results": results,
    }


def simulate_macos_matrix_spike(engine: CircuitBreakerEngine) -> Dict[str, Any]:
    """Simulate an expensive macOS xlarge matrix workflow breaching the hourly spend cap."""
    results: List[Dict[str, Any]] = []
    for i in range(3):
        payload = {
            "repository": {"full_name": "acme-ai/mobile-sdk"},
            "workflow_run": {
                "id": _run_id(i * 10 + 200),
                "name": "iOS & macOS Matrix Build",
                "path": ".github/workflows/macos-matrix.yml",
                "head_branch": "codex/upgrade-xcode-17",
                "event": "push",
                "status": "in_progress",
                "conclusion": "",
                "triggering_actor": {"login": "openai-codex-agent"},
                "head_commit": {"message": f"chore: auto-retry Xcode build matrix #{i + 1}"},
            },
            "runner_label": "macos-latest-xlarge",
            "job_count": 4,
            "duration_seconds": 720,  # 12 min × 4 jobs × $0.16/min = $7.68/run!
        }
        results.append(engine.process_webhook(payload))
    return {
        "scenario": "macos_matrix_spike",
        "title": "macOS XLarge Matrix Burn Cap Breach",
        "events_processed": len(results),
        "final_decision": results[-1]["decision"],
        "results": results,
    }


def simulate_recursive_pat_storm(engine: CircuitBreakerEngine) -> Dict[str, Any]:
    """Simulate a self-triggering PAT auto-commit loop firing 4 rapid pushes in seconds."""
    results: List[Dict[str, Any]] = []
    for i in range(4):
        payload = {
            "repository": {"full_name": "acme-ai/docs-portal"},
            "workflow_run": {
                "id": _run_id(i * 10 + 400),
                "name": "Auto Format & Push Docs",
                "path": ".github/workflows/auto-format.yml",
                "head_branch": "main",
                "event": "push",
                "status": "in_progress",
                "conclusion": "",
                "triggering_actor": {"login": "release-pat-bot"},
                "head_commit": {"message": f"style: prettier auto-format pass #{i + 1}"},
            },
            "runner_label": "ubuntu-latest-8-cores",
            "job_count": 2,
            "duration_seconds": 240,
        }
        results.append(engine.process_webhook(payload))
    return {
        "scenario": "recursive_pat_storm",
        "title": "Recursive PAT Self-Triggering Push Storm",
        "events_processed": len(results),
        "final_decision": results[-1]["decision"],
        "results": results,
    }


def simulate_safe_prod_deploy(engine: CircuitBreakerEngine) -> Dict[str, Any]:
    """Simulate a protected production deploy passing cleanly even while sibling breakers are tripped."""
    payload = {
        "repository": {"full_name": "acme-ai/core-platform"},
        "workflow_run": {
            "id": _run_id(900),
            "name": "Production Deploy",
            "path": ".github/workflows/deploy-prod.yml",
            "head_branch": "main",
            "event": "push",
            "status": "completed",
            "conclusion": "success",
            "triggering_actor": {"login": "alex-cto"},
            "head_commit": {"message": "release: v2.14.0 production hotfix"},
        },
        "runner_label": "ubuntu-latest",
        "job_count": 2,
        "duration_seconds": 180,
    }
    res = engine.process_webhook(payload)
    return {
        "scenario": "safe_prod_deploy",
        "title": "Protected Production Deployment (Surgical Isolation Proof)",
        "events_processed": 1,
        "final_decision": res["decision"],
        "results": [res],
    }
