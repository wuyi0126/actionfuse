"""Core 4-layer Surgical Circuit Breaker Engine + GitHub Webhook & REST API integration."""

import fnmatch
import hashlib
import hmac
import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from actionfuse.db import Database, parse_iso
from actionfuse.pricing import calculate_run_cost, estimate_runaway_savings

AI_AGENT_SIGNATURES = [
    ("claude-code", "Claude Code"),
    ("claude", "Claude Code"),
    ("codex", "OpenAI Codex"),
    ("openai-codex", "OpenAI Codex"),
    ("cursor", "Cursor Agent"),
    ("devin", "Devin AI"),
    ("copilot-swe-agent", "GitHub Copilot Agent"),
    ("copilot", "GitHub Copilot"),
    ("sweep", "Sweep AI"),
    ("aider", "Aider"),
    ("cline", "Cline"),
    ("[bot]", "Automated Bot"),
]


def detect_ai_agent(actor: str, commit_message: str = "", branch: str = "") -> Tuple[bool, str]:
    """Identify whether a workflow run was triggered by an autonomous AI coding agent."""
    haystack = f"{actor} {commit_message} {branch}".lower()
    for token, label in AI_AGENT_SIGNATURES:
        if token in haystack:
            return True, label
    if "co-authored-by:" in haystack and ("ai" in haystack or "anthropic" in haystack or "openai" in haystack):
        return True, "AI Coding Agent"
    if branch.lower().startswith(("agent/", "ai/", "auto-fix/", "codex/", "claude/")):
        return True, "AI Coding Agent"
    return False, ""


def verify_github_signature(payload_bytes: bytes, signature_header: str, secret: str) -> bool:
    """Verify GitHub X-Hub-Signature-256 HMAC header using constant-time comparison."""
    if not secret:
        return True
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


def matches_pattern(value: str, pattern_csv: str) -> bool:
    """Match value against comma-separated glob patterns (e.g. '*macos*,*ios*')."""
    if not pattern_csv or pattern_csv.strip() == "*":
        return True
    val_low = value.lower()
    basename = os.path.basename(val_low)
    for raw in pattern_csv.split(","):
        pat = raw.strip().lower()
        if not pat:
            continue
        if fnmatch.fnmatch(val_low, pat) or fnmatch.fnmatch(basename, pat):
            return True
    return False


class GitHubActionsClient:
    """Zero-dependency GitHub REST API client for cancelling runs and disabling runaway workflows."""

    def __init__(self, token: Optional[str] = None, alert_webhook_url: Optional[str] = None):
        self.token = token if token is not None else os.environ.get("GITHUB_TOKEN", "").strip()
        self.alert_webhook_url = (
            alert_webhook_url
            if alert_webhook_url is not None
            else os.environ.get("ALERT_WEBHOOK_URL", "").strip()
        )
        self.api_base = os.environ.get("GITHUB_API_BASE", "https://api.github.com").rstrip("/")

    @property
    def live_mode(self) -> bool:
        return bool(self.token)

    def cancel_workflow_run(
        self,
        repo: str,
        run_id: str,
        dry_run: bool = False,
        token_override: Optional[str] = None,
    ) -> Tuple[str, str]:
        endpoint = f"{self.api_base}/repos/{repo}/actions/runs/{run_id}/cancel"
        if dry_run:
            return "DRY_RUN_WOULD_CANCEL", endpoint
        token = token_override or self.token
        if not token:
            return "SIMULATED_CANCEL_RUN", endpoint

        req = urllib.request.Request(
            endpoint,
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "ActionFuse-CircuitBreaker/0.2",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                return f"LIVE_CANCELLED_HTTP_{resp.status}", endpoint
        except urllib.error.HTTPError as e:
            return f"LIVE_CANCEL_HTTP_{e.code}", endpoint
        except Exception as e:
            return f"LIVE_CANCEL_ERROR_{type(e).__name__}", endpoint

    def disable_workflow(
        self,
        repo: str,
        workflow_id_or_file: str,
        dry_run: bool = False,
        token_override: Optional[str] = None,
    ) -> Tuple[str, str]:
        wf_name = os.path.basename(workflow_id_or_file)
        endpoint = f"{self.api_base}/repos/{repo}/actions/workflows/{wf_name}/disable"
        if dry_run:
            return "DRY_RUN_WOULD_DISABLE_WORKFLOW", endpoint
        token = token_override or self.token
        if not token:
            return "SIMULATED_DISABLE_WORKFLOW", endpoint

        req = urllib.request.Request(
            endpoint,
            method="PUT",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "ActionFuse-CircuitBreaker/0.2",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                return f"LIVE_DISABLED_WORKFLOW_HTTP_{resp.status}", endpoint
        except urllib.error.HTTPError as e:
            return f"LIVE_DISABLE_HTTP_{e.code}", endpoint
        except Exception as e:
            return f"LIVE_DISABLE_ERROR_{type(e).__name__}", endpoint

    def send_alert(self, incident: Dict[str, Any]) -> bool:
        if not self.alert_webhook_url:
            return False
        payload = {
            "text": (
                f"[ActionFuse] Circuit Breaker TRIPPED ({incident['rule_code']}) on "
                f"{incident['repo']} :: {incident['workflow_path']} ({incident['branch']})\n"
                f"Summary: {incident['summary']}\n"
                f"Action: {incident['api_action_taken']} | Est. Saved: ${incident['estimated_saved_usd']:.2f}"
            )
        }
        req = urllib.request.Request(
            self.alert_webhook_url,
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=5):
                return True
        except Exception:
            return False


class CircuitBreakerEngine:
    """Evaluates incoming GitHub workflow_run webhooks against surgical policies."""

    def __init__(
        self,
        db: Database,
        gh_client: Optional[GitHubActionsClient] = None,
        app_manager: Optional[Any] = None,
        billing: Optional[Any] = None,
    ):
        self.db = db
        self.gh = gh_client or GitHubActionsClient()
        self.app_manager = app_manager
        self.billing = billing

    def _resolve_repo_token(self, repo: str) -> Optional[str]:
        if self.app_manager and self.app_manager.configured:
            inst = self.db.find_installation_for_repo(repo)
            if inst:
                tok = self.app_manager.get_installation_token(inst["installation_id"])
                if tok:
                    return tok
        return None

    def normalize_webhook(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Extract normalized run metadata from either genuine GitHub workflow_run payload or simplified JSON."""
        wf_run = payload.get("workflow_run") or payload
        repo_obj = payload.get("repository") or {}
        repo = repo_obj.get("full_name") or payload.get("repo") or "acme/unknown-repo"

        workflow_name = wf_run.get("name") or payload.get("workflow_name") or "CI Workflow"
        workflow_path = (
            wf_run.get("path")
            or payload.get("workflow_path")
            or f".github/workflows/{workflow_name.lower().replace(' ', '-')}.yml"
        )
        branch = wf_run.get("head_branch") or payload.get("branch") or "main"
        actor_obj = wf_run.get("triggering_actor") or wf_run.get("actor") or payload.get("sender") or {}
        actor = actor_obj.get("login") if isinstance(actor_obj, dict) else str(actor_obj or "developer")

        head_commit = wf_run.get("head_commit") or {}
        commit_message = (
            head_commit.get("message")
            if isinstance(head_commit, dict)
            else ""
        ) or payload.get("commit_message", "")

        run_id = str(wf_run.get("id") or payload.get("run_id") or int(datetime.now(timezone.utc).timestamp() * 1000))
        event_type = wf_run.get("event") or payload.get("event_type") or "push"
        status = wf_run.get("status") or payload.get("status") or "in_progress"
        conclusion = wf_run.get("conclusion") or payload.get("conclusion") or ""

        runner_label = payload.get("runner_label") or wf_run.get("runner_label") or "ubuntu-latest"
        job_count = int(payload.get("job_count") or wf_run.get("job_count") or 1)

        # Compute duration from run_started_at / updated_at if duration_seconds not explicitly provided
        duration_seconds = payload.get("duration_seconds")
        if duration_seconds is None:
            started = wf_run.get("run_started_at") or wf_run.get("created_at")
            updated = wf_run.get("updated_at")
            if started and updated:
                try:
                    delta = (parse_iso(updated) - parse_iso(started)).total_seconds()
                    duration_seconds = max(delta, 60.0)
                except Exception:
                    duration_seconds = 180.0
            else:
                duration_seconds = 180.0
        duration_seconds = float(duration_seconds)

        is_ai, agent_name = detect_ai_agent(actor, commit_message, branch)
        cost_usd = calculate_run_cost(runner_label, duration_seconds, job_count)

        pr_number = payload.get("pr_number")
        if pr_number is None:
            prs = wf_run.get("pull_requests") or []
            if isinstance(prs, list) and prs and isinstance(prs[0], dict):
                pr_number = prs[0].get("number")

        return {
            "external_run_id": run_id,
            "repo": repo,
            "workflow_name": workflow_name,
            "workflow_path": workflow_path,
            "branch": branch,
            "actor": actor,
            "commit_message": commit_message,
            "event_type": event_type,
            "status": status,
            "conclusion": conclusion,
            "runner_label": runner_label,
            "job_count": job_count,
            "duration_seconds": duration_seconds,
            "estimated_cost_usd": cost_usd,
            "is_ai_agent": is_ai,
            "agent_name": agent_name,
            "pr_number": int(pr_number) if pr_number else None,
        }

    def _find_matching_policy(self, repo: str, workflow_path: str) -> Optional[Dict[str, Any]]:
        policies = [p for p in self.db.list_policies() if p.get("enabled")]
        # Prefer more specific policies before wildcard catch-alls
        specific = [
            p for p in policies
            if (p["repo_pattern"] != "*" or p["workflow_pattern"] != "*")
            and matches_pattern(repo, p["repo_pattern"])
            and matches_pattern(workflow_path, p["workflow_pattern"])
        ]
        if specific:
            return specific[0]
        for p in policies:
            if matches_pattern(repo, p["repo_pattern"]) and matches_pattern(workflow_path, p["workflow_pattern"]):
                return p
        return None

    def process_webhook(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Ingest a GitHub workflow_run event, evaluate 4 breaker layers, and enforce surgical mitigation."""
        run = self.normalize_webhook(payload)
        policy = self._find_matching_policy(run["repo"], run["workflow_path"])

        if not policy:
            saved_run = self.db.record_run({**run, "is_protected": False, "breaker_action": "ALLOW"})
            return {
                "decision": "ALLOW",
                "reason": "No active breaker policy matched this repository/workflow.",
                "run": saved_run,
                "incident": None,
                "breaker": None,
            }

        # Check Protected Workflow Allowlist (never freeze prod deploys!)
        allowlist_enabled = True if not self.billing else self.billing.is_feature_allowed("protected_allowlist")
        is_protected = allowlist_enabled and matches_pattern(run["workflow_path"], policy.get("protected_workflows", ""))
        run["is_protected"] = is_protected

        if is_protected:
            saved_run = self.db.record_run({**run, "breaker_action": "ALLOW"})
            return {
                "decision": "ALLOW",
                "reason": (
                    f"Protected workflow ({os.path.basename(run['workflow_path'])}) bypassed circuit breaker "
                    "— surgical isolation guarantees production deployments stay unblocked."
                ),
                "run": saved_run,
                "incident": None,
                "breaker": None,
            }

        plan_allows_live = True if not self.billing else self.billing.is_feature_allowed("realtime_breaker")
        effective_dry_run = bool(policy["dry_run"]) or (not plan_allows_live)
        token_override = self._resolve_repo_token(run["repo"])

        # Check if breaker is ALREADY OPEN (tripped) for this exact (repo, workflow, branch)
        existing_breaker = self.db.get_breaker_state(run["repo"], run["workflow_path"], run["branch"])
        if existing_breaker and existing_breaker["state"] == "OPEN":
            action_taken, endpoint = self.gh.cancel_workflow_run(
                run["repo"], run["external_run_id"], dry_run=effective_dry_run, token_override=token_override
            )
            saved_run = self.db.record_run({**run, "breaker_action": action_taken})
            incremental_saved = calculate_run_cost(
                run["runner_label"], max(run["duration_seconds"], 180.0), run["job_count"]
            )
            breaker = self.db.trip_breaker(
                repo=run["repo"],
                workflow_path=run["workflow_path"],
                branch=run["branch"],
                reason=existing_breaker["reason"],
                rule_code=existing_breaker["rule_code"],
                policy_id=policy["id"],
                saved_usd=incremental_saved,
            )
            return {
                "decision": "BLOCK_ALREADY_TRIPPED",
                "reason": f"Breaker already OPEN ({existing_breaker['rule_code']}). Auto-cancelled incoming run #{run['external_run_id']}.",
                "run": saved_run,
                "incident": None,
                "breaker": breaker,
                "api_action": action_taken,
                "api_endpoint": endpoint,
                "plan_upgrade_required": not plan_allows_live,
            }

        # Pull historical context BEFORE recording or evaluate including current run
        recent_branch_runs = self.db.get_recent_runs(
            run["repo"], run["workflow_path"], branch=run["branch"], since_minutes=max(policy["window_minutes"], 60)
        )
        recent_wf_24h = self.db.get_recent_runs(
            run["repo"], run["workflow_path"], branch=None, since_minutes=24 * 60
        )

        # Evaluate 4-layer breaker conditions
        trigger = self._evaluate_rules(run, policy, recent_branch_runs, recent_wf_24h)

        if not trigger:
            saved_run = self.db.record_run({**run, "breaker_action": "ALLOW"})
            return {
                "decision": "ALLOW",
                "reason": "Within safe velocity, failure, and spend thresholds.",
                "run": saved_run,
                "incident": None,
                "breaker": None,
            }

        rule_code, severity, summary, est_saved, details = trigger
        action_taken, endpoint = self.gh.cancel_workflow_run(
            run["repo"], run["external_run_id"], dry_run=effective_dry_run, token_override=token_override
        )

        can_disable = True if not self.billing else self.billing.is_feature_allowed("auto_disable_workflow")
        if policy["auto_disable_workflow"] and can_disable and rule_code in {"RECURSIVE_TRIGGER_STORM", "WORKFLOW_BURN_CAP"}:
            disable_action, disable_ep = self.gh.disable_workflow(
                run["repo"], run["workflow_path"], dry_run=effective_dry_run, token_override=token_override
            )
            action_taken = f"{action_taken} + {disable_action}"
            endpoint = f"{endpoint} ; {disable_ep}"

        if not plan_allows_live:
            details["plan_upgrade_required"] = True
            details["plan_note"] = "Free tier enforces Dry-Run only. Upgrade to Solo ($19/mo) or Team ($49/mo) for live auto-cancel."

        saved_run = self.db.record_run({**run, "breaker_action": action_taken})
        breaker = self.db.trip_breaker(
            repo=run["repo"],
            workflow_path=run["workflow_path"],
            branch=run["branch"],
            reason=summary,
            rule_code=rule_code,
            policy_id=policy["id"],
            saved_usd=est_saved,
        )
        incident = self.db.record_incident(
            {
                "repo": run["repo"],
                "workflow_name": run["workflow_name"],
                "workflow_path": run["workflow_path"],
                "branch": run["branch"],
                "actor": run["actor"],
                "agent_name": run["agent_name"],
                "rule_code": rule_code,
                "severity": severity,
                "summary": summary,
                "api_action_taken": action_taken,
                "api_endpoint": endpoint,
                "runs_cancelled": 1,
                "estimated_saved_usd": est_saved,
                "details": details,
            }
        )

        # Optionally post PR comment explaining the breaker trip
        can_pr_comment = True if not self.billing else self.billing.is_feature_allowed("pr_comments")
        if self.app_manager and run.get("pr_number") and can_pr_comment:
            pr_act, pr_ep = self.app_manager.post_pr_comment(
                repo=run["repo"],
                pr_number=int(run["pr_number"]),
                incident=incident,
                fallback_token=self.gh.token,
                dry_run=effective_dry_run,
            )
            details["pr_comment_action"] = pr_act
            details["pr_comment_endpoint"] = pr_ep

        if not self.billing or self.billing.is_feature_allowed("slack_alerts"):
            self.gh.send_alert(incident)

        return {
            "decision": "TRIPPED",
            "rule_code": rule_code,
            "reason": summary,
            "run": saved_run,
            "incident": incident,
            "breaker": breaker,
            "api_action": action_taken,
            "api_endpoint": endpoint,
            "plan_upgrade_required": not plan_allows_live,
        }

    def _evaluate_rules(
        self,
        run: Dict[str, Any],
        policy: Dict[str, Any],
        recent_branch_runs: List[Dict[str, Any]],
        recent_wf_24h: List[Dict[str, Any]],
    ) -> Optional[Tuple[str, str, str, float, Dict[str, Any]]]:
        now = datetime.now(timezone.utc)
        window_mins = max(1, int(policy["window_minutes"]))

        # Filter runs inside configured rolling window
        in_window = [
            r for r in recent_branch_runs
            if (now - parse_iso(r["created_at"])).total_seconds() <= window_mins * 60
        ]
        # Filter rapid 3-minute burst for recursive storm check
        in_3min = [
            r for r in recent_branch_runs
            if (now - parse_iso(r["created_at"])).total_seconds() <= 180
        ]
        # Filter 1-hour workflow runs for hourly spend cap
        in_1hr_wf = [
            r for r in recent_wf_24h
            if (now - parse_iso(r["created_at"])).total_seconds() <= 3600
        ]

        # Layer 1: Recursive Trigger Storm (4+ triggers in 3 minutes on same workflow/branch)
        if len(in_3min) + 1 >= 4 and run["event_type"] in {"push", "workflow_run", "pull_request", "issue_comment"}:
            runs_per_hour = max((len(in_3min) + 1) * 20.0, 40.0)
            est_saved = estimate_runaway_savings(
                run["runner_label"], run["duration_seconds"], run["job_count"], runs_per_hour, unattended_hours=6.0
            )
            return (
                "RECURSIVE_TRIGGER_STORM",
                "CRITICAL",
                (
                    f"Detected {len(in_3min) + 1} rapid runs within 3 minutes on {run['workflow_path']} "
                    f"({run['branch']}) triggered by {run['actor']} — classic self-triggering PAT or agent push storm."
                ),
                est_saved,
                {
                    "runs_in_3min": len(in_3min) + 1,
                    "event_type": run["event_type"],
                    "projected_runs_per_hour": runs_per_hour,
                },
            )

        # Layer 2: Per-Workflow Hourly / Daily Hard Spend Cap
        hourly_spend = sum(float(r["estimated_cost_usd"]) for r in in_1hr_wf) + float(run["estimated_cost_usd"])
        daily_spend = sum(float(r["estimated_cost_usd"]) for r in recent_wf_24h) + float(run["estimated_cost_usd"])

        if hourly_spend >= float(policy["max_hourly_usd"]):
            est_saved = round(hourly_spend * 8.0, 2)
            return (
                "WORKFLOW_BURN_CAP",
                "CRITICAL",
                (
                    f"Workflow {run['workflow_path']} reached ${hourly_spend:.2f}/hr "
                    f"(limit: ${policy['max_hourly_usd']:.2f}/hr) across {len(in_1hr_wf) + 1} runs on {run['runner_label']}."
                ),
                est_saved,
                {
                    "hourly_spend_usd": round(hourly_spend, 2),
                    "hourly_limit_usd": policy["max_hourly_usd"],
                    "runner_label": run["runner_label"],
                    "job_count": run["job_count"],
                },
            )

        if daily_spend >= float(policy["max_daily_usd"]):
            est_saved = round(daily_spend * 3.0, 2)
            return (
                "WORKFLOW_BURN_CAP",
                "HIGH",
                (
                    f"Workflow {run['workflow_path']} reached ${daily_spend:.2f}/24h "
                    f"(limit: ${policy['max_daily_usd']:.2f}/24h)."
                ),
                est_saved,
                {
                    "daily_spend_usd": round(daily_spend, 2),
                    "daily_limit_usd": policy["max_daily_usd"],
                },
            )

        # Layer 3: AI-Agent Rapid Retry Loop & Consecutive Failure Brake
        max_runs = int(policy["max_runs_per_window"])
        max_fails = int(policy["max_consecutive_failures"])
        # Tighten thresholds when an AI coding agent is detected and ai_agent_strict is enabled
        if run["is_ai_agent"] and policy.get("ai_agent_strict"):
            effective_max_runs = max(3, max_runs - 1)
            effective_max_fails = max(2, max_fails - 1)
        else:
            effective_max_runs = max_runs
            effective_max_fails = max_fails

        consecutive_failures = 1 if run["conclusion"] == "failure" else 0
        if consecutive_failures > 0:
            for r in recent_branch_runs:
                if r["conclusion"] == "failure":
                    consecutive_failures += 1
                else:
                    break

        if consecutive_failures >= effective_max_fails:
            runs_per_hour = max((len(in_window) + 1) * (60.0 / window_mins), 12.0)
            est_saved = estimate_runaway_savings(
                run["runner_label"], run["duration_seconds"], run["job_count"], runs_per_hour, unattended_hours=8.0
            )
            agent_tag = f" ({run['agent_name']})" if run["agent_name"] else ""
            return (
                "AI_AGENT_RETRY_LOOP",
                "CRITICAL",
                (
                    f"Stopped runaway failure-retry loop: {consecutive_failures} consecutive failed runs on "
                    f"{run['branch']} by {run['actor']}{agent_tag} (threshold: {effective_max_fails})."
                ),
                est_saved,
                {
                    "consecutive_failures": consecutive_failures,
                    "threshold": effective_max_fails,
                    "is_ai_agent": run["is_ai_agent"],
                    "agent_name": run["agent_name"],
                },
            )

        if len(in_window) + 1 >= effective_max_runs:
            runs_per_hour = (len(in_window) + 1) * (60.0 / window_mins)
            est_saved = estimate_runaway_savings(
                run["runner_label"], run["duration_seconds"], run["job_count"], runs_per_hour, unattended_hours=8.0
            )
            agent_tag = f" [{run['agent_name']}]" if run["agent_name"] else ""
            return (
                "AI_AGENT_RETRY_LOOP",
                "HIGH",
                (
                    f"Velocity cap exceeded: {len(in_window) + 1} runs in {window_mins}m on "
                    f"{run['workflow_path']} ({run['branch']}) by {run['actor']}{agent_tag}."
                ),
                est_saved,
                {
                    "runs_in_window": len(in_window) + 1,
                    "window_minutes": window_mins,
                    "threshold": effective_max_runs,
                    "agent_name": run["agent_name"],
                },
            )

        # Layer 4: Zombie / Hung Job Guard
        duration_mins = run["duration_seconds"] / 60.0
        if duration_mins >= float(policy["max_run_minutes"]):
            # Without a timeout, GitHub allows 360 min (6 hours!)
            remaining_mins = max(60.0, 360.0 - duration_mins)
            est_saved = calculate_run_cost(run["runner_label"], remaining_mins * 60.0, run["job_count"])
            return (
                "ZOMBIE_RUN_TIMEOUT",
                "HIGH",
                (
                    f"Hung job detected: run #{run['external_run_id']} elapsed {duration_mins:.0f}m "
                    f"(limit: {policy['max_run_minutes']}m) on {run['runner_label']}."
                ),
                est_saved,
                {
                    "elapsed_minutes": round(duration_mins, 1),
                    "limit_minutes": policy["max_run_minutes"],
                    "runner_label": run["runner_label"],
                },
            )

        return None
