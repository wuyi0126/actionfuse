"""SQLite persistence layer for ActionFuse circuit breaker state, runs, policies, and incidents."""

import json
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    return datetime.fromisoformat(ts)


class Database:
    """Thread-safe SQLite store for ActionFuse."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()
        self._seed_defaults()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS policies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    repo_pattern TEXT NOT NULL DEFAULT '*',
                    workflow_pattern TEXT NOT NULL DEFAULT '*',
                    max_runs_per_window INTEGER NOT NULL DEFAULT 5,
                    window_minutes INTEGER NOT NULL DEFAULT 15,
                    max_consecutive_failures INTEGER NOT NULL DEFAULT 3,
                    max_hourly_usd REAL NOT NULL DEFAULT 5.0,
                    max_daily_usd REAL NOT NULL DEFAULT 25.0,
                    max_run_minutes INTEGER NOT NULL DEFAULT 45,
                    ai_agent_strict INTEGER NOT NULL DEFAULT 1,
                    auto_disable_workflow INTEGER NOT NULL DEFAULT 0,
                    dry_run INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    protected_workflows TEXT NOT NULL DEFAULT 'deploy-prod.yml,release.yml,hotfix.yml',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS workflow_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    external_run_id TEXT NOT NULL,
                    repo TEXT NOT NULL,
                    workflow_name TEXT NOT NULL,
                    workflow_path TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    commit_message TEXT NOT NULL DEFAULT '',
                    event_type TEXT NOT NULL DEFAULT 'push',
                    status TEXT NOT NULL DEFAULT 'in_progress',
                    conclusion TEXT NOT NULL DEFAULT '',
                    runner_label TEXT NOT NULL DEFAULT 'ubuntu-latest',
                    job_count INTEGER NOT NULL DEFAULT 1,
                    duration_seconds REAL NOT NULL DEFAULT 0,
                    estimated_cost_usd REAL NOT NULL DEFAULT 0,
                    is_ai_agent INTEGER NOT NULL DEFAULT 0,
                    agent_name TEXT NOT NULL DEFAULT '',
                    is_protected INTEGER NOT NULL DEFAULT 0,
                    breaker_action TEXT NOT NULL DEFAULT 'ALLOW',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS breaker_states (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    repo TEXT NOT NULL,
                    workflow_path TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'CLOSED',
                    reason TEXT NOT NULL DEFAULT '',
                    rule_code TEXT NOT NULL DEFAULT '',
                    policy_id INTEGER,
                    tripped_at TEXT,
                    runs_blocked INTEGER NOT NULL DEFAULT 0,
                    estimated_saved_usd REAL NOT NULL DEFAULT 0,
                    UNIQUE(repo, workflow_path, branch)
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    repo TEXT NOT NULL,
                    workflow_name TEXT NOT NULL,
                    workflow_path TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    agent_name TEXT NOT NULL DEFAULT '',
                    rule_code TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'CRITICAL',
                    summary TEXT NOT NULL,
                    api_action_taken TEXT NOT NULL,
                    api_endpoint TEXT NOT NULL,
                    runs_cancelled INTEGER NOT NULL DEFAULT 1,
                    estimated_saved_usd REAL NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    details_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    resolved_at TEXT
                );

                CREATE TABLE IF NOT EXISTS yaml_audits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    filename TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    worst_case_24h_usd REAL NOT NULL,
                    finding_count INTEGER NOT NULL,
                    summary TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS github_installations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    installation_id TEXT NOT NULL UNIQUE,
                    account_login TEXT NOT NULL,
                    account_type TEXT NOT NULL DEFAULT 'Organization',
                    repo_selection TEXT NOT NULL DEFAULT 'all',
                    repos_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS subscriptions (
                    workspace_id TEXT PRIMARY KEY,
                    plan_tier TEXT NOT NULL DEFAULT 'team',
                    status TEXT NOT NULL DEFAULT 'active',
                    stripe_customer_id TEXT NOT NULL DEFAULT '',
                    stripe_subscription_id TEXT NOT NULL DEFAULT '',
                    current_period_end TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS billing_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_runs_lookup
                    ON workflow_runs(repo, workflow_path, branch, created_at);
                CREATE INDEX IF NOT EXISTS idx_incidents_status
                    ON incidents(status, created_at);
                """
            )

    def _seed_defaults(self) -> None:
        with self._lock, self._connect() as conn:
            count = conn.execute("SELECT COUNT(*) FROM policies").fetchone()[0]
            if count == 0:
                now = utc_now_iso()
                conn.executemany(
                    """
                    INSERT INTO policies (
                        name, repo_pattern, workflow_pattern,
                        max_runs_per_window, window_minutes, max_consecutive_failures,
                        max_hourly_usd, max_daily_usd, max_run_minutes,
                        ai_agent_strict, auto_disable_workflow, dry_run, enabled,
                        protected_workflows, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            "AI Coding Agent Loop Guard (Default)",
                            "*",
                            "*",
                            5,
                            15,
                            3,
                            8.0,
                            30.0,
                            45,
                            1,
                            0,
                            0,
                            1,
                            "deploy-prod.yml,release.yml,hotfix.yml",
                            now,
                        ),
                        (
                            "macOS / Large Runner Hard Spend Cap",
                            "*",
                            "*macos*,*ios*,*matrix*",
                            4,
                            20,
                            2,
                            15.0,
                            50.0,
                            30,
                            1,
                            1,
                            0,
                            1,
                            "deploy-prod.yml,release.yml",
                            now,
                        ),
                    ],
                )
            sub_count = conn.execute("SELECT COUNT(*) FROM subscriptions").fetchone()[0]
            if sub_count == 0:
                now = utc_now_iso()
                conn.execute(
                    """
                    INSERT INTO subscriptions (
                        workspace_id, plan_tier, status, stripe_customer_id,
                        stripe_subscription_id, current_period_end, updated_at
                    ) VALUES ('default', 'team', 'active', '', '', '', ?)
                    """,
                    (now,),
                )

    # ---------- Policies ----------

    def list_policies(self) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM policies ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]

    def create_policy(self, data: Dict[str, Any]) -> Dict[str, Any]:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO policies (
                    name, repo_pattern, workflow_pattern,
                    max_runs_per_window, window_minutes, max_consecutive_failures,
                    max_hourly_usd, max_daily_usd, max_run_minutes,
                    ai_agent_strict, auto_disable_workflow, dry_run, enabled,
                    protected_workflows, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(data.get("name", "Custom Breaker Policy")).strip() or "Custom Policy",
                    str(data.get("repo_pattern", "*")).strip() or "*",
                    str(data.get("workflow_pattern", "*")).strip() or "*",
                    int(data.get("max_runs_per_window", 5)),
                    int(data.get("window_minutes", 15)),
                    int(data.get("max_consecutive_failures", 3)),
                    float(data.get("max_hourly_usd", 8.0)),
                    float(data.get("max_daily_usd", 30.0)),
                    int(data.get("max_run_minutes", 45)),
                    1 if data.get("ai_agent_strict", True) else 0,
                    1 if data.get("auto_disable_workflow", False) else 0,
                    1 if data.get("dry_run", False) else 0,
                    1 if data.get("enabled", True) else 0,
                    str(data.get("protected_workflows", "deploy-prod.yml,release.yml,hotfix.yml")).strip(),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM policies WHERE id = ?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def update_policy(self, policy_id: int, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        allowed = {
            "name", "repo_pattern", "workflow_pattern",
            "max_runs_per_window", "window_minutes", "max_consecutive_failures",
            "max_hourly_usd", "max_daily_usd", "max_run_minutes",
            "ai_agent_strict", "auto_disable_workflow", "dry_run", "enabled",
            "protected_workflows",
        }
        updates = {}
        for k, v in data.items():
            if k in allowed:
                if k in {"ai_agent_strict", "auto_disable_workflow", "dry_run", "enabled"}:
                    updates[k] = 1 if v else 0
                elif k in {"max_runs_per_window", "window_minutes", "max_consecutive_failures", "max_run_minutes"}:
                    updates[k] = int(v)
                elif k in {"max_hourly_usd", "max_daily_usd"}:
                    updates[k] = float(v)
                else:
                    updates[k] = str(v)
        if not updates:
            return None
        set_clause = ", ".join(f"{k} = ?" for k in updates.keys())
        values = list(updates.values()) + [policy_id]
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE policies SET {set_clause} WHERE id = ?", values)
            row = conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
            return dict(row) if row else None

    def delete_policy(self, policy_id: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM policies WHERE id = ?", (policy_id,))
            return cur.rowcount > 0

    # ---------- Workflow Runs ----------

    def record_run(self, run: Dict[str, Any]) -> Dict[str, Any]:
        now = run.get("created_at") or utc_now_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO workflow_runs (
                    external_run_id, repo, workflow_name, workflow_path, branch,
                    actor, commit_message, event_type, status, conclusion,
                    runner_label, job_count, duration_seconds, estimated_cost_usd,
                    is_ai_agent, agent_name, is_protected, breaker_action, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(run["external_run_id"]),
                    run["repo"],
                    run["workflow_name"],
                    run["workflow_path"],
                    run["branch"],
                    run["actor"],
                    run.get("commit_message", ""),
                    run.get("event_type", "push"),
                    run.get("status", "in_progress"),
                    run.get("conclusion", ""),
                    run.get("runner_label", "ubuntu-latest"),
                    int(run.get("job_count", 1)),
                    float(run.get("duration_seconds", 0.0)),
                    float(run.get("estimated_cost_usd", 0.0)),
                    1 if run.get("is_ai_agent") else 0,
                    run.get("agent_name", ""),
                    1 if run.get("is_protected") else 0,
                    run.get("breaker_action", "ALLOW"),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM workflow_runs WHERE id = ?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def get_recent_runs(
        self,
        repo: str,
        workflow_path: str,
        branch: Optional[str] = None,
        since_minutes: int = 60,
    ) -> List[Dict[str, Any]]:
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=since_minutes)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        with self._lock, self._connect() as conn:
            if branch is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM workflow_runs
                    WHERE repo = ? AND workflow_path = ? AND branch = ? AND created_at >= ?
                    ORDER BY id DESC
                    """,
                    (repo, workflow_path, branch, cutoff),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM workflow_runs
                    WHERE repo = ? AND workflow_path = ? AND created_at >= ?
                    ORDER BY id DESC
                    """,
                    (repo, workflow_path, cutoff),
                ).fetchall()
            return [dict(r) for r in rows]

    def list_runs(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM workflow_runs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    # ---------- Breaker States ----------

    def get_breaker_state(self, repo: str, workflow_path: str, branch: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM breaker_states WHERE repo = ? AND workflow_path = ? AND branch = ?",
                (repo, workflow_path, branch),
            ).fetchone()
            return dict(row) if row else None

    def trip_breaker(
        self,
        repo: str,
        workflow_path: str,
        branch: str,
        reason: str,
        rule_code: str,
        policy_id: Optional[int],
        saved_usd: float,
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM breaker_states WHERE repo = ? AND workflow_path = ? AND branch = ?",
                (repo, workflow_path, branch),
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE breaker_states
                    SET state = 'OPEN', reason = ?, rule_code = ?, policy_id = ?,
                        tripped_at = COALESCE(tripped_at, ?),
                        runs_blocked = runs_blocked + 1,
                        estimated_saved_usd = ROUND(estimated_saved_usd + ?, 2)
                    WHERE id = ?
                    """,
                    (reason, rule_code, policy_id, now, saved_usd, existing["id"]),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO breaker_states (
                        repo, workflow_path, branch, state, reason, rule_code,
                        policy_id, tripped_at, runs_blocked, estimated_saved_usd
                    ) VALUES (?, ?, ?, 'OPEN', ?, ?, ?, ?, 1, ?)
                    """,
                    (repo, workflow_path, branch, reason, rule_code, policy_id, now, round(saved_usd, 2)),
                )
            row = conn.execute(
                "SELECT * FROM breaker_states WHERE repo = ? AND workflow_path = ? AND branch = ?",
                (repo, workflow_path, branch),
            ).fetchone()
            return dict(row)

    def reset_breaker(self, breaker_id: int) -> Optional[Dict[str, Any]]:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM breaker_states WHERE id = ?", (breaker_id,)
            ).fetchone()
            if not existing:
                return None
            conn.execute(
                """
                UPDATE breaker_states
                SET state = 'CLOSED', reason = 'Manually unfrozen by operator', tripped_at = NULL
                WHERE id = ?
                """,
                (breaker_id,),
            )
            conn.execute(
                """
                UPDATE incidents
                SET status = 'RESOLVED', resolved_at = ?
                WHERE repo = ? AND workflow_path = ? AND branch = ? AND status = 'OPEN'
                """,
                (now, existing["repo"], existing["workflow_path"], existing["branch"]),
            )
            row = conn.execute(
                "SELECT * FROM breaker_states WHERE id = ?", (breaker_id,)
            ).fetchone()
            return dict(row)

    def list_breakers(self) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM breaker_states ORDER BY CASE state WHEN 'OPEN' THEN 0 ELSE 1 END, id DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    # ---------- Incidents ----------

    def record_incident(self, incident: Dict[str, Any]) -> Dict[str, Any]:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO incidents (
                    repo, workflow_name, workflow_path, branch, actor, agent_name,
                    rule_code, severity, summary, api_action_taken, api_endpoint,
                    runs_cancelled, estimated_saved_usd, status, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
                """,
                (
                    incident["repo"],
                    incident["workflow_name"],
                    incident["workflow_path"],
                    incident["branch"],
                    incident["actor"],
                    incident.get("agent_name", ""),
                    incident["rule_code"],
                    incident.get("severity", "CRITICAL"),
                    incident["summary"],
                    incident["api_action_taken"],
                    incident["api_endpoint"],
                    int(incident.get("runs_cancelled", 1)),
                    round(float(incident.get("estimated_saved_usd", 0.0)), 2),
                    json.dumps(incident.get("details", {})),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def list_incidents(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                try:
                    item["details"] = json.loads(item.get("details_json") or "{}")
                except Exception:
                    item["details"] = {}
                out.append(item)
            return out

    def resolve_incident(self, incident_id: int) -> Optional[Dict[str, Any]]:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE incidents SET status = 'RESOLVED', resolved_at = ? WHERE id = ?",
                (now, incident_id),
            )
            conn.execute(
                """
                UPDATE breaker_states
                SET state = 'CLOSED', reason = 'Incident resolved', tripped_at = NULL
                WHERE repo = ? AND workflow_path = ? AND branch = ?
                """,
                (row["repo"], row["workflow_path"], row["branch"]),
            )
            updated = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            return dict(updated)

    # ---------- YAML Audit History ----------

    def record_yaml_audit(
        self,
        filename: str,
        risk_score: int,
        worst_case_24h_usd: float,
        finding_count: int,
        summary: str,
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO yaml_audits (filename, risk_score, worst_case_24h_usd, finding_count, summary, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (filename, risk_score, round(worst_case_24h_usd, 2), finding_count, summary, utc_now_iso()),
            )

    # ---------- Dashboard Summary ----------

    def get_dashboard_stats(self) -> Dict[str, Any]:
        cutoff_24h = (datetime.now(timezone.utc) - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock, self._connect() as conn:
            spend_24h = conn.execute(
                "SELECT COALESCE(SUM(estimated_cost_usd), 0) FROM workflow_runs WHERE created_at >= ?",
                (cutoff_24h,),
            ).fetchone()[0]
            saved_total = conn.execute(
                "SELECT COALESCE(SUM(estimated_saved_usd), 0) FROM incidents"
            ).fetchone()[0]
            tripped_count = conn.execute(
                "SELECT COUNT(*) FROM breaker_states WHERE state = 'OPEN'"
            ).fetchone()[0]
            intercepted_runs = conn.execute(
                "SELECT COUNT(*) FROM workflow_runs WHERE breaker_action != 'ALLOW'"
            ).fetchone()[0]
            total_runs = conn.execute("SELECT COUNT(*) FROM workflow_runs").fetchone()[0]
            ai_agent_runs = conn.execute(
                "SELECT COUNT(*) FROM workflow_runs WHERE is_ai_agent = 1"
            ).fetchone()[0]
            protected_passed = conn.execute(
                "SELECT COUNT(*) FROM workflow_runs WHERE is_protected = 1 AND breaker_action = 'ALLOW'"
            ).fetchone()[0]

            # Per-workflow breakdown for chart
            workflow_breakdown = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT repo, workflow_name, workflow_path,
                           COUNT(*) as total_runs,
                           SUM(CASE WHEN breaker_action != 'ALLOW' THEN 1 ELSE 0 END) as blocked_runs,
                           SUM(CASE WHEN is_ai_agent = 1 THEN 1 ELSE 0 END) as ai_runs,
                           ROUND(SUM(estimated_cost_usd), 3) as spend_usd,
                           MAX(is_protected) as is_protected
                    FROM workflow_runs
                    GROUP BY repo, workflow_path
                    ORDER BY spend_usd DESC, total_runs DESC
                    LIMIT 10
                    """
                ).fetchall()
            ]

            return {
                "spend_24h_usd": round(float(spend_24h), 2),
                "projected_monthly_usd": round(float(spend_24h) * 30.0, 2),
                "estimated_saved_usd": round(float(saved_total), 2),
                "active_breakers_tripped": int(tripped_count),
                "intercepted_runs": int(intercepted_runs),
                "total_runs": int(total_runs),
                "ai_agent_runs": int(ai_agent_runs),
                "protected_deploys_passed": int(protected_passed),
                "workflow_breakdown": workflow_breakdown,
            }

    def reset_demo_data(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM workflow_runs")
            conn.execute("DELETE FROM breaker_states")
            conn.execute("DELETE FROM incidents")
            conn.execute("DELETE FROM yaml_audits")

    # ---------- GitHub App Installations ----------

    def upsert_installation(
        self,
        installation_id: str,
        account_login: str,
        account_type: str = "Organization",
        repo_selection: str = "all",
        repos: Optional[List[str]] = None,
        status: str = "active",
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        repos_str = json.dumps(repos or [])
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT id FROM github_installations WHERE installation_id = ?", (str(installation_id),)
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE github_installations
                    SET account_login = ?, account_type = ?, repo_selection = ?,
                        repos_json = ?, status = ?, updated_at = ?
                    WHERE installation_id = ?
                    """,
                    (account_login, account_type, repo_selection, repos_str, status, now, str(installation_id)),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO github_installations (
                        installation_id, account_login, account_type,
                        repo_selection, repos_json, status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (str(installation_id), account_login, account_type, repo_selection, repos_str, status, now, now),
                )
            row = conn.execute(
                "SELECT * FROM github_installations WHERE installation_id = ?", (str(installation_id),)
            ).fetchone()
            item = dict(row)
            item["repos"] = json.loads(item.get("repos_json") or "[]")
            return item

    def list_installations(self) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM github_installations ORDER BY id DESC").fetchall()
            out = []
            for r in rows:
                item = dict(r)
                try:
                    item["repos"] = json.loads(item.get("repos_json") or "[]")
                except Exception:
                    item["repos"] = []
                out.append(item)
            return out

    def remove_installation(self, installation_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM github_installations WHERE installation_id = ?", (str(installation_id),)
            )
            return cur.rowcount > 0

    def find_installation_for_repo(self, repo_full_name: str) -> Optional[Dict[str, Any]]:
        owner = repo_full_name.split("/")[0].lower() if "/" in repo_full_name else ""
        for inst in self.list_installations():
            if inst["status"] != "active":
                continue
            if inst["account_login"].lower() == owner:
                if inst["repo_selection"] == "all" or repo_full_name in inst.get("repos", []):
                    return inst
        return None

    def count_monitored_repos(self) -> int:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT DISTINCT repo FROM workflow_runs").fetchall()
            repo_set = {r[0] for r in rows}
            for inst in self.list_installations():
                if inst["status"] == "active":
                    for rp in inst.get("repos", []):
                        repo_set.add(rp)
            return len(repo_set)

    # ---------- Subscriptions & Billing ----------

    def get_subscription(self, workspace_id: str = "default") -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM subscriptions WHERE workspace_id = ?", (workspace_id,)
            ).fetchone()
            if not row:
                now = utc_now_iso()
                conn.execute(
                    """
                    INSERT INTO subscriptions (
                        workspace_id, plan_tier, status, stripe_customer_id,
                        stripe_subscription_id, current_period_end, updated_at
                    ) VALUES (?, 'team', 'active', '', '', '', ?)
                    """,
                    (workspace_id, now),
                )
                row = conn.execute(
                    "SELECT * FROM subscriptions WHERE workspace_id = ?", (workspace_id,)
                ).fetchone()
            return dict(row)

    def update_subscription(
        self,
        plan_tier: str,
        status: str = "active",
        stripe_customer_id: Optional[str] = None,
        stripe_subscription_id: Optional[str] = None,
        current_period_end: Optional[str] = None,
        workspace_id: str = "default",
    ) -> Dict[str, Any]:
        current = self.get_subscription(workspace_id)
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE subscriptions
                SET plan_tier = ?, status = ?, stripe_customer_id = ?,
                    stripe_subscription_id = ?, current_period_end = ?, updated_at = ?
                WHERE workspace_id = ?
                """,
                (
                    plan_tier,
                    status,
                    stripe_customer_id if stripe_customer_id is not None else current["stripe_customer_id"],
                    stripe_subscription_id if stripe_subscription_id is not None else current["stripe_subscription_id"],
                    current_period_end if current_period_end is not None else current["current_period_end"],
                    now,
                    workspace_id,
                ),
            )
            row = conn.execute(
                "SELECT * FROM subscriptions WHERE workspace_id = ?", (workspace_id,)
            ).fetchone()
            return dict(row)

    def record_billing_event(self, event_id: str, event_type: str, summary: str = "") -> bool:
        """Record a Stripe event idempotently. Returns False if event_id already processed."""
        with self._lock, self._connect() as conn:
            try:
                conn.execute(
                    "INSERT INTO billing_events (event_id, event_type, summary, created_at) VALUES (?, ?, ?, ?)",
                    (event_id, event_type, summary, utc_now_iso()),
                )
                return True
            except sqlite3.IntegrityError:
                return False

    def list_billing_events(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM billing_events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]
