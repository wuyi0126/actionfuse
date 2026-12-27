"""GitHub App Manifest 1-click installer, zero-dependency RS256 JWT signing, installation token cache, and PR comments."""

import base64
import json
import os
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from actionfuse.db import Database


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sign_rs256_jwt(app_id: str, private_key_pem: str, now_ts: Optional[int] = None) -> str:
    """Create a GitHub App RS256 JWT using system openssl (zero Python third-party packages)."""
    issued_at = int(now_ts if now_ts is not None else time.time()) - 60
    expires_at = issued_at + 540  # 9 minutes (GitHub max is 10 min)
    header = {"alg": "RS256", "typ": "JWT"}
    payload = {"iat": issued_at, "exp": expires_at, "iss": str(app_id)}
    signing_input = (
        f"{_b64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    ).encode("ascii")

    tmp_key_path = None
    try:
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".pem", encoding="utf-8") as fh:
            fh.write(private_key_pem)
            tmp_key_path = fh.name
        os.chmod(tmp_key_path, 0o600)
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", tmp_key_path],
            input=signing_input,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        sig = _b64url(proc.stdout)
        return f"{signing_input.decode('ascii')}.{sig}"
    finally:
        if tmp_key_path and os.path.exists(tmp_key_path):
            os.remove(tmp_key_path)


def build_github_app_manifest(base_url: str, app_name: str = "ActionFuse Circuit Breaker") -> Dict[str, Any]:
    """Generate a ready-to-submit GitHub App Manifest for 1-click organization setup."""
    clean_base = base_url.rstrip("/")
    return {
        "name": app_name,
        "url": clean_base,
        "hook_attributes": {
            "url": f"{clean_base}/api/webhooks/github",
            "active": True,
        },
        "redirect_url": f"{clean_base}/api/github-app/callback",
        "setup_url": f"{clean_base}/?tab=connect&installed=1",
        "public": True,
        "default_events": [
            "workflow_run",
            "installation",
            "installation_repositories",
        ],
        "default_permissions": {
            "actions": "write",
            "pull_requests": "write",
            "metadata": "read",
        },
    }


def format_pr_breaker_comment(incident: Dict[str, Any]) -> str:
    """Format an actionable Markdown PR comment explaining why ActionFuse tripped."""
    agent_line = f"- **Detected AI Agent:** `{incident['agent_name']}`\n" if incident.get("agent_name") else ""
    return (
        f"## ⚡ ActionFuse Circuit Breaker Tripped (`{incident['rule_code']}`)\n\n"
        f"ActionFuse automatically intercepted a runaway CI/CD loop on this branch to protect your GitHub Actions budget. "
        f"**Production deployment workflows remain 100% unblocked.**\n\n"
        f"- **Workflow:** `{incident['workflow_path']}`\n"
        f"- **Branch:** `{incident['branch']}`\n"
        f"- **Actor:** `@{incident['actor']}`\n"
        f"{agent_line}"
        f"- **Reason:** {incident['summary']}\n"
        f"- **Action Taken:** `{incident['api_action_taken']}`\n"
        f"- **Estimated Runaway Spend Prevented:** **${float(incident.get('estimated_saved_usd', 0)):,.2f}**\n\n"
        f"### How to Resume\n"
        f"1. Pause or inspect the autonomous retry loop on `{incident['branch']}`.\n"
        f"2. Run `actionfuse scan . --fix` locally to add `concurrency.cancel-in-progress` and `timeout-minutes`.\n"
        f"3. Click **Unfreeze / Reset Breaker** in your ActionFuse Mission Control dashboard.\n"
    )


class GitHubAppManager:
    """Manages GitHub App credentials, installation tokens, installation webhooks, and PR notifications."""

    def __init__(self, db: Database):
        self.db = db
        self.app_id = os.environ.get("GITHUB_APP_ID", "").strip()
        self.private_key_pem = self._load_private_key()
        self.api_base = os.environ.get("GITHUB_API_BASE", "https://api.github.com").rstrip("/")
        self._token_cache: Dict[str, Tuple[str, float]] = {}

    def _load_private_key(self) -> str:
        key_inline = os.environ.get("GITHUB_APP_PRIVATE_KEY", "").strip()
        if key_inline:
            return key_inline.replace("\\n", "\n")
        key_path = os.environ.get("GITHUB_APP_PRIVATE_KEY_PATH", "").strip()
        if key_path and os.path.isfile(key_path):
            with open(key_path, "r", encoding="utf-8") as fh:
                return fh.read()
        return ""

    @property
    def configured(self) -> bool:
        return bool(self.app_id and self.private_key_pem)

    def get_installation_token(self, installation_id: str) -> Optional[str]:
        """Exchange RS256 App JWT for a cached 1-hour installation access token."""
        if not self.configured:
            return None
        cached = self._token_cache.get(installation_id)
        if cached and cached[1] > time.time() + 120:
            return cached[0]

        jwt_token = sign_rs256_jwt(self.app_id, self.private_key_pem)
        url = f"{self.api_base}/app/installations/{installation_id}/access_tokens"
        req = urllib.request.Request(
            url,
            method="POST",
            headers={
                "Authorization": f"Bearer {jwt_token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "ActionFuse-App/0.2",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                token = data.get("token")
                if token:
                    self._token_cache[installation_id] = (token, time.time() + 3000)
                    return token
        except Exception:
            return None
        return None

    def exchange_manifest_code(self, code: str) -> Dict[str, Any]:
        """Complete GitHub App Manifest OAuth handshake (`POST /app-manifests/{code}/conversions`)."""
        url = f"{self.api_base}/app-manifests/{code}/conversions"
        req = urllib.request.Request(
            url,
            method="POST",
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "ActionFuse-App/0.2",
            },
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def handle_installation_webhook(self, event_name: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Process GitHub `installation` and `installation_repositories` webhooks."""
        action = payload.get("action", "")
        inst = payload.get("installation") or {}
        inst_id = str(inst.get("id") or payload.get("installation_id") or "")
        account = inst.get("account") or {}
        login = account.get("login") or payload.get("account_login") or "unknown-org"
        acc_type = account.get("type") or payload.get("account_type") or "Organization"
        selection = inst.get("repository_selection") or payload.get("repo_selection") or "all"

        if not inst_id:
            return {"ok": False, "error": "Missing installation.id"}

        if event_name == "installation" and action == "deleted":
            self.db.remove_installation(inst_id)
            return {"ok": True, "action": "removed", "installation_id": inst_id}

        if event_name == "installation" and action == "suspend":
            updated = self.db.upsert_installation(
                installation_id=inst_id,
                account_login=login,
                account_type=acc_type,
                repo_selection=selection,
                status="suspended",
            )
            return {"ok": True, "action": "suspended", "installation": updated}

        # Collect repositories list
        repos: List[str] = []
        for r in payload.get("repositories") or []:
            if isinstance(r, dict) and r.get("full_name"):
                repos.append(r["full_name"])
            elif isinstance(r, str):
                repos.append(r)

        if event_name == "installation_repositories":
            existing = next((x for x in self.db.list_installations() if x["installation_id"] == inst_id), None)
            repo_set = set(existing.get("repos", [])) if existing else set()
            for r in payload.get("repositories_added") or []:
                if isinstance(r, dict) and r.get("full_name"):
                    repo_set.add(r["full_name"])
            for r in payload.get("repositories_removed") or []:
                if isinstance(r, dict) and r.get("full_name"):
                    repo_set.discard(r["full_name"])
            repos = sorted(repo_set)

        saved = self.db.upsert_installation(
            installation_id=inst_id,
            account_login=login,
            account_type=acc_type,
            repo_selection=selection,
            repos=repos,
            status="active",
        )
        return {"ok": True, "action": action or "upserted", "installation": saved}

    def post_pr_comment(
        self,
        repo: str,
        pr_number: int,
        incident: Dict[str, Any],
        fallback_token: str = "",
        dry_run: bool = False,
    ) -> Tuple[str, str]:
        """Post a breaker explanation comment onto the offending PR."""
        endpoint = f"{self.api_base}/repos/{repo}/issues/{pr_number}/comments"
        if dry_run:
            return "DRY_RUN_PR_COMMENT", endpoint

        token = fallback_token
        inst = self.db.find_installation_for_repo(repo)
        if inst and self.configured:
            inst_tok = self.get_installation_token(inst["installation_id"])
            if inst_tok:
                token = inst_tok

        if not token:
            return "SIMULATED_PR_COMMENT_POSTED", endpoint

        body_md = format_pr_breaker_comment(incident)
        req = urllib.request.Request(
            endpoint,
            data=json.dumps({"body": body_md}).encode("utf-8"),
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "ActionFuse-App/0.2",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                return f"LIVE_PR_COMMENT_HTTP_{resp.status}", endpoint
        except urllib.error.HTTPError as e:
            return f"LIVE_PR_COMMENT_HTTP_{e.code}", endpoint
        except Exception as e:
            return f"LIVE_PR_COMMENT_ERROR_{type(e).__name__}", endpoint
