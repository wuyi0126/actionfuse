#!/usr/bin/env python3
"""ActionFuse HTTP Server — Mission Control Dashboard + GitHub App + Stripe Billing + Webhook Circuit Breaker."""

import argparse
import json
import mimetypes
import os
import re
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from actionfuse.billing import StripeBillingService
from actionfuse.db import Database
from actionfuse.engine import CircuitBreakerEngine, GitHubActionsClient, verify_github_signature
from actionfuse.github_app import GitHubAppManager, build_github_app_manifest
from actionfuse.simulator import (
    simulate_ai_agent_pr_loop,
    simulate_macos_matrix_spike,
    simulate_recursive_pat_storm,
    simulate_safe_prod_deploy,
)
from actionfuse.yaml_auditor import audit_workflow_yaml

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
EXAMPLES_DIR = os.path.join(BASE_DIR, "examples")
MAX_REQUEST_BODY_BYTES = 1024 * 1024  # 1 MB guard against payload DoS


class ActionFuseApp:
    """Shared application state container."""

    def __init__(
        self,
        db_path: str,
        webhook_secret: str = "",
        github_token: Optional[str] = None,
        stripe_webhook_secret: Optional[str] = None,
    ):
        self.db = Database(db_path)
        self.gh = GitHubActionsClient(token=github_token)
        self.app_manager = GitHubAppManager(self.db)
        self.billing = StripeBillingService(self.db)
        if stripe_webhook_secret is not None:
            self.billing.webhook_secret = stripe_webhook_secret
        self.engine = CircuitBreakerEngine(
            self.db,
            gh_client=self.gh,
            app_manager=self.app_manager,
            billing=self.billing,
        )
        self.webhook_secret = webhook_secret or os.environ.get("GITHUB_WEBHOOK_SECRET", "").strip()
        self.admin_token = os.environ.get("ACTIONFUSE_ADMIN_TOKEN", "").strip()

    def load_examples(self) -> Dict[str, Dict[str, str]]:
        catalog = {
            "vulnerable_ai_ci": {
                "filename": "vulnerable_ai_ci.yml",
                "label": "Claude/Codex $35k PR Loop Risk (Critical)",
                "description": "Unbounded 16-core CI workflow with custom PAT push, no concurrency, and no timeout-minutes.",
            },
            "vulnerable_macos": {
                "filename": "vulnerable_macos.yml",
                "label": "macOS XLarge Matrix Explosion (Critical)",
                "description": "8-job macOS xlarge matrix with fail-fast: false and 5-minute cron schedule.",
            },
            "vulnerable_claude_action": {
                "filename": "vulnerable_claude_action.yml",
                "label": "Unbounded Claude Code Action + Matrix macOS (AF009)",
                "description": "claude-code-action without max_turns combined with hidden macos-latest inside matrix.os.",
            },
            "safe_prod_deploy": {
                "filename": "safe_prod_deploy.yml",
                "label": "Hardened Production Deploy (Safe)",
                "description": "Properly configured workflow with concurrency cancel-in-progress, timeout-minutes, and path filters.",
            },
        }
        out: Dict[str, Dict[str, str]] = {}
        for key, meta in catalog.items():
            fpath = os.path.join(EXAMPLES_DIR, meta["filename"])
            if os.path.exists(fpath):
                with open(fpath, "r", encoding="utf-8") as fh:
                    out[key] = {**meta, "content": fh.read()}
        return out


def make_handler(app: ActionFuseApp):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if os.environ.get("ACTIONFUSE_QUIET") == "1":
                return
            sys.stderr.write(f"[ActionFuse] {self.address_string()} - {format % args}\n")

        def _send_bytes(self, status: int, data: bytes, content_type: str, extra_headers: Optional[Dict[str, str]] = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Connection", "close")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, body, "application/json; charset=utf-8")

        def _send_file(self, file_path: str) -> None:
            if not os.path.isfile(file_path):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            ctype, _ = mimetypes.guess_type(file_path)
            if not ctype:
                ctype = "application/octet-stream"
            if ctype.startswith("text/") or ctype in {"application/javascript", "application/json"}:
                ctype += "; charset=utf-8"
            with open(file_path, "rb") as fh:
                data = fh.read()
            self._send_bytes(HTTPStatus.OK, data, ctype)

        def _read_body(self) -> Tuple[bytes, Optional[Dict[str, Any]], bool]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > MAX_REQUEST_BODY_BYTES:
                return b"", None, True
            raw = self.rfile.read(length) if length > 0 else b""
            if not raw:
                return raw, {}, False
            try:
                return raw, json.loads(raw.decode("utf-8")), False
            except json.JSONDecodeError:
                return raw, None, False

        def _require_admin(self) -> bool:
            """If ACTIONFUSE_ADMIN_TOKEN is set, enforce Bearer token on admin write APIs."""
            if not app.admin_token:
                return True
            auth = self.headers.get("Authorization", "").strip()
            if auth == f"Bearer {app.admin_token}":
                return True
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Missing or invalid Authorization: Bearer <ACTIONFUSE_ADMIN_TOKEN>"})
            return False

        def _base_url(self) -> str:
            host = self.headers.get("Host") or "127.0.0.1:8787"
            proto = self.headers.get("X-Forwarded-Proto") or "http"
            return f"{proto}://{host}"

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/api/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "service": "ActionFuse",
                        "version": "1.0.0",
                        "live_github_mode": app.gh.live_mode or app.app_manager.configured,
                        "github_app_configured": app.app_manager.configured,
                        "live_stripe_mode": app.billing.live_stripe_mode,
                        "hmac_verification_enabled": bool(app.webhook_secret),
                        "admin_auth_enabled": bool(app.admin_token),
                    },
                )
                return

            if path == "/api/metrics":
                st = app.db.get_dashboard_stats()
                prom = "\n".join(
                    [
                        "# HELP actionfuse_spend_24h_usd Estimated GitHub Actions runner spend over last 24h in USD",
                        "# TYPE actionfuse_spend_24h_usd gauge",
                        f"actionfuse_spend_24h_usd {st['spend_24h_usd']}",
                        "# HELP actionfuse_estimated_saved_usd Cumulative runaway CI spend prevented in USD",
                        "# TYPE actionfuse_estimated_saved_usd counter",
                        f"actionfuse_estimated_saved_usd {st['estimated_saved_usd']}",
                        "# HELP actionfuse_active_breakers_tripped Number of currently tripped workflow circuit breakers",
                        "# TYPE actionfuse_active_breakers_tripped gauge",
                        f"actionfuse_active_breakers_tripped {st['active_breakers_tripped']}",
                        "# HELP actionfuse_runs_total Total workflow runs evaluated",
                        "# TYPE actionfuse_runs_total counter",
                        f"actionfuse_runs_total {st['total_runs']}",
                        "# HELP actionfuse_runs_intercepted_total Workflow runs auto-cancelled by ActionFuse",
                        "# TYPE actionfuse_runs_intercepted_total counter",
                        f"actionfuse_runs_intercepted_total {st['intercepted_runs']}",
                        "# HELP actionfuse_protected_deploys_passed_total Protected production deploys bypassed safely",
                        "# TYPE actionfuse_protected_deploys_passed_total counter",
                        f"actionfuse_protected_deploys_passed_total {st['protected_deploys_passed']}",
                        "",
                    ]
                ).encode("utf-8")
                self._send_bytes(HTTPStatus.OK, prom, "text/plain; version=0.0.4; charset=utf-8")
                return

            if path == "/api/dashboard":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "stats": app.db.get_dashboard_stats(),
                        "breakers": app.db.list_breakers(),
                        "runs": app.db.list_runs(limit=40),
                        "incidents": app.db.list_incidents(limit=30),
                        "policies": app.db.list_policies(),
                        "installations": app.db.list_installations(),
                        "billing": app.billing.get_plan_summary(),
                        "config": {
                            "live_github_mode": app.gh.live_mode or app.app_manager.configured,
                            "github_app_configured": app.app_manager.configured,
                            "live_stripe_mode": app.billing.live_stripe_mode,
                            "hmac_verification_enabled": bool(app.webhook_secret),
                            "alert_webhook_configured": bool(app.gh.alert_webhook_url),
                        },
                    },
                )
                return

            if path == "/api/policies":
                self._send_json(HTTPStatus.OK, {"policies": app.db.list_policies()})
                return

            if path == "/api/examples":
                self._send_json(HTTPStatus.OK, {"examples": app.load_examples()})
                return

            if path == "/api/billing":
                self._send_json(HTTPStatus.OK, app.billing.get_plan_summary())
                return

            if path == "/api/github-app/manifest":
                base = (qs.get("base_url") or [self._base_url()])[0]
                manifest = build_github_app_manifest(base)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "register_url": "https://github.com/settings/apps/new",
                        "manifest": manifest,
                        "github_app_configured": app.app_manager.configured,
                    },
                )
                return

            if path == "/api/github-app/installations":
                self._send_json(HTTPStatus.OK, {"installations": app.db.list_installations()})
                return

            if path == "/api/github-app/callback":
                code = (qs.get("code") or [""])[0].strip()
                if not code:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing GitHub App manifest 'code' parameter"})
                    return
                try:
                    converted = app.app_manager.exchange_manifest_code(code)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "message": "GitHub App registered! Save these environment variables and restart ActionFuse:",
                            "env": {
                                "GITHUB_APP_ID": str(converted.get("id", "")),
                                "GITHUB_WEBHOOK_SECRET": converted.get("webhook_secret", ""),
                                "GITHUB_APP_PRIVATE_KEY": "(PEM downloaded from GitHub conversion response)",
                            },
                            "html_url": converted.get("html_url", ""),
                        },
                    )
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"Manifest exchange failed: {exc}"})
                return

            if path in {"/api/export/incidents.csv", "/api/export/incidents.json"}:
                if not app.billing.is_feature_allowed("compliance_export"):
                    self._send_json(
                        HTTPStatus.PAYMENT_REQUIRED,
                        {
                            "error": "Compliance audit export requires Team Shield ($49/mo) or Growth FinOps ($149/mo) plan.",
                            "upgrade_required": True,
                        },
                    )
                    return
                if path.endswith(".csv"):
                    csv_data = app.billing.export_incidents_csv().encode("utf-8")
                    self._send_bytes(
                        HTTPStatus.OK,
                        csv_data,
                        "text/csv; charset=utf-8",
                        {"Content-Disposition": 'attachment; filename="actionfuse-incidents.csv"'},
                    )
                else:
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "exported_at": app.db.get_subscription()["updated_at"],
                            "incidents": app.db.list_incidents(limit=1000),
                        },
                    )
                return

            # Static files & SPA root
            if path in {"/", "/index.html"}:
                self._send_file(os.path.join(STATIC_DIR, "index.html"))
                return

            rel = path.lstrip("/")
            safe_path = os.path.normpath(os.path.join(STATIC_DIR, rel))
            if safe_path.startswith(os.path.abspath(STATIC_DIR)) and os.path.isfile(safe_path):
                self._send_file(safe_path)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            raw, data, too_large = self._read_body()
            if too_large:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Payload exceeds 1MB limit"})
                return
            if data is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
                return

            if path == "/api/webhooks/github":
                sig = self.headers.get("X-Hub-Signature-256", "")
                if app.webhook_secret and not verify_github_signature(raw, sig, app.webhook_secret):
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid X-Hub-Signature-256"})
                    return
                event_hdr = self.headers.get("X-GitHub-Event", "workflow_run").strip().lower()
                if event_hdr == "ping":
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": "ActionFuse webhook pong!"})
                    return
                if event_hdr in {"installation", "installation_repositories"}:
                    res = app.app_manager.handle_installation_webhook(event_hdr, data)
                    self._send_json(HTTPStatus.OK, res)
                    return
                result = app.engine.process_webhook(data)
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/webhooks/stripe":
                sig = self.headers.get("Stripe-Signature", "")
                status, res = app.billing.handle_webhook(raw, sig)
                self._send_json(status, res)
                return

            if not self._require_admin():
                return

            if path == "/api/billing/checkout":
                tier = str(data.get("plan_tier") or "team")
                base = self._base_url()
                try:
                    res = app.billing.create_checkout_session(
                        plan_tier=tier,
                        success_url=data.get("success_url") or f"{base}/?tab=billing&upgraded={tier}",
                        cancel_url=data.get("cancel_url") or f"{base}/?tab=billing&canceled=1",
                    )
                    self._send_json(HTTPStatus.OK, res)
                except ValueError as ve:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(ve)})
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"Stripe checkout error: {exc}"})
                return

            if path == "/api/billing/portal":
                base = self._base_url()
                try:
                    res = app.billing.create_portal_session(
                        return_url=data.get("return_url") or f"{base}/?tab=billing"
                    )
                    self._send_json(HTTPStatus.OK, res)
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"Stripe portal error: {exc}"})
                return

            if path == "/api/github-app/installations/simulate":
                inst_id = str(data.get("installation_id") or "8842019")
                login = str(data.get("account_login") or "acme-ai")
                repos = data.get("repos") or [
                    f"{login}/core-platform",
                    f"{login}/mobile-sdk",
                    f"{login}/docs-portal",
                ]
                res = app.app_manager.handle_installation_webhook(
                    "installation",
                    {
                        "action": "created",
                        "installation": {
                            "id": inst_id,
                            "account": {"login": login, "type": "Organization"},
                            "repository_selection": "selected",
                        },
                        "repositories": [{"full_name": r} for r in repos],
                    },
                )
                self._send_json(HTTPStatus.CREATED, res)
                return

            if path.startswith("/api/simulate/"):
                scenario = path.split("/api/simulate/", 1)[1].strip("/")
                if scenario == "ai_agent_pr_loop":
                    self._send_json(HTTPStatus.OK, simulate_ai_agent_pr_loop(app.engine))
                    return
                if scenario == "macos_matrix_spike":
                    self._send_json(HTTPStatus.OK, simulate_macos_matrix_spike(app.engine))
                    return
                if scenario == "recursive_pat_storm":
                    self._send_json(HTTPStatus.OK, simulate_recursive_pat_storm(app.engine))
                    return
                if scenario == "safe_prod_deploy":
                    self._send_json(HTTPStatus.OK, simulate_safe_prod_deploy(app.engine))
                    return
                if scenario == "full_showcase":
                    r1 = simulate_ai_agent_pr_loop(app.engine)
                    r2 = simulate_macos_matrix_spike(app.engine)
                    r3 = simulate_recursive_pat_storm(app.engine)
                    r4 = simulate_safe_prod_deploy(app.engine)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "scenario": "full_showcase",
                            "title": "Full 4-Scenario Surgical Isolation Showcase",
                            "events_processed": sum(x["events_processed"] for x in (r1, r2, r3, r4)),
                            "final_decision": "TRIPPED_AND_ISOLATED",
                            "scenarios": [r1["final_decision"], r2["final_decision"], r3["final_decision"], r4["final_decision"]],
                        },
                    )
                    return
                if scenario == "reset":
                    app.db.reset_demo_data()
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": "Demo telemetry cleared."})
                    return
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unknown scenario: {scenario}"})
                return

            if path == "/api/audit-yaml":
                yaml_content = str(data.get("yaml") or "")
                filename = str(data.get("filename") or "workflow.yml")
                if not yaml_content.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing 'yaml' content to audit"})
                    return
                report = audit_workflow_yaml(yaml_content, filename=filename)
                app.db.record_yaml_audit(
                    filename=filename,
                    risk_score=report["risk_score"],
                    worst_case_24h_usd=report["worst_case_24h_usd"],
                    finding_count=len(report["findings"]),
                    summary=report["grade"],
                )
                self._send_json(HTTPStatus.OK, report)
                return

            if path == "/api/policies":
                created = app.db.create_policy(data)
                self._send_json(HTTPStatus.CREATED, {"policy": created})
                return

            m_breaker = re.match(r"^/api/breakers/(\d+)/reset$", path)
            if m_breaker:
                updated = app.db.reset_breaker(int(m_breaker.group(1)))
                if not updated:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Breaker not found"})
                    return
                self._send_json(HTTPStatus.OK, {"breaker": updated})
                return

            m_inc = re.match(r"^/api/incidents/(\d+)/resolve$", path)
            if m_inc:
                updated = app.db.resolve_incident(int(m_inc.group(1)))
                if not updated:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Incident not found"})
                    return
                self._send_json(HTTPStatus.OK, {"incident": updated})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown POST route: {path}"})

        def do_PUT(self) -> None:
            if not self._require_admin():
                return
            parsed = urlparse(self.path)
            m_pol = re.match(r"^/api/policies/(\d+)$", parsed.path)
            if not m_pol:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown PUT route"})
                return
            _, data, too_large = self._read_body()
            if too_large:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Payload exceeds 1MB limit"})
                return
            if data is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
                return
            updated = app.db.update_policy(int(m_pol.group(1)), data)
            if not updated:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Policy not found or no valid fields"})
                return
            self._send_json(HTTPStatus.OK, {"policy": updated})

        def do_DELETE(self) -> None:
            if not self._require_admin():
                return
            parsed = urlparse(self.path)
            m_pol = re.match(r"^/api/policies/(\d+)$", parsed.path)
            if m_pol:
                ok = app.db.delete_policy(int(m_pol.group(1)))
                if not ok:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Policy not found"})
                    return
                self._send_json(HTTPStatus.OK, {"deleted": True})
                return

            m_inst = re.match(r"^/api/github-app/installations/([^/]+)$", parsed.path)
            if m_inst:
                ok = app.db.remove_installation(m_inst.group(1))
                if not ok:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Installation not found"})
                    return
                self._send_json(HTTPStatus.OK, {"deleted": True})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown DELETE route"})

    return Handler


def create_server(host: str, port: int, db_path: str, webhook_secret: str = "") -> Tuple[ThreadingHTTPServer, ActionFuseApp]:
    app = ActionFuseApp(db_path=db_path, webhook_secret=webhook_secret)
    server = ThreadingHTTPServer((host, port), make_handler(app))
    return server, app


def main() -> None:
    parser = argparse.ArgumentParser(description="Run ActionFuse Circuit Breaker & Dashboard Server")
    parser.add_argument("--host", default=os.environ.get("ACTIONFUSE_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("ACTIONFUSE_PORT", "8787")))
    parser.add_argument(
        "--db",
        default=os.environ.get("ACTIONFUSE_DB", os.path.join(BASE_DIR, "data", "actionfuse.db")),
        help="Path to SQLite database file",
    )
    args = parser.parse_args()

    server, app = create_server(args.host, args.port, args.db)
    gh_mode = "GitHub App Live" if app.app_manager.configured else ("PAT Live" if app.gh.live_mode else "Sandbox")
    st_mode = "Stripe Live" if app.billing.live_stripe_mode else "Stripe Sandbox"
    print(f"ActionFuse v0.2 running at http://{args.host}:{args.port}")
    print(f"  GitHub Mode: {gh_mode} | Billing Mode: {st_mode}")
    print(f"  Database: {args.db}")
    print(f"  GitHub Webhook: POST http://{args.host}:{args.port}/api/webhooks/github")
    print(f"  Stripe Webhook: POST http://{args.host}:{args.port}/api/webhooks/stripe")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down ActionFuse...")
        server.server_close()


if __name__ == "__main__":
    main()
