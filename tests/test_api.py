"""End-to-end HTTP protocol & handler tests for ActionFuse server."""

import hashlib
import hmac
import io
import json
import os
import tempfile
import unittest
from typing import Dict, Optional, Tuple

from server import ActionFuseApp, make_handler


class _FakeSocket:
    def __init__(self, request_bytes: bytes):
        self._rfile = io.BytesIO(request_bytes)
        self._wfile = io.BytesIO()

    def makefile(self, mode: str, *args, **kwargs):
        if "r" in mode:
            return self._rfile
        return self._wfile

    def sendall(self, data: bytes) -> None:
        self._wfile.write(data)

    def close(self) -> None:
        pass


class _DummyServer:
    server_name = "127.0.0.1"
    server_port = 8787


class TestLiveAPI(unittest.TestCase):
    def setUp(self):
        os.environ["ACTIONFUSE_QUIET"] = "1"
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "api_test.db")
        self.secret = "test_hmac_secret"
        self.app = ActionFuseApp(db_path=self.db_path, webhook_secret=self.secret)
        self.handler_cls = make_handler(self.app)

    def tearDown(self):
        self.tmp.cleanup()

    def _raw_req(
        self,
        method: str,
        path: str,
        raw_body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        hdrs = {"Host": "127.0.0.1:8787", **(headers or {})}
        body_bytes = raw_body or b""
        if raw_body is not None:
            hdrs.setdefault("Content-Length", str(len(body_bytes)))
        lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
        wire = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body_bytes

        sock = _FakeSocket(wire)
        self.handler_cls(sock, ("127.0.0.1", 55555), _DummyServer())
        raw_resp = sock._wfile.getvalue()
        head, _, payload = raw_resp.partition(b"\r\n\r\n")
        head_lines = head.decode("utf-8", errors="replace").split("\r\n")
        status_code = int(head_lines[0].split(" ", 2)[1])
        resp_headers = {}
        for hl in head_lines[1:]:
            if ":" in hl:
                k, v = hl.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()
        return status_code, resp_headers, payload

    def _req(self, method: str, path: str, body=None, headers=None):
        raw = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        status, _, data = self._raw_req(method, path, raw_body=raw, headers=hdrs)
        return status, json.loads(data.decode("utf-8"))

    def test_health_and_static_ui(self):
        status, data = self._req("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(data["service"], "ActionFuse")
        self.assertTrue(data["hmac_verification_enabled"])

        st_html, hdrs_html, html_bytes = self._raw_req("GET", "/")
        self.assertEqual(st_html, 200)
        self.assertIn("text/html", hdrs_html.get("content-type", ""))
        self.assertIn("ActionFuse", html_bytes.decode("utf-8"))

        st_js, _, js_bytes = self._raw_req("GET", "/app.js")
        self.assertEqual(st_js, 200)
        self.assertIn("refreshDashboard", js_bytes.decode("utf-8"))

        st_css, _, css_bytes = self._raw_req("GET", "/styles.css")
        self.assertEqual(st_css, 200)
        self.assertIn("--primary", css_bytes.decode("utf-8"))

    def test_webhook_hmac_enforcement_and_acceptance(self):
        payload = {
            "repository": {"full_name": "acme/web"},
            "workflow_run": {
                "id": 999001,
                "name": "CI",
                "path": ".github/workflows/ci.yml",
                "head_branch": "main",
                "event": "push",
                "status": "completed",
                "conclusion": "success",
                "actor": {"login": "alice"},
            },
        }
        raw = json.dumps(payload).encode("utf-8")

        # Invalid signature -> 401
        st_bad, _, _ = self._raw_req(
            "POST",
            "/api/webhooks/github",
            raw_body=raw,
            headers={"Content-Type": "application/json", "X-Hub-Signature-256": "sha256=invalid"},
        )
        self.assertEqual(st_bad, 401)

        # Valid signature -> 200
        sig = "sha256=" + hmac.new(self.secret.encode(), raw, hashlib.sha256).hexdigest()
        st_ok, _, body_bytes = self._raw_req(
            "POST",
            "/api/webhooks/github",
            raw_body=raw,
            headers={"Content-Type": "application/json", "X-Hub-Signature-256": sig},
        )
        self.assertEqual(st_ok, 200)
        body = json.loads(body_bytes.decode("utf-8"))
        self.assertEqual(body["decision"], "ALLOW")

    def test_simulate_and_audit_and_policy_crud(self):
        # 1. Simulate runaway AI loop + protected deploy
        st, sim = self._req("POST", "/api/simulate/ai_agent_pr_loop", {})
        self.assertEqual(st, 200)
        self.assertEqual(sim["final_decision"], "BLOCK_ALREADY_TRIPPED")

        st, prod = self._req("POST", "/api/simulate/safe_prod_deploy", {})
        self.assertEqual(st, 200)
        self.assertEqual(prod["final_decision"], "ALLOW")

        # 2. Dashboard reflects both
        st, dash = self._req("GET", "/api/dashboard")
        self.assertEqual(st, 200)
        self.assertEqual(dash["stats"]["active_breakers_tripped"], 1)
        self.assertEqual(dash["stats"]["protected_deploys_passed"], 1)

        # 3. Audit YAML endpoint
        st, audit = self._req(
            "POST",
            "/api/audit-yaml",
            {"filename": "test.yml", "yaml": "name: T\non: [push]\njobs:\n  b:\n    runs-on: macos-latest\n"},
        )
        self.assertEqual(st, 200)
        self.assertGreaterEqual(audit["risk_score"], 60)

        # 4. Policy CRUD
        st, created = self._req("POST", "/api/policies", {"name": "Custom Test", "max_hourly_usd": 12.0})
        self.assertEqual(st, 201)
        pid = created["policy"]["id"]
        st, updated = self._req("PUT", f"/api/policies/{pid}", {"enabled": False, "dry_run": True})
        self.assertEqual(st, 200)
        self.assertEqual(updated["policy"]["enabled"], 0)
        self.assertEqual(updated["policy"]["dry_run"], 1)
        st, deleted = self._req("DELETE", f"/api/policies/{pid}")
        self.assertEqual(st, 200)
        self.assertTrue(deleted["deleted"])

    def test_prometheus_metrics_security_headers_showcase_and_admin_auth(self):
        st_show, show = self._req("POST", "/api/simulate/full_showcase", {})
        self.assertEqual(st_show, 200)
        self.assertEqual(show["final_decision"], "TRIPPED_AND_ISOLATED")

        st_m, hdrs_m, body_m = self._raw_req("GET", "/api/metrics")
        self.assertEqual(st_m, 200)
        self.assertEqual(hdrs_m.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs_m.get("x-frame-options"), "DENY")
        text = body_m.decode("utf-8")
        self.assertIn("actionfuse_estimated_saved_usd", text)
        self.assertIn("actionfuse_active_breakers_tripped 3", text)
        self.assertIn("actionfuse_protected_deploys_passed_total 1", text)

        # Enforce admin token on write APIs when configured
        self.app.admin_token = "secret-admin-tok"
        try:
            st_unauth, _ = self._req("POST", "/api/policies", {"name": "Blocked"})
            self.assertEqual(st_unauth, 401)
            st_auth, created = self._req(
                "POST",
                "/api/policies",
                {"name": "Authorized"},
                headers={"Authorization": "Bearer secret-admin-tok"},
            )
            self.assertEqual(st_auth, 201)
            self.assertEqual(created["policy"]["name"], "Authorized")
        finally:
            self.app.admin_token = ""


if __name__ == "__main__":
    unittest.main()
