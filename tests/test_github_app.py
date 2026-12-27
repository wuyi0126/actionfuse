"""Tests for GitHub App RS256 JWT signing, Manifest generation, installation webhooks, and PR comments."""

import base64
import json
import os
import subprocess
import tempfile
import unittest

from actionfuse.db import Database
from actionfuse.engine import CircuitBreakerEngine, GitHubActionsClient
from actionfuse.github_app import (
    GitHubAppManager,
    build_github_app_manifest,
    format_pr_breaker_comment,
    sign_rs256_jwt,
)
from actionfuse.simulator import simulate_ai_agent_pr_loop


class TestGitHubApp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(os.path.join(self.tmp.name, "gh_app.db"))
        self.app_mgr = GitHubAppManager(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_rs256_jwt_cryptographically_verifies_with_openssl(self):
        priv_path = os.path.join(self.tmp.name, "priv.pem")
        pub_path = os.path.join(self.tmp.name, "pub.pem")
        subprocess.run(["openssl", "genrsa", "-out", priv_path, "2048"], check=True, stderr=subprocess.DEVNULL)
        subprocess.run(
            ["openssl", "rsa", "-in", priv_path, "-pubout", "-out", pub_path],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        with open(priv_path, "r", encoding="utf-8") as fh:
            priv_pem = fh.read()

        jwt_token = sign_rs256_jwt("991234", priv_pem, now_ts=1766800000)
        parts = jwt_token.split(".")
        self.assertEqual(len(parts), 3)

        # Decode header & payload
        def _dec(seg: str) -> dict:
            pad = "=" * (-len(seg) % 4)
            return json.loads(base64.urlsafe_b64decode(seg + pad).decode("utf-8"))

        hdr = _dec(parts[0])
        pay = _dec(parts[1])
        self.assertEqual(hdr["alg"], "RS256")
        self.assertEqual(pay["iss"], "991234")
        self.assertEqual(pay["exp"] - pay["iat"], 540)

        # Cryptographically verify signature using public key via openssl
        sig_bytes = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
        sig_path = os.path.join(self.tmp.name, "sig.bin")
        with open(sig_path, "wb") as sf:
            sf.write(sig_bytes)

        verify = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", pub_path, "-signature", sig_path],
            input=f"{parts[0]}.{parts[1]}".encode("ascii"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        self.assertIn(b"Verified OK", verify.stdout)

    def test_manifest_contains_required_minimal_permissions(self):
        m = build_github_app_manifest("https://app.actionfuse.dev/")
        self.assertEqual(m["hook_attributes"]["url"], "https://app.actionfuse.dev/api/webhooks/github")
        self.assertEqual(m["default_permissions"]["actions"], "write")
        self.assertEqual(m["default_permissions"]["pull_requests"], "write")
        self.assertIn("workflow_run", m["default_events"])
        self.assertIn("installation", m["default_events"])

    def test_installation_lifecycle_webhooks(self):
        # Created
        r1 = self.app_mgr.handle_installation_webhook(
            "installation",
            {
                "action": "created",
                "installation": {
                    "id": 77001,
                    "account": {"login": "acme-ai", "type": "Organization"},
                    "repository_selection": "selected",
                },
                "repositories": [{"full_name": "acme-ai/api"}],
            },
        )
        self.assertTrue(r1["ok"])
        self.assertEqual(len(self.db.list_installations()), 1)

        # Repositories added/removed
        r2 = self.app_mgr.handle_installation_webhook(
            "installation_repositories",
            {
                "action": "added",
                "installation": {"id": 77001, "account": {"login": "acme-ai"}},
                "repositories_added": [{"full_name": "acme-ai/web"}],
                "repositories_removed": [{"full_name": "acme-ai/api"}],
            },
        )
        self.assertEqual(r2["installation"]["repos"], ["acme-ai/web"])

        # Suspended
        self.app_mgr.handle_installation_webhook(
            "installation",
            {"action": "suspend", "installation": {"id": 77001, "account": {"login": "acme-ai"}}},
        )
        self.assertEqual(self.db.list_installations()[0]["status"], "suspended")

        # Deleted
        self.app_mgr.handle_installation_webhook(
            "installation",
            {"action": "deleted", "installation": {"id": 77001, "account": {"login": "acme-ai"}}},
        )
        self.assertEqual(len(self.db.list_installations()), 0)

    def test_pr_comment_generated_on_breaker_trip(self):
        engine = CircuitBreakerEngine(self.db, GitHubActionsClient(token=""), app_manager=self.app_mgr)
        res = simulate_ai_agent_pr_loop(engine)
        tripped = [r for r in res["results"] if r["decision"] == "TRIPPED"][0]
        md = format_pr_breaker_comment(tripped["incident"])
        self.assertIn("ActionFuse Circuit Breaker Tripped", md)
        self.assertIn("Claude Code", md)
        self.assertIn("Production deployment workflows remain 100% unblocked", md)


if __name__ == "__main__":
    unittest.main()
