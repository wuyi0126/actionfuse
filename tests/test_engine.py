"""Unit & integration tests for ActionFuse CircuitBreakerEngine and pricing."""

import hashlib
import hmac
import os
import tempfile
import unittest

from actionfuse.db import Database
from actionfuse.engine import CircuitBreakerEngine, GitHubActionsClient, detect_ai_agent, verify_github_signature
from actionfuse.pricing import calculate_run_cost, resolve_runner_rate
from actionfuse.simulator import (
    simulate_ai_agent_pr_loop,
    simulate_macos_matrix_spike,
    simulate_recursive_pat_storm,
    simulate_safe_prod_deploy,
)


class TestPricingAndDetection(unittest.TestCase):
    def test_runner_rates(self):
        self.assertEqual(resolve_runner_rate("ubuntu-latest")[0], 0.008)
        self.assertEqual(resolve_runner_rate("macos-latest-xlarge")[0], 0.16)
        self.assertEqual(resolve_runner_rate("ubuntu-latest-16-cores")[0], 0.064)
        self.assertEqual(resolve_runner_rate("self-hosted")[0], 0.0)

    def test_cost_rounding_up_per_minute(self):
        # 61 seconds -> 2 billable minutes on ubuntu-latest ($0.008/min) * 3 jobs = $0.048
        self.assertAlmostEqual(calculate_run_cost("ubuntu-latest", 61, 3), 0.048, places=4)

    def test_ai_agent_detection(self):
        is_ai, name = detect_ai_agent("dev", "fix: retry tests Co-Authored-By: Claude <noreply@anthropic.com>", "main")
        self.assertTrue(is_ai)
        self.assertEqual(name, "Claude Code")

        is_ai2, name2 = detect_ai_agent("alice", "feat: add user profile", "feat/profile")
        self.assertFalse(is_ai2)
        self.assertEqual(name2, "")

    def test_github_hmac_signature(self):
        secret = "super-secret-webhook-key"
        body = b'{"action":"requested"}'
        sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        self.assertTrue(verify_github_signature(body, sig, secret))
        self.assertFalse(verify_github_signature(body, "sha256=deadbeef", secret))


class TestCircuitBreakerEngine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "test.db")
        self.db = Database(self.db_path)
        self.engine = CircuitBreakerEngine(self.db, GitHubActionsClient(token="", alert_webhook_url=""))

    def tearDown(self):
        self.tmp.cleanup()

    def test_ai_agent_pr_loop_trips_and_blocks_subsequent(self):
        res = simulate_ai_agent_pr_loop(self.engine)
        decisions = [r["decision"] for r in res["results"]]
        self.assertIn("TRIPPED", decisions)
        self.assertEqual(decisions[-1], "BLOCK_ALREADY_TRIPPED")

        incidents = self.db.list_incidents()
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["rule_code"], "AI_AGENT_RETRY_LOOP")
        self.assertEqual(incidents[0]["agent_name"], "Claude Code")
        self.assertGreater(incidents[0]["estimated_saved_usd"], 50.0)

    def test_surgical_isolation_keeps_prod_deploy_unblocked(self):
        # First trip ci-tests.yml on acme-ai/core-platform
        simulate_ai_agent_pr_loop(self.engine)
        # Now fire deploy-prod.yml on the SAME repository — must be ALLOWED!
        prod = simulate_safe_prod_deploy(self.engine)
        self.assertEqual(prod["final_decision"], "ALLOW")
        stats = self.db.get_dashboard_stats()
        self.assertEqual(stats["protected_deploys_passed"], 1)
        self.assertEqual(stats["active_breakers_tripped"], 1)

    def test_macos_matrix_hits_hourly_spend_cap(self):
        res = simulate_macos_matrix_spike(self.engine)
        decisions = [r["decision"] for r in res["results"]]
        self.assertIn("TRIPPED", decisions)
        incidents = self.db.list_incidents()
        self.assertTrue(any(i["rule_code"] == "WORKFLOW_BURN_CAP" for i in incidents))

    def test_recursive_pat_storm_detected(self):
        res = simulate_recursive_pat_storm(self.engine)
        decisions = [r["decision"] for r in res["results"]]
        self.assertIn("TRIPPED", decisions)
        incidents = self.db.list_incidents()
        self.assertTrue(any(i["rule_code"] == "RECURSIVE_TRIGGER_STORM" for i in incidents))

    def test_manual_breaker_reset_unfreezes_branch(self):
        simulate_ai_agent_pr_loop(self.engine)
        breakers = self.db.list_breakers()
        self.assertEqual(breakers[0]["state"], "OPEN")
        self.db.reset_breaker(breakers[0]["id"])
        refreshed = self.db.list_breakers()
        self.assertEqual(refreshed[0]["state"], "CLOSED")


if __name__ == "__main__":
    unittest.main()
