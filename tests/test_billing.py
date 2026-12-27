"""Tests for Stripe HMAC webhook verification, idempotency, plan entitlements, and CSV export."""

import hashlib
import hmac
import json
import os
import tempfile
import time
import unittest

from actionfuse.billing import StripeBillingService, verify_stripe_signature
from actionfuse.db import Database
from actionfuse.engine import CircuitBreakerEngine, GitHubActionsClient
from actionfuse.simulator import simulate_ai_agent_pr_loop
from tests.test_api import TestLiveAPI


def _sign_stripe(secret: str, payload: bytes, ts: int) -> str:
    signed = f"{ts}.".encode("utf-8") + payload
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"t={ts},v1={digest}"


class TestStripeBilling(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(os.path.join(self.tmp.name, "billing.db"))
        self.billing = StripeBillingService(self.db)
        self.billing.webhook_secret = "whsec_test_stripe_secret"

    def tearDown(self):
        self.tmp.cleanup()

    def test_stripe_signature_valid_invalid_and_replay(self):
        payload = b'{"id":"evt_1","type":"checkout.session.completed"}'
        now = int(time.time())
        good_sig = _sign_stripe(self.billing.webhook_secret, payload, now)
        self.assertTrue(verify_stripe_signature(payload, good_sig, self.billing.webhook_secret, now_ts=now))
        self.assertFalse(verify_stripe_signature(payload, "t=123,v1=bad", self.billing.webhook_secret, now_ts=now))
        # Replay older than 5 minutes must be rejected
        old_sig = _sign_stripe(self.billing.webhook_secret, payload, now - 600)
        self.assertFalse(verify_stripe_signature(payload, old_sig, self.billing.webhook_secret, now_ts=now))

    def test_stripe_webhooks_idempotency_and_plan_transitions(self):
        now = int(time.time())
        # 1. Checkout completed -> Growth
        ev1 = {
            "id": "evt_checkout_001",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "customer": "cus_live_999",
                    "subscription": "sub_live_999",
                    "metadata": {"plan_tier": "growth"},
                }
            },
        }
        raw1 = json.dumps(ev1).encode("utf-8")
        st, body = self.billing.handle_webhook(raw1, _sign_stripe(self.billing.webhook_secret, raw1, now))
        self.assertEqual(st, 200)
        self.assertEqual(body["subscription"]["plan_tier"], "growth")

        # Duplicate event_id must be ignored idempotently
        st_dup, body_dup = self.billing.handle_webhook(raw1, _sign_stripe(self.billing.webhook_secret, raw1, now))
        self.assertEqual(st_dup, 200)
        self.assertTrue(body_dup["duplicate"])

        # 2. Invoice payment failed -> past_due
        ev2 = {"id": "evt_fail_002", "type": "invoice.payment_failed", "data": {"object": {}}}
        raw2 = json.dumps(ev2).encode("utf-8")
        st2, body2 = self.billing.handle_webhook(raw2, _sign_stripe(self.billing.webhook_secret, raw2, now))
        self.assertEqual(st2, 200)
        self.assertEqual(body2["subscription"]["status"], "past_due")

        # 3. Subscription deleted -> downgraded to free + canceled
        ev3 = {"id": "evt_del_003", "type": "customer.subscription.deleted", "data": {"object": {}}}
        raw3 = json.dumps(ev3).encode("utf-8")
        st3, body3 = self.billing.handle_webhook(raw3, _sign_stripe(self.billing.webhook_secret, raw3, now))
        self.assertEqual(st3, 200)
        self.assertEqual(body3["subscription"]["plan_tier"], "free")
        self.assertEqual(body3["subscription"]["status"], "canceled")
        self.assertFalse(self.billing.is_feature_allowed("realtime_breaker"))

    def test_free_tier_enforces_dry_run_and_blocks_csv_export(self):
        self.billing.create_checkout_session("free", "http://localhost/ok", "http://localhost/no")
        self.assertFalse(self.billing.is_feature_allowed("realtime_breaker"))
        self.assertFalse(self.billing.is_feature_allowed("compliance_export"))

        engine = CircuitBreakerEngine(self.db, GitHubActionsClient(token=""), billing=self.billing)
        res = simulate_ai_agent_pr_loop(engine)
        tripped = [r for r in res["results"] if r["decision"] == "TRIPPED"][0]
        self.assertEqual(tripped["api_action"], "DRY_RUN_WOULD_CANCEL")
        self.assertTrue(tripped["plan_upgrade_required"])

        # Upgrade to Team -> CSV export allowed & contains our incident
        self.billing.create_checkout_session("team", "http://localhost/ok", "http://localhost/no")
        self.assertTrue(self.billing.is_feature_allowed("compliance_export"))
        csv_text = self.billing.export_incidents_csv()
        self.assertIn("AI_AGENT_RETRY_LOOP", csv_text)
        self.assertIn("acme-ai/core-platform", csv_text)


class TestBillingAndAppHTTPRoutes(TestLiveAPI):
    def test_manifest_install_billing_and_export_endpoints(self):
        # 1. Manifest endpoint
        st, man = self._req("GET", "/api/github-app/manifest")
        self.assertEqual(st, 200)
        self.assertIn("manifest", man)
        self.assertEqual(man["manifest"]["default_permissions"]["actions"], "write")

        # 2. Simulate Org Installation
        st, inst = self._req("POST", "/api/github-app/installations/simulate", {"account_login": "demo-org"})
        self.assertEqual(st, 201)
        self.assertEqual(inst["installation"]["account_login"], "demo-org")

        # 3. Downgrade to Free -> Export returns 402
        st, _ = self._req("POST", "/api/billing/checkout", {"plan_tier": "free"})
        self.assertEqual(st, 200)
        st_exp, exp_body = self._req("GET", "/api/export/incidents.csv")
        self.assertEqual(st_exp, 402)
        self.assertTrue(exp_body["upgrade_required"])

        # 4. Upgrade to Team -> Export returns 200 CSV
        st, _ = self._req("POST", "/api/billing/checkout", {"plan_tier": "team"})
        self.assertEqual(st, 200)
        self._req("POST", "/api/simulate/ai_agent_pr_loop", {})
        st_csv, hdrs_csv, csv_bytes = self._raw_req("GET", "/api/export/incidents.csv")
        self.assertEqual(st_csv, 200)
        self.assertIn("text/csv", hdrs_csv.get("content-type", ""))
        self.assertIn("AI_AGENT_RETRY_LOOP", csv_bytes.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
