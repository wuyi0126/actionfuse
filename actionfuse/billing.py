"""Stripe subscription billing, HMAC webhook verification, and SaaS plan entitlement enforcement."""

import base64
import csv
import hashlib
import hmac
import io
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from actionfuse.db import Database

PLANS: Dict[str, Dict[str, Any]] = {
    "free": {
        "tier": "free",
        "name": "Free Scanner",
        "price_monthly_usd": 0,
        "repo_limit": 1,
        "description": "YAML runaway risk audits + 1 repo dry-run monitoring",
        "features": {
            "yaml_audit": True,
            "realtime_breaker": False,
            "protected_allowlist": False,
            "auto_disable_workflow": False,
            "pr_comments": False,
            "slack_alerts": False,
            "compliance_export": False,
        },
        "highlights": [
            "Unlimited local & web YAML audits",
            "Up to 1 monitored repo (dry-run mode)",
            "Open-source actionfuse-scan GitHub Action",
        ],
    },
    "solo": {
        "tier": "solo",
        "name": "Solo Indie",
        "price_monthly_usd": 19,
        "repo_limit": 10,
        "description": "Real-time AI coding agent loop breaker for indie builders",
        "features": {
            "yaml_audit": True,
            "realtime_breaker": True,
            "protected_allowlist": True,
            "auto_disable_workflow": False,
            "pr_comments": True,
            "slack_alerts": True,
            "compliance_export": False,
        },
        "highlights": [
            "Up to 10 repositories",
            "Live auto-cancel for AI agent retry loops",
            "Protected production deployment allowlist",
            "PR comments + Slack/Discord alerts",
        ],
    },
    "team": {
        "tier": "team",
        "name": "Team Shield",
        "price_monthly_usd": 49,
        "repo_limit": 9999,
        "description": "Full org-wide surgical protection for engineering teams",
        "features": {
            "yaml_audit": True,
            "realtime_breaker": True,
            "protected_allowlist": True,
            "auto_disable_workflow": True,
            "pr_comments": True,
            "slack_alerts": True,
            "compliance_export": True,
        },
        "highlights": [
            "Unlimited organization repositories",
            "Auto-disable runaway PAT/cron storms",
            "GitHub App 1-click org installation",
            "90-day forensic FinOps & CSV/JSON export",
        ],
    },
    "growth": {
        "tier": "growth",
        "name": "Growth FinOps",
        "price_monthly_usd": 149,
        "repo_limit": 99999,
        "description": "Multi-org governance, custom runner rates & SOC2 audit trails",
        "features": {
            "yaml_audit": True,
            "realtime_breaker": True,
            "protected_allowlist": True,
            "auto_disable_workflow": True,
            "pr_comments": True,
            "slack_alerts": True,
            "compliance_export": True,
        },
        "highlights": [
            "Multi-org GitHub App governance",
            "Custom runner rate overrides & SLA alerts",
            "Priority PagerDuty / Linear webhooks",
            "SOC2 compliance audit exports",
        ],
    },
}


def verify_stripe_signature(
    payload_bytes: bytes,
    sig_header: str,
    secret: str,
    tolerance_seconds: int = 300,
    now_ts: Optional[int] = None,
) -> bool:
    """Verify official Stripe `Stripe-Signature: t=<ts>,v1=<hex>` header with replay protection."""
    if not secret:
        return True
    if not sig_header:
        return False

    timestamp = None
    v1_sigs: List[str] = []
    for part in sig_header.split(","):
        if "=" not in part:
            continue
        k, v = part.strip().split("=", 1)
        if k == "t":
            timestamp = v
        elif k == "v1":
            v1_sigs.append(v)

    if not timestamp or not v1_sigs:
        return False

    try:
        ts_int = int(timestamp)
    except ValueError:
        return False

    current = int(now_ts if now_ts is not None else time.time())
    if abs(current - ts_int) > tolerance_seconds:
        return False

    signed_payload = f"{timestamp}.".encode("utf-8") + payload_bytes
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, candidate) for candidate in v1_sigs)


class StripeBillingService:
    """Zero-dependency Stripe Checkout, Billing Portal, Webhook handler, and Entitlement evaluator."""

    def __init__(self, db: Database):
        self.db = db
        self.secret_key = os.environ.get("STRIPE_SECRET_KEY", "").strip()
        self.webhook_secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip()
        self.price_ids = {
            "solo": os.environ.get("STRIPE_PRICE_SOLO", "").strip(),
            "team": os.environ.get("STRIPE_PRICE_TEAM", "").strip(),
            "growth": os.environ.get("STRIPE_PRICE_GROWTH", "").strip(),
        }

    @property
    def live_stripe_mode(self) -> bool:
        return bool(self.secret_key)

    def get_plan_summary(self) -> Dict[str, Any]:
        sub = self.db.get_subscription()
        tier = sub["plan_tier"] if sub["plan_tier"] in PLANS else "free"
        plan = PLANS[tier]
        monitored_repos = self.db.count_monitored_repos()
        return {
            "subscription": sub,
            "plan": plan,
            "monitored_repos": monitored_repos,
            "repo_quota_exceeded": monitored_repos > plan["repo_limit"],
            "live_stripe_mode": self.live_stripe_mode,
            "all_plans": list(PLANS.values()),
            "recent_events": self.db.list_billing_events(limit=15),
        }

    def is_feature_allowed(self, feature_name: str) -> bool:
        sub = self.db.get_subscription()
        if sub["status"] in {"canceled", "unpaid"}:
            plan = PLANS["free"]
        else:
            plan = PLANS.get(sub["plan_tier"], PLANS["free"])
        return bool(plan["features"].get(feature_name, False))

    def _stripe_post(self, endpoint_path: str, form_params: Dict[str, str]) -> Dict[str, Any]:
        url = f"https://api.stripe.com/v1/{endpoint_path.lstrip('/')}"
        encoded = urllib.parse.urlencode(form_params).encode("utf-8")
        auth = base64.b64encode(f"{self.secret_key}:".encode("utf-8")).decode("ascii")
        req = urllib.request.Request(
            url,
            data=encoded,
            method="POST",
            headers={
                "Authorization": f"Basic {auth}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def create_checkout_session(
        self,
        plan_tier: str,
        success_url: str,
        cancel_url: str,
    ) -> Dict[str, Any]:
        tier = plan_tier.lower().strip()
        if tier not in PLANS:
            raise ValueError(f"Unknown plan tier: {plan_tier}")

        # Downgrade to free directly
        if tier == "free":
            updated = self.db.update_subscription(plan_tier="free", status="active")
            self.db.record_billing_event(
                f"evt_local_free_{int(time.time() * 1000)}",
                "subscription.downgraded",
                "Switched workspace to Free Scanner tier",
            )
            return {"mode": "sandbox", "checkout_url": success_url, "subscription": updated}

        # Live Stripe API checkout if credentials + price ID are configured
        if self.live_stripe_mode and self.price_ids.get(tier):
            session = self._stripe_post(
                "/checkout/sessions",
                {
                    "mode": "subscription",
                    "line_items[0][price]": self.price_ids[tier],
                    "line_items[0][quantity]": "1",
                    "success_url": success_url,
                    "cancel_url": cancel_url,
                    "metadata[plan_tier]": tier,
                    "metadata[workspace_id]": "default",
                },
            )
            return {
                "mode": "live_stripe",
                "session_id": session.get("id"),
                "checkout_url": session.get("url"),
            }

        # Sandbox instant checkout simulation (verifiable locally without Stripe keys)
        period_end = (datetime.now(timezone.utc) + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sim_cus = f"cus_sandbox_{tier}"
        sim_sub = f"sub_sandbox_{tier}_{int(time.time())}"
        updated = self.db.update_subscription(
            plan_tier=tier,
            status="active",
            stripe_customer_id=sim_cus,
            stripe_subscription_id=sim_sub,
            current_period_end=period_end,
        )
        self.db.record_billing_event(
            f"evt_sandbox_checkout_{int(time.time() * 1000)}",
            "checkout.session.completed",
            f"Activated {PLANS[tier]['name']} (${PLANS[tier]['price_monthly_usd']}/mo) via sandbox checkout",
        )
        return {
            "mode": "sandbox",
            "checkout_url": success_url,
            "subscription": updated,
            "message": f"Sandbox upgrade complete: {PLANS[tier]['name']} is now active.",
        }

    def create_portal_session(self, return_url: str) -> Dict[str, Any]:
        sub = self.db.get_subscription()
        if self.live_stripe_mode and sub.get("stripe_customer_id") and not sub["stripe_customer_id"].startswith("cus_sandbox_"):
            session = self._stripe_post(
                "/billing_portal/sessions",
                {
                    "customer": sub["stripe_customer_id"],
                    "return_url": return_url,
                },
            )
            return {"mode": "live_stripe", "portal_url": session.get("url")}
        return {
            "mode": "sandbox",
            "portal_url": return_url,
            "message": "Configure STRIPE_SECRET_KEY to open live Stripe Customer Portal.",
        }

    def handle_webhook(self, raw_body: bytes, sig_header: str) -> Tuple[int, Dict[str, Any]]:
        """Process signed Stripe webhook events idempotently."""
        if self.webhook_secret and not verify_stripe_signature(raw_body, sig_header, self.webhook_secret):
            return 401, {"error": "Invalid Stripe-Signature header"}

        try:
            event = json.loads(raw_body.decode("utf-8"))
        except json.JSONDecodeError:
            return 400, {"error": "Invalid JSON"}

        event_id = str(event.get("id") or f"evt_{int(time.time() * 1000)}")
        event_type = str(event.get("type") or "")
        obj = (event.get("data") or {}).get("object") or {}

        is_new = self.db.record_billing_event(event_id, event_type, f"Processed Stripe {event_type}")
        if not is_new:
            return 200, {"ok": True, "duplicate": True, "event_id": event_id}

        if event_type == "checkout.session.completed":
            meta = obj.get("metadata") or {}
            tier = meta.get("plan_tier", "team")
            if tier not in PLANS:
                tier = "team"
            updated = self.db.update_subscription(
                plan_tier=tier,
                status="active",
                stripe_customer_id=str(obj.get("customer") or ""),
                stripe_subscription_id=str(obj.get("subscription") or ""),
            )
            return 200, {"ok": True, "event_type": event_type, "subscription": updated}

        if event_type == "customer.subscription.updated":
            meta = obj.get("metadata") or {}
            status = str(obj.get("status") or "active")
            tier = meta.get("plan_tier") or self.db.get_subscription()["plan_tier"]
            if tier not in PLANS:
                tier = "team"
            period_ts = obj.get("current_period_end")
            period_iso = (
                datetime.fromtimestamp(int(period_ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                if period_ts
                else None
            )
            updated = self.db.update_subscription(
                plan_tier=tier,
                status=status,
                stripe_customer_id=str(obj.get("customer") or "") or None,
                stripe_subscription_id=str(obj.get("id") or "") or None,
                current_period_end=period_iso,
            )
            return 200, {"ok": True, "event_type": event_type, "subscription": updated}

        if event_type == "customer.subscription.deleted":
            updated = self.db.update_subscription(plan_tier="free", status="canceled")
            return 200, {"ok": True, "event_type": event_type, "subscription": updated}

        if event_type == "invoice.payment_failed":
            cur = self.db.get_subscription()
            updated = self.db.update_subscription(plan_tier=cur["plan_tier"], status="past_due")
            return 200, {"ok": True, "event_type": event_type, "subscription": updated}

        return 200, {"ok": True, "ignored": True, "event_type": event_type}

    def export_incidents_csv(self) -> str:
        """Export forensic circuit-breaker incident ledger as CSV (Team/Growth entitlement)."""
        incidents = self.db.list_incidents(limit=1000)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "created_at",
                "status",
                "repo",
                "workflow_path",
                "branch",
                "actor",
                "agent_name",
                "rule_code",
                "severity",
                "api_action_taken",
                "estimated_saved_usd",
                "summary",
            ]
        )
        for inc in incidents:
            writer.writerow(
                [
                    inc["id"],
                    inc["created_at"],
                    inc["status"],
                    inc["repo"],
                    inc["workflow_path"],
                    inc["branch"],
                    inc["actor"],
                    inc["agent_name"],
                    inc["rule_code"],
                    inc["severity"],
                    inc["api_action_taken"],
                    inc["estimated_saved_usd"],
                    inc["summary"],
                ]
            )
        return buf.getvalue()
