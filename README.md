# ⚡ ActionFuse — Surgical Circuit Breaker for GitHub Actions & AI Coding Agents

**ActionFuse** stops autonomous AI coding agents (Claude Code, OpenAI Codex, Cursor, Copilot) and recursive CI triggers from burning $5,000–$35,000 on GitHub Actions while you sleep — **without triggering GitHub's blunt org-wide billing freeze that kills production deployments.**

---

## Launch-Ready Architecture (v0.2)

1. **4-Layer Surgical Circuit Breaker (`POST /api/webhooks/github`)**
   - `AI_AGENT_RETRY_LOOP`: Detects Claude Code, Codex, Cursor, Devin, Copilot, and bot signatures; trips on rapid pushes or consecutive failures.
   - `WORKFLOW_BURN_CAP`: Computes official GitHub Actions runner costs (`ubuntu-latest` → `macos-latest-xlarge` → GPU) and trips *only* the offending workflow/branch.
   - `RECURSIVE_TRIGGER_STORM`: Stops self-triggering PAT `git push` / `workflow_run` cascades within seconds.
   - `ZOMBIE_RUN_TIMEOUT`: Flags hung jobs heading toward GitHub's 360-minute default timeout.
   - **Protected Workflows Allowlist**: `deploy-prod.yml`, `release.yml`, and `hotfix.yml` stay 100% unblocked even while rogue PR workflows are quarantined.

2. **1-Click GitHub App Installer & Automatic PR Comments (`actionfuse/github_app.py`)**
   - **GitHub App Manifest Flow** (`/api/github-app/manifest` + `/api/github-app/callback`): Registers ActionFuse on GitHub with exact minimal scopes (`actions:write`, `pull_requests:write`, `metadata:read`).
   - **Zero-Dependency RS256 JWT Signing**: Exchanges GitHub App private keys for cached installation tokens using system `openssl` — zero Python dependencies!
   - **Automatic PR Explanations**: Posts a clear Markdown report right inside the offending Pull Request when an AI coding agent loop is intercepted.

3. **Stripe Subscription Billing & Plan Entitlements (`actionfuse/billing.py`)**
   - Real Stripe Checkout (`/api/billing/checkout`), Customer Billing Portal (`/api/billing/portal`), and HMAC-SHA256 replay-protected Stripe Webhooks (`/api/webhooks/stripe`) with SQLite idempotency.
   - Enforces real plan tiers (`Free $0`, `Solo $19/mo`, `Team $49/mo`, `Growth $149/mo`) — including live auto-cancel gating, auto-disable workflow gating, and CSV/JSON compliance audit exports (`/api/export/incidents.csv`).
   - Works out-of-the-box in **Stripe Sandbox Mode** locally and switches automatically to **Live Stripe API** when env vars are set.

4. **Free PLG Growth Wedge: `actionfuse-scan` GitHub Action (`action.yml` + `action_entrypoint.py` + `cli.py`)**
   - Drop-in Composite GitHub Action that audits `.github/workflows/*.yml` against 8 runaway-cost rules (`AF001`–`AF008`), computes worst-case 24h exposure ($), posts an idempotent PR comment with **Auto-Patched Safe YAML**, and drives installs to the real-time SaaS breaker.

---

## Quickstart (30 Seconds — Zero Dependencies)

```bash
cd /Users/wuyi2/.gemini/antigravity/scratch/actionfuse

# 1. Start ActionFuse Mission Control (Python 3.9+ stdlib + SQLite only)
python3 server.py --port 8787
```
Open **http://127.0.0.1:8787**:
- **Mission Control**: Click Simulator buttons to trigger a Claude/Codex PR loop, macOS matrix spike, PAT storm, and protected `deploy-prod.yml` deploy.
- **YAML Risk Auditor**: Paste any workflow YAML (or load presets) to see Risk Score, 24h Worst-Case Exposure ($), and Auto-Patched YAML.
- **GitHub App & Action**: Test 1-click GitHub App Manifest registration, simulate org install, or copy the 10-line `actionfuse-scan` workflow.
- **Billing & Plans**: Switch tiers in Sandbox mode, test entitlement gating, and download CSV/JSON compliance exports.

### Standalone CLI Scanner
```bash
python3 cli.py scan examples/
python3 cli.py scan examples/vulnerable_ai_ci.yml --fix
python3 cli.py scan /path/to/repo --json --fail-on-critical
```

### Use as a GitHub Action in Any Repo (`.github/workflows/actionfuse-audit.yml`)
```yaml
name: ActionFuse Runaway Bill Audit
on:
  pull_request:
    paths: ['.github/workflows/**']

permissions:
  pull-requests: write

jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v4
      - uses: actionfuse/actionfuse-scan@v1
        with:
          fail-on-critical: true
          comment-pr: true
```

---

## Production Go-Live Environment Variables

```bash
# GitHub App (preferred) OR Fine-grained PAT (GITHUB_TOKEN)
export GITHUB_APP_ID="123456"
export GITHUB_APP_PRIVATE_KEY_PATH="./actionfuse.private-key.pem"
export GITHUB_WEBHOOK_SECRET="whsec_github_..."

# Stripe Live Billing
export STRIPE_SECRET_KEY="sk_live_..."
export STRIPE_WEBHOOK_SECRET="whsec_stripe_..."
export STRIPE_PRICE_SOLO="price_..."
export STRIPE_PRICE_TEAM="price_..."
export STRIPE_PRICE_GROWTH="price_..."

# Optional Slack/Discord Incident Alerts
export ALERT_WEBHOOK_URL="https://hooks.slack.com/services/..."

python3 server.py --host 0.0.0.0 --port 8787
```

## Automated Verification
```bash
python3 -m unittest discover -s tests -v
```
