# ⚡ ActionFuse

[![CI & Self-Audit](https://github.com/wuyi0126/actionfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/wuyi0126/actionfuse/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-yellow)

**The surgical circuit breaker for GitHub Actions & AI coding agents.**

Stop autonomous coding agents (**Claude Code, OpenAI Codex, Cursor, Devin, Copilot**) and recursive CI triggers from burning **$5,000–$35,000** on GitHub Actions while you sleep — **without triggering GitHub's blunt org-wide spending freeze that halts production deployments.**

---

## Why ActionFuse?

| Capability | GitHub Native Spending Limit | Alternative Runners (WarpBuild / Blacksmith) | LLM API Proxies (LiteLLM / Helicone) | **⚡ ActionFuse** |
| :--- | :---: | :---: | :---: | :---: |
| Drop-in (zero runner migration) | ✅ | ❌ Must migrate `runs-on` | ✅ | **✅ 60-sec Webhook / App** |
| Stops runaway **GitHub Actions** bills | ⚠️ Blunt org blackout | ⚠️ Lower per-min rate only | ❌ Only sees LLM tokens | **✅ Real-time surgical cancel** |
| Keeps `deploy-prod.yml` unblocked | ❌ Freezes entire org | — | — | **✅ Protected Allowlist** |
| AI coding agent loop attribution | ❌ | ❌ | ⚠️ Token-level only | **✅ Claude / Codex / Cursor** |
| Pre-flight YAML runaway auditor & auto-patcher | ❌ | ❌ | ❌ | **✅ 9 Rules (`AF001`–`AF009`)** |
| Self-host footprint | — | Heavy infra | Redis/Postgres | **✅ Zero-dep Python + SQLite** |

---

## How It Works

```mermaid
flowchart LR
    A["AI Agent / Dev Push & PR"] --> B["GitHub Actions workflow_run Webhook"]
    B --> C["ActionFuse 4-Layer Circuit Breaker"]
    C -->|"Protected Allowlist (deploy-prod.yml)"| D["ALWAYS ALLOW (Zero Prod Disruption)"]
    C -->|"Safe Velocity & Spend"| E["ALLOW + Real-Time Cost Ledger"]
    C -->|"Loop / Burn Cap / PAT Storm / Zombie"| F["SURGICAL TRIP (Repo + Workflow + Branch)"]
    F --> G["GitHub REST API: Cancel Run / Disable Workflow"]
    F --> H["Auto PR Comment + Slack/Discord Alert + Prometheus Metrics"]
```

---

## Key Features (v1.0)

### 1. 4-Layer Surgical Circuit Breaker (`POST /api/webhooks/github`)
- **`AI_AGENT_RETRY_LOOP`**: Detects Claude Code, Codex, Cursor, Devin, Copilot, and bot signatures; tightens retry thresholds on failing branches.
- **`WORKFLOW_BURN_CAP`**: Tracks live & projected USD spend using official GitHub Actions runner rates (`ubuntu-latest` $0.008/min → `macos-latest-xlarge` $0.16/min → GPU).
- **`RECURSIVE_TRIGGER_STORM`**: Catches PAT-based self-triggering `push` / `workflow_run` cascades within 3 minutes.
- **`ZOMBIE_RUN_TIMEOUT`**: Stops hung jobs running toward GitHub's 360-minute (6-hour) default timeout.
- **Protected Workflows Allowlist**: `deploy-prod.yml`, `release.yml`, and `hotfix.yml` never freeze even while rogue PR workflows are quarantined.

### 2. 9-Point YAML Runaway-Cost Auditor & Unified Diff Auto-Patcher (`cli.py` + Web UI + GitHub Action)
Scans `.github/workflows/*.yml` against **`AF001`–`AF009`**:
- `AF001` Missing `concurrency.cancel-in-progress: true`
- `AF002` Missing `timeout-minutes` (defaults to 6 hours!)
- `AF003` Expensive runner (`macos-*`, `16-core`, `gpu`, **including hidden `macos-latest` inside `matrix.os`**) exposed to unfiltered pushes/PRs
- `AF004` Unbounded matrix explosion / `fail-fast: false`
- `AF005` Recursive `git push` / custom PAT trigger loop
- `AF006` Bot-loop prone `issue_comment` / `pull_request_target`
- `AF007` Missing `paths-ignore` for docs/markdown edits
- `AF008` High-frequency cron schedules (`*/5 * * * *`)
- `AF009` Unbounded AI coding agent actions (`anthropics/claude-code-action`, `openai/codex-action`) missing `max_turns` / budget cap

```diff
--- a/vulnerable_ai_ci.yml
+++ b/vulnerable_ai_ci.yml (ActionFuse Auto-Patched)
@@ -7,7 +7,13 @@
+# [ActionFuse Auto-Patch] Prevent AI agent commit pile-ups
+concurrency:
+  group: ${{ github.workflow }}-${{ github.ref }}
+  cancel-in-progress: true
+
 jobs:
   e2e-suite:
+    timeout-minutes: 15  # [ActionFuse Auto-Patch] Override 360m default
     runs-on: ubuntu-latest-16-cores
     strategy:
-      fail-fast: false
+      fail-fast: true  # [ActionFuse Auto-Patch] Stop matrix lanes on first failure
```

### 3. Production SaaS Ready Out of the Box
- **1-Click GitHub App Manifest Registration** + zero-dependency RS256 JWT signing (`openssl`) + automatic PR breaker comments.
- **Stripe Checkout, Billing Portal & HMAC-SHA256 Webhooks** with replay protection, idempotency, plan entitlements (`Free $0`, `Solo $19/mo`, `Team $49/mo`, `Growth $149/mo`), and CSV/JSON compliance audit export.
- **Prometheus Metrics (`GET /api/metrics`)**, security headers (`X-Frame-Options: DENY`, `nosniff`), 1 MB payload limit, optional `ACTIONFUSE_ADMIN_TOKEN` auth, and **EN / 中文** Mission Control dashboard.

---

## Quickstart (30 Seconds, Zero Dependencies)

```bash
git clone https://github.com/wuyi0126/actionfuse.git
cd actionfuse

# 1. Start Mission Control Dashboard & Webhook Server (Python 3.9+ stdlib only)
python3 server.py --port 8787
```
Open **http://127.0.0.1:8787** and click **⚡ Run Full Showcase (All 4 Scenarios)** to watch ActionFuse trip 3 runaway attacks while keeping `deploy-prod.yml` green.

### CLI Scanner (Local or CI Gate)
```bash
# Audit workflows and display worst-case 24h USD exposure
python3 cli.py scan examples/

# Show color-ready unified diff & write auto-patched YAML
python3 cli.py scan examples/vulnerable_ai_ci.yml --fix --diff

# CI gate mode (exits 2 on CRITICAL exposure)
python3 cli.py scan . --json --fail-on-critical
```

### Drop-in GitHub Action (Free PR Audit Gate)
Add `.github/workflows/actionfuse-audit.yml` to any repository:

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
      - uses: wuyi0126/actionfuse@v1
        with:
          fail-on-critical: true
          comment-pr: true
```

---

## One-Command Cloud Deployment

Copy `.env.example` to `.env` and deploy with Docker, Fly.io (`fly.toml`), or Render (`render.yaml`):

```bash
# Docker
docker build -t actionfuse .
docker run -p 8787:8787 -v actionfuse_data:/data --env-file .env actionfuse

# Fly.io
fly launch --copy-config
```

## Development & Tests
```bash
python3 -m unittest discover -s tests -v
```

## License
MIT © 2026 ActionFuse
