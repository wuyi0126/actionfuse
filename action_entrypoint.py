#!/usr/bin/env python3
"""GitHub Action entrypoint for `actionfuse-scan` (PLG Marketplace Distribution Wedge).

Zero third-party dependencies. Runs on any GitHub-hosted runner with Python 3:
- Scans workflow YAML files using actionfuse.yaml_auditor
- Writes rich Markdown summary to $GITHUB_STEP_SUMMARY
- Exports structured outputs to $GITHUB_OUTPUT
- Optionally posts/updates a PR comment with worst-case 24h exposure + auto-patch snippet
"""

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from actionfuse.yaml_auditor import audit_workflow_yaml
from cli import discover_workflow_files

COMMENT_MARKER = "<!-- actionfuse-audit-comment -->"


def render_markdown_report(reports: List[Dict[str, Any]], dashboard_url: str = "https://actionfuse.dev") -> str:
    total_exposure = round(sum(r["worst_case_24h_usd"] for r in reports), 2)
    max_risk = max((r["risk_score"] for r in reports), default=0)
    total_findings = sum(len(r["findings"]) for r in reports)
    crit_count = sum(1 for r in reports for f in r["findings"] if f["severity"] == "CRITICAL")

    badge = "🔴 CRITICAL EXPOSURE" if crit_count > 0 else ("🟡 ELEVATED RISK" if total_findings > 0 else "🟢 HARDENED")
    lines = [
        COMMENT_MARKER,
        f"## ⚡ ActionFuse Runaway CI Bill Audit — {badge}",
        "",
        f"| Scanned Workflows | Max Risk Score | Critical Findings | Worst-Case 24h Exposure |",
        f"| :---: | :---: | :---: | :---: |",
        f"| **{len(reports)}** | **{max_risk}/100** | **{crit_count}** | **${total_exposure:,.2f}** |",
        "",
    ]

    for r in reports:
        lines.append(f"### `{r['filename']}` — Risk `{r['risk_score']}/100` (${r['worst_case_24h_usd']:,.2f} 24h exposure)")
        if not r["findings"]:
            lines.append("- ✅ No runaway-bill anti-patterns detected.")
        else:
            for f in r["findings"]:
                lines.append(
                    f"- **[{f['severity']}] `{f['code']}` (line {f['line']})** — {f['title']} "
                    f"*(est. exposure: ${f['estimated_exposure_usd']:,.2f})*  \n  Fix: {f['remediation']}"
                )
            lines.extend(
                [
                    "",
                    "<details>",
                    f"<summary>View ActionFuse Auto-Patched Safe YAML for <code>{r['filename']}</code></summary>",
                    "",
                    "```yaml",
                    r["patched_yaml"].rstrip(),
                    "```",
                    "</details>",
                ]
            )
        lines.append("")

    lines.append(
        f"---\n"
        f"🛡️ Want **real-time surgical circuit breaking** that auto-cancels Claude Code / Codex PR loops "
        f"without freezing `deploy-prod.yml`? Connect your repo in 60 seconds at [{dashboard_url}]({dashboard_url})."
    )
    return "\n".join(lines) + "\n"


def extract_pr_number_from_event(event_path: str) -> Optional[int]:
    if not event_path or not os.path.isfile(event_path):
        return None
    try:
        with open(event_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        pr = data.get("pull_request") or {}
        if pr.get("number"):
            return int(pr["number"])
        if data.get("number"):
            return int(data["number"])
    except Exception:
        return None
    return None


def post_or_update_pr_comment(
    repo: str,
    pr_number: int,
    token: str,
    markdown_body: str,
    api_base: str = "https://api.github.com",
) -> str:
    """Post an idempotent audit comment on the Pull Request (updates existing ActionFuse comment if found)."""
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "Content-Type": "application/json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ActionFuse-Scan-Action/0.2",
    }
    list_url = f"{api_base.rstrip('/')}/repos/{repo}/issues/{pr_number}/comments"
    existing_comment_id = None
    try:
        req = urllib.request.Request(list_url, method="GET", headers=headers)
        with urllib.request.urlopen(req, timeout=8) as resp:
            comments = json.loads(resp.read().decode("utf-8"))
            for c in comments:
                if COMMENT_MARKER in (c.get("body") or ""):
                    existing_comment_id = c.get("id")
                    break
    except Exception:
        existing_comment_id = None

    if existing_comment_id:
        target_url = f"{api_base.rstrip('/')}/repos/{repo}/issues/comments/{existing_comment_id}"
        method = "PATCH"
    else:
        target_url = list_url
        method = "POST"

    req = urllib.request.Request(
        target_url,
        data=json.dumps({"body": markdown_body}).encode("utf-8"),
        method=method,
        headers=headers,
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return f"{method}_HTTP_{resp.status}"
    except urllib.error.HTTPError as e:
        return f"{method}_HTTP_{e.code}"
    except Exception as e:
        return f"{method}_ERROR_{type(e).__name__}"


def run_action(env: Optional[Dict[str, str]] = None) -> int:
    e = env if env is not None else os.environ
    target_path = e.get("INPUT_PATH", ".github/workflows").strip() or ".github/workflows"
    fail_on_critical = e.get("INPUT_FAIL_ON_CRITICAL", "false").strip().lower() == "true"
    comment_pr = e.get("INPUT_COMMENT_PR", "true").strip().lower() == "true"
    token = e.get("INPUT_GITHUB_TOKEN", "").strip()
    dashboard_url = e.get("INPUT_DASHBOARD_URL", "https://actionfuse.dev").strip() or "https://actionfuse.dev"

    files = discover_workflow_files(target_path)
    if not files:
        print(f"[ActionFuse] No workflow files found under '{target_path}'.")
        return 0

    reports: List[Dict[str, Any]] = []
    for fpath in files:
        with open(fpath, "r", encoding="utf-8") as fh:
            content = fh.read()
        rep = audit_workflow_yaml(content, filename=os.path.basename(fpath))
        rep["path"] = fpath
        reports.append(rep)

    max_risk = max((r["risk_score"] for r in reports), default=0)
    total_exposure = round(sum(r["worst_case_24h_usd"] for r in reports), 2)
    total_findings = sum(len(r["findings"]) for r in reports)
    crit_count = sum(1 for r in reports for f in r["findings"] if f["severity"] == "CRITICAL")

    markdown = render_markdown_report(reports, dashboard_url=dashboard_url)
    print(markdown)

    # Write $GITHUB_OUTPUT
    gh_output = e.get("GITHUB_OUTPUT", "").strip()
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as out_fh:
            out_fh.write(f"risk_score={max_risk}\n")
            out_fh.write(f"worst_case_24h_usd={total_exposure:.2f}\n")
            out_fh.write(f"critical_count={crit_count}\n")
            out_fh.write(f"findings_count={total_findings}\n")

    # Write $GITHUB_STEP_SUMMARY
    gh_summary = e.get("GITHUB_STEP_SUMMARY", "").strip()
    if gh_summary:
        with open(gh_summary, "a", encoding="utf-8") as sum_fh:
            sum_fh.write(markdown)

    # Optionally post PR comment
    repo = e.get("GITHUB_REPOSITORY", "").strip()
    pr_num = extract_pr_number_from_event(e.get("GITHUB_EVENT_PATH", "").strip())
    if comment_pr and token and repo and pr_num:
        res = post_or_update_pr_comment(
            repo=repo,
            pr_number=pr_num,
            token=token,
            markdown_body=markdown,
            api_base=e.get("GITHUB_API_URL", "https://api.github.com"),
        )
        print(f"[ActionFuse] PR comment status: {res}")

    if fail_on_critical and crit_count > 0:
        print(f"[ActionFuse] Failing CI check: {crit_count} CRITICAL runaway-cost finding(s) detected.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(run_action())
