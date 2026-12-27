"""Pure-Python GitHub Actions YAML static runaway-bill auditor and auto-patcher.

Checks 9 runaway-cost anti-patterns (AF001-AF009), resolves true matrix OS runner rates,
calculates worst-case 24h USD exposure, and generates an auto-patched safe YAML + unified diff.
"""

import difflib
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from actionfuse.pricing import is_expensive_runner, max_rate_from_runners, resolve_runner_rate


@dataclass
class AuditFinding:
    code: str
    severity: str  # CRITICAL, HIGH, MEDIUM
    title: str
    line: int
    description: str
    remediation: str
    estimated_exposure_usd: float


@dataclass
class JobInfo:
    name: str
    line: int
    indent: int
    runs_on: str = "ubuntu-latest"
    runs_on_line: int = 0
    has_timeout: bool = False
    timeout_minutes: int = 360  # GitHub default is 6 hours!
    matrix_size: int = 1
    matrix_runners: List[str] = field(default_factory=list)
    has_max_parallel: bool = False
    has_fail_fast_false: bool = False
    has_git_push: bool = False
    has_custom_pat: bool = False
    has_pr_creator: bool = False
    push_line: int = 0
    uses_ai_agent_action: bool = False
    ai_agent_action_line: int = 0
    has_ai_max_turns: bool = False


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _parse_inline_list(val: str) -> List[str]:
    m = re.search(r"\[([^\]]+)\]", val)
    if not m:
        return []
    return [x.strip().strip("\"'") for x in m.group(1).split(",") if x.strip()]


def _effective_job_rate(job: JobInfo) -> tuple:
    """Resolve true peak runner rate for a job, including matrix.os values."""
    if "matrix" in job.runs_on.lower() and job.matrix_runners:
        return max_rate_from_runners(job.matrix_runners)
    return resolve_runner_rate(job.runs_on)


def _parse_workflow_structure(yaml_text: str) -> Dict[str, Any]:
    lines = yaml_text.splitlines()
    info: Dict[str, Any] = {
        "name": "Unnamed Workflow",
        "has_concurrency": False,
        "has_cancel_in_progress": False,
        "concurrency_line": 0,
        "triggers": set(),
        "on_line": 0,
        "has_paths_ignore": False,
        "cron_expressions": [],
        "jobs": [],
        "jobs_line": 0,
    }

    section = None  # 'on', 'concurrency', 'jobs'
    current_job: Optional[JobInfo] = None
    in_matrix = False
    matrix_indent = 0
    current_matrix_key = None
    matrix_counts: Dict[str, int] = {}

    def finalize_job() -> None:
        nonlocal current_job, matrix_counts, in_matrix, current_matrix_key
        if current_job is not None:
            size = 1
            for cnt in matrix_counts.values():
                size *= max(1, cnt)
            current_job.matrix_size = max(1, size)
            info["jobs"].append(current_job)
        current_job = None
        matrix_counts = {}
        in_matrix = False
        current_matrix_key = None

    for idx, raw in enumerate(lines, start=1):
        cleaned = _strip_comment(raw).rstrip()
        stripped = cleaned.strip()
        if not stripped:
            continue
        indent = _indent_of(cleaned)

        if indent == 0:
            if section == "jobs":
                finalize_job()
            section = None
            m_name = re.match(r"^name\s*:\s*(.+)$", stripped)
            if m_name:
                info["name"] = m_name.group(1).strip().strip("\"'")
                continue
            if re.match(r"^concurrency\s*:", stripped):
                info["has_concurrency"] = True
                info["concurrency_line"] = idx
                section = "concurrency"
                continue
            m_on = re.match(r"^['\"]?on['\"]?\s*:\s*(.*)$", stripped)
            if m_on:
                info["on_line"] = idx
                section = "on"
                rest = m_on.group(1).strip()
                if rest:
                    for trig in re.findall(r"[a-z_]+", rest.lower()):
                        info["triggers"].add(trig)
                continue
            if re.match(r"^jobs\s*:", stripped):
                info["jobs_line"] = idx
                section = "jobs"
                continue

        if section == "concurrency":
            if re.search(r"cancel-in-progress\s*:\s*true", stripped, re.IGNORECASE):
                info["has_cancel_in_progress"] = True

        elif section == "on":
            if "paths-ignore" in stripped or "paths:" in stripped:
                info["has_paths_ignore"] = True
            if indent <= 4:
                m_trig = re.match(r"^([a-z_]+)\s*:", stripped)
                if m_trig and m_trig.group(1) not in {
                    "branches", "branches-ignore", "paths", "paths-ignore", "types", "tags", "inputs", "cron"
                }:
                    info["triggers"].add(m_trig.group(1))
                m_list_trig = re.match(r"^-\s*([a-z_]+)$", stripped)
                if m_list_trig:
                    info["triggers"].add(m_list_trig.group(1))
            m_cron = re.search(r"cron\s*:\s*['\"]([^'\"]+)['\"]", stripped)
            if m_cron:
                info["cron_expressions"].append((idx, m_cron.group(1).strip()))

        elif section == "jobs":
            if current_job is None:
                m_job = re.match(r"^['\"]?([A-Za-z0-9_-]+)['\"]?\s*:\s*$", stripped)
                if m_job and indent > 0:
                    current_job = JobInfo(name=m_job.group(1), line=idx, indent=indent)
                    continue
            else:
                if indent == current_job.indent:
                    m_job = re.match(r"^['\"]?([A-Za-z0-9_-]+)['\"]?\s*:\s*$", stripped)
                    if m_job:
                        finalize_job()
                        current_job = JobInfo(name=m_job.group(1), line=idx, indent=indent)
                        continue

                if in_matrix and indent <= matrix_indent:
                    in_matrix = False
                    current_matrix_key = None

                m_runs_on = re.match(r"^runs-on\s*:\s*(.+)$", stripped)
                if m_runs_on:
                    raw_ro = m_runs_on.group(1).strip()
                    if raw_ro.startswith("["):
                        items = _parse_inline_list(raw_ro)
                        current_job.runs_on = ", ".join(items) if items else raw_ro
                    else:
                        current_job.runs_on = raw_ro.strip("\"'")
                    current_job.runs_on_line = idx

                m_timeout = re.match(r"^timeout-minutes\s*:\s*(\d+)", stripped)
                if m_timeout:
                    current_job.has_timeout = True
                    current_job.timeout_minutes = int(m_timeout.group(1))

                if re.match(r"^max-parallel\s*:", stripped):
                    current_job.has_max_parallel = True

                if re.match(r"^fail-fast\s*:\s*false", stripped, re.IGNORECASE):
                    current_job.has_fail_fast_false = True

                if re.match(r"^matrix\s*:", stripped):
                    in_matrix = True
                    matrix_indent = indent
                    continue

                if in_matrix:
                    m_mkey = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", stripped)
                    if m_mkey and indent == matrix_indent + 2 and m_mkey.group(1) not in {"include", "exclude"}:
                        current_matrix_key = m_mkey.group(1)
                        val = m_mkey.group(2).strip()
                        if val.startswith("["):
                            items = _parse_inline_list(val)
                            matrix_counts[current_matrix_key] = max(1, len(items))
                            if current_matrix_key.lower() in {"os", "runner", "runners"}:
                                current_job.matrix_runners.extend(items)
                        else:
                            matrix_counts[current_matrix_key] = 0
                    elif stripped.startswith("-") and current_matrix_key:
                        matrix_counts[current_matrix_key] = matrix_counts.get(current_matrix_key, 0) + 1
                        if current_matrix_key.lower() in {"os", "runner", "runners"}:
                            item_val = stripped[1:].strip().strip("\"'")
                            if item_val:
                                current_job.matrix_runners.append(item_val)

                low = stripped.lower()
                if "git push" in low or "ad-m/github-push-action" in low or "stefanzweifel/git-auto-commit" in low:
                    current_job.has_git_push = True
                    current_job.push_line = current_job.push_line or idx
                if "peter-evans/create-pull-request" in low or "gh pr create" in low:
                    current_job.has_pr_creator = True
                    current_job.push_line = current_job.push_line or idx
                if re.search(
                    r"secrets\.(gh_pat|pat|personal_access_token|github_pat|bot_token|admin_token|deploy_token)",
                    low,
                ):
                    current_job.has_custom_pat = True
                    current_job.push_line = current_job.push_line or idx

                # Detect AI coding agent actions (AF009)
                if re.search(
                    r"(anthropics/claude-code-action|openai/codex-action|coderabbit|sweep-ai|devin-action|copilot-swe-agent)",
                    low,
                ):
                    current_job.uses_ai_agent_action = True
                    current_job.ai_agent_action_line = current_job.ai_agent_action_line or idx
                if re.search(r"(max_turns|max-turns|max_budget_usd|max-budget-usd|budget_limit)", low):
                    current_job.has_ai_max_turns = True

    if section == "jobs":
        finalize_job()
    return info


def audit_workflow_yaml(yaml_text: str, filename: str = "workflow.yml") -> Dict[str, Any]:
    """Run all 9 ActionFuse runaway-cost checks (AF001-AF009) on a GitHub Actions workflow YAML."""
    parsed = _parse_workflow_structure(yaml_text)
    jobs: List[JobInfo] = parsed["jobs"]
    triggers = parsed["triggers"]
    findings: List[AuditFinding] = []

    total_matrix_jobs = sum(j.matrix_size for j in jobs) or 1
    max_rate = 0.008
    max_runner = "ubuntu-latest"
    for j in jobs:
        rate, tier = _effective_job_rate(j)
        if rate > max_rate:
            max_rate = rate
            max_runner = tier if "matrix" in j.runs_on.lower() else j.runs_on

    # AF001: Missing concurrency with cancel-in-progress
    if not parsed["has_concurrency"] or not parsed["has_cancel_in_progress"]:
        exposure = round(max_rate * 12 * total_matrix_jobs * 12 * 12, 2)
        findings.append(
            AuditFinding(
                code="AF001",
                severity="CRITICAL",
                title="Missing concurrency cancel-in-progress guard",
                line=parsed["concurrency_line"] or parsed["on_line"] or 1,
                description=(
                    "Without `concurrency.cancel-in-progress: true`, rapid pushes from AI coding agents "
                    "(Claude Code, Codex, Cursor) stack parallel runs on the same PR/branch instead of cancelling stale builds."
                ),
                remediation="Add a top-level `concurrency` block keyed on `${{ github.workflow }}-${{ github.ref }}` with `cancel-in-progress: true`.",
                estimated_exposure_usd=exposure,
            )
        )

    # AF002: Missing timeout-minutes (defaults to 360 min = 6 hours!)
    for j in jobs:
        if not j.has_timeout:
            rate, tier = _effective_job_rate(j)
            runner_disp = f"{j.runs_on} (peak: {tier})" if "matrix" in j.runs_on.lower() and j.matrix_runners else j.runs_on
            exposure = round(rate * 360 * j.matrix_size * 4, 2)
            findings.append(
                AuditFinding(
                    code="AF002",
                    severity="CRITICAL" if rate >= 0.032 or j.matrix_size >= 3 else "HIGH",
                    title=f"Job `{j.name}` lacks `timeout-minutes` (defaults to 6 hours)",
                    line=j.line,
                    description=(
                        f"Job `{j.name}` runs on `{runner_disp}` (${rate:.3f}/min × {j.matrix_size} matrix jobs) "
                        f"with GitHub's 360-minute default timeout. A single hung test or agent retry loop burns ${rate * 360 * j.matrix_size:.2f}."
                    ),
                    remediation=f"Set `timeout-minutes: {25 if rate >= 0.08 else 15}` explicitly on job `{j.name}`.",
                    estimated_exposure_usd=exposure,
                )
            )

    # AF003: Expensive runner (including inside matrix.os!) on broad push/PR trigger
    broad_triggers = triggers.intersection({"push", "pull_request", "pull_request_target"})
    for j in jobs:
        rate, tier = _effective_job_rate(j)
        expensive = is_expensive_runner(j.runs_on) or rate >= 0.032
        if expensive and broad_triggers and (not parsed["has_concurrency"] or not parsed["has_paths_ignore"]):
            runner_disp = f"{j.runs_on} ({tier})" if "matrix" in j.runs_on.lower() and j.matrix_runners else j.runs_on
            exposure = round(rate * 20 * j.matrix_size * 48, 2)
            findings.append(
                AuditFinding(
                    code="AF003",
                    severity="CRITICAL",
                    title=f"Expensive runner `{runner_disp}` exposed to unfiltered `{', '.join(sorted(broad_triggers))}` trigger",
                    line=j.runs_on_line or j.line,
                    description=(
                        f"`{runner_disp}` bills at ${rate:.3f}/min ({int(round(rate / 0.008))}x standard Linux). "
                        "Triggering it on every branch push or AI-generated commit without concurrency or path filters causes rapid bill explosions."
                    ),
                    remediation="Gate expensive macOS/large/GPU runners behind PR labels, `main`-only triggers, or strict `paths-ignore` + ActionFuse hourly burn cap.",
                    estimated_exposure_usd=exposure,
                )
            )

    # AF004: Unbounded matrix explosion
    for j in jobs:
        if j.matrix_size >= 4 and (not j.has_max_parallel or j.has_fail_fast_false):
            rate, _ = _effective_job_rate(j)
            exposure = round(rate * 15 * j.matrix_size * 30, 2)
            findings.append(
                AuditFinding(
                    code="AF004",
                    severity="HIGH",
                    title=f"Unbounded {j.matrix_size}-job matrix in `{j.name}`",
                    line=j.line,
                    description=(
                        f"Job `{j.name}` fans out to {j.matrix_size} parallel jobs per trigger without `max-parallel` "
                        + (
                            "and sets `fail-fast: false`, forcing all lanes to keep burning minutes after a failure."
                            if j.has_fail_fast_false
                            else "."
                        )
                    ),
                    remediation="Add `max-parallel: 3` and keep `fail-fast: true` so broken agent commits abort immediately.",
                    estimated_exposure_usd=exposure,
                )
            )

    # AF005: Recursive self-triggering push / PAT loop
    for j in jobs:
        if (j.has_git_push or j.has_pr_creator) and triggers.intersection({"push", "pull_request", "workflow_run"}):
            rate, _ = _effective_job_rate(j)
            severity = "CRITICAL" if j.has_custom_pat else "HIGH"
            exposure = round(rate * 10 * j.matrix_size * (240 if j.has_custom_pat else 80), 2)
            pat_note = (
                "Custom PAT detected (`secrets.*PAT*`): pushes with a PAT bypass GitHub's native recursion block and WILL cause an infinite CI loop!"
                if j.has_custom_pat
                else "Automated `git push` or PR creation inside a `push`/`pull_request` workflow risks recursive trigger storms if paired with a PAT or bot token."
            )
            findings.append(
                AuditFinding(
                    code="AF005",
                    severity=severity,
                    title=f"Recursive trigger loop risk in `{j.name}`",
                    line=j.push_line or j.line,
                    description=pat_note,
                    remediation="Prefer `${{ secrets.GITHUB_TOKEN }}`, guard commits with `[skip ci]`, and attach an ActionFuse Recursive Trigger Storm breaker.",
                    estimated_exposure_usd=exposure,
                )
            )

    # AF006: Unconstrained pull_request_target or issue_comment trigger
    if triggers.intersection({"pull_request_target", "issue_comment"}):
        exposure = round(max_rate * 15 * total_matrix_jobs * 40, 2)
        findings.append(
            AuditFinding(
                code="AF006",
                severity="HIGH",
                title="Bot-loop prone trigger (`pull_request_target` / `issue_comment`)",
                line=parsed["on_line"] or 1,
                description=(
                    "`issue_comment` and `pull_request_target` workflows are notorious for AI-agent comment ping-pong loops "
                    "(e.g., Claude Code / review bots replying to each other's comments and re-triggering CI indefinitely)."
                ),
                remediation="Add `if: github.actor != 'github-actions[bot]' && !endsWith(github.actor, '[bot]')` to jobs and enforce ActionFuse velocity limits.",
                estimated_exposure_usd=exposure,
            )
        )

    # AF007: Missing paths-ignore for docs/markdown edits
    if triggers.intersection({"push", "pull_request"}) and not parsed["has_paths_ignore"] and jobs:
        exposure = round(max_rate * 8 * total_matrix_jobs * 15, 2)
        findings.append(
            AuditFinding(
                code="AF007",
                severity="MEDIUM",
                title="No `paths-ignore` filter for docs/markdown edits",
                line=parsed["on_line"] or 1,
                description=(
                    "AI coding agents frequently update `README.md`, `CLAUDE.md`, or comments. Without `paths-ignore`, "
                    "every documentation tweak triggers the full test suite."
                ),
                remediation="Add `paths-ignore: ['**.md', 'docs/**', 'LICENSE']` under `push` and `pull_request` triggers.",
                estimated_exposure_usd=exposure,
            )
        )

    # AF008: High-frequency schedule cron
    for cron_line, expr in parsed["cron_expressions"]:
        minute_field = expr.split()[0] if expr.split() else ""
        if minute_field == "*" or re.match(r"^\*/([1-9]|1[0-4])$", minute_field):
            runs_per_day = 1440 if minute_field == "*" else int(1440 / int(minute_field.split("/")[1]))
            exposure = round(max_rate * 5 * total_matrix_jobs * runs_per_day, 2)
            findings.append(
                AuditFinding(
                    code="AF008",
                    severity="HIGH",
                    title=f"High-frequency cron schedule (`{expr}`)",
                    line=cron_line,
                    description=f"Cron `{expr}` triggers up to {runs_per_day} times/day across {total_matrix_jobs} job(s).",
                    remediation="Reduce cron frequency or pair with `concurrency.cancel-in-progress: true` and short `timeout-minutes`.",
                    estimated_exposure_usd=exposure,
                )
            )

    # AF009: AI Coding Agent Action without max_turns / budget cap
    for j in jobs:
        if j.uses_ai_agent_action and (not j.has_ai_max_turns or not j.has_timeout):
            exposure = round(180.0 * j.matrix_size, 2)  # Combined LLM API token + runner minute blast radius
            findings.append(
                AuditFinding(
                    code="AF009",
                    severity="CRITICAL",
                    title=f"Unbounded AI Agent Action in `{j.name}` (missing `max_turns` / budget cap)",
                    line=j.ai_agent_action_line or j.line,
                    description=(
                        f"Job `{j.name}` invokes an autonomous AI coding agent action (e.g. `claude-code-action` / `codex-action`) "
                        "without `max_turns` or an explicit budget ceiling — exposing both your LLM API credits and CI runner minutes to infinite loops."
                    ),
                    remediation="Configure `max_turns: 10`, strict `timeout-minutes: 15`, and attach ActionFuse `AI_AGENT_RETRY_LOOP` protection.",
                    estimated_exposure_usd=exposure,
                )
            )

    weights = {"CRITICAL": 30, "HIGH": 18, "MEDIUM": 8}
    raw_score = sum(weights.get(f.severity, 10) for f in findings)
    risk_score = min(100, raw_score)
    worst_case_24h = round(sum(f.estimated_exposure_usd for f in findings), 2)

    if risk_score >= 70:
        grade = "CRITICAL_EXPOSURE"
    elif risk_score >= 40:
        grade = "ELEVATED_RISK"
    elif risk_score > 0:
        grade = "LOW_RISK"
    else:
        grade = "HARDENED"

    patched_yaml = generate_patched_yaml(yaml_text, parsed, findings)
    diff_lines = list(
        difflib.unified_diff(
            yaml_text.splitlines(),
            patched_yaml.splitlines(),
            fromfile=f"a/{filename}",
            tofile=f"b/{filename} (ActionFuse Auto-Patched)",
            lineterm="",
            n=2,
        )
    )
    diff_text = "\n".join(diff_lines)

    return {
        "filename": filename,
        "workflow_name": parsed["name"],
        "risk_score": risk_score,
        "grade": grade,
        "worst_case_24h_usd": worst_case_24h,
        "job_count": len(jobs),
        "total_matrix_jobs": total_matrix_jobs,
        "highest_runner": max_runner,
        "highest_runner_rate_usd_min": max_rate,
        "findings": [asdict(f) for f in findings],
        "patched_yaml": patched_yaml,
        "diff_text": diff_text,
    }


def generate_patched_yaml(
    yaml_text: str,
    parsed: Dict[str, Any],
    findings: List[AuditFinding],
) -> str:
    """Inject missing concurrency & timeout-minutes guardrails cleanly into the workflow YAML."""
    if not findings:
        return yaml_text

    lines = yaml_text.splitlines()
    out_lines: List[str] = []
    jobs_by_line = {j.line: j for j in parsed["jobs"]}
    needs_concurrency = not parsed["has_concurrency"] or not parsed["has_cancel_in_progress"]
    inserted_concurrency = False

    for idx, line in enumerate(lines, start=1):
        if needs_concurrency and not inserted_concurrency and idx == parsed.get("jobs_line"):
            out_lines.append("# [ActionFuse Auto-Patch] Prevent AI agent commit pile-ups")
            out_lines.append("concurrency:")
            out_lines.append("  group: ${{ github.workflow }}-${{ github.ref }}")
            out_lines.append("  cancel-in-progress: true")
            out_lines.append("")
            inserted_concurrency = True

        if re.match(r"^\s*fail-fast\s*:\s*false\b", line, re.IGNORECASE):
            indent_str = " " * _indent_of(line)
            out_lines.append(f"{indent_str}fail-fast: true  # [ActionFuse Auto-Patch] Stop matrix lanes on first failure")
            continue

        out_lines.append(line)

        if idx in jobs_by_line:
            job = jobs_by_line[idx]
            if not job.has_timeout:
                rate, _ = _effective_job_rate(job)
                suggested_timeout = 25 if rate >= 0.08 else 15
                child_indent = " " * (job.indent + 2)
                out_lines.append(
                    f"{child_indent}timeout-minutes: {suggested_timeout}  # [ActionFuse Auto-Patch] Override 360m default"
                )
            if job.has_custom_pat:
                child_indent = " " * (job.indent + 2)
                out_lines.append(
                    f"{child_indent}# [ActionFuse Warning] Verify custom PAT push cannot trigger infinite recursion; add [skip ci]"
                )
            if job.uses_ai_agent_action and not job.has_ai_max_turns:
                child_indent = " " * (job.indent + 2)
                out_lines.append(
                    f"{child_indent}# [ActionFuse Warning] Set max_turns (e.g. 10) on AI coding agent step to cap LLM + CI loop spend"
                )

    if needs_concurrency and not inserted_concurrency:
        out_lines.extend(
            [
                "",
                "# [ActionFuse Auto-Patch] Prevent AI agent commit pile-ups",
                "concurrency:",
                "  group: ${{ github.workflow }}-${{ github.ref }}",
                "  cancel-in-progress: true",
            ]
        )

    return "\n".join(out_lines) + "\n"
