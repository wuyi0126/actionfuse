#!/usr/bin/env python3
"""ActionFuse CLI — Scan local GitHub Actions workflows for runaway-bill risks and auto-patch them.

Usage:
    python3 cli.py scan /path/to/repo
    python3 cli.py scan examples/vulnerable_ai_ci.yml --fix
    python3 cli.py scan examples/ --json --fail-on-critical
"""

import argparse
import glob
import json
import os
import sys
from typing import List

from actionfuse.yaml_auditor import audit_workflow_yaml


def discover_workflow_files(target: str) -> List[str]:
    if os.path.isfile(target):
        return [target]
    candidates: List[str] = []
    gh_dir = os.path.join(target, ".github", "workflows")
    search_root = gh_dir if os.path.isdir(gh_dir) else target
    for ext in ("*.yml", "*.yaml"):
        candidates.extend(sorted(glob.glob(os.path.join(search_root, ext))))
    return candidates


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="actionfuse",
        description="Audit GitHub Actions workflows for AI-agent runaway loop and bill-shock risks.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan_p = sub.add_parser("scan", help="Scan a workflow file or repository directory")
    scan_p.add_argument("target", help="Workflow .yml file or repository directory")
    scan_p.add_argument("--fix", action="store_true", help="Write hardened .patched.yml next to vulnerable files")
    scan_p.add_argument("--diff", action="store_true", help="Print unified diff for auto-patched guardrails")
    scan_p.add_argument("--in-place", action="store_true", help="Overwrite files in place when --fix is set")
    scan_p.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    scan_p.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Exit with code 2 if any CRITICAL finding is detected (for CI gates)",
    )

    args = parser.parse_args()
    files = discover_workflow_files(args.target)
    if not files:
        print(f"No GitHub Actions workflow YAML files found under: {args.target}", file=sys.stderr)
        return 1

    reports = []
    has_critical = False
    for fpath in files:
        with open(fpath, "r", encoding="utf-8") as fh:
            content = fh.read()
        report = audit_workflow_yaml(content, filename=os.path.basename(fpath))
        report["path"] = fpath
        reports.append(report)
        if any(f["severity"] == "CRITICAL" for f in report["findings"]):
            has_critical = True

        if args.fix and report["findings"]:
            out_path = fpath if args.in_place else f"{fpath}.patched.yml"
            with open(out_path, "w", encoding="utf-8") as out_fh:
                out_fh.write(report["patched_yaml"])
            report["patched_output_path"] = out_path

    if args.json:
        print(json.dumps({"scanned_files": len(reports), "reports": reports}, indent=2))
    else:
        print("=" * 72)
        print("ActionFuse Workflow Runaway-Cost Audit")
        print("=" * 72)
        total_exposure = 0.0
        for r in reports:
            total_exposure += r["worst_case_24h_usd"]
            print(
                f"\nFile: {r['path']}  |  Risk Score: {r['risk_score']}/100 ({r['grade']})  |  "
                f"24h Worst-Case Exposure: ${r['worst_case_24h_usd']:,.2f}"
            )
            if not r["findings"]:
                print("  [PASS] No runaway-bill anti-patterns detected.")
            for f in r["findings"]:
                print(f"  [{f['severity']}] {f['code']} (line {f['line']}): {f['title']}")
                print(f"      Exposure: ${f['estimated_exposure_usd']:,.2f} | Fix: {f['remediation']}")
            if r.get("patched_output_path"):
                print(f"  -> Auto-patched YAML written to: {r['patched_output_path']}")
            if args.diff and r.get("diff_text"):
                print("\n" + r["diff_text"])
        print("\n" + "-" * 72)
        print(f"Scanned {len(reports)} file(s). Combined worst-case 24h runaway exposure: ${total_exposure:,.2f}")
        print("-" * 72)

    if args.fail_on_critical and has_critical:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
