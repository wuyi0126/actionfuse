"""Tests for the pure-Python GitHub Actions YAML static runaway-bill auditor."""

import os
import unittest

from actionfuse.yaml_auditor import audit_workflow_yaml

EXAMPLES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples")


class TestYamlAuditor(unittest.TestCase):
    def _read_example(self, name: str) -> str:
        with open(os.path.join(EXAMPLES_DIR, name), "r", encoding="utf-8") as fh:
            return fh.read()

    def test_vulnerable_ai_ci_flags_critical_issues_and_patches(self):
        yml = self._read_example("vulnerable_ai_ci.yml")
        rep = audit_workflow_yaml(yml, "vulnerable_ai_ci.yml")
        codes = {f["code"] for f in rep["findings"]}
        self.assertIn("AF001", codes)  # missing concurrency
        self.assertIn("AF002", codes)  # missing timeout-minutes
        self.assertIn("AF003", codes)  # expensive 16-core runner on push/PR
        self.assertIn("AF004", codes)  # unbounded 6-job matrix + fail-fast: false
        self.assertIn("AF005", codes)  # custom GH_PAT + git push recursion risk
        self.assertIn("AF006", codes)  # issue_comment bot loop
        self.assertEqual(rep["grade"], "CRITICAL_EXPOSURE")
        self.assertGreater(rep["worst_case_24h_usd"], 500.0)

        # Verify patched YAML fixes concurrency, timeout-minutes, and fail-fast
        patched = rep["patched_yaml"]
        self.assertIn("cancel-in-progress: true", patched)
        self.assertIn("timeout-minutes:", patched)
        self.assertIn("fail-fast: true", patched)

        # Re-auditing patched YAML should drop AF001 and AF002
        rep2 = audit_workflow_yaml(patched, "patched.yml")
        codes2 = {f["code"] for f in rep2["findings"]}
        self.assertNotIn("AF001", codes2)
        self.assertNotIn("AF002", codes2)
        self.assertLess(rep2["worst_case_24h_usd"], rep["worst_case_24h_usd"])

    def test_vulnerable_macos_flags_cron_and_matrix(self):
        yml = self._read_example("vulnerable_macos.yml")
        rep = audit_workflow_yaml(yml, "vulnerable_macos.yml")
        codes = {f["code"] for f in rep["findings"]}
        self.assertIn("AF001", codes)
        self.assertIn("AF002", codes)
        self.assertIn("AF003", codes)
        self.assertIn("AF004", codes)
        self.assertIn("AF008", codes)  # */5 * * * * cron
        self.assertGreater(rep["worst_case_24h_usd"], 5000.0)

    def test_safe_prod_deploy_passes_cleanly(self):
        yml = self._read_example("safe_prod_deploy.yml")
        rep = audit_workflow_yaml(yml, "safe_prod_deploy.yml")
        self.assertEqual(rep["risk_score"], 0)
        self.assertEqual(rep["grade"], "HARDENED")
        self.assertEqual(len(rep["findings"]), 0)

    def test_claude_action_detects_af009_and_hidden_matrix_macos_and_diff(self):
        yml = self._read_example("vulnerable_claude_action.yml")
        rep = audit_workflow_yaml(yml, "vulnerable_claude_action.yml")
        codes = {f["code"] for f in rep["findings"]}
        self.assertIn("AF009", codes)  # unbounded claude-code-action
        self.assertIn("AF003", codes)  # hidden macos-latest inside matrix.os!
        self.assertAlmostEqual(rep["highest_runner_rate_usd_min"], 0.08, places=3)
        self.assertIn("--- a/vulnerable_claude_action.yml", rep["diff_text"])
        self.assertIn("+  cancel-in-progress: true", rep["diff_text"])

    def test_own_ci_workflow_is_hardened_zero_risk(self):
        ci_path = os.path.join(os.path.dirname(EXAMPLES_DIR), ".github", "workflows", "ci.yml")
        with open(ci_path, "r", encoding="utf-8") as fh:
            rep = audit_workflow_yaml(fh.read(), "ci.yml")
        self.assertEqual(rep["risk_score"], 0, f"Own CI workflow had findings: {rep['findings']}")
        self.assertEqual(rep["grade"], "HARDENED")


if __name__ == "__main__":
    unittest.main()
